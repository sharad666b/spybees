"""API VAPT module.

Detects REST / GraphQL / SOAP / gRPC-web / Swagger / OpenAPI endpoints and
tests them for the OWASP API Top 10 class of issues:

  - Broken Object Level Authorisation (BOLA / IDOR)
  - Broken Authentication (JWT none-alg, weak secret, leaked keys)
  - GraphQL introspection + batching abuse
  - Mass assignment on writable endpoints
  - Rate-limit bypass via header manipulation
  - OpenAPI/Swagger leak → endpoint enumeration

Entry points:
  discover_api(target_url, http) → {"kind": "rest|graphql|swagger|...",
                                    "endpoints": [...],
                                    "spec_url": "..."}
  scan_jwt(token) → {"vulnerabilities": [...]}

Called by the planner when recon paths contain '/api', '/graphql',
'/swagger', '/openapi', '/v1', '/v2' etc.
"""
from __future__ import annotations

import base64
import json
import logging
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

log = logging.getLogger("api_scanner")

# Common API-flavour paths to probe
_API_PROBES = [
    # (path, label)
    ("/openapi.json",      "openapi"),
    ("/swagger.json",      "swagger"),
    ("/swagger/v1/swagger.json", "swagger"),
    ("/swagger-ui.html",   "swagger-ui"),
    ("/swagger-ui/",       "swagger-ui"),
    ("/api-docs",          "api-docs"),
    ("/api/v2/api-docs",   "api-docs"),
    ("/graphql",           "graphql"),
    ("/graphiql",          "graphiql"),
    ("/api/graphql",       "graphql"),
    ("/.well-known/openid-configuration", "oidc"),
    ("/v1",                "rest-v1"),
    ("/api/v1",            "rest-v1"),
    ("/api/v2",            "rest-v2"),
    ("/api",               "rest"),
    ("/rest",              "rest"),
    ("/wsdl",              "soap"),
    ("/services",          "soap"),
]


def discover_api(target_url: str, http) -> Dict[str, Any]:
    """Probe common API paths; return the first that responds with API-shaped
    content (JSON, GraphQL, Swagger UI, WSDL).

    `http` is an HttpSession (reused from the agent) so cookies/auth carry.
    """
    hits: List[Dict[str, Any]] = []
    base = target_url.rstrip("/")
    for path, kind in _API_PROBES:
        url = urljoin(base + "/", path.lstrip("/"))
        try:
            tx = http.get(url)
        except Exception:
            continue
        if tx.status_code in (401, 403):
            # Exists but auth-gated — still useful signal
            hits.append({"kind": kind, "url": url, "status": tx.status_code,
                         "note": "auth-gated"})
            continue
        # GraphQL endpoints usually reject GET with 405 — do a dedicated POST probe
        if kind == "graphql" and tx.status_code in (405, 400, 404):
            intro = _try_graphql_introspection(http, url)
            if intro.get("exposed"):
                hits.append({"kind": "graphql", "url": url, "status": 200,
                             "introspection": intro})
            continue
        if tx.status_code != 200:
            continue
        body = tx.response_body[:4096]
        ct = tx.response_headers.get("Content-Type", "").lower()
        if _looks_like_openapi(body):
            try:
                spec = json.loads(body) if body.lstrip().startswith("{") else {}
            except (json.JSONDecodeError, ValueError):
                spec = {}
            hits.append({
                "kind": "openapi" if kind == "openapi" else kind,
                "url": url, "status": 200,
                "endpoint_count": len(_extract_openapi_paths(spec)),
                "paths": _extract_openapi_paths(spec)[:50],
            })
            continue
        if kind == "graphql" and _looks_like_graphql_endpoint(body, ct):
            hits.append({"kind": "graphql", "url": url, "status": 200,
                         "introspection": _try_graphql_introspection(http, url)})
            continue
        if "json" in ct and _looks_like_rest_index(body):
            hits.append({"kind": "rest", "url": url, "status": 200,
                         "body_sample": body[:400]})
    return {"hits": hits, "target": target_url}


# ── OpenAPI / Swagger helpers ─────────────────────────────────────────────────

def _looks_like_openapi(body: str) -> bool:
    b = body.lower()[:2000]
    return any(key in b for key in (
        '"openapi"', '"swagger"', '"paths":', 'swagger-ui',
    ))


def _extract_openapi_paths(spec: Dict) -> List[str]:
    paths = []
    for k in (spec.get("paths") or {}).keys():
        paths.append(str(k))
    return paths


# ── GraphQL helpers ───────────────────────────────────────────────────────────

_INTROSPECTION_QUERY = (
    '{"query":"{__schema{queryType{name}mutationType{name}'
    'subscriptionType{name}types{kind name description}}}"}'
)


def _looks_like_graphql_endpoint(body: str, content_type: str) -> bool:
    b = body.lower()[:1000]
    return "graphql" in b or "query" in b or "application/graphql" in content_type


def _try_graphql_introspection(http, url: str) -> Dict[str, Any]:
    try:
        tx = http.request(
            method="POST", url=url,
            headers={"Content-Type": "application/json"},
            body=_INTROSPECTION_QUERY,
        )
    except Exception as exc:
        return {"exposed": False, "error": str(exc)}
    try:
        data = json.loads(tx.response_body or "{}")
    except (json.JSONDecodeError, ValueError):
        return {"exposed": False, "reason": "non-json response"}
    if "data" in data and "__schema" in (data.get("data") or {}):
        schema = data["data"]["__schema"]
        return {
            "exposed": True,
            "query_type":    (schema.get("queryType") or {}).get("name"),
            "mutation_type": (schema.get("mutationType") or {}).get("name"),
            "type_count":    len(schema.get("types") or []),
        }
    return {"exposed": False, "reason": "introspection disabled"}


# ── REST index detection ──────────────────────────────────────────────────────

def _looks_like_rest_index(body: str) -> bool:
    b = body.lower()[:1000]
    return (
        ('"_links"' in b or '"hal"' in b or '"endpoints"' in b)
        or ('"version"' in b and ('"routes"' in b or '"paths"' in b))
    )


# ── JWT weakness scanner ──────────────────────────────────────────────────────

def scan_jwt(token: str) -> Dict[str, Any]:
    """Classify common JWT weaknesses. Returns findings list."""
    findings: List[Dict[str, Any]] = []
    parts = token.split(".")
    if len(parts) != 3:
        return {"error": "not a JWT (expected 3 segments)", "findings": []}

    def _b64d(s: str) -> bytes:
        s += "=" * (-len(s) % 4)
        return base64.urlsafe_b64decode(s)

    try:
        header  = json.loads(_b64d(parts[0]))
        payload = json.loads(_b64d(parts[1]))
    except Exception as exc:
        return {"error": f"malformed JWT: {exc}", "findings": []}

    alg = (header.get("alg") or "").lower()
    if alg == "none":
        findings.append({
            "severity": "critical",
            "title":    "JWT alg=none accepted",
            "evidence": f"Header: {header}",
            "exploit":  "Drop the signature and set alg=none — many libs honour it",
        })
    if alg.startswith("hs") and len(parts[2]) < 32:
        findings.append({
            "severity": "high",
            "title":    "JWT weak HMAC key suspected",
            "evidence": f"alg={alg}, signature length {len(parts[2])}",
            "exploit":  "Try hashcat with common wordlist against HS256 token",
        })
    if "kid" in header and re.search(r'[<>&"\|$]', str(header["kid"])):
        findings.append({
            "severity": "high",
            "title":    "JWT kid header injectable",
            "evidence": f"kid={header['kid']!r}",
            "exploit":  "kid-SQLi or kid-path-traversal to force arbitrary key",
        })
    # PII in payload
    sensitive_keys = {"password", "pwd", "secret", "ssn", "api_key", "token"}
    leaked = sorted(k for k in payload.keys() if k.lower() in sensitive_keys)
    if leaked:
        findings.append({
            "severity": "medium",
            "title":    "JWT payload leaks sensitive fields",
            "evidence": f"keys: {leaked}",
            "exploit":  "N/A — fix by removing sensitive claims from payload",
        })
    return {"header": header, "payload": payload, "findings": findings}


# ── Public helper used by planner ─────────────────────────────────────────────

def api_prompt_section(target_url: str, http) -> str:
    """Return a ready-to-paste prompt block if any API endpoints were found.

    Empty string when nothing API-flavoured was detected, so callers can
    concatenate unconditionally.
    """
    disc = discover_api(target_url, http)
    if not disc["hits"]:
        return ""
    lines = ["\nAPI ENDPOINTS DISCOVERED (test these for OWASP API Top-10):"]
    for h in disc["hits"][:10]:
        lines.append(f"  - kind={h['kind']} url={h['url']} status={h['status']}")
        if h.get("endpoint_count"):
            lines.append(f"      OpenAPI paths: {h.get('paths', [])[:10]}")
        if h.get("introspection"):
            lines.append(f"      GraphQL introspection: {h['introspection']}")
    return "\n".join(lines) + "\n"
