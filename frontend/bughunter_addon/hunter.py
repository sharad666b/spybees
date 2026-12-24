"""The `hunt` command — autonomous authenticated API hunter.

Given a base URL + Authorization header, discover all reachable API
endpoints, probe each one with the user's credentials, deduplicate, and
return a single consolidated findings list.

Pipeline:
    1. Discovery  — JS scraping + Swagger/OpenAPI + common paths
    2. Probing    — run `probes.run_probes()` against each endpoint
    3. Dedup      — fingerprint via findings_db
    4. Verify     — flag which findings carry solid evidence
    5. Report     — return structured JSON for the chat UI
"""
from __future__ import annotations

import concurrent.futures as _cf
import json
import re
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
import urllib3

from . import findings_db, probes

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# Common API paths to try when nothing else is discoverable. Cheap probe,
# high signal — most authenticated apps expose one of these.
_COMMON_API_PATHS = [
    # Health / version / status
    "/api/health", "/api/status", "/api/version", "/api/ping", "/api/info",
    "/api/metrics", "/api/healthcheck", "/health", "/status", "/version",
    "/healthz", "/readyz", "/ping", "/info",
    # API documentation (critical — Swagger exposure is a common bug)
    "/api/docs", "/api/swagger", "/api/openapi.json", "/swagger.json",
    "/openapi.json", "/api/v1/openapi.json", "/swagger-ui/", "/docs",
    "/api-docs", "/swagger-ui.html", "/v2/api-docs", "/v3/api-docs",
    "/graphql", "/api/graphql", "/graphiql", "/altair",
    # Auth / user (behind-login endpoints)
    "/api/user", "/api/user/me", "/api/user/profile", "/api/me",
    "/api/auth/me", "/api/profile", "/api/account", "/api/whoami",
    "/api/session", "/api/sessions", "/api/token/refresh",
    "/api/v1/user", "/api/v1/me", "/api/v1/profile",
    "/api/v1/auth", "/api/v2/user", "/api/v2/me",
    # Generic REST entry
    "/api", "/api/v1", "/api/v2", "/api/v3",
    "/api/users", "/api/accounts", "/api/customers", "/api/orders",
    # Admin & management (classic high-value)
    "/admin", "/admin/", "/api/admin", "/management",
    "/actuator", "/actuator/env", "/actuator/health", "/actuator/mappings",
    # Debug / internals that should never be in prod
    "/debug", "/api/debug", "/console", "/jolokia", "/env",
    "/trace", "/heapdump", "/threaddump",
    # Cloud / orchestration leaks
    "/.env", "/config.json", "/configuration.json",
    "/.git/config", "/robots.txt", "/sitemap.xml",
    # Common SPA/framework exposures
    "/api/config", "/api/settings", "/api/features",
    # Payment / commerce specific (stagecustom-style targets)
    "/api/p2p", "/api/p2p/user", "/api/p2p/profile",
    "/api/p2p/gatepass", "/api/p2p/gatepass/list",
]


@dataclass
class HuntedEndpoint:
    url: str
    discovered_via: str      # 'js' | 'swagger' | 'common' | 'seed'
    status: int = 0
    reachable: bool = False


@dataclass
class HuntFinding:
    fingerprint: str          # stable fingerprint computed via findings_db
    endpoint: str
    module: str
    severity: str
    title: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict:
        return {
            "fingerprint": self.fingerprint,
            "endpoint": self.endpoint,
            "module": self.module,
            "severity": self.severity,
            "title": self.title,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class HuntReport:
    seed_url: str
    started_at: float
    duration_sec: float = 0.0
    endpoints_discovered: int = 0
    endpoints_probed: int = 0
    endpoints_reachable: int = 0
    unique_findings: int = 0
    findings: list[HuntFinding] = field(default_factory=list)
    discovery_sources: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "seed_url": self.seed_url,
            "started_at": self.started_at,
            "duration_sec": self.duration_sec,
            "endpoints_discovered": self.endpoints_discovered,
            "endpoints_probed": self.endpoints_probed,
            "endpoints_reachable": self.endpoints_reachable,
            "unique_findings": self.unique_findings,
            "findings": [f.to_dict() for f in self.findings],
            "discovery_sources": self.discovery_sources,
            "errors": self.errors,
        }


# ── Endpoint discovery ───────────────────────────────────────────────────

# More-aggressive regex: catches any quoted path starting with / that looks
# like an API endpoint. Also catches axios/fetch URL literals, template-literal
# interpolations with API_BASE+"/foo", and common REST patterns.
_JS_URL_RE = re.compile(
    r"""['"`]
    (
        /(?:api|v\d+|rest|graphql|auth|admin|user|users|account|accounts|
           p2p|gatepass|customer|customers|orders|order|payment|payments|
           product|products|catalog|cart|checkout|session|sessions)
        /[A-Za-z0-9_\-/.~{}:]+
    )
    ['"`]""",
    re.VERBOSE | re.IGNORECASE,
)

# Secondary regex — catches endpoints defined via `url: "/foo"`, `path: "/bar"`,
# `endpoint: "/baz"`, which many SPA frameworks use.
_JS_URL_FIELD_RE = re.compile(
    r"""(?:url|path|endpoint|href|route|action)\s*[:=]\s*['"`](/[A-Za-z0-9_\-/.~]+)['"`]""",
    re.IGNORECASE,
)

_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)


def _fetch(url: str, headers: dict, timeout: tuple = (3, 6)) -> Optional[requests.Response]:
    try:
        return requests.get(url, headers=headers, timeout=timeout, verify=False,
                            allow_redirects=True)
    except Exception:
        return None


def _discover_from_html_and_js(base_url: str, headers: dict) -> list[HuntedEndpoint]:
    """Fetch the root, pull every <script src=>, fetch each, grep for API paths."""
    found: dict[str, HuntedEndpoint] = {}
    root = _fetch(base_url, headers)
    if not root or not root.text:
        return []

    def _ingest(text: str, via: str) -> None:
        for m in _JS_URL_RE.finditer(text):
            full = urljoin(base_url, m.group(1))
            found.setdefault(full, HuntedEndpoint(url=full, discovered_via=via))
        for m in _JS_URL_FIELD_RE.finditer(text):
            full = urljoin(base_url, m.group(1))
            # Skip static assets
            if re.search(r"\.(?:css|js|png|jpg|svg|ico|woff2?)$", m.group(1)):
                continue
            found.setdefault(full, HuntedEndpoint(url=full, discovered_via=via))

    # inline body
    _ingest(root.text, "html")

    # scripts
    scripts = set()
    for sm in _SCRIPT_SRC_RE.finditer(root.text):
        scripts.add(urljoin(base_url, sm.group(1)))
    seed_host = urlparse(base_url).netloc
    for s in list(scripts)[:40]:    # cap — some apps have many chunks
        if urlparse(s).netloc != seed_host:
            continue
        r = _fetch(s, headers, timeout=(3, 8))
        if not r or not r.text:
            continue
        _ingest(r.text, "js")

    return list(found.values())


def _discover_from_openapi(base_url: str, headers: dict) -> list[HuntedEndpoint]:
    """Try the standard Swagger/OpenAPI paths. If we find a JSON spec, extract
    every `paths` key — those are real documented endpoints."""
    candidates = [
        "/openapi.json", "/swagger.json", "/api/openapi.json",
        "/api/swagger.json", "/api/v1/openapi.json", "/api-docs",
    ]
    for p in candidates:
        url = urljoin(base_url, p)
        r = _fetch(url, headers)
        if not r or r.status_code >= 400:
            continue
        try:
            doc = r.json()
        except Exception:
            continue
        paths = doc.get("paths") if isinstance(doc, dict) else None
        if not isinstance(paths, dict):
            continue
        return [
            HuntedEndpoint(url=urljoin(base_url, k), discovered_via=f"openapi:{p}")
            for k in paths.keys()
        ]
    return []


def _discover_common_paths(base_url: str, headers: dict) -> list[HuntedEndpoint]:
    """Probe the small whitelist of well-known API paths. Only report ones
    that respond with something other than 404.

    Runs in parallel with a tight connect timeout so we can test ~70 paths
    in a few seconds instead of minutes.
    """
    def _test_one(p: str) -> Optional[HuntedEndpoint]:
        full = urljoin(base_url, p)
        r = _fetch(full, headers, timeout=(2, 4))
        if not r:
            return None
        if r.status_code == 404:
            return None
        ep = HuntedEndpoint(url=full, discovered_via="common")
        ep.reachable = True
        ep.status = r.status_code
        return ep

    found: list[HuntedEndpoint] = []
    with _cf.ThreadPoolExecutor(max_workers=10) as pool:
        for res in pool.map(_test_one, _COMMON_API_PATHS):
            if res is not None:
                found.append(res)
    return found


# ── Scoring / dedup helpers ──────────────────────────────────────────────

_SEV_W = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _fingerprint_for(endpoint: str, finding: probes.ProbeFinding) -> str:
    """Use the DB fingerprint helper so Hunt findings merge with Spybees
    findings in the same All-Issues table."""
    host = urlparse(endpoint).netloc or endpoint
    return findings_db.compute_fingerprint(
        target=host,
        module=finding.module,
        title=finding.title,
    )


# ── Orchestration ────────────────────────────────────────────────────────

def hunt(seed_url: str, *, extra_headers: Optional[dict] = None,
         max_endpoints: int = 40, parallel: int = 8) -> HuntReport:
    """Run the full autonomous hunt. Returns a HuntReport."""
    t0 = time.time()
    report = HuntReport(seed_url=seed_url, started_at=t0)
    headers: dict = {
        "User-Agent": "Hunting/0.5 autonomous VAPT",
        "Accept": "application/json, text/plain, */*",
    }
    if extra_headers:
        headers.update(extra_headers)

    # 1. Discovery ─────────────────────────────────────────────────────────
    all_found: dict[str, HuntedEndpoint] = {}

    # Seed URL counts as endpoint 1
    all_found[seed_url] = HuntedEndpoint(url=seed_url, discovered_via="seed")

    try:
        for ep in _discover_from_openapi(seed_url, headers):
            all_found.setdefault(ep.url, ep)
    except Exception as e:
        report.errors.append(f"openapi: {e}")
    try:
        for ep in _discover_from_html_and_js(seed_url, headers):
            all_found.setdefault(ep.url, ep)
    except Exception as e:
        report.errors.append(f"html/js: {e}")
    try:
        for ep in _discover_common_paths(seed_url, headers):
            all_found.setdefault(ep.url, ep)
    except Exception as e:
        report.errors.append(f"common: {e}")

    report.endpoints_discovered = len(all_found)
    # Aggregate counts per source
    sources: dict = {}
    for ep in all_found.values():
        k = ep.discovered_via.split(":")[0]
        sources[k] = sources.get(k, 0) + 1
    report.discovery_sources = sources

    # Cap: prevent 1000-endpoint nightmare
    endpoints = list(all_found.values())[:max_endpoints]

    # 2. Probing ───────────────────────────────────────────────────────────
    # Each endpoint gets the full probe suite (headers / CORS / IDOR / JWT /
    # rate limit / body leak / methods / open-redirect).
    def _probe_one(ep: HuntedEndpoint) -> list[tuple[str, probes.ProbeFinding]]:
        try:
            pr = probes.run_probes(ep.url, extra_headers=extra_headers or {})
        except Exception:
            return []
        ep.reachable = pr.reachable
        ep.status = pr.http_status
        return [(ep.url, f) for f in pr.findings]

    all_findings: list[tuple[str, probes.ProbeFinding]] = []
    with _cf.ThreadPoolExecutor(max_workers=parallel) as pool:
        for batch in pool.map(_probe_one, endpoints):
            all_findings.extend(batch)
    report.endpoints_probed = len(endpoints)
    report.endpoints_reachable = sum(1 for ep in endpoints if ep.reachable)

    # 3. Dedup via fingerprint ────────────────────────────────────────────
    seen: dict[str, HuntFinding] = {}
    for endpoint, pf in all_findings:
        fp = _fingerprint_for(endpoint, pf)
        if fp in seen:
            continue
        seen[fp] = HuntFinding(
            fingerprint=fp,
            endpoint=endpoint,
            module=pf.module,
            severity=pf.severity,
            title=pf.title,
            evidence=pf.evidence,
            remediation=pf.remediation,
        )
    report.findings = sorted(
        seen.values(),
        key=lambda f: (_SEV_W.get(f.severity, 0),),
        reverse=True,
    )
    report.unique_findings = len(report.findings)
    report.duration_sec = round(time.time() - t0, 2)
    return report


# ── Context formatter for LLM injection ─────────────────────────────────

def format_hunt_context(r: HuntReport) -> str:
    srcs = ", ".join(f"{k}={v}" for k, v in sorted(r.discovery_sources.items()))
    lines = [
        f"Autonomous hunt on {r.seed_url}",
        f"Duration: {r.duration_sec}s",
        f"Discovery: {r.endpoints_discovered} endpoints found ({srcs}); "
        f"probed {r.endpoints_probed}, {r.endpoints_reachable} responded.",
        f"Unique real findings (dedup'd by fingerprint): {r.unique_findings}",
        "",
    ]
    if not r.findings:
        lines.append("No findings — all probes came back clean. This does NOT "
                     "mean the target is secure; it means auto-discovery + "
                     "probes found no issues in this run. Deeper manual "
                     "testing may still uncover business-logic or chained bugs.")
        return "\n".join(lines)
    for i, f in enumerate(r.findings, 1):
        ev = (f.evidence or "").replace("\n", " ")[:220]
        lines.append(
            f"{i}. [{f.severity}] {f.module} :: {f.title}\n"
            f"    endpoint: {f.endpoint}\n"
            f"    evidence: {ev}\n"
            f"    fix: {f.remediation[:160]}"
        )
    return "\n".join(lines)
