"""PoC auto-validator — re-run each confirmed finding and verify it reproduces.

After the agent_loop declares a finding exploited, this module replays the
generated PoC (curl / sqlmap / dalfox) and checks the response against
`vuln_signatures.check_all`. If the claimed `vuln_type` isn't present in
the response, the finding is demoted from confirmed → suspected.

Why: on campaign e21e8dc2-bc3 (DVWA, 2026-12-25) the DVWA multi-row SQLi
signature matched RCE/LFI responses too — three findings all tagged sqli
despite two actually being RCE and LFI. Replaying the PoC per finding
catches that mis-classification without an LLM pass.

Design:
  - `validate_finding(finding, auth_cookies)` → mutates finding in place,
    adds `validation_status`, `validation_evidence`, `validated_at` keys,
    and demotes `exploited` to False when the replay response doesn't
    match the claimed vuln_type.
  - For `url`-only findings we do a stateful HTTP request via
    `HttpSession` with auth cookies preloaded, then run `check_all` on
    the body.
  - For heavier PoCs (sqlmap, dalfox) we delegate to `agent_tools.call_tool`
    and look for tool-specific success markers in stdout.
"""
from __future__ import annotations

import logging
import re
import time
from typing import Any, Dict, Optional

from .http_agent import HttpSession
from .vuln_signatures import check_all

log = logging.getLogger("poc_validator")

# How much of the response body we feed to signature checking
_MAX_BODY = 32768
# Per-replay request timeout
_REPLAY_TIMEOUT = 15.0


_TYPE_ALIASES = {
    "sqli": ("sqli", "sql injection", "sql-injection", "sql_injection", "union", "sqlinject"),
    "xss": ("xss", "cross-site scripting", "cross_site_scripting"),
    "lfi": ("lfi", "local file inclusion", "file inclusion", "path traversal", "path_traversal", "directory traversal"),
    "rce": ("rce", "remote code execution", "command injection", "command_injection"),
    "ssrf": ("ssrf", "server-side request forgery"),
    "auth_bypass": ("auth_bypass", "auth bypass", "authentication bypass", "idor"),
}


def _type_matches(claimed: str, detected: list) -> bool:
    """Lenient matching: 'SQL Injection (UNION)' matches detected sqli."""
    claimed_l = (claimed or "").lower()
    for d in detected:
        d_l = d.lower()
        if d_l == claimed_l:
            return True
        for canonical, aliases in _TYPE_ALIASES.items():
            if d_l == canonical and any(a in claimed_l for a in aliases):
                return True
    return False


def validate_finding(
    finding: Dict[str, Any],
    auth_cookies: Optional[Dict[str, str]] = None,
    auth_flow: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Re-run a finding's PoC, update its status. Returns the finding.

    auth_flow (optional): if given and the replay gets redirected to login,
    we re-handshake and retry once — fixes stale-session demotion when
    DVWA/PHP has rotated PHPSESSID during attack.
    """
    claimed_type = (finding.get("vuln_type") or "").lower()
    url = finding.get("url") or ""
    poc = finding.get("poc_command") or ""

    if not url:
        finding["validation_status"] = "skipped"
        finding["validation_evidence"] = "no url on finding"
        return finding

    try:
        if poc.startswith("sqlmap"):
            result = _validate_via_tool("sqlmap", url, auth_cookies, "sqli")
        elif poc.startswith("dalfox"):
            result = _validate_via_tool("dalfox", url, auth_cookies, "xss")
        else:
            # curl / unknown → just replay the URL and inspect body
            result = _validate_via_http(url, claimed_type, auth_cookies)
            # Retry with fresh handshake if session was stale
            if result["status"] == "demoted" and "no signature match" in result.get("evidence", "") and auth_flow:
                from .http_agent import login_handshake
                fresh = login_handshake(
                    login_url=auth_flow["login_url"],
                    username=auth_flow.get("username", ""),
                    password=auth_flow.get("password", ""),
                    csrf_field=auth_flow.get("csrf_field"),
                )
                if fresh.get("success"):
                    result = _validate_via_http(url, claimed_type, fresh["cookies"])
    except Exception as exc:
        log.exception("[poc_validator] exception validating %s", url)
        result = {
            "status": "inconclusive",
            "evidence": f"replay error: {exc}",
            "detected_types": [],
        }

    finding["validation_status"] = result["status"]
    finding["validation_evidence"] = result["evidence"][:600]
    finding["validation_detected_types"] = result.get("detected_types", [])
    finding["validated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    # Demote if we claimed vuln_type X but replay evidence shows only Y (or nothing)
    if result["status"] == "demoted":
        finding["exploited"] = False
        if claimed_type and result.get("detected_types"):
            # Keep the first actually-detected type for correct classification
            finding["vuln_type_original"] = finding.get("vuln_type")
            finding["vuln_type"] = result["detected_types"][0]

    return finding


# ── Backends ──────────────────────────────────────────────────────────────────

def _validate_via_http(
    url: str,
    claimed_type: str,
    auth_cookies: Optional[Dict[str, str]],
) -> Dict[str, Any]:
    """GET the URL (which already contains the payload) and re-run signatures."""
    sess = HttpSession(timeout=_REPLAY_TIMEOUT)
    if auth_cookies:
        for k, v in auth_cookies.items():
            sess.set_cookie(k, v)
    tx = sess.get(url)
    hits = check_all(tx.response_body[:_MAX_BODY], tx.status_code)
    detected_types = [h["vuln_type"] for h in hits]
    if not hits:
        return {
            "status": "demoted",
            "evidence": f"HTTP {tx.status_code}, no signature match on replay",
            "detected_types": [],
        }
    if claimed_type and _type_matches(claimed_type, detected_types):
        return {
            "status": "confirmed",
            "evidence": f"signature match on replay (claimed={claimed_type}, detected={detected_types})",
            "detected_types": detected_types,
        }
    # Some signature hit but not the claimed one → misclassification
    return {
        "status": "demoted",
        "evidence": (
            f"claimed {claimed_type}, replay shows {detected_types} — reclassified"
        ),
        "detected_types": detected_types,
    }


def _validate_via_tool(
    tool_name: str,
    url: str,
    auth_cookies: Optional[Dict[str, str]],
    expected_type: str,
) -> Dict[str, Any]:
    """Run sqlmap/dalfox and check tool-specific success markers."""
    # Import late to avoid circular (agent_tools imports llm_dispatch, which is fine)
    from .agent_tools import call_tool

    params: Dict[str, Any] = {"url": url, "timeout": 30}
    if auth_cookies:
        params["cookie"] = "; ".join(f"{k}={v}" for k, v in auth_cookies.items())

    # sqlmap needs --batch, dalfox needs --no-color — already set in builders
    try:
        out = call_tool(tool_name, params, timeout=90)
    except Exception as exc:
        return {
            "status": "inconclusive",
            "evidence": f"{tool_name} failed: {exc}",
            "detected_types": [],
        }

    stdout = out.get("stdout", "") or ""
    parsed = out.get("parsed", {}) or {}

    if tool_name == "sqlmap":
        is_vuln = parsed.get("vulnerable") or bool(re.search(
            r"is vulnerable|identified the following injection point",
            stdout, re.IGNORECASE,
        ))
        if is_vuln:
            return {
                "status": "confirmed",
                "evidence": f"sqlmap confirmed injection on {url}",
                "detected_types": ["sqli"],
            }
        return {
            "status": "demoted",
            "evidence": f"sqlmap did not confirm injection; stdout tail: {stdout[-300:]}",
            "detected_types": [],
        }

    if tool_name == "dalfox":
        has_poc = parsed.get("xss_found") or "poc" in stdout.lower()
        if has_poc:
            return {
                "status": "confirmed",
                "evidence": "dalfox confirmed XSS",
                "detected_types": ["xss"],
            }
        return {
            "status": "demoted",
            "evidence": f"dalfox did not confirm XSS; stdout tail: {stdout[-300:]}",
            "detected_types": [],
        }

    return {
        "status": "inconclusive",
        "evidence": f"no validator for tool {tool_name}",
        "detected_types": [],
    }


def validate_findings(
    findings: list,
    auth_cookies: Optional[Dict[str, str]] = None,
    on_progress: Optional[Any] = None,
    auth_flow: Optional[Dict[str, Any]] = None,
) -> Dict[str, int]:
    """Validate a list of findings in place. Returns a counts summary."""
    counts = {"confirmed": 0, "demoted": 0, "inconclusive": 0, "skipped": 0}
    for i, f in enumerate(findings, 1):
        if on_progress:
            try:
                on_progress(f"validating {i}/{len(findings)}: {f.get('vuln_type','?')} @ {f.get('url','?')[:60]}")
            except Exception:
                pass
        validate_finding(f, auth_cookies, auth_flow=auth_flow)
        status = f.get("validation_status", "inconclusive")
        counts[status] = counts.get(status, 0) + 1
    return counts
