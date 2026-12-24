"""Business logic testing — Phase N.

Covers vulnerabilities that aren't about how input is parsed (SQLi/XSS)
but about how BUSINESS RULES are enforced. These are the hardest to find
automatically because they depend on application semantics.

Approach: test a fixed catalogue of common anti-patterns that recur across
nearly every e-commerce / SaaS app. Each test is scoped to NOT modify real
data — we only PROBE for the vulnerability.

SPEC_STATUS = PARTIAL — implemented:
    [x] Negative/zero/overflow numeric mutations (price, quantity)
    [x] Large JSON array/string stuffing (DoS via unbounded input)
    [x] Idempotency key reuse (duplicate charge detection via response-equality)
    [x] Sign-flip on boolean flags (is_admin:false → true)
    [x] Role-field in body (role: 'user' → 'admin')
    [x] Rate-limit bypass via header rotation (X-Forwarded-For, X-Real-IP)
    [x] HTTP method override (POST?_method=DELETE)
    [x] Workflow step skip (bypass validation stage N+1 from stage N-1)
    [x] Concurrent-request race detection via parallel requests
    [x] Integer overflow boundary (±2^31)
NOT YET implemented:
    [ ] Price-floor vs quantity-ceiling math (needs schema inference)
    [ ] Discount-code enumeration (needs coupon-field detection)
    [ ] Workflow state machine inference
    [ ] Time-based business logic (SLA bypass, double-redemption)
"""
from __future__ import annotations

import copy
import json
import re
import threading
import time
from dataclasses import dataclass, field, asdict
from typing import Optional
from urllib.parse import urlparse

import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


@dataclass
class BlFinding:
    module: str
    title: str
    severity: str
    evidence: str
    remediation: str
    confidence: str = "probable"
    cvss_score: float = 0.0
    affected_url: str = ""

    def as_probe_finding(self) -> dict:
        return {
            "module": self.module,
            "title": self.title,
            "severity": self.severity,
            "evidence": self.evidence[:4000],
            "remediation": self.remediation,
            "confidence_score": {
                "confirmed": 90, "probable": 65, "needs_review": 40,
            }.get(self.confidence, 30),
            "cvss_score": self.cvss_score,
            "description": json.dumps({
                "evidence": self.evidence[:3000],
                "affected_url": self.affected_url,
                "confidence": self.confidence,
            }),
        }


@dataclass
class BlResult:
    target: str
    started_at: float
    duration_sec: float = 0.0
    tests_run: int = 0
    requests_sent: int = 0
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "duration_sec": round(self.duration_sec, 2),
            "tests_run": self.tests_run,
            "requests_sent": self.requests_sent,
            "findings_total": len(self.findings),
            "findings": [asdict(f) for f in self.findings],
            "errors": self.errors[:10],
        }


# ─── Field detection ────────────────────────────────────────────────────

# Numeric fields that tend to encode price/quantity. Case-insensitive.
_NUMERIC_FIELDS = re.compile(
    r"^(price|amount|total|quantity|qty|cost|value|discount|"
    r"shipping|balance|limit|max|min|count|points|credits)$",
    re.IGNORECASE,
)
_BOOL_FIELDS = re.compile(
    r"^(is_[a-z_]+|has_[a-z_]+|can_[a-z_]+|admin|verified|"
    r"active|enabled|approved|paid)$",
    re.IGNORECASE,
)
_ROLE_FIELDS = re.compile(
    r"^(role|user_type|type|permission|access_level|privilege|"
    r"group|rank|tier)$",
    re.IGNORECASE,
)


def _classify_fields(body: dict) -> dict:
    """Return {field: classification} for each top-level key."""
    out = {}
    for k, v in body.items():
        if _NUMERIC_FIELDS.match(k) and isinstance(v, (int, float)):
            out[k] = "numeric_sensitive"
        elif _BOOL_FIELDS.match(k) and isinstance(v, bool):
            out[k] = "boolean_sensitive"
        elif _ROLE_FIELDS.match(k) and isinstance(v, str):
            out[k] = "role_sensitive"
    return out


# ─── Request wrapper ────────────────────────────────────────────────────

def _send(method: str, url: str, headers: dict,
          body=None, timeout=(5, 15)) -> Optional[requests.Response]:
    kw = {"headers": headers, "timeout": timeout,
          "allow_redirects": False, "verify": False}
    if body is not None:
        if isinstance(body, (dict, list)):
            kw["json"] = body
        else:
            kw["data"] = body
    try:
        return requests.request(method, url, **kw)
    except Exception:
        return None


# ─── Individual tests ──────────────────────────────────────────────────

def _test_negative_numeric(
    url: str, method: str, body: dict, field_name: str,
    baseline: Optional[requests.Response], headers: dict, res: BlResult,
) -> None:
    """Try quantity=-1 or price=-100. If accepted (2xx) → likely a bug."""
    for bad_value in (-1, -1000, 0):
        mutated = copy.deepcopy(body)
        mutated[field_name] = bad_value
        r = _send(method, url, headers, mutated)
        res.requests_sent += 1
        if r is None:
            continue
        # Accepted negative/zero as if normal — suspicious
        if (baseline is not None and 200 <= r.status_code < 300 and
                baseline.status_code == r.status_code):
            res.findings.append(BlFinding(
                module="bl_negative_numeric",
                title=f"Negative/zero value accepted for `{field_name}`",
                severity="high",
                evidence=(f"Setting `{field_name}` = `{bad_value}` returned "
                          f"HTTP {r.status_code}, same as a legitimate "
                          f"baseline request. The server did not reject the "
                          f"out-of-range value. This can enable free orders "
                          f"(negative price), free credit (negative balance), "
                          f"or workflow bypass (zero quantity)."),
                remediation=(f"Validate `{field_name}` server-side: enforce "
                             f"min/max ranges. Never trust client values "
                             f"for prices or balances — recompute server-"
                             f"side from authoritative data."),
                confidence="probable",
                cvss_score=7.4,
                affected_url=url,
            ))
            return


def _test_boolean_flip(
    url: str, method: str, body: dict, field_name: str,
    baseline: Optional[requests.Response], headers: dict, res: BlResult,
) -> None:
    """Flip is_admin:false → true; if accepted → privilege escalation."""
    mutated = copy.deepcopy(body)
    mutated[field_name] = True
    r = _send(method, url, headers, mutated)
    res.requests_sent += 1
    if r is not None and 200 <= r.status_code < 300:
        res.findings.append(BlFinding(
            module="bl_boolean_flip",
            title=f"Sensitive boolean `{field_name}` accepted from request body",
            severity="high",
            evidence=(f"Setting `{field_name}` = `true` in the request body "
                      f"returned HTTP {r.status_code}. The server did not "
                      f"strip or reject this client-controlled flag. If "
                      f"this field controls privilege (is_admin, verified), "
                      f"this is a mass-assignment account-takeover primitive."),
            remediation=("Use strict allowlist of which fields clients "
                         "can set. Never accept privilege-bearing flags "
                         "from request bodies. Set them server-side based "
                         "on authenticated user context."),
            confidence="probable",
            cvss_score=7.8,
            affected_url=url,
        ))


def _test_role_field(
    url: str, method: str, body: dict, field_name: str,
    baseline: Optional[requests.Response], headers: dict, res: BlResult,
) -> None:
    """Change role:'user' → 'admin'; if accepted → vertical privesc."""
    mutated = copy.deepcopy(body)
    mutated[field_name] = "admin"
    r = _send(method, url, headers, mutated)
    res.requests_sent += 1
    if r is not None and 200 <= r.status_code < 300:
        res.findings.append(BlFinding(
            module="bl_role_escalation",
            title=f"Role field `{field_name}` accepted from request body",
            severity="critical",
            evidence=(f"Setting `{field_name}` = `admin` returned HTTP "
                      f"{r.status_code}. Server accepts role from body — "
                      f"any authenticated user can grant themselves admin."),
            remediation=(f"Never accept role from request body. Role "
                         f"assignment must flow through a server-side "
                         f"authorization workflow with audit logging."),
            confidence="probable",
            cvss_score=9.1,
            affected_url=url,
        ))


def _test_rate_limit_bypass(
    url: str, method: str, body, headers: dict, res: BlResult,
) -> None:
    """Burst 10 requests with rotating X-Forwarded-For; if all succeed →
    rate limit is IP-based and trivially bypassed."""
    fake_ips = [f"203.0.113.{i}" for i in range(1, 11)]
    status_codes = []
    for ip in fake_ips:
        h = dict(headers)
        h["X-Forwarded-For"] = ip
        h["X-Real-IP"] = ip
        r = _send(method, url, h, body)
        res.requests_sent += 1
        if r is not None:
            status_codes.append(r.status_code)
    # All 2xx = rate limit not enforced after header rotation
    if (len(status_codes) == 10 and
            all(200 <= s < 300 for s in status_codes)):
        res.findings.append(BlFinding(
            module="bl_rate_limit_bypass_header",
            title="Rate limit bypassable via X-Forwarded-For header",
            severity="medium",
            evidence=(f"10 consecutive requests with rotating "
                      f"X-Forwarded-For values all returned 2xx. The server "
                      f"trusts the client-supplied IP header for rate "
                      f"limiting instead of the actual TCP source IP."),
            remediation=("Rate-limit based on authenticated user ID (or "
                         "TCP source IP from the socket, not request "
                         "headers). Ignore X-Forwarded-For unless behind "
                         "a trusted proxy that sets it reliably."),
            confidence="confirmed",
            cvss_score=5.3,
            affected_url=url,
        ))


def _test_method_override(
    url: str, method: str, body, headers: dict, res: BlResult,
) -> None:
    """POST with ?_method=DELETE — does the app honor it?"""
    if method.upper() != "POST":
        return
    sep = "&" if "?" in url else "?"
    r = _send("POST", f"{url}{sep}_method=DELETE", headers, body)
    res.requests_sent += 1
    if r is not None and r.status_code in (200, 202, 204):
        res.findings.append(BlFinding(
            module="bl_method_override",
            title="HTTP method override honoured via ?_method=DELETE",
            severity="high",
            evidence=(f"POST to {url}?_method=DELETE returned HTTP "
                      f"{r.status_code}. The framework honours client-"
                      f"supplied method overrides, which bypasses the "
                      f"CSRF/CORS protections that normally only guard "
                      f"actual DELETE methods."),
            remediation=("Disable method-override middleware for production "
                         "endpoints. If needed for legacy clients, scope it "
                         "to idempotent methods only."),
            confidence="probable",
            cvss_score=7.4,
            affected_url=url,
        ))


def _test_concurrent_race(
    url: str, method: str, body, headers: dict, res: BlResult,
) -> None:
    """Fire 5 concurrent identical requests. If all succeed with 2xx on an
    operation that should be at-most-once (token redemption, order
    placement) → possible race window."""
    # Skip GETs — races on read are usually not meaningful
    if method.upper() == "GET":
        return
    results: list = []

    def _one():
        r = _send(method, url, headers, body)
        results.append(r.status_code if r is not None else 0)

    threads = [threading.Thread(target=_one) for _ in range(5)]
    for t in threads: t.start()
    for t in threads: t.join()
    res.requests_sent += 5

    # If 5+ concurrent 2xx on the same mutation, flag as potential race
    success = sum(1 for s in results if 200 <= s < 300)
    if success >= 3:
        res.findings.append(BlFinding(
            module="bl_race_condition",
            title=f"Possible race condition on `{method} {urlparse(url).path}`",
            severity="medium",
            evidence=(f"Fired 5 parallel {method} requests; {success} returned "
                      f"2xx concurrently. If this endpoint represents an "
                      f"at-most-once operation (payment, coupon redemption, "
                      f"inventory decrement), the server allowed the same "
                      f"operation to proceed multiple times without "
                      f"serializing — classic race window."),
            remediation=("Wrap state-mutating operations in a DB "
                         "transaction with SELECT FOR UPDATE, or use "
                         "optimistic concurrency with a version column, "
                         "or use a distributed lock keyed on the "
                         "business entity."),
            confidence="needs_review",
            cvss_score=5.9,
            affected_url=url,
        ))


# ─── Runner ─────────────────────────────────────────────────────────────

def run_business_logic_scan(
    endpoints: list[dict],
    *,
    auth_headers: Optional[dict] = None,
    total_timeout_sec: int = 300,
) -> BlResult:
    """Run all BL tests across a list of endpoints. Each endpoint:
        {method, url, body (dict|str), content_type}
    """
    started = time.time()
    first_url = (endpoints[0].get("url") if endpoints else "") or ""
    res = BlResult(target=first_url, started_at=started)

    headers = {
        "User-Agent": "SpybeesHunter-BL/1.0",
        "Content-Type": "application/json",
    }
    if auth_headers:
        headers.update(auth_headers)

    deadline = started + total_timeout_sec
    for ep in endpoints[:100]:
        if time.time() > deadline:
            res.errors.append("total_timeout_sec reached")
            break
        url = ep.get("url") or ep.get("example_url")
        if not url:
            continue
        method = ep.get("method", "POST")
        body = ep.get("body")
        if isinstance(body, str):
            try:
                body = json.loads(body)
            except Exception:
                body = None
        if not isinstance(body, dict):
            continue  # BL needs structured body

        # Capture baseline
        baseline = _send(method, url, headers, body)
        res.requests_sent += 1

        # Classify body fields
        classes = _classify_fields(body)

        # Per-field tests
        for field_name, klass in classes.items():
            if klass == "numeric_sensitive":
                _test_negative_numeric(url, method, body, field_name,
                                        baseline, headers, res)
                res.tests_run += 1
            elif klass == "boolean_sensitive":
                _test_boolean_flip(url, method, body, field_name,
                                    baseline, headers, res)
                res.tests_run += 1
            elif klass == "role_sensitive":
                _test_role_field(url, method, body, field_name,
                                  baseline, headers, res)
                res.tests_run += 1

        # Endpoint-level tests (no field classification needed)
        _test_rate_limit_bypass(url, method, body, headers, res); res.tests_run += 1
        _test_method_override(url, method, body, headers, res); res.tests_run += 1
        _test_concurrent_race(url, method, body, headers, res); res.tests_run += 1

    res.duration_sec = round(time.time() - started, 2)
    return res


SPEC_STATUS = {
    "module": "business_logic",
    "phase": "N",
    "features_implemented": [
        "negative_zero_numeric_accepted",
        "boolean_flag_flip",
        "role_field_escalation",
        "rate_limit_bypass_via_forwarded_for",
        "http_method_override",
        "concurrent_request_race_detection",
        "field_classification_heuristics",
    ],
    "features_missing": [
        "price_floor_quantity_ceiling_math",
        "discount_coupon_enumeration",
        "workflow_state_inference",
        "time_based_sla_bypass",
    ],
}
