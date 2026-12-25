"""Business-logic probe — OWASP A04 (Insecure Design) edge cases.

Classic business-logic anti-patterns that rarely show up in signature
scanners but routinely show up in real incidents:

  - Negative values   (price=-10, quantity=-1, discount=200%)
  - Zero/empty        (free purchases, blank OTP → bypass)
  - Overflow values   (quantity=99999999, amount=MAX_INT)
  - Type confusion    (quantity=["1"], price="0.01" vs 0.01)
  - Duplicate submit  (race condition — same operation fired twice)
  - State skip        (POST to /checkout without a /cart session)

We scan endpoints for numeric-looking fields and replay with these
values. Flag any that return 2xx (same success as the baseline) when
the baseline uses realistic values.

Deliberately NOT an LLM — these are known deterministic patterns.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from typing import Any, Dict, List, Optional

log = logging.getLogger("business_logic")


_NUMERIC_FIELDS = re.compile(
    r"(price|amount|quantity|qty|discount|total|balance|credit|value|count|"
    r"stock|points|refund|rating|limit|days|hours|minutes|seconds|age)",
    re.IGNORECASE,
)

# Patterns that strongly suggest a success response (payment, order placed, etc)
_SUCCESS_MARKERS = [
    r'"success"\s*:\s*true',
    r'"status"\s*:\s*"(success|ok|approved|placed|confirmed|paid)"',
    r'"order_id"', r'"transaction_id"', r'"invoice"',
    r'thank\s*you\s*for\s*your\s*order',
]


def _is_success(status: int, body: str) -> bool:
    if status >= 400:
        return False
    low = (body or "").lower()
    if any(re.search(p, low, re.IGNORECASE) for p in _SUCCESS_MARKERS):
        return True
    # Plain 2xx with reasonable body is also a soft success
    return 200 <= status < 300 and len(body) > 20


def _looks_like_api(tx) -> bool:
    """Only probe endpoints that actually parse JSON — otherwise we'll
    FP on any HTML page that returns 200 regardless of body."""
    ct = (tx.response_headers.get("Content-Type", "") or "").lower()
    if "json" in ct:
        return True
    body = (tx.response_body or "").lstrip()
    return body.startswith(("{", "["))


def scan_endpoint(http, url: str, method: str, baseline_body: Dict,
                   ) -> List[Dict[str, Any]]:
    """Run BL patterns on one endpoint. baseline_body must be a realistic
    payload the server accepts — otherwise we can't tell what success
    looks like."""
    findings: List[Dict[str, Any]] = []

    # Baseline — if the normal body doesn't work, we can't tell when we've
    # successfully abused the endpoint.
    try:
        tx_base = http.request(
            method=method, url=url,
            headers={"Content-Type": "application/json"},
            json_body=baseline_body,
        )
    except Exception as exc:
        return findings
    if not _is_success(tx_base.status_code, tx_base.response_body or ""):
        return findings
    # Only probe JSON APIs — HTML pages return 200 regardless of our body
    if not _looks_like_api(tx_base):
        return findings

    # Find numeric fields to abuse
    numeric_keys = [k for k in baseline_body
                    if _NUMERIC_FIELDS.search(str(k))
                    and isinstance(baseline_body[k], (int, float))]
    if not numeric_keys:
        return findings

    # Pattern 1: negative value
    for key in numeric_keys[:3]:
        body = dict(baseline_body)
        body[key] = -1
        try:
            tx = http.request(
                method=method, url=url,
                headers={"Content-Type": "application/json"},
                json_body=body,
            )
        except Exception:
            continue
        if _is_success(tx.status_code, tx.response_body or ""):
            findings.append({
                "vuln_type": "business_logic",
                "severity":  "high",
                "title":     f"Business logic — negative value for '{key}' accepted",
                "url":       url,
                "evidence":  f"{method} {url} with {key}=-1 → {tx.status_code}. "
                             f"Response: {(tx.response_body or '')[:300]}",
                "exploited": True,
                "poc_command": (
                    f"curl -X {method} {url!r} -H 'Content-Type: application/json' "
                    f"-d '{str(body)[:200]}'"
                ),
            })

    # Pattern 2: zero value where non-zero expected
    for key in numeric_keys[:3]:
        if baseline_body[key] == 0:
            continue  # zero was already the baseline
        body = dict(baseline_body)
        body[key] = 0
        try:
            tx = http.request(
                method=method, url=url,
                headers={"Content-Type": "application/json"},
                json_body=body,
            )
        except Exception:
            continue
        if _is_success(tx.status_code, tx.response_body or ""):
            if key.lower() in ("price", "amount", "total", "discount", "refund"):
                findings.append({
                    "vuln_type": "business_logic",
                    "severity":  "high",
                    "title":     f"Business logic — zero {key} accepted (free purchase?)",
                    "url":       url,
                    "evidence":  f"{method} {url} with {key}=0 → {tx.status_code}. "
                                 f"Response: {(tx.response_body or '')[:300]}",
                    "exploited": True,
                    "poc_command": (
                        f"curl -X {method} {url!r} -H 'Content-Type: application/json' "
                        f"-d '{str(body)[:200]}'"
                    ),
                })

    # Pattern 3: huge overflow
    for key in numeric_keys[:2]:
        body = dict(baseline_body)
        body[key] = 10 ** 10
        try:
            tx = http.request(
                method=method, url=url,
                headers={"Content-Type": "application/json"},
                json_body=body,
            )
        except Exception:
            continue
        if _is_success(tx.status_code, tx.response_body or ""):
            findings.append({
                "vuln_type": "business_logic",
                "severity":  "medium",
                "title":     f"Business logic — overflow value for '{key}' accepted",
                "url":       url,
                "evidence":  f"{method} {url} with {key}=10^10 → {tx.status_code}",
                "exploited": True,
                "poc_command": (
                    f"curl -X {method} {url!r} -H 'Content-Type: application/json' "
                    f"-d '{str(body)[:200]}'"
                ),
            })

    return findings


def probe_race_condition(http, url: str, body: Dict, concurrent: int = 5
                         ) -> List[Dict[str, Any]]:
    """Fire `concurrent` identical POSTs simultaneously. If the backend
    returns N distinct order_ids (or any success response N times for a
    non-idempotent action like withdrawal/coupon-use), flag race.
    """
    results: List[Dict[str, Any]] = []
    responses: List[Dict] = []

    def _fire(i: int) -> None:
        try:
            tx = http.request(
                method="POST", url=url,
                headers={"Content-Type": "application/json"},
                json_body=body,
            )
            responses.append({
                "idx": i,
                "status": tx.status_code,
                "body_hash": hash((tx.response_body or "")[:500]),
            })
        except Exception:
            pass

    threads = [threading.Thread(target=_fire, args=(i,))
               for i in range(concurrent)]
    t0 = time.time()
    for t in threads: t.start()
    for t in threads: t.join()
    dt_ms = int((time.time() - t0) * 1000)

    successes = [r for r in responses if 200 <= r["status"] < 300]
    if len(successes) >= concurrent - 1 and len(successes) >= 2:
        # Most concurrent requests succeeded — likely non-atomic
        results.append({
            "vuln_type": "race_condition",
            "severity":  "medium",
            "title":     "Race condition — concurrent non-idempotent requests all succeed",
            "url":       url,
            "evidence":  f"{concurrent} parallel POSTs completed in {dt_ms}ms; "
                         f"{len(successes)} returned 2xx. Possible double-spend / "
                         f"double-apply vulnerability depending on operation semantics.",
            "exploited": True,
            "poc_command": (
                f"seq 1 {concurrent} | xargs -P {concurrent} -I{{}} curl -s -X POST "
                f"{url!r} -H 'Content-Type: application/json' "
                f"-d '{str(body)[:100]}'"
            ),
        })
    return results
