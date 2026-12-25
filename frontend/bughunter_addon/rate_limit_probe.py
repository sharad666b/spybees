"""Rate-limit / brute-force protection probe — OWASP API8 + A07.

Fires a controlled burst (15 by default) of identical POST requests at
a sensitive endpoint (login, password-reset, OTP-request). Looks for:
  - HTTP 429 at any point
  - Retry-After header in any response
  - An account-lockout message after N attempts

If none of those are observed, we flag MEDIUM — "no visible rate limit".
We deliberately stay below typical auto-ban thresholds (15 reqs, 50ms
spacing) so the probe itself doesn't lock accounts or trip WAFs.
"""
from __future__ import annotations

import logging
import re
import time
from typing import Any, Dict, List, Optional

log = logging.getLogger("rate_limit_probe")


_LOCKOUT_PATTERNS = [
    r"account\s+is\s+locked",
    r"temporarily\s+(blocked|suspended)",
    r"too\s+many\s+(attempts|requests|logins)",
    r"try\s+again\s+(later|in \d+)",
    r"rate\s+limit",
    r"captcha\s+required",
]


def probe(http, url: str, method: str = "POST",
          body: Optional[Dict] = None, bursts: int = 15,
          delay_ms: int = 50) -> List[Dict[str, Any]]:
    """Fire `bursts` identical requests against `url`. Returns findings."""
    if bursts > 25:
        bursts = 25  # safety cap

    body = body or {}
    saw_429 = False
    saw_retry_after = False
    saw_lockout = False
    statuses: List[int] = []

    for i in range(bursts):
        try:
            tx = http.request(
                method=method, url=url,
                headers={"Content-Type": "application/json"},
                json_body=body,
            )
        except Exception as exc:
            log.warning("[rate_limit_probe] req %d/%d failed: %s", i+1, bursts, exc)
            continue
        statuses.append(tx.status_code)
        if tx.status_code == 429:
            saw_429 = True
            break
        if tx.response_headers.get("Retry-After"):
            saw_retry_after = True
            break
        rb = tx.response_body or ""
        for pat in _LOCKOUT_PATTERNS:
            if re.search(pat, rb, re.IGNORECASE):
                saw_lockout = True
                break
        if saw_lockout:
            break
        time.sleep(delay_ms / 1000)

    if saw_429 or saw_retry_after or saw_lockout:
        # Good — a rate limit exists. No finding.
        return []

    # Only emit a finding if the target endpoint actually accepted attempts
    # (same status throughout, no gradual blocking). Otherwise the server
    # was just broken and we shouldn't claim "no rate limit".
    unique = set(statuses)
    if not unique or unique == {0}:
        return []
    if max(unique, default=0) >= 500:
        return []  # server errored — not a clean result

    return [{
        "vuln_type":   "no_rate_limit",
        "severity":    "medium",
        "title":       "No rate-limit / brute-force protection observed",
        "url":         url,
        "evidence":    f"Fired {bursts} identical requests in {bursts*delay_ms}ms — "
                       f"no 429, no Retry-After, no lockout message. "
                       f"Status codes: {sorted(unique)}.",
        "exploited":   True,
        "poc_command": (
            f"for i in $(seq 1 {bursts}); do curl -s -o /dev/null -w '%{{http_code}}\\n' "
            f"-X {method} {url!r} -H 'Content-Type: application/json' "
            f"-d '{str(body)[:80]}' & done; wait"
        ),
    }]
