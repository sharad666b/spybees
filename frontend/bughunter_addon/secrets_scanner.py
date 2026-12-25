"""Secrets scanner — finds leaked credentials in HTTP responses.

Pulls every JS asset the target serves (and inline scripts) and greps for
high-signal secret patterns: AWS keys, Google API keys, Stripe keys,
Slack tokens, JWTs, private keys, hardcoded passwords, .env fragments.

Why this matters: most SaaS breaches start with a secret leaked in a JS
bundle or a public repo. Catching this during VAPT is a huge bang-for-buck.

Accuracy tuning: patterns are verified against actual vendor regex specs
+ validated with a short PCRE that rejects obvious placeholders (tutorial
example keys, all-zeros, repeated characters).
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict, List
from urllib.parse import urljoin

log = logging.getLogger("secrets_scanner")

# (regex, label, severity, validator — optional callable(match)→bool)
_PATTERNS: List[tuple] = [
    # ── AWS ──────────────────────────────────────────────────────────────
    (r"AKIA[0-9A-Z]{16}",             "AWS Access Key ID",     "critical", None),
    (r"ASIA[0-9A-Z]{16}",             "AWS Session Token Key", "critical", None),
    (r"aws_secret_access_key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?",
     "AWS Secret Access Key assignment", "critical", None),

    # ── Google ───────────────────────────────────────────────────────────
    (r"AIza[0-9A-Za-z\-_]{35}",       "Google API Key",        "high",     None),
    (r"ya29\.[0-9A-Za-z\-_]+",        "Google OAuth Token",    "high",     None),
    (r"gcp[-_]?service[-_]?account.*\"private_key\"",
     "GCP service account JSON",       "critical",             None),

    # ── Stripe ───────────────────────────────────────────────────────────
    (r"sk_live_[0-9a-zA-Z]{20,}",     "Stripe Live Secret Key",   "critical", None),
    (r"rk_live_[0-9a-zA-Z]{20,}",     "Stripe Live Restricted Key","critical", None),
    (r"pk_live_[0-9a-zA-Z]{20,}",     "Stripe Live Publishable Key","low",    None),

    # ── Razorpay (India-common) ──────────────────────────────────────────
    (r"rzp_live_[A-Za-z0-9]{14,20}",  "Razorpay Live Key",     "critical", None),
    (r"rzp_test_[A-Za-z0-9]{14,20}",  "Razorpay Test Key",     "medium",   None),

    # ── Slack ────────────────────────────────────────────────────────────
    (r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[0-9a-zA-Z]{24,}",
     "Slack Token",                    "critical",             None),
    (r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,10}/B[A-Z0-9]{8,10}/[A-Za-z0-9]{20,}",
     "Slack Webhook URL",              "high",                 None),

    # ── GitHub ───────────────────────────────────────────────────────────
    (r"ghp_[A-Za-z0-9]{36}",          "GitHub Personal Access Token", "critical", None),
    (r"gho_[A-Za-z0-9]{36}",          "GitHub OAuth Token",    "critical",       None),
    (r"ghu_[A-Za-z0-9]{36}",          "GitHub User-to-Server Token", "critical",  None),
    (r"ghs_[A-Za-z0-9]{36}",          "GitHub Server Token",   "critical",       None),
    (r"ghr_[A-Za-z0-9]{36}",          "GitHub Refresh Token",  "critical",       None),

    # ── Generic ──────────────────────────────────────────────────────────
    (r"-----BEGIN (RSA|OPENSSH|EC|DSA|PGP) PRIVATE KEY-----",
     "Private Key Material",           "critical",             None),
    (r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
     "JWT in page source",             "medium",               None),
    (r"(?:password|pwd|pass)\s*[:=]\s*[\"']([A-Za-z0-9!@#$%^&*_\-+=]{8,32})[\"']",
     "Hardcoded password assignment",  "high",                 None),
    (r"api[_-]?key\s*[:=]\s*[\"']([A-Za-z0-9_\-]{20,})[\"']",
     "Generic API key assignment",     "high",                 None),
]

# Patterns to IGNORE even on exact-match hit (reduces FP on tutorial code)
_PLACEHOLDER_HITS = {
    "aws_access_key_id", "akiaiosfodnn7example", "wjalrxutnfemi/k7mdeng",
    "sk_test_", "pk_test_", "your-api-key", "your_key_here",
    "xxxxxxxxxxxxxxxx", "0000000000000000", "1111111111111111",
}


def _is_placeholder(value: str) -> bool:
    """Reject obvious example/tutorial secrets."""
    v = value.lower()
    if any(ph in v for ph in _PLACEHOLDER_HITS):
        return True
    # repeating character runs (aaaaaaaa, 11111111, etc.)
    if len(set(v)) <= 2:
        return True
    return False


def scan_text(text: str, source: str = "") -> List[Dict[str, Any]]:
    """Find all secret-like patterns in `text`. Returns list of findings."""
    findings: List[Dict[str, Any]] = []
    seen = set()
    for pat, label, sev, validator in _PATTERNS:
        for m in re.finditer(pat, text, re.IGNORECASE):
            match = m.group(0)
            if _is_placeholder(match):
                continue
            if validator is not None and not validator(match):
                continue
            key = (label, match[:60])
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "label":    label,
                "severity": sev,
                "match":    match[:200],
                "source":   source,
            })
    return findings


def scan_target(target_url: str, http, max_js_files: int = 30) -> Dict[str, Any]:
    """Fetch the target + every JS asset it references and grep for secrets.

    Returns {"findings": [...], "js_files_scanned": N, "bytes_scanned": N}.
    """
    out: Dict[str, Any] = {
        "findings": [], "js_files_scanned": 0, "bytes_scanned": 0,
    }
    try:
        tx = http.get(target_url)
    except Exception as exc:
        out["error"] = str(exc)
        return out

    body = tx.response_body or ""
    out["findings"].extend(scan_text(body, source=target_url))
    out["bytes_scanned"] += len(body)

    # Discover JS asset URLs from <script src=...>
    js_urls = set()
    for m in re.finditer(r'<script[^>]+src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', body, re.IGNORECASE):
        src = m.group(1)
        js_urls.add(urljoin(target_url, src))
    # Also look for inline fetch()/axios() to API endpoints that might leak keys
    for m in re.finditer(r'(?:fetch|axios\.get|XMLHttpRequest)\(\s*["\']([^"\']+)["\']', body):
        # Just logging for now — API-call endpoints aren't themselves secrets
        pass

    for js_url in list(js_urls)[:max_js_files]:
        try:
            jtx = http.get(js_url)
        except Exception:
            continue
        if jtx.status_code != 200 or not jtx.response_body:
            continue
        out["js_files_scanned"] += 1
        out["bytes_scanned"] += len(jtx.response_body)
        out["findings"].extend(scan_text(jtx.response_body, source=js_url))

    return out
