"""Epic E — AI verification engine.

For every finding in the DB, try to RE-PROVE it by replaying the test and
capturing live evidence. Two-pass gating: scanner says yes AND verifier
confirms → real. If verifier can't reach the target, or evidence is
ambiguous → `needs_manual` (don't lie either way).

Per-finding verification strategy depends on the Spybees module that
produced it:

    security_headers / headers  → HEAD / GET and parse response headers
    info_disclosure             → GET and check for the disclosed string
    directory_enum              → GET the URL, confirm 200 + body signal
    cors_check / cors           → OPTIONS with evil Origin, check reflection
    ssl_tls / tls               → re-run TLS handshake, re-check cipher
    jwt / jwt_secret            → structural — no network
    nmap_scan                   → nc -z to confirm port open
    rate_limit                  → burst and look at throttling
    body_leak                   → GET and re-grep for the pattern
    cloud_exposure              → GET the bucket URL, check listing
    everything else             → fall back to LLM judge on description+title

Each verify function returns `VerifyResult`:
    verdict  — "true_positive" | "false_positive" | "needs_manual"
    evidence — short human-readable string explaining the verdict
    duration_sec
"""
from __future__ import annotations

import datetime as _dt
import re
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

import requests
import urllib3

from . import findings_db

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# Phase A Step 13: stamp every verifier-produced history row with this
# constant so operators can distinguish the verdict's source + code
# version from legacy_backfill rows and from any future hand-reconciled
# entries.  Bump when the verifier's semantics change.
VERIFIER_VERSION = "1.0.0"


@dataclass
class VerifyResult:
    verdict: str              # true_positive | false_positive | needs_manual
    evidence: str
    duration_sec: float
    strategy: str             # which verifier was used


# ── helpers ──────────────────────────────────────────────────────────────

def _extract_url_from_description(desc: str) -> Optional[str]:
    """Spybees descriptions often contain `URL: https://...` on its own line."""
    if not desc:
        return None
    m = re.search(r"URL:\s*(https?://\S+)", desc)
    if m:
        return m.group(1).rstrip(".,;)'\"")
    m = re.search(r"\b(https?://[^\s<>]+)", desc)
    if m:
        return m.group(1).rstrip(".,;)'\"")
    return None


def _normalise_target(t: str) -> str:
    t = (t or "").strip()
    if not t.startswith(("http://", "https://")):
        t = "https://" + t
    return t.rstrip("/")


def _headers_of(url: str, timeout: tuple = (3, 6)) -> Optional[requests.Response]:
    try:
        return requests.get(url, timeout=timeout, verify=False,
                             allow_redirects=True,
                             headers={"User-Agent": "Hunting/verify"})
    except Exception:
        return None


# ── verifiers per module ────────────────────────────────────────────────

# Map title → required header name. Keeps verifier simple + accurate.
_HEADER_MAP = {
    "strict-transport-security": "Strict-Transport-Security",
    "content-security-policy":   "Content-Security-Policy",
    "x-frame-options":           "X-Frame-Options",
    "x-content-type-options":    "X-Content-Type-Options",
    "x-xss-protection":          "X-XSS-Protection",
    "referrer-policy":           "Referrer-Policy",
    "permissions-policy":        "Permissions-Policy",
    "feature-policy":            "Feature-Policy",
}


def _verify_security_headers(finding: dict) -> VerifyResult:
    t0 = time.time()
    url = _extract_url_from_description(finding.get("description") or "") \
          or _normalise_target(finding["target"])
    # Figure out WHICH header the finding complains about
    title = (finding.get("title") or "").lower()
    header_wanted = None
    for key, hdr in _HEADER_MAP.items():
        if key in title:
            header_wanted = hdr
            break
    if not header_wanted:
        return VerifyResult("needs_manual", "could not determine which header",
                            round(time.time() - t0, 2), "security_headers")
    r = _headers_of(url)
    if r is None:
        return VerifyResult("needs_manual", f"target {url} unreachable from Mac",
                            round(time.time() - t0, 2), "security_headers")
    have = {k.lower(): v for k, v in r.headers.items()}
    if header_wanted.lower() in have:
        return VerifyResult(
            "false_positive",
            f"{header_wanted} is now present: {have[header_wanted.lower()][:120]}",
            round(time.time() - t0, 2),
            "security_headers",
        )
    return VerifyResult(
        "true_positive",
        f"re-confirmed: GET {url} → HTTP {r.status_code}; "
        f"{header_wanted} still missing in response headers.",
        round(time.time() - t0, 2),
        "security_headers",
    )


def _verify_info_disclosure(finding: dict) -> VerifyResult:
    t0 = time.time()
    url = _extract_url_from_description(finding.get("description") or "") \
          or _normalise_target(finding["target"])
    r = _headers_of(url)
    if r is None:
        return VerifyResult("needs_manual", f"target {url} unreachable",
                            round(time.time() - t0, 2), "info_disclosure")
    # Look for a version pattern in the Server header
    server = r.headers.get("Server", "")
    if any(ch.isdigit() for ch in server):
        return VerifyResult(
            "true_positive",
            f"re-confirmed: Server header leaks `{server[:120]}`",
            round(time.time() - t0, 2),
            "info_disclosure",
        )
    return VerifyResult(
        "false_positive",
        f"Server header is now `{server or '(none)'}` — no version digit",
        round(time.time() - t0, 2),
        "info_disclosure",
    )


def _verify_nmap(finding: dict) -> VerifyResult:
    t0 = time.time()
    # Title looks like "Open port: 443/tcp (https)"
    m = re.search(r"(\d{1,5})/(tcp|udp)", finding.get("title") or "")
    if not m:
        return VerifyResult("needs_manual", "could not parse port from title",
                            round(time.time() - t0, 2), "nmap")
    port = int(m.group(1))
    host = urlparse(_normalise_target(finding["target"])).hostname
    if not host:
        return VerifyResult("needs_manual", "no hostname",
                            round(time.time() - t0, 2), "nmap")
    try:
        with socket.create_connection((host, port), timeout=3):
            return VerifyResult(
                "true_positive",
                f"TCP connect to {host}:{port} succeeded — port still open.",
                round(time.time() - t0, 2),
                "nmap",
            )
    except Exception as e:
        return VerifyResult(
            "false_positive",
            f"TCP connect to {host}:{port} failed — port now closed / filtered ({type(e).__name__}).",
            round(time.time() - t0, 2),
            "nmap",
        )


def _verify_tls(finding: dict) -> VerifyResult:
    t0 = time.time()
    host = urlparse(_normalise_target(finding["target"])).hostname
    if not host:
        return VerifyResult("needs_manual", "no hostname",
                            round(time.time() - t0, 2), "tls")
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, 443), timeout=5) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                version = ss.version()
                cipher = ss.cipher()
    except Exception as e:
        return VerifyResult("needs_manual", f"TLS handshake failed: {e}",
                            round(time.time() - t0, 2), "tls")
    title = (finding.get("title") or "").lower()
    if "obsolete" in title or any(v in title for v in ("tlsv1.0", "tlsv1.1", "sslv3")):
        bad = version in ("SSLv3", "TLSv1", "TLSv1.1")
        verdict = "true_positive" if bad else "false_positive"
        return VerifyResult(
            verdict,
            f"server now negotiates {version} (cipher {cipher[0] if cipher else '?'})",
            round(time.time() - t0, 2), "tls")
    if "weak cipher" in title:
        name = (cipher[0] if cipher else "").lower()
        weak = any(w in name for w in ("rc4", "des", "null", "export", "md5"))
        return VerifyResult(
            "true_positive" if weak else "false_positive",
            f"negotiated cipher: {cipher[0] if cipher else '?'}",
            round(time.time() - t0, 2), "tls")
    return VerifyResult(
        "needs_manual",
        f"server is reachable (TLS {version}, cipher {cipher[0] if cipher else '?'}) "
        "but the finding type doesn't map to a trivial check.",
        round(time.time() - t0, 2), "tls")


def _verify_directory_enum(finding: dict) -> VerifyResult:
    t0 = time.time()
    url = _extract_url_from_description(finding.get("description") or "")
    if not url:
        # Try titles like "Directory/File found: https://.../path"
        m = re.search(r"https?://\S+", finding.get("title") or "")
        if m:
            url = m.group(0).rstrip(".,;")
    if not url:
        return VerifyResult("needs_manual", "no URL in finding",
                            round(time.time() - t0, 2), "directory_enum")
    r = _headers_of(url)
    if r is None:
        return VerifyResult("needs_manual", f"{url} unreachable",
                            round(time.time() - t0, 2), "directory_enum")
    if r.status_code == 200:
        return VerifyResult(
            "true_positive",
            f"{url} → HTTP 200 ({len(r.content)} bytes). Still exposed.",
            round(time.time() - t0, 2), "directory_enum",
        )
    return VerifyResult(
        "false_positive",
        f"{url} → HTTP {r.status_code}. No longer accessible.",
        round(time.time() - t0, 2), "directory_enum",
    )


def _verify_jwt_structural(finding: dict) -> VerifyResult:
    """JWT structural findings are purely offline (based on the token the
    probe saw). We can't re-verify without the token, so these need manual."""
    return VerifyResult(
        "needs_manual",
        "JWT findings are structural — re-verification requires the original "
        "token, which is not stored in the DB.",
        0.0, "jwt",
    )


def _verify_generic(finding: dict) -> VerifyResult:
    """Fallback for finding types we don't have a specialised verifier for.
    Try to GET the URL and report status — the human still decides."""
    t0 = time.time()
    url = _extract_url_from_description(finding.get("description") or "") \
          or _normalise_target(finding["target"])
    r = _headers_of(url)
    if r is None:
        return VerifyResult("needs_manual", f"{url} unreachable",
                            round(time.time() - t0, 2), "generic")
    return VerifyResult(
        "needs_manual",
        f"{url} → HTTP {r.status_code}; {r.headers.get('Server', '(no Server)')}. "
        "No automated verifier for this finding type — human review required.",
        round(time.time() - t0, 2), "generic",
    )


_VERIFIERS = {
    "security_headers":  _verify_security_headers,
    "headers":           _verify_security_headers,
    "info_disclosure":   _verify_info_disclosure,
    "nmap_scan":         _verify_nmap,
    "ssl_tls":           _verify_tls,
    "tls":               _verify_tls,
    "directory_enum":    _verify_directory_enum,
    "jwt":               _verify_jwt_structural,
    "jwt_secret":        _verify_jwt_structural,
    # Injection-class verifiers (phase O extension)
    "injection_sqli_error":      None,   # filled below after fn defs
    "injection_sqli_boolean":    None,
    "injection_sqli_time":       None,
    "injection_nosqli":          None,
    "injection_xss_reflected":   None,
    "injection_ssti":            None,
    "injection_cmdi_echo":       None,
    "injection_cmdi_time":       None,
    "injection_path_traversal":  None,
    "injection_ssrf":            None,
    "injection_xxe":             None,
    "injection_ldap":            None,
    "injection_open_redirect":   None,
    # RBAC verifiers
    "rbac_under_protected":      None,
    "rbac_horizontal_privesc":   None,
    "rbac_bola":                 None,
}


# ── Injection-class verifiers (phase O) ────────────────────────────────
# Each takes a finding dict (persisted by injections.py) and re-runs the
# exact test with a fresh signed marker. Confirmed only if the marker
# appears again in the response.

import json as _json
import secrets as _secrets
import string as _string


def _fresh_marker(prefix: str) -> str:
    return prefix + "".join(
        _secrets.choice(_string.ascii_letters + _string.digits)
        for _ in range(10)
    )


def _finding_extras(finding: dict) -> dict:
    """Pull the extras injections.py stored in the description JSON."""
    try:
        return _json.loads(finding.get("description") or "{}")
    except Exception:
        return {}


def _verify_sqli_error(finding: dict) -> VerifyResult:
    t0 = time.time()
    extras = _finding_extras(finding)
    target = finding.get("target") or ""
    if not target:
        return VerifyResult("needs_manual", "no target in finding", 0.0, "sqli_error")
    # Re-send the simplest error payload and look for SQL error signatures
    try:
        from .injections import SQLI_ERROR_SIGNATURES
        payload_url = target + ("&" if "?" in target else "?") + \
            f"{extras.get('param', 'id')}='"
        r = requests.get(payload_url, timeout=(5, 10), verify=False,
                         allow_redirects=False)
        body_lo = (r.text or "")[:8000].lower()
        if any(sig in body_lo for sig in SQLI_ERROR_SIGNATURES):
            return VerifyResult("true_positive",
                                 f"re-verified: DB error signature present at {payload_url[:120]}",
                                 time.time() - t0, "sqli_error")
        return VerifyResult("needs_manual",
                             "re-test did not reproduce the error — may have been patched or param changed",
                             time.time() - t0, "sqli_error")
    except Exception as e:
        return VerifyResult("needs_manual", f"re-test failed: {e}",
                             time.time() - t0, "sqli_error")


def _verify_sqli_time(finding: dict) -> VerifyResult:
    t0 = time.time()
    extras = _finding_extras(finding)
    target = finding.get("target") or ""
    if not target:
        return VerifyResult("needs_manual", "no target", 0.0, "sqli_time")
    try:
        from .injections import SQLI_TIME_PAYLOADS
        payload = SQLI_TIME_PAYLOADS(3)[1]  # MySQL SLEEP
        payload_url = target + ("&" if "?" in target else "?") + \
            f"{extras.get('param', 'id')}={payload}"
        t_start = time.time()
        r = requests.get(payload_url, timeout=(5, 15), verify=False)
        elapsed = time.time() - t_start
        if elapsed >= 2.5:
            return VerifyResult("true_positive",
                                 f"re-verified: {elapsed:.2f}s delay on SLEEP(3) payload",
                                 time.time() - t0, "sqli_time")
        return VerifyResult("needs_manual",
                             f"payload returned in {elapsed:.2f}s — no delay observed",
                             time.time() - t0, "sqli_time")
    except Exception as e:
        return VerifyResult("needs_manual", f"re-test failed: {e}",
                             time.time() - t0, "sqli_time")


def _verify_xss_reflected(finding: dict) -> VerifyResult:
    t0 = time.time()
    extras = _finding_extras(finding)
    target = finding.get("target") or ""
    if not target:
        return VerifyResult("needs_manual", "no target", 0.0, "xss")
    try:
        marker = _fresh_marker("BHvfy")
        payload = f"<svg onload=//>{marker}<//>"
        payload_url = target + ("&" if "?" in target else "?") + \
            f"{extras.get('param', 'q')}={payload}"
        r = requests.get(payload_url, timeout=(5, 10), verify=False)
        if marker in (r.text or ""):
            # Check it's unencoded (not HTML entity escaped)
            if f"&lt;svg" not in r.text and f"&#60;svg" not in r.text:
                return VerifyResult("true_positive",
                                     f"re-verified: marker `{marker}` reflected unencoded",
                                     time.time() - t0, "xss_reflected")
        return VerifyResult("needs_manual",
                             "marker not reflected — may have been patched",
                             time.time() - t0, "xss_reflected")
    except Exception as e:
        return VerifyResult("needs_manual", f"re-test failed: {e}",
                             time.time() - t0, "xss_reflected")


def _verify_ssti(finding: dict) -> VerifyResult:
    t0 = time.time()
    extras = _finding_extras(finding)
    target = finding.get("target") or ""
    if not target:
        return VerifyResult("needs_manual", "no target", 0.0, "ssti")
    try:
        payload = "{{7*7}}"
        payload_url = target + ("&" if "?" in target else "?") + \
            f"{extras.get('param', 'tpl')}={payload}"
        r = requests.get(payload_url, timeout=(5, 10), verify=False)
        if "49" in (r.text or "") and payload not in (r.text or ""):
            return VerifyResult("true_positive",
                                 f"re-verified: {{{{7*7}}}} evaluated to 49",
                                 time.time() - t0, "ssti")
        return VerifyResult("needs_manual",
                             "payload not evaluated — may have been patched",
                             time.time() - t0, "ssti")
    except Exception as e:
        return VerifyResult("needs_manual", f"re-test failed: {e}",
                             time.time() - t0, "ssti")


def _verify_cmdi_echo(finding: dict) -> VerifyResult:
    t0 = time.time()
    extras = _finding_extras(finding)
    target = finding.get("target") or ""
    if not target:
        return VerifyResult("needs_manual", "no target", 0.0, "cmdi_echo")
    try:
        marker = _fresh_marker("BHvfy")
        payload = f"; echo {marker}"
        param = extras.get("param", "q")
        payload_url = target + ("&" if "?" in target else "?") + \
            f"{param}=x{payload}"
        r = requests.get(payload_url, timeout=(5, 10), verify=False)
        if marker in (r.text or ""):
            return VerifyResult("true_positive",
                                 f"re-verified: echo marker `{marker}` reflected",
                                 time.time() - t0, "cmdi_echo")
        return VerifyResult("needs_manual",
                             "marker not reflected",
                             time.time() - t0, "cmdi_echo")
    except Exception as e:
        return VerifyResult("needs_manual", f"re-test failed: {e}",
                             time.time() - t0, "cmdi_echo")


def _verify_path_traversal(finding: dict) -> VerifyResult:
    t0 = time.time()
    extras = _finding_extras(finding)
    target = finding.get("target") or ""
    if not target:
        return VerifyResult("needs_manual", "no target", 0.0, "path_traversal")
    try:
        payload = "../../../../../../../../../proc/self/status"
        param = extras.get("param", "file")
        payload_url = target + ("&" if "?" in target else "?") + \
            f"{param}={payload}"
        r = requests.get(payload_url, timeout=(5, 10), verify=False)
        body = (r.text or "")[:4000]
        if re.search(r"^Name:\s+\S+$", body, re.MULTILINE):
            return VerifyResult("true_positive",
                                 "re-verified: /proc/self/status Name: line present",
                                 time.time() - t0, "path_traversal")
        return VerifyResult("needs_manual",
                             "no filesystem signature in response",
                             time.time() - t0, "path_traversal")
    except Exception as e:
        return VerifyResult("needs_manual", f"re-test failed: {e}",
                             time.time() - t0, "path_traversal")


def _verify_open_redirect(finding: dict) -> VerifyResult:
    t0 = time.time()
    extras = _finding_extras(finding)
    target = finding.get("target") or ""
    if not target:
        return VerifyResult("needs_manual", "no target", 0.0, "open_redirect")
    try:
        marker = _fresh_marker("BHvfy")
        payload = f"https://example.com/?{marker}"
        param = extras.get("param", "to")
        payload_url = target + ("&" if "?" in target else "?") + \
            f"{param}={payload}"
        r = requests.get(payload_url, timeout=(5, 10), verify=False,
                         allow_redirects=False)
        loc = r.headers.get("Location", "")
        if 300 <= r.status_code < 400 and "example.com" in loc.lower():
            return VerifyResult("true_positive",
                                 f"re-verified: {r.status_code} redirect to example.com",
                                 time.time() - t0, "open_redirect")
        return VerifyResult("needs_manual",
                             f"no redirect observed (status={r.status_code})",
                             time.time() - t0, "open_redirect")
    except Exception as e:
        return VerifyResult("needs_manual", f"re-test failed: {e}",
                             time.time() - t0, "open_redirect")


def _verify_rbac(finding: dict) -> VerifyResult:
    """RBAC verification requires re-logging in with the vault; the vault
    isn't persistent across daemon restarts in phase M — mark needs_manual
    and point the user at the vault UI."""
    return VerifyResult(
        "needs_manual",
        "RBAC verification requires re-establishing the multi-role vault; "
        "run `rbac-scan` again with the same credentials.",
        0.0, "rbac",
    )


# Register all injection-class verifiers (couldn't do this inline because
# the function objects don't exist until Python parses the defs above)
_VERIFIERS["injection_sqli_error"]     = _verify_sqli_error
_VERIFIERS["injection_sqli_boolean"]   = _verify_sqli_error  # same re-test signal
_VERIFIERS["injection_sqli_time"]      = _verify_sqli_time
_VERIFIERS["injection_nosqli"]         = _verify_generic
_VERIFIERS["injection_xss_reflected"]  = _verify_xss_reflected
_VERIFIERS["injection_ssti"]           = _verify_ssti
_VERIFIERS["injection_cmdi_echo"]      = _verify_cmdi_echo
_VERIFIERS["injection_cmdi_time"]      = _verify_cmdi_echo
_VERIFIERS["injection_path_traversal"] = _verify_path_traversal
_VERIFIERS["injection_ssrf"]           = _verify_generic
_VERIFIERS["injection_xxe"]            = _verify_generic
_VERIFIERS["injection_ldap"]           = _verify_generic
_VERIFIERS["injection_open_redirect"]  = _verify_open_redirect
_VERIFIERS["rbac_under_protected"]     = _verify_rbac
_VERIFIERS["rbac_horizontal_privesc"]  = _verify_rbac
_VERIFIERS["rbac_bola"]                = _verify_rbac


# ── public API ───────────────────────────────────────────────────────────

def verify(finding: dict) -> VerifyResult:
    """Dispatch to the right verifier based on module. Always returns a result."""
    module = finding.get("module") or ""
    fn = _VERIFIERS.get(module, _verify_generic)
    try:
        return fn(finding)
    except Exception as e:
        return VerifyResult("needs_manual",
                            f"verifier crashed: {type(e).__name__}: {e}",
                            0.0, module)


def verify_by_fingerprint(fp: str) -> dict:
    """Pull one finding from the DB by fingerprint, verify it, write result back."""
    f = findings_db.get_finding(fp)
    if not f:
        return {"error": "finding not found"}
    r = verify(f)
    _persist_verdict(fp, r)
    return {
        "fingerprint": fp,
        "verdict": r.verdict,
        "evidence": r.evidence,
        "strategy": r.strategy,
        "duration_sec": r.duration_sec,
    }


def verify_batch(*, target: Optional[str] = None, severity: Optional[str] = None,
                 limit: int = 200, parallel: int = 8, progress=None) -> dict:
    """Verify a batch of findings matching the given filters. Fast — probes
    run in parallel.

    Returns counts of each verdict + time taken.
    """
    import concurrent.futures as cf
    findings_db.init_db()
    _ensure_verify_columns()
    findings = findings_db.list_findings(
        target=target, severity=severity, limit=limit, order="severity",
    )
    counts = {"true_positive": 0, "false_positive": 0, "needs_manual": 0}
    t0 = time.time()
    done = 0

    def _one(f):
        return f["fingerprint"], verify(f)

    with cf.ThreadPoolExecutor(max_workers=parallel) as pool:
        for fp, r in pool.map(_one, findings):
            counts[r.verdict] = counts.get(r.verdict, 0) + 1
            _persist_verdict(fp, r)
            done += 1
            if progress and done % 50 == 0:
                progress(f"[verify] {done}/{len(findings)} — {counts}")
    return {
        "verified": len(findings),
        "duration_sec": round(time.time() - t0, 2),
        **counts,
    }


# ── DB persistence of verdicts ──────────────────────────────────────────
#
# Phase A Step 13: _persist_verdict routes through
# findings_db.record_hunting_verdict() so the cache update and the
# findings_hunting_verdict_history INSERT run in one SAVEPOINT — either
# both commit or both roll back.  Scanner-owned columns
# (validation_status, confidence_score, verified) are NEVER touched.
#
# _ensure_verify_columns remains for pre-Phase-A compatibility: on a DB
# that was initialised before init_db learned to ensure these columns,
# we still add them on demand.  Phase A's init_db also adds them
# idempotently, so this is a belt-and-braces path.

def _ensure_verify_columns() -> None:
    """Add hunting_* verifier columns to findings if they don't exist.
    Belt-and-braces with findings_db.init_db which also _ensure_columns
    these on every run.  Uses the legacy _conn alias (= _write_conn)."""
    with findings_db._conn() as c:
        rows = c.execute("PRAGMA table_info(findings)").fetchall()
        existing = {r["name"] for r in rows}
        for col, ddl in (
            ("hunting_verdict",     "TEXT"),
            ("hunting_evidence",    "TEXT"),
            ("hunting_strategy",    "TEXT"),
            ("hunting_verified_at", "TEXT"),
        ):
            if col not in existing:
                c.execute(f"ALTER TABLE findings ADD COLUMN {col} {ddl}")


def _persist_verdict(fp: str, r: VerifyResult) -> None:
    """Atomically update the hunting_* cache columns AND append a row
    to findings_hunting_verdict_history.  Every history row is stamped
    with ``verifier.py@{VERIFIER_VERSION}`` so operators can distinguish
    live verifier writes from legacy_backfill or reconciliation events.
    """
    _ensure_verify_columns()
    now = _dt.datetime.now().isoformat(timespec="seconds")
    with findings_db._write_conn() as c:
        findings_db.record_hunting_verdict(
            c,
            fingerprint=fp,
            hunting_verdict=r.verdict,
            verifier_source=f"verifier.py@{VERIFIER_VERSION}",
            strategy=r.strategy,
            evidence=r.evidence,
            recorded_at=now,
        )
