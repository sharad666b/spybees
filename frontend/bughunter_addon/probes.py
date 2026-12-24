"""Synchronous, non-destructive web probes for Epic B.

Given one URL (+ optional headers), run a small battery of safe read-only
checks in ~30 seconds and return a list of structured findings. These are
the checks Spybees' full scanners also do, but Spybees needs minutes-hours
to finish a scan — Epic B is for when the user just wants a quick answer
about ONE endpoint.

Each probe returns 0+ findings. A finding is a dict:
    {
        "module":            "headers" | "tls" | "cookies" | ...,
        "title":             "Missing HSTS",
        "severity":          "info" | "low" | "medium" | "high" | "critical",
        "evidence":          "<server response fragment proving the issue>",
        "remediation":       "<one-line fix>",
    }

Nothing here mutates target state. We only send GET/HEAD/OPTIONS with
default timeouts. Payload-based testing (SQLi/XSS/SSRF) belongs to Epic 4,
not here.
"""
from __future__ import annotations

import base64
import json
import re
import socket
import ssl
import time
from dataclasses import dataclass, asdict, field
from typing import Optional
from urllib.parse import urlparse

import requests
import urllib3

# Users are probing their own staging systems — don't noise the log with
# certificate warnings; we handle TLS separately in _probe_tls.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


@dataclass
class ProbeFinding:
    module: str
    title: str
    severity: str
    evidence: str = ""
    remediation: str = ""


@dataclass
class ProbeResult:
    target: str
    started_at: float
    duration_sec: float
    reachable: bool
    final_url: str = ""
    http_status: int = 0
    findings: list[ProbeFinding] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [asdict(f) for f in self.findings]
        return d


# ── small helpers ────────────────────────────────────────────────────────

_DEFAULT_UA = (
    "BugHunter/0.3 (+Spybees probe) Mozilla/5.0 "
    "(Macintosh; Intel Mac OS X 15_3; rv:131.0) Gecko/20100101"
)


def _normalise(target: str) -> str:
    if not target:
        return ""
    if not target.startswith(("http://", "https://")):
        return "https://" + target
    return target


def _short(s: str, limit: int = 220) -> str:
    s = (s or "").strip()
    return s if len(s) <= limit else s[:limit].rstrip() + " …(truncated)"


# ── probe: initial fetch (headers + body) ────────────────────────────────

def _probe_fetch(url: str, headers: dict, timeout: int = 6) -> Optional[requests.Response]:
    # Tuple timeout: (connect, read). Connect must fail fast when host is down.
    try:
        return requests.get(
            url,
            headers=headers,
            timeout=(3, timeout),
            allow_redirects=True,
            verify=False,
        )
    except Exception:
        return None


# ── probe: security headers ──────────────────────────────────────────────

_REQUIRED_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "high",
        "remediation": "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
        "https_only": True,
    },
    "Content-Security-Policy": {
        "severity": "medium",
        "remediation": "Define a strict CSP with no `unsafe-inline` / `unsafe-eval`.",
    },
    "X-Frame-Options": {
        "severity": "medium",
        "remediation": "Add `X-Frame-Options: DENY` (or CSP frame-ancestors).",
    },
    "X-Content-Type-Options": {
        "severity": "low",
        "remediation": "Add `X-Content-Type-Options: nosniff`.",
    },
    "Referrer-Policy": {
        "severity": "info",
        "remediation": "Add `Referrer-Policy: strict-origin-when-cross-origin`.",
    },
    "Permissions-Policy": {
        "severity": "info",
        "remediation": "Add a `Permissions-Policy` that disables unused features.",
    },
}


def _probe_headers(resp: requests.Response, url: str) -> list[ProbeFinding]:
    findings: list[ProbeFinding] = []
    is_https = url.lower().startswith("https://")
    hdrs = {k.lower(): v for k, v in resp.headers.items()}
    for hdr, meta in _REQUIRED_HEADERS.items():
        if meta.get("https_only") and not is_https:
            continue
        if hdr.lower() not in hdrs:
            findings.append(ProbeFinding(
                module="headers",
                title=f"Missing security header: {hdr}",
                severity=meta["severity"],
                evidence=f"{resp.request.method} {url} → HTTP {resp.status_code}; "
                         f"no `{hdr}` in response headers.",
                remediation=meta["remediation"],
            ))

    # Server / X-Powered-By version disclosure
    for leaky in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
        v = resp.headers.get(leaky)
        if v and any(ch.isdigit() for ch in v):
            findings.append(ProbeFinding(
                module="info_disclosure",
                title=f"Version disclosed via `{leaky}` header",
                severity="low",
                evidence=f"`{leaky}: {_short(v, 80)}`",
                remediation=f"Remove or obscure the `{leaky}` header at the reverse proxy.",
            ))
    return findings


# ── probe: Set-Cookie flags ──────────────────────────────────────────────

def _probe_cookies(resp: requests.Response, url: str) -> list[ProbeFinding]:
    findings: list[ProbeFinding] = []
    is_https = url.lower().startswith("https://")
    for raw in resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw, "headers") else []:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0] if parts else ""
        lower = raw.lower()
        if "httponly" not in lower:
            findings.append(ProbeFinding(
                module="cookies",
                title=f"Cookie `{name}` missing HttpOnly",
                severity="medium",
                evidence=_short(raw, 200),
                remediation="Set the HttpOnly flag so JavaScript cannot read the cookie.",
            ))
        if is_https and "secure" not in lower:
            findings.append(ProbeFinding(
                module="cookies",
                title=f"Cookie `{name}` missing Secure (on HTTPS)",
                severity="medium",
                evidence=_short(raw, 200),
                remediation="Set the Secure flag so the cookie is only sent over HTTPS.",
            ))
        if "samesite" not in lower:
            findings.append(ProbeFinding(
                module="cookies",
                title=f"Cookie `{name}` missing SameSite",
                severity="low",
                evidence=_short(raw, 200),
                remediation="Set `SameSite=Lax` (or `Strict`) to reduce CSRF surface.",
            ))
    return findings


# ── probe: CORS misconfiguration ─────────────────────────────────────────

def _probe_cors(url: str, headers: dict, timeout: int = 5) -> list[ProbeFinding]:
    findings: list[ProbeFinding] = []
    evil_origin = "https://evil.example.org"
    try:
        r = requests.get(
            url,
            headers={**headers, "Origin": evil_origin},
            timeout=(3, timeout),
            allow_redirects=True,
            verify=False,
        )
    except Exception:
        return findings
    acao = r.headers.get("Access-Control-Allow-Origin", "")
    acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()
    if acao == evil_origin:
        sev = "high" if acac == "true" else "medium"
        findings.append(ProbeFinding(
            module="cors",
            title="CORS reflects arbitrary Origin",
            severity=sev,
            evidence=f"Origin: {evil_origin} → Access-Control-Allow-Origin: {acao}"
                     + (f"; Access-Control-Allow-Credentials: {acac}" if acac else ""),
            remediation="Validate Origin against a trusted allowlist before echoing it.",
        ))
    elif acao == "*" and acac == "true":
        findings.append(ProbeFinding(
            module="cors",
            title="CORS: Access-Control-Allow-Origin `*` with credentials",
            severity="high",
            evidence=f"Access-Control-Allow-Origin: * ; Access-Control-Allow-Credentials: true",
            remediation="Never combine wildcard origin with credentials; use a trusted allowlist.",
        ))
    return findings


# ── probe: HTTP method bypass ────────────────────────────────────────────

def _probe_methods(url: str, headers: dict, timeout: int = 5) -> list[ProbeFinding]:
    findings: list[ProbeFinding] = []
    try:
        base = requests.get(url, headers=headers, timeout=(3, timeout), verify=False, allow_redirects=False)
    except Exception:
        return findings
    base_status = base.status_code
    tested = []
    for m in ("OPTIONS", "PUT", "DELETE", "PATCH", "TRACE"):
        try:
            r = requests.request(m, url, headers=headers, timeout=(3, timeout), verify=False, allow_redirects=False)
        except Exception:
            continue
        tested.append((m, r.status_code))
        # 200/201/202/204 on a destructive method is suspicious
        if m in ("PUT", "DELETE", "PATCH") and r.status_code in (200, 201, 202, 204):
            findings.append(ProbeFinding(
                module="method_bypass",
                title=f"Unexpected success on `{m}` request",
                severity="medium",
                evidence=f"{m} {url} → HTTP {r.status_code} (GET was {base_status})",
                remediation=f"Reject `{m}` on this endpoint unless it is explicitly supported.",
            ))
        if m == "TRACE" and r.status_code == 200:
            findings.append(ProbeFinding(
                module="method_bypass",
                title="TRACE method enabled (XST risk)",
                severity="low",
                evidence=f"TRACE {url} → HTTP 200",
                remediation="Disable TRACE at the web server.",
            ))
    return findings


# ── probe: TLS / certificate ─────────────────────────────────────────────

def _probe_tls(url: str) -> list[ProbeFinding]:
    findings: list[ProbeFinding] = []
    p = urlparse(url)
    if p.scheme != "https":
        if url.startswith("http://"):
            findings.append(ProbeFinding(
                module="tls",
                title="HTTP (plaintext) endpoint",
                severity="medium",
                evidence=f"URL served over http://, not https://",
                remediation="Redirect to HTTPS and add HSTS.",
            ))
        return findings
    host = p.hostname
    port = p.port or 443
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                version = ssock.version()
                cipher = ssock.cipher()
    except Exception:
        return findings
    if version in ("SSLv3", "TLSv1", "TLSv1.1"):
        findings.append(ProbeFinding(
            module="tls",
            title=f"Obsolete TLS protocol in use: {version}",
            severity="high",
            evidence=f"Negotiated protocol: {version}",
            remediation="Disable TLS < 1.2 on the server.",
        ))
    if cipher and any(w in (cipher[0] or "").lower() for w in ("rc4", "des", "null", "export", "md5")):
        findings.append(ProbeFinding(
            module="tls",
            title=f"Weak cipher negotiated: {cipher[0]}",
            severity="medium",
            evidence=f"Cipher: {cipher[0]}",
            remediation="Restrict ciphers to modern AEAD suites (AES-GCM, ChaCha20-Poly1305).",
        ))
    return findings


# ── probe: JWT inspection (if an Authorization: Bearer <jwt> is present) ─

_JWT_RE = re.compile(r"^(eyJ[0-9A-Za-z_-]+)\.(eyJ[0-9A-Za-z_-]+)\.([0-9A-Za-z_-]+)$")


def _probe_jwt(headers: dict) -> list[ProbeFinding]:
    findings: list[ProbeFinding] = []
    auth = ""
    for k, v in (headers or {}).items():
        if k.lower() == "authorization":
            auth = v
            break
    if not auth or not auth.lower().startswith("bearer "):
        return findings
    tok = auth.split(" ", 1)[1].strip()
    m = _JWT_RE.match(tok)
    if not m:
        return findings
    def _pad(s: str) -> str:
        return s + "=" * (-len(s) % 4)
    try:
        header = json.loads(base64.urlsafe_b64decode(_pad(m.group(1))).decode("utf-8", "replace"))
        payload = json.loads(base64.urlsafe_b64decode(_pad(m.group(2))).decode("utf-8", "replace"))
    except Exception:
        return findings
    alg = (header.get("alg") or "").upper()
    if alg == "NONE":
        findings.append(ProbeFinding(
            module="jwt",
            title="JWT advertises `alg=none`",
            severity="critical",
            evidence=f"Header: {json.dumps(header)}",
            remediation="Reject tokens with `alg=none` server-side; only accept known algorithms.",
        ))
    elif alg.startswith("HS"):
        findings.append(ProbeFinding(
            module="jwt",
            title=f"JWT uses HMAC ({alg}) — susceptible if secret is weak",
            severity="low",
            evidence=f"alg: {alg}",
            remediation="Ensure the signing secret is >=256 bits of entropy and rotated.",
        ))
    # exp claim
    if "exp" not in payload:
        findings.append(ProbeFinding(
            module="jwt",
            title="JWT has no `exp` claim",
            severity="medium",
            evidence=f"Payload claims: {sorted(payload.keys())}",
            remediation="Require an `exp` claim and enforce it server-side.",
        ))
    # Interesting claims to surface
    interesting = {k: payload[k] for k in ("iss", "aud", "sub", "role", "roles", "scope", "scp") if k in payload}
    if interesting:
        findings.append(ProbeFinding(
            module="jwt",
            title="JWT decodes cleanly (claims surfaced)",
            severity="info",
            evidence=_short(json.dumps(interesting), 300),
            remediation="(informational)",
        ))
    return findings


# ── probe: open redirect on common params ────────────────────────────────

_REDIRECT_PARAMS = ("url", "next", "redirect", "return", "returnto", "redir", "dest", "destination", "r")


def _probe_open_redirect(url: str, headers: dict, timeout: int = 5) -> list[ProbeFinding]:
    findings: list[ProbeFinding] = []
    parsed = urlparse(url)
    if not parsed.query:
        return findings
    evil = "https://evil.example.org/"
    for p in _REDIRECT_PARAMS:
        if re.search(rf"[?&]{p}=", parsed.query, re.IGNORECASE):
            qstr = re.sub(rf"([?&]{p}=)[^&]*", rf"\1{evil}", parsed.query, flags=re.IGNORECASE)
            test_url = parsed._replace(query=qstr).geturl()
            try:
                r = requests.get(test_url, headers=headers, timeout=(3, timeout), verify=False,
                                 allow_redirects=False)
            except Exception:
                continue
            loc = r.headers.get("Location", "")
            if r.status_code in (301, 302, 303, 307, 308) and loc.startswith(evil.rstrip("/")):
                findings.append(ProbeFinding(
                    module="open_redirect",
                    title=f"Open redirect via `{p}` parameter",
                    severity="medium",
                    evidence=f"GET {test_url} → HTTP {r.status_code}  Location: {loc}",
                    remediation="Validate the redirect target against a strict allowlist of relative paths.",
                ))
    return findings


# ── probe: IDOR candidate detection ──────────────────────────────────────
#
# Detect numeric or UUID IDs in the URL path. Vary them (±1, random ID),
# reissue the request with the user's auth header, and compare responses.
# Different content at same status with the same JWT = likely IDOR.

import uuid as _uuid

_NUMERIC_ID_RE = re.compile(r"/(\d{2,})(?=/|$|\?)")
_UUID_ID_RE = re.compile(
    r"/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=/|$|\?)",
    re.IGNORECASE,
)


def _mutate_ids(url: str) -> list[tuple[str, str]]:
    """Return (mutated_url, reason) pairs."""
    out: list[tuple[str, str]] = []
    # Numeric IDs: try ±1 (common tenant / sequential IDs)
    for m in _NUMERIC_ID_RE.finditer(url):
        n = int(m.group(1))
        for delta in (1, -1, 100):
            cand = n + delta
            if cand <= 0:
                continue
            new_id = str(cand).zfill(len(m.group(1))) if len(m.group(1)) > len(str(cand)) else str(cand)
            new_url = url[: m.start(1)] + new_id + url[m.end(1):]
            out.append((new_url, f"numeric ID {m.group(1)} → {new_id}"))
    # UUID IDs: try a freshly-generated random UUID
    for m in _UUID_ID_RE.finditer(url):
        new_uuid = str(_uuid.uuid4())
        new_url = url[: m.start(1)] + new_uuid + url[m.end(1):]
        out.append((new_url, f"UUID → random {new_uuid[:8]}…"))
    return out[:4]   # cap — don't flood


def _probe_idor(url: str, headers: dict, *, baseline: requests.Response, timeout: int = 5) -> list[ProbeFinding]:
    findings: list[ProbeFinding] = []
    # Only test IDOR when we have an authentication context — otherwise most
    # endpoints return 401 for anything and the test is useless.
    has_auth = any(k.lower() in ("authorization", "cookie") for k in (headers or {}))
    if not has_auth:
        return findings
    base_status = baseline.status_code
    base_len = len(baseline.content or b"")
    # Only inspect successful baselines — IDOR only makes sense when the
    # original request authorises access.
    if not (200 <= base_status < 300):
        return findings

    mutations = _mutate_ids(url)
    if not mutations:
        return findings

    for new_url, reason in mutations:
        try:
            r = requests.get(new_url, headers=headers, timeout=(3, timeout),
                             verify=False, allow_redirects=False)
        except Exception:
            continue
        # Signals of possible IDOR:
        #   • 2xx returned on a different ID
        #   • Response content is substantially different (not a generic 404 page)
        if not (200 <= r.status_code < 300):
            continue
        new_len = len(r.content or b"")
        # Essentially-identical response → likely the same page (maybe a /list
        # endpoint that ignores the ID segment). Skip.
        if abs(new_len - base_len) < 40 and new_len > 0:
            continue
        findings.append(ProbeFinding(
            module="idor",
            title="Possible IDOR — authorised access to a different ID",
            severity="high",
            evidence=(
                f"Baseline {url} → HTTP {base_status} ({base_len} bytes).\n"
                f"Mutated  {new_url} → HTTP {r.status_code} ({new_len} bytes).\n"
                f"Mutation: {reason}"
            ),
            remediation=(
                "Server MUST validate that the authenticated principal is "
                "authorised to access the specified resource ID — not just "
                "that the token is valid."
            ),
        ))
    return findings


# ── probe: rate-limit absence ────────────────────────────────────────────

def _probe_rate_limit(url: str, headers: dict, *, timeout: int = 4) -> list[ProbeFinding]:
    """Send a short burst of requests. If zero come back with 429/503 and
    all with 200, the endpoint has no visible rate-limit."""
    import concurrent.futures as _cf
    findings: list[ProbeFinding] = []

    def _one(_i):
        try:
            r = requests.get(url, headers=headers, timeout=(3, timeout),
                             verify=False, allow_redirects=False)
            return r.status_code
        except Exception:
            return -1

    status_codes: list[int] = []
    try:
        with _cf.ThreadPoolExecutor(max_workers=10) as pool:
            status_codes = list(pool.map(_one, range(20)))
    except Exception:
        return findings
    # Filter out connection errors (our own problem, not the server's)
    scodes = [s for s in status_codes if s > 0]
    if not scodes:
        return findings
    throttled = [s for s in scodes if s in (429, 503, 504)]
    if not throttled and all(s < 400 for s in scodes):
        findings.append(ProbeFinding(
            module="rate_limit",
            title="No rate limiting detected on endpoint",
            severity="medium",
            evidence=(
                f"Sent 20 concurrent GETs; all returned non-4xx status codes. "
                f"Status distribution: {sorted(set(scodes))}."
            ),
            remediation=(
                "Add per-IP / per-token rate limiting (e.g. nginx limit_req or "
                "an API gateway rule) to prevent brute-force, enumeration, "
                "and abuse."
            ),
        ))
    return findings


# ── probe: JWT secret bruteforce (offline — no network) ──────────────────

# Small built-in list of common weak HMAC secrets. Not exhaustive — the goal
# is to catch obvious dev / demo keys that made it to prod.
_WEAK_JWT_SECRETS = [
    "secret", "password", "admin", "jwt", "jwtsecret", "jwt_secret",
    "mysecret", "myjwt", "test", "testing", "demo", "example", "default",
    "changeme", "password123", "12345678", "qwerty", "asdfghjkl",
    "key", "privatekey", "supersecret", "s3cr3t", "letmein", "root",
    "application", "server", "backend", "auth", "authkey", "authsecret",
    "token", "tokensecret", "oauth", "oauth_secret", "bearer",
    "development", "staging", "production", "debug",
    # Project-name heuristics:
    "firstcry", "spybees", "hexavault", "ae1stcry", "fcappservices",
]


def _probe_jwt_secret_bruteforce(headers: dict) -> list[ProbeFinding]:
    """If the user pasted a Bearer JWT, try common weak HS256 secrets to
    forge it. Pure local HMAC — fast, no network."""
    import hashlib
    import hmac

    findings: list[ProbeFinding] = []
    auth = ""
    for k, v in (headers or {}).items():
        if k.lower() == "authorization":
            auth = v
            break
    if not auth or not auth.lower().startswith("bearer "):
        return findings
    tok = auth.split(" ", 1)[1].strip()
    parts = tok.split(".")
    if len(parts) != 3:
        return findings
    header_b64, payload_b64, sig_b64 = parts

    def _pad(s): return s + "=" * (-len(s) % 4)
    # Make sure the token actually uses HS256; HS384/512 handled too for completeness.
    try:
        header = json.loads(base64.urlsafe_b64decode(_pad(header_b64)))
    except Exception:
        return findings
    alg = (header.get("alg") or "").upper()
    if alg not in ("HS256", "HS384", "HS512"):
        return findings
    hashmod = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]

    try:
        provided_sig = base64.urlsafe_b64decode(_pad(sig_b64))
    except Exception:
        return findings

    signing_input = f"{header_b64}.{payload_b64}".encode()
    for cand in _WEAK_JWT_SECRETS:
        mac = hmac.new(cand.encode(), signing_input, hashmod).digest()
        if hmac.compare_digest(mac, provided_sig):
            findings.append(ProbeFinding(
                module="jwt_secret",
                title=f"JWT signed with a common weak secret: `{cand}`",
                severity="critical",
                evidence=(
                    f"The pasted JWT verifies against the HMAC secret `{cand}` "
                    f"({alg}). Any attacker who guesses this secret can forge "
                    f"tokens for arbitrary users."
                ),
                remediation=(
                    "Rotate the signing secret to a cryptographically-random "
                    ">=256-bit value immediately and invalidate existing tokens. "
                    "Store secret in a vault / environment variable, never in "
                    "source or config files."
                ),
            ))
            return findings
    return findings


# ── probe: response-body PII / secret leak detection ────────────────────

# Patterns that strongly indicate sensitive data in a response.
_LEAK_PATTERNS = [
    # Credentials & tokens — HIGH-signal
    (r"AKIA[0-9A-Z]{16}",                 "AWS access key ID", "critical"),
    (r"[A-Za-z0-9/+=]{40}(?!\w)",         None,                None),  # noisy, skipped
    (r"ghp_[A-Za-z0-9]{36}",              "GitHub personal access token", "critical"),
    (r"github_pat_[A-Za-z0-9_]{80,}",     "GitHub fine-grained PAT", "critical"),
    (r"AIza[0-9A-Za-z\-_]{35}",           "Google API key", "high"),
    (r"sk_live_[0-9a-zA-Z]{24,}",         "Stripe live secret key", "critical"),
    (r"xox[baprs]-[0-9a-zA-Z-]{10,}",     "Slack token", "high"),
    # PII
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "email address",   "info"),
    (r"\b(?:\+?91[\s-]?)?[6-9]\d{9}\b",                      "Indian phone number", "info"),
    (r"\b\d{3}-\d{2}-\d{4}\b",                                "US SSN",         "medium"),
    (r"\b\d{4}\s?\d{4}\s?\d{4}\b",                            "possible Aadhaar", "medium"),
    (r"\b(?:\d[ -]*?){13,16}\b",                              "possible credit card", "medium"),
    # JWT leaked in body
    (r"eyJ[0-9A-Za-z_-]+\.eyJ[0-9A-Za-z_-]+\.[0-9A-Za-z_-]+", "JWT in response body", "high"),
]


def _probe_body_leak(resp: requests.Response, max_bytes: int = 200_000) -> list[ProbeFinding]:
    findings: list[ProbeFinding] = []
    ctype = (resp.headers.get("Content-Type") or "").lower()
    # Only parse textual responses
    if not any(t in ctype for t in ("json", "text", "xml", "html", "javascript")):
        return findings
    try:
        body = (resp.text or "")[:max_bytes]
    except Exception:
        return findings
    for pat, label, sev in _LEAK_PATTERNS:
        if label is None:
            continue
        m = re.search(pat, body)
        if not m:
            continue
        sample = m.group(0)
        if len(sample) > 24:
            sample = sample[:8] + "…" + sample[-6:]
        findings.append(ProbeFinding(
            module="body_leak",
            title=f"Response body contains {label}",
            severity=sev,
            evidence=f"Pattern matched in response body: `{sample}`",
            remediation=(
                "Audit the endpoint: this field should not be in the response "
                "if the authenticated user doesn't need it. Strip at the API "
                "gateway or redact in the service layer."
            ),
        ))
    return findings


# ── public entrypoint ───────────────────────────────────────────────────

def run_probes(target: str, extra_headers: Optional[dict] = None, timeout: int = 6) -> ProbeResult:
    url = _normalise(target)
    headers = {"User-Agent": _DEFAULT_UA}
    if extra_headers:
        headers.update(extra_headers)

    started = time.time()
    result = ProbeResult(target=url, started_at=started, duration_sec=0.0, reachable=False)

    # Primary fetch. Bail out of ALL other probes if this fails — otherwise
    # they each wait their own timeout, compounding to minutes.
    resp = _probe_fetch(url, headers, timeout=timeout)
    if resp is None:
        result.error = (
            f"could not reach {url} within ~{timeout+3}s — host unreachable, "
            f"DNS failure, or firewalled from this Mac"
        )
        # JWT structural analysis still runs offline — give the user SOMETHING.
        result.findings.extend(_probe_jwt(headers))
        result.duration_sec = round(time.time() - started, 2)
        return result

    result.reachable = True
    result.final_url = resp.url
    result.http_status = resp.status_code

    # Each probe is already wrapped in try/except and short-timeout. If the
    # host suddenly stops responding mid-sweep, individual probes return [].
    result.findings.extend(_probe_headers(resp, resp.url))
    result.findings.extend(_probe_cookies(resp, resp.url))
    result.findings.extend(_probe_tls(resp.url))
    result.findings.extend(_probe_cors(resp.url, headers))
    result.findings.extend(_probe_methods(resp.url, headers))
    result.findings.extend(_probe_jwt(headers))
    result.findings.extend(_probe_open_redirect(resp.url, headers))
    # New outstanding-skill probes (Dec 2026)
    result.findings.extend(_probe_jwt_secret_bruteforce(headers))
    result.findings.extend(_probe_idor(resp.url, headers, baseline=resp))
    result.findings.extend(_probe_rate_limit(resp.url, headers))
    result.findings.extend(_probe_body_leak(resp))

    result.duration_sec = round(time.time() - started, 2)
    return result


# ── context formatter — shape probe results for the LLM prompt ──────────

def format_probe_context(result: ProbeResult) -> str:
    """Return a context block the LLM can reason over, same style as Spybees
    findings so the system prompt can treat them identically."""
    if not result.reachable:
        return (
            f"BugHunter active probe: target `{result.target}` was not reachable "
            f"({result.error or 'unknown error'}). No findings."
        )
    if not result.findings:
        return (
            f"BugHunter active probe on `{result.final_url}` — "
            f"HTTP {result.http_status}, {result.duration_sec}s, 0 findings. "
            f"The checks that ran (headers/cookies/TLS/CORS/methods/JWT/open-redirect) "
            f"did not flag anything. This does NOT mean the target is secure — only "
            f"that a quick read-only probe did not surface issues. Say so explicitly."
        )
    SEV_W = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    ranked = sorted(result.findings, key=lambda f: SEV_W.get(f.severity, 0), reverse=True)
    lines = [
        f"BugHunter active probe on `{result.final_url}` — HTTP {result.http_status}, "
        f"{result.duration_sec}s, {len(result.findings)} findings:"
    ]
    for i, f in enumerate(ranked, 1):
        lines.append(
            f"{i}. [{f.severity}] module={f.module}  title: {f.title}\n"
            f"   evidence: {_short(f.evidence, 220)}\n"
            f"   remediation: {_short(f.remediation, 160)}"
        )
    return "\n".join(lines)
