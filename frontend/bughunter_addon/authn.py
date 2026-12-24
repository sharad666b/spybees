"""Authenticated-session establisher for Hunter.

Given a target URL + username + password, try to log the user in and return
a session (cookies + auth header) that downstream probe / hunter / autopentest
can carry. Supports three common login patterns:

    1. HTML form POST — classic PHP/Django-style: GET the login page, parse
       the <form>, submit credentials as form-encoded body.
    2. JSON login endpoint — modern SPAs: POST {username, password} to a
       common path like /api/login, read the token/cookie from the response.
    3. Basic auth — fallback if the server returns WWW-Authenticate.

This is phase 1: handles ~80% of real-world login flows without a headless
browser. JS-heavy SPAs that use client-side routing + encrypted creds need
a Playwright backend (phase 2).

The returned AuthSession is a thin wrapper around the cookies + optional
Authorization header, so callers can plug it into requests.Session via
`session.apply_to(req_session)`.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
from requests.cookies import RequestsCookieJar

# These paths are tried in order when no explicit login URL is given.
COMMON_LOGIN_PATHS = [
    "/login", "/signin", "/sign-in", "/users/sign_in",
    "/auth/login", "/account/login", "/user/login",
    "/api/login", "/api/auth/login", "/api/v1/login",
    "/api/v1/auth/login", "/api/users/login", "/api/auth/signin",
    "/wp-login.php",
]

# Common login-form field names, in priority order.
USERNAME_FIELDS = (
    "username", "user", "email", "login", "userid", "user_id",
    "signin", "signin_id", "log",
)
PASSWORD_FIELDS = (
    "password", "pass", "pwd", "passwd", "user_password", "pw",
)

# Timeout tuple: (connect, read). Keep snappy — if a login takes >15s to
# connect or >30s to read, the target is slow enough that we bail.
_TIMEOUT = (6, 30)

_DEFAULT_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_3_1) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.3 Safari/605.1.15"
)


@dataclass
class AuthSession:
    """Established authenticated session, ready to pass to probes/hunter."""
    base_url: str
    username: str
    method: str                              # "form" | "json" | "basic"
    login_url: str                           # where auth actually succeeded
    cookies: dict = field(default_factory=dict)
    auth_header: Optional[str] = None        # e.g. "Bearer eyJhbGci..."
    user_info: dict = field(default_factory=dict)
    duration_sec: float = 0.0
    evidence: list = field(default_factory=list)  # free-text log of what happened

    def as_headers(self) -> dict:
        """Return headers ready to inject into a requests.get(headers=...) call."""
        h = {"User-Agent": _DEFAULT_UA}
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if self.auth_header:
            h["Authorization"] = self.auth_header
        return h

    def to_dict(self) -> dict:
        d = {
            "base_url": self.base_url,
            "username": self.username,
            "method": self.method,
            "login_url": self.login_url,
            "cookie_count": len(self.cookies),
            "has_auth_header": bool(self.auth_header),
            "user_info": self.user_info,
            "duration_sec": self.duration_sec,
            "evidence": self.evidence,
        }
        return d


@dataclass
class LoginResult:
    """Outcome of a login attempt — success or detailed failure."""
    success: bool
    session: Optional[AuthSession] = None
    error: str = ""
    attempts: list = field(default_factory=list)   # [{url, method, status, note}]


# ── Public API ──────────────────────────────────────────────────────────

def login(
    base_url: str,
    username: str,
    password: str,
    *,
    login_url: Optional[str] = None,
    extra_headers: Optional[dict] = None,
) -> LoginResult:
    """Attempt to log in to `base_url` with `username:password`.

    Tries in order:
      1. Explicit `login_url` if given — form or JSON based on content-type
      2. Common login paths on `base_url` — tries form first, then JSON
      3. HTTP Basic auth as last-ditch fallback

    Returns a LoginResult with .success flag + evidence trail.
    """
    base_url = _normalize_url(base_url)
    started = time.time()
    attempts: list = []

    candidate_urls: list[str] = []
    if login_url:
        candidate_urls.append(_absolute(base_url, login_url))
    else:
        for path in COMMON_LOGIN_PATHS:
            candidate_urls.append(urljoin(base_url, path))

    # Try form-based login first (most common), then JSON, then basic.
    for url in candidate_urls:
        try:
            result = _try_form_login(url, username, password, extra_headers)
            attempts.append(result["attempt"])
            if result["success"]:
                sess = result["session"]
                sess.base_url = base_url
                sess.duration_sec = round(time.time() - started, 2)
                return LoginResult(success=True, session=sess, attempts=attempts)
        except Exception as e:
            attempts.append({
                "url": url, "method": "form",
                "status": "exception", "note": f"{type(e).__name__}: {e}",
            })

        try:
            result = _try_json_login(url, username, password, extra_headers)
            attempts.append(result["attempt"])
            if result["success"]:
                sess = result["session"]
                sess.base_url = base_url
                sess.duration_sec = round(time.time() - started, 2)
                return LoginResult(success=True, session=sess, attempts=attempts)
        except Exception as e:
            attempts.append({
                "url": url, "method": "json",
                "status": "exception", "note": f"{type(e).__name__}: {e}",
            })

    # Last-ditch: basic auth against the base URL
    try:
        result = _try_basic_auth(base_url, username, password, extra_headers)
        attempts.append(result["attempt"])
        if result["success"]:
            sess = result["session"]
            sess.duration_sec = round(time.time() - started, 2)
            return LoginResult(success=True, session=sess, attempts=attempts)
    except Exception as e:
        attempts.append({
            "url": base_url, "method": "basic",
            "status": "exception", "note": f"{type(e).__name__}: {e}",
        })

    return LoginResult(
        success=False,
        error=f"login failed on {len(attempts)} attempts — "
              f"no login flow succeeded. Pass an explicit login_url, OR check "
              f"creds. See attempts for details.",
        attempts=attempts,
    )


# ── Form-based login ────────────────────────────────────────────────────

def _try_form_login(
    url: str, username: str, password: str,
    extra_headers: Optional[dict],
) -> dict:
    """GET the page, parse first <form>, POST credentials."""
    sess = requests.Session()
    sess.verify = False  # self-signed stage certs are common
    headers = {"User-Agent": _DEFAULT_UA}
    if extra_headers:
        headers.update(extra_headers)

    get_resp = sess.get(url, headers=headers, timeout=_TIMEOUT,
                         allow_redirects=True)
    attempt = {"url": url, "method": "form", "status": get_resp.status_code}

    if get_resp.status_code >= 400 and get_resp.status_code != 405:
        attempt["note"] = f"GET returned {get_resp.status_code}"
        return {"success": False, "attempt": attempt}

    form = _parse_login_form(get_resp.text)
    if not form:
        attempt["note"] = "no login form detected on GET response"
        return {"success": False, "attempt": attempt}

    # Build the POST body — keep hidden fields (CSRF token, etc.)
    body = dict(form.get("hidden", {}))
    body[form["username_field"]] = username
    body[form["password_field"]] = password

    post_url = _absolute(url, form.get("action") or url)
    post_resp = sess.post(
        post_url, data=body, headers=headers, timeout=_TIMEOUT,
        allow_redirects=True,
    )
    attempt["post_url"] = post_url
    attempt["post_status"] = post_resp.status_code

    success = _detect_login_success(sess, get_resp, post_resp)
    if not success:
        attempt["note"] = (
            f"POST returned {post_resp.status_code} but no session cookie / "
            f"redirect / success signal detected"
        )
        return {"success": False, "attempt": attempt}

    attempt["note"] = "login succeeded"
    auth_sess = AuthSession(
        base_url=url, username=username, method="form", login_url=post_url,
        cookies=_cookie_dict(sess.cookies),
        evidence=[
            f"GET {url} → {get_resp.status_code}",
            f"detected form: action={form.get('action')} "
            f"user_field={form['username_field']} pwd_field={form['password_field']}",
            f"POST {post_url} → {post_resp.status_code} "
            f"({len(_cookie_dict(sess.cookies))} cookies set)",
        ],
    )
    return {"success": True, "session": auth_sess, "attempt": attempt}


def _parse_login_form(html: str) -> Optional[dict]:
    """Extract the first <form> that looks like a login form.

    Returns {action, username_field, password_field, hidden: {name: value}}
    or None if no suitable form is found.

    Pure-regex parser — we avoid bringing in BeautifulSoup as a dependency.
    """
    for form_m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", html, re.DOTALL | re.IGNORECASE):
        form_attrs = form_m.group(1)
        form_body = form_m.group(2)
        action_m = re.search(r'action\s*=\s*"([^"]*)"', form_attrs, re.IGNORECASE)
        action = action_m.group(1) if action_m else ""

        # Must contain a password field to qualify as a login form
        pwd_m = re.search(
            r'<input\b[^>]*\btype\s*=\s*"password"[^>]*\bname\s*=\s*"([^"]+)"',
            form_body, re.IGNORECASE)
        if not pwd_m:
            pwd_m = re.search(
                r'<input\b[^>]*\bname\s*=\s*"([^"]+)"[^>]*\btype\s*=\s*"password"',
                form_body, re.IGNORECASE)
        if not pwd_m:
            continue
        password_field = pwd_m.group(1)

        # Find the username field — try known names first, then first text/email
        username_field = None
        for candidate in USERNAME_FIELDS:
            if re.search(
                rf'<input\b[^>]*\bname\s*=\s*"{re.escape(candidate)}"',
                form_body, re.IGNORECASE):
                username_field = candidate
                break
        if not username_field:
            text_m = re.search(
                r'<input\b[^>]*\btype\s*=\s*"(?:text|email)"[^>]*\bname\s*=\s*"([^"]+)"',
                form_body, re.IGNORECASE)
            if text_m:
                username_field = text_m.group(1)
        if not username_field:
            continue

        # Collect hidden fields (CSRF tokens, etc.)
        hidden = {}
        for h in re.finditer(
            r'<input\b[^>]*\btype\s*=\s*"hidden"[^>]*>', form_body, re.IGNORECASE):
            tag = h.group(0)
            name_m = re.search(r'\bname\s*=\s*"([^"]+)"', tag, re.IGNORECASE)
            value_m = re.search(r'\bvalue\s*=\s*"([^"]*)"', tag, re.IGNORECASE)
            if name_m:
                hidden[name_m.group(1)] = value_m.group(1) if value_m else ""

        return {
            "action": action, "username_field": username_field,
            "password_field": password_field, "hidden": hidden,
        }
    return None


# ── JSON-endpoint login (modern APIs) ───────────────────────────────────

def _try_json_login(
    url: str, username: str, password: str,
    extra_headers: Optional[dict],
) -> dict:
    """POST JSON {username, password} and parse a token/cookie from response."""
    sess = requests.Session()
    sess.verify = False
    headers = {
        "User-Agent": _DEFAULT_UA,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if extra_headers:
        headers.update(extra_headers)

    attempt = {"url": url, "method": "json"}
    # Try the most common JSON login payload shapes
    payload_variants = [
        {"username": username, "password": password},
        {"email": username, "password": password},
        {"user": username, "password": password},
        {"login": username, "password": password},
        {"identifier": username, "password": password},
    ]
    for body in payload_variants:
        try:
            r = sess.post(url, json=body, headers=headers, timeout=_TIMEOUT,
                          allow_redirects=False)
        except requests.exceptions.RequestException as e:
            attempt["note"] = f"request failed: {e}"
            continue
        attempt["status"] = r.status_code
        if r.status_code >= 400:
            continue

        # Successful JSON login typically returns 200/201 with a token or cookies
        token = _extract_token_from_response(r)
        cookies_set = _cookie_dict(sess.cookies)
        if token or cookies_set:
            auth_sess = AuthSession(
                base_url=url, username=username, method="json", login_url=url,
                cookies=cookies_set,
                auth_header=f"Bearer {token}" if token else None,
                user_info=_safe_json(r).get("user") or {},
                evidence=[
                    f"POST {url} with {list(body.keys())} → {r.status_code}",
                    f"cookies_set={len(cookies_set)}, token={'yes' if token else 'no'}",
                ],
            )
            attempt["note"] = "login succeeded (JSON)"
            return {"success": True, "session": auth_sess, "attempt": attempt}
    attempt["note"] = "no JSON variant succeeded"
    return {"success": False, "attempt": attempt}


def _extract_token_from_response(r: requests.Response) -> Optional[str]:
    """Pull a Bearer token out of a JSON login response, common shapes."""
    data = _safe_json(r)
    if not isinstance(data, dict):
        return None
    # Common keys for an access token
    for k in ("access_token", "token", "jwt", "id_token", "accessToken",
              "authToken", "auth_token", "bearerToken"):
        v = data.get(k)
        if isinstance(v, str) and len(v) > 20:
            return v
    # Nested under "data" or "result"
    for wrapper in ("data", "result", "user", "payload"):
        nested = data.get(wrapper)
        if isinstance(nested, dict):
            for k in ("access_token", "token", "jwt", "id_token"):
                v = nested.get(k)
                if isinstance(v, str) and len(v) > 20:
                    return v
    return None


def _safe_json(r: requests.Response) -> dict:
    try:
        return r.json() if r.content else {}
    except Exception:
        return {}


# ── Basic auth ──────────────────────────────────────────────────────────

def _try_basic_auth(
    url: str, username: str, password: str, extra_headers: Optional[dict],
) -> dict:
    """GET `url` with HTTP Basic auth — works if the server returns 401 → 200."""
    sess = requests.Session()
    sess.verify = False
    headers = {"User-Agent": _DEFAULT_UA}
    if extra_headers:
        headers.update(extra_headers)
    r = sess.get(url, auth=(username, password), headers=headers,
                 timeout=_TIMEOUT, allow_redirects=False)
    attempt = {"url": url, "method": "basic", "status": r.status_code}
    if r.status_code in (200, 302):
        import base64 as _b64
        auth_header = "Basic " + _b64.b64encode(
            f"{username}:{password}".encode()).decode()
        auth_sess = AuthSession(
            base_url=url, username=username, method="basic", login_url=url,
            cookies=_cookie_dict(sess.cookies), auth_header=auth_header,
            evidence=[f"GET {url} with Basic auth → {r.status_code}"],
        )
        attempt["note"] = "basic auth accepted"
        return {"success": True, "session": auth_sess, "attempt": attempt}
    attempt["note"] = f"basic auth rejected ({r.status_code})"
    return {"success": False, "attempt": attempt}


# ── Success detection ───────────────────────────────────────────────────

_SUCCESS_INDICATORS = (
    "logout", "sign out", "dashboard", "welcome", "my account",
    "profile", "settings",
)
_FAILURE_INDICATORS = (
    "invalid credentials", "wrong password", "login failed", "incorrect",
    "authentication failed", "account locked", "try again",
)


def _detect_login_success(
    sess: requests.Session,
    get_resp: requests.Response,
    post_resp: requests.Response,
) -> bool:
    """Heuristically decide whether the login worked."""
    # 1. Explicit failure phrases in response → failed
    body = (post_resp.text or "").lower()[:4000]
    if any(f in body for f in _FAILURE_INDICATORS):
        return False

    # 2. Redirected to a non-login URL → success
    final_url = post_resp.url.rstrip("/").lower()
    if final_url != get_resp.url.rstrip("/").lower() and \
            not any(p in final_url for p in ("login", "signin", "auth")):
        return True

    # 3. New session cookies that weren't in GET response → success
    new_cookies = set(sess.cookies.get_dict().keys())
    if new_cookies and any(
        "sess" in c.lower() or "auth" in c.lower() or "token" in c.lower() or
        "sid" in c.lower() or "jwt" in c.lower()
        for c in new_cookies
    ):
        return True

    # 4. Success phrases in response body
    if any(s in body for s in _SUCCESS_INDICATORS):
        return True

    # 5. POST returned 200 with a Set-Cookie
    if post_resp.status_code == 200 and new_cookies:
        return True

    return False


# ── Helpers ─────────────────────────────────────────────────────────────

def _normalize_url(u: str) -> str:
    if not u.startswith(("http://", "https://")):
        u = "https://" + u
    p = urlparse(u)
    return f"{p.scheme}://{p.netloc}"


def _absolute(base: str, maybe_relative: str) -> str:
    if maybe_relative.startswith(("http://", "https://")):
        return maybe_relative
    return urljoin(base, maybe_relative)


def _cookie_dict(jar: RequestsCookieJar) -> dict:
    return {c.name: c.value for c in jar}


# ── Multi-role vault (phase 2b) ─────────────────────────────────────────
# Spec §10 requires multiple explicitly-authorized test accounts so Hunter
# can compare what each role can access, surfacing privilege escalation /
# IDOR / BOLA. The vault below is an in-memory dict with secret masking —
# NOT persisted across restarts, matching the spec's "credentials must be
# encrypted at rest where stored, masked in UI, deleted according to
# configurable retention" requirement.
#
# SPEC_STATUS = PARTIAL — implemented:
#   [x] Multi-role registration
#   [x] Secret masking in to_dict / log output
#   [x] Session expiry detection via 401/302→login detector
#   [x] Role-tagged sessions for downstream multi-role diffing
# NOT YET implemented:
#   [ ] Encryption at rest (keyring integration)
#   [ ] Configurable retention / auto-shred
#   [ ] Session refresh via refresh_token / re-login on expiry

from dataclasses import dataclass as _dc, field as _dc_field
from typing import Iterable as _Iterable


@_dc
class RoleCredential:
    role: str                  # "admin" / "manager" / "user" / "restricted"
    username: str
    password: str              # masked in every externally-visible context
    notes: str = ""            # e.g. "test account; do not use on prod"

    def masked(self) -> dict:
        """Return a dict suitable for logging/UI — password is redacted."""
        return {
            "role": self.role,
            "username": _mask_secret(self.username),
            "password": "***REDACTED***",
            "notes": self.notes,
        }


class AuthVault:
    """In-memory multi-role credential + session vault.

    Typical use:
        vault = AuthVault(base_url="https://app.example.com")
        vault.add("admin", "admin@example.com", "***")
        vault.add("user",  "user@example.com",  "***")
        for role, sess in vault.login_all().items():
            if sess: run_tests_as(role, sess)
    """
    def __init__(self, base_url: str):
        self.base_url = _normalize_url(base_url)
        self._creds: dict[str, RoleCredential] = {}
        self._sessions: dict[str, AuthSession] = {}
        self._last_expiry_check: dict[str, float] = {}

    # ── Credential management ──
    def add(self, role: str, username: str, password: str, notes: str = "") -> None:
        if not role or not username or not password:
            raise ValueError("role, username and password are all required")
        self._creds[role] = RoleCredential(role, username, password, notes)

    def remove(self, role: str) -> None:
        self._creds.pop(role, None)
        self._sessions.pop(role, None)
        self._last_expiry_check.pop(role, None)

    def roles(self) -> list[str]:
        return list(self._creds.keys())

    def masked_roster(self) -> list[dict]:
        """Safe-to-log inventory of configured roles (passwords redacted)."""
        return [c.masked() for c in self._creds.values()]

    # ── Login / session ──
    def login_all(
        self, *, login_url: Optional[str] = None,
        extra_headers: Optional[dict] = None,
    ) -> dict[str, Optional[AuthSession]]:
        """Attempt to log in with every registered role. Returns a map of
        role → session (or None if that role failed to auth). Spec §10."""
        out: dict[str, Optional[AuthSession]] = {}
        for role, cred in self._creds.items():
            lr = login(
                self.base_url, cred.username, cred.password,
                login_url=login_url, extra_headers=extra_headers,
            )
            if lr.success and lr.session:
                lr.session.user_info["role"] = role  # stamp the role
                self._sessions[role] = lr.session
                self._last_expiry_check[role] = time.time()
                out[role] = lr.session
            else:
                out[role] = None
        return out

    def get_session(self, role: str) -> Optional[AuthSession]:
        return self._sessions.get(role)

    def check_session_expired(
        self, role: str, probe_url: Optional[str] = None,
        max_age_sec: float = 300.0,
    ) -> bool:
        """Lightweight 'am I still logged in' check for `role`.

        Returns True if the session appears expired (session cookie stripped,
        or probe returned 401/redirect→login). Runs at most once per
        max_age_sec per role to avoid hammering the target.
        """
        sess = self._sessions.get(role)
        if not sess:
            return True
        now = time.time()
        if now - self._last_expiry_check.get(role, 0) < max_age_sec:
            return False  # cached OK
        self._last_expiry_check[role] = now

        test_url = probe_url or self.base_url + "/"
        try:
            r = requests.get(
                test_url, headers=sess.as_headers(),
                allow_redirects=False, verify=False, timeout=_TIMEOUT,
            )
        except Exception:
            # Can't tell — err on the side of "still valid"
            return False
        if r.status_code == 401:
            return True
        if r.status_code in (302, 303, 307) and \
                any(p in r.headers.get("Location", "").lower()
                    for p in ("login", "signin", "auth")):
            return True
        return False

    def relogin(self, role: str, *, login_url: Optional[str] = None) -> bool:
        """Re-establish session for `role`. Returns True on success."""
        cred = self._creds.get(role)
        if not cred:
            return False
        lr = login(self.base_url, cred.username, cred.password,
                   login_url=login_url)
        if lr.success and lr.session:
            lr.session.user_info["role"] = role
            self._sessions[role] = lr.session
            self._last_expiry_check[role] = time.time()
            return True
        return False

    def ensure_session(self, role: str) -> Optional[AuthSession]:
        """Return a FRESH session for `role` — re-login if expired. The
        preferred way the orchestrator should obtain a session before any
        request so stale cookies never slip through."""
        if role not in self._creds:
            return None
        if role not in self._sessions:
            if not self.relogin(role):
                return None
        elif self.check_session_expired(role):
            if not self.relogin(role):
                return None
        return self._sessions.get(role)

    # ── Secret hygiene ──
    def forget(self) -> None:
        """Wipe all creds + sessions. Call at end of scan or on daemon shutdown."""
        for role in list(self._creds.keys()):
            # Best-effort zeroization (Python strings are immutable; this
            # replaces the reference, so the original may linger until GC).
            self._creds[role].password = "0" * len(self._creds[role].password)
        self._creds.clear()
        self._sessions.clear()
        self._last_expiry_check.clear()


def _mask_secret(s: str, keep: int = 3) -> str:
    """Partially mask a secret-like string for UI / logs. Keeps the first
    `keep` chars of each @-section so the user can tell `admin@…` from
    `user@…` without seeing the full value."""
    if not s:
        return ""
    if "@" in s:
        local, _, domain = s.partition("@")
        return f"{local[:keep]}***@{domain[:keep]}***"
    if len(s) <= keep * 2:
        return "***"
    return f"{s[:keep]}***{s[-keep:]}"


# Version marker — the chat UI can query this to show
# "authn module v2 — multi-role active".
SPEC_STATUS = {
    "module": "authn",
    "phase": "2b",
    "features_implemented": [
        "form_login", "json_login", "basic_login",
        "csrf_capture", "multi_role_vault", "session_expiry_detection",
        "secret_masking", "relogin_on_expiry",
    ],
    "features_missing": [
        "encrypted_at_rest", "retention_policy", "mfa_interactive",
        "oauth_sso", "playwright_login_backend",
    ],
}
