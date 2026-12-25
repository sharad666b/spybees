"""HTTP Interaction Agent — stateful session for the agentic loop.

Wraps requests.Session with full request/response capture, cookie/header
state preservation across requests, and a compact LLM-readable transaction
history. Used by agent_loop.AgentLoop to make real HTTP calls against targets.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


@dataclass
class HttpTransaction:
    iteration: int
    method: str
    url: str
    request_headers: Dict[str, str]
    request_body: str
    status_code: int
    response_headers: Dict[str, str]
    response_body: str
    duration_ms: float
    redirects: List[str] = field(default_factory=list)
    error: str = ""

    def to_summary(self) -> str:
        body_preview = self.response_body[:500] if self.response_body else ""
        redir = f" → redirected: {self.redirects}" if self.redirects else ""
        req_body = self.request_body[:300] if self.request_body else "(none)"
        return (
            f"[iter {self.iteration}] {self.method} {self.url}{redir}\n"
            f"  Req body: {req_body}\n"
            f"  Response: {self.status_code} ({self.duration_ms:.0f}ms)"
            + (f" ERROR: {self.error}" if self.error else "") + "\n"
            f"  Resp headers: {json.dumps(dict(list(self.response_headers.items())[:8]))}\n"
            f"  Resp body ({len(self.response_body)} chars): {body_preview}\n"
        )

    def to_dict(self) -> dict:
        d = asdict(self)
        d["response_body"] = d["response_body"][:4096]
        return d


class HttpSession:
    """Stateful HTTP session for the agentic loop.

    Preserves cookies and default headers across requests exactly like a
    real browser session. Every request is logged as an HttpTransaction
    so the LLM can review the full history.
    """

    DEFAULT_UA = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )
    MAX_BODY_BYTES = 32768

    def __init__(
        self,
        timeout: float = 15.0,
        max_redirects: int = 5,
        verify_ssl: bool = False,
    ):
        self.timeout = timeout
        self._session = requests.Session()
        self._session.max_redirects = max_redirects
        self._session.verify = verify_ssl
        self._session.headers["User-Agent"] = self.DEFAULT_UA
        self.history: List[HttpTransaction] = []
        self._iter = 0

    def set_header(self, name: str, value: str) -> None:
        self._session.headers[name] = value

    def set_cookie(self, name: str, value: str, domain: str = "") -> None:
        self._session.cookies.set(name, value, domain=domain or "")

    def clear_cookies(self) -> None:
        self._session.cookies.clear()

    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        json_body: Optional[Any] = None,
        follow_redirects: bool = True,
    ) -> HttpTransaction:
        self._iter += 1
        t0 = time.time()
        redirects: List[str] = []
        error = ""
        status_code = 0
        resp_headers: Dict[str, str] = {}
        resp_body = ""

        req_body_str = ""
        if json_body is not None:
            req_body_str = json.dumps(json_body)
        elif body is not None:
            req_body_str = body

        try:
            resp = self._session.request(
                method=method.upper(),
                url=url,
                headers=headers,
                params=params,
                data=body,
                json=json_body,
                timeout=self.timeout,
                allow_redirects=follow_redirects,
            )
            for r in resp.history:
                redirects.append(r.url)
            status_code = resp.status_code
            resp_headers = dict(resp.headers)
            raw = resp.content[: self.MAX_BODY_BYTES]
            try:
                resp_body = raw.decode("utf-8", errors="replace")
            except Exception:
                resp_body = repr(raw[:500])

        except requests.exceptions.TooManyRedirects as exc:
            error = f"TooManyRedirects: {exc}"
        except requests.exceptions.Timeout as exc:
            error = f"Timeout after {self.timeout}s: {exc}"
        except requests.exceptions.ConnectionError as exc:
            error = f"ConnectionError: {exc}"
        except Exception as exc:
            error = f"RequestError: {exc}"

        tx = HttpTransaction(
            iteration=self._iter,
            method=method.upper(),
            url=url,
            request_headers=dict(headers or {}),
            request_body=req_body_str,
            status_code=status_code,
            response_headers=resp_headers,
            response_body=resp_body,
            duration_ms=(time.time() - t0) * 1000,
            redirects=redirects,
            error=error,
        )
        self.history.append(tx)
        return tx

    def get(self, url: str, **kwargs) -> HttpTransaction:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> HttpTransaction:
        return self.request("POST", url, **kwargs)

    def history_summary(self, last_n: int = 6) -> str:
        """Compact LLM-readable summary of last N transactions."""
        recent = self.history[-last_n:]
        return "\n".join(tx.to_summary() for tx in recent)

    def cookie_dict(self) -> Dict[str, str]:
        return {c.name: c.value for c in self._session.cookies}


# ── Auth-flow handshake ───────────────────────────────────────────────────────

import logging
import re
from urllib.parse import urljoin

_log = logging.getLogger("http_agent")


def _extract_hidden_inputs(html: str) -> Dict[str, str]:
    """Return every <input type=hidden name=... value=...> pair from the HTML."""
    out: Dict[str, str] = {}
    pattern = re.compile(
        r'<input[^>]*type=["\']?hidden["\']?[^>]*>', re.IGNORECASE | re.DOTALL
    )
    for m in pattern.finditer(html):
        tag = m.group(0)
        name_m = re.search(r'name=["\']([^"\']+)["\']', tag)
        value_m = re.search(r'value=["\']([^"\']*)["\']', tag)
        if name_m:
            out[name_m.group(1)] = value_m.group(1) if value_m else ""
    return out


def _detect_login_form(html: str, login_url: str) -> Dict[str, str]:
    """Find the <form> that contains a password input. Return action + hidden fields."""
    form_pattern = re.compile(r'<form[^>]*>[\s\S]*?</form>', re.IGNORECASE)
    for m in form_pattern.finditer(html):
        form_html = m.group(0)
        if not re.search(r'type=["\']?password["\']?', form_html, re.IGNORECASE):
            continue
        action_m = re.search(r'action=["\']([^"\']*)["\']', form_html, re.IGNORECASE)
        action = action_m.group(1) if action_m else ""
        action_url = urljoin(login_url, action) if action else login_url
        return {
            "action_url": action_url,
            "hidden": _extract_hidden_inputs(form_html),
        }
    return {"action_url": login_url, "hidden": _extract_hidden_inputs(html)}


def login_handshake(
    login_url: str,
    username: str,
    password: str,
    *,
    user_field: str = "username",
    pass_field: str = "password",
    submit_field: str = "Login",
    submit_value: str = "Login",
    csrf_field: Optional[str] = None,
    success_marker: Optional[str] = None,
    extra_post_fields: Optional[Dict[str, str]] = None,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Perform a login flow and return the authenticated cookie jar.

    Logic:
      1. GET login_url to seed cookies + fetch CSRF token
      2. Parse the first form containing a password input
      3. POST username/password + hidden fields (CSRF included automatically)
      4. Verify success: success_marker in response body, OR final URL differs from
         login_url, OR response status 200 without the password field present
    """
    sess = HttpSession(timeout=timeout)
    tx1 = sess.get(login_url)
    if tx1.error or tx1.status_code >= 400:
        return {"success": False, "cookies": {}, "reason": f"GET login failed: {tx1.error or tx1.status_code}"}

    form = _detect_login_form(tx1.response_body, login_url)
    action_url = form["action_url"]
    hidden = form["hidden"]

    # If caller named the csrf field explicitly, make sure it survives if present
    if csrf_field and csrf_field not in hidden:
        # try the canonical names
        for alt in (csrf_field, "user_token", "csrf_token", "_token", "authenticity_token"):
            if alt in hidden:
                csrf_field = alt
                break

    post_data: Dict[str, str] = dict(hidden)
    post_data[user_field] = username
    post_data[pass_field] = password
    post_data[submit_field] = submit_value
    if extra_post_fields:
        post_data.update(extra_post_fields)

    tx2 = sess.post(
        action_url,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body="&".join(f"{k}={v}" for k, v in post_data.items()),
    )

    # Success detection
    final_url = tx2.redirects[-1] if tx2.redirects else tx2.url
    has_password_input = bool(re.search(r'type=["\']?password["\']?', tx2.response_body, re.IGNORECASE))
    marker_hit = (success_marker is not None) and (success_marker in tx2.response_body)
    success = False
    reason = ""
    if marker_hit:
        success, reason = True, f"marker '{success_marker}' found"
    elif final_url and final_url != login_url and not has_password_input:
        success, reason = True, f"redirected to {final_url}, no password field in response"
    elif tx2.status_code in (200, 302) and not has_password_input:
        success, reason = True, "no password field in response, HTTP ok"
    else:
        reason = (
            f"status={tx2.status_code}, final_url={final_url}, "
            f"has_pw_input={has_password_input}, marker_hit={marker_hit}"
        )

    cookies = sess.cookie_dict()
    _log.info("[http_agent.login_handshake] %s → %s (cookies: %s)",
              login_url, "OK" if success else "FAIL", ",".join(cookies.keys()))

    return {
        "success": success,
        "cookies": cookies,
        "reason": reason,
        "action_url": action_url,
        "csrf_fields": {k: v for k, v in hidden.items() if "token" in k.lower() or "csrf" in k.lower()},
    }
