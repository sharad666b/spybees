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
