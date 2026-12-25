"""Playwright-backed browser tool for the agent.

Renders a page in headless Chromium so the agent can test SPAs, DOM-XSS,
auth flows, and JS-dependent attack surfaces that plain `curl` / `requests`
can't reach. Exposes:

    fetch_rendered(url, cookies=..., headers=..., script=..., wait_ms=...)
        → {"status", "final_url", "html", "console", "screenshot_b64",
            "duration_ms"}

Design choices:
  - One Playwright lifetime per call. Simpler + no shared state across
    the pipeline's multi-threaded agents. ~1-2s startup cost per call is
    acceptable since we only invoke it for SPA-ish targets.
  - Cookies are set on the CONTEXT with domain=target_host so they
    survive JS-triggered redirects (same lesson as the requests cookie
    fix from commit ec87f8f).
  - `script` (JS string) runs via page.evaluate() AFTER load — lets the
    agent probe DOM, inject payloads, or extract client-side values.
  - Screenshots returned as base64 (truncated to keep LLM prompts small).
    Only useful when the agent asks for them explicitly.
"""
from __future__ import annotations

import base64
import logging
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

log = logging.getLogger("browser_tool")


def fetch_rendered(
    url: str,
    cookies: Optional[Dict[str, str]] = None,
    headers: Optional[Dict[str, str]] = None,
    script: Optional[str] = None,
    wait_ms: int = 2000,
    screenshot: bool = False,
    max_body_chars: int = 16384,
) -> Dict[str, Any]:
    """Render `url` in headless Chromium and return the final HTML.

    Returns {status, final_url, html, console, screenshot_b64, duration_ms,
             error}. On failure, status=0 and error is populated.
    """
    t0 = time.time()
    out: Dict[str, Any] = {
        "status": 0, "final_url": "", "html": "",
        "console": [], "screenshot_b64": "",
        "duration_ms": 0, "error": "",
    }

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        out["error"] = "playwright not installed"
        return out

    host = urlparse(url).hostname or ""

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            context = browser.new_context(
                extra_http_headers=headers or {},
                ignore_https_errors=True,
            )
            if cookies:
                context.add_cookies([
                    {"name": k, "value": v, "domain": host, "path": "/"}
                    for k, v in cookies.items()
                ])

            console_msgs: List[str] = []
            page = context.new_page()
            page.on("console", lambda m: console_msgs.append(f"{m.type}: {m.text[:200]}"))

            response = page.goto(url, wait_until="networkidle", timeout=20000)
            if wait_ms:
                page.wait_for_timeout(wait_ms)

            if script:
                try:
                    script_result = page.evaluate(script)
                    console_msgs.append(f"script_result: {str(script_result)[:500]}")
                except Exception as exc:
                    console_msgs.append(f"script_error: {exc}")

            out["status"] = response.status if response else 0
            out["final_url"] = page.url
            html = page.content()
            out["html"] = html[:max_body_chars]
            out["console"] = console_msgs[:30]

            if screenshot:
                shot = page.screenshot(type="png", full_page=False)
                out["screenshot_b64"] = base64.b64encode(shot).decode()[:12000]

            browser.close()
    except Exception as exc:
        out["error"] = f"playwright: {exc}"
        log.exception("[browser_tool] fetch_rendered failed on %s", url)

    out["duration_ms"] = int((time.time() - t0) * 1000)
    return out
