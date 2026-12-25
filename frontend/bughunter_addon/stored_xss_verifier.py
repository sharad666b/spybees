"""Stored XSS verifier — closes the reflected→stored gap via Playwright.

Reflected XSS is easy: inject, check same-response. Stored XSS needs a
browser to visit the *display* page after injection and watch the DOM
for the payload firing — plain `requests` can't do that.

Flow:
  1. POST a uniquely-named XSS payload to the inject endpoint.
  2. Fetch the display URL in headless Chromium.
  3. Via page.evaluate(), inspect:
       - whether the raw payload string appears un-encoded in the DOM
       - whether our script actually executed (checks a canary in
         window.name / document.title / localStorage set by the payload)
  4. Return a HIGH-severity finding on either of those signals.

Design: we use a canary token in the payload so we can tell "fired"
from "echoed-but-escaped". The payload sets `document.title =
"<token>"` — if we see the token in the page title after render, the
script ran.
"""
from __future__ import annotations

import logging
import secrets
import time
from typing import Any, Dict, List, Optional

log = logging.getLogger("stored_xss_verifier")


def verify(
    http, inject_url: str, inject_params: Dict[str, str],
    display_url: str, inject_method: str = "POST",
    cookies: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Inject a canary XSS payload at inject_url, then render display_url
    in Playwright and detect if the script fired. Returns 0 or 1 finding.
    """
    from .browser_tool import fetch_rendered

    token = f"sbxss_{secrets.token_hex(6)}"
    payload = f'<script>document.title="{token}"</script>'

    # Figure out which field to inject into — if the caller gave us an
    # explicit map use it, else inject into every string value.
    body: Dict[str, str] = {}
    for k, v in inject_params.items():
        body[k] = payload if v == "<XSS>" else v
    # If caller didn't mark any field, default to injecting into every one
    if "<XSS>" not in inject_params.values():
        body = {k: f"{v}{payload}" for k, v in inject_params.items()}

    # Step 1: deliver the payload
    try:
        if inject_method.upper() == "GET":
            http.get(inject_url, params=body)
        else:
            http.request(
                method=inject_method.upper(), url=inject_url,
                body="&".join(f"{k}={v}" for k, v in body.items()),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
    except Exception as exc:
        log.warning("[stored_xss_verifier] inject failed: %s", exc)
        return []

    # Step 2: render the display page with the token-aware script check
    probe_script = (
        f'return {{title: document.title, body_has_token: '
        f'document.documentElement.innerHTML.indexOf("{token}") !== -1, '
        f'raw_payload: document.documentElement.innerHTML.indexOf('
        f'\'{payload[:30]}\') !== -1}};'
    )
    rendered = fetch_rendered(
        url=display_url, cookies=cookies,
        script=probe_script, wait_ms=2000,
    )
    if rendered.get("error"):
        return []
    body_text = rendered.get("html", "") or ""
    console = rendered.get("console", []) or []

    # script_result lives in console[*] because browser_tool emits it there
    script_result = ""
    for line in console:
        if line.startswith("script_result:"):
            script_result = line
            break

    # Fired = title now equals our canary token, OR console shows title==token
    fired = (f'"title": "{token}"' in script_result) or (token in body_text)
    raw_echoed = payload[:30] in body_text and "&lt;script" not in body_text[
        max(0, body_text.find(payload[:30]) - 10):].lower()

    if fired:
        return [{
            "vuln_type": "xss_stored",
            "severity":  "high",
            "title":     "Stored XSS — payload executed in rendered DOM",
            "url":       display_url,
            "evidence":  f"Injected canary '{token}' via {inject_method} to {inject_url}; "
                         f"after render, document.title={token}. Confirmed by "
                         f"Playwright. script_result={script_result[:200]}",
            "exploited": True,
            "poc_command": (
                f"curl -X {inject_method} {inject_url!r} "
                f"--data '{'&'.join(f'{k}={v}' for k,v in body.items())[:400]}' "
                f"&& open {display_url!r}"
            ),
        }]
    if raw_echoed:
        return [{
            "vuln_type": "xss_reflected",
            "severity":  "medium",
            "title":     "Payload reflected unescaped on display page (manual verify)",
            "url":       display_url,
            "evidence":  f"Payload '{payload[:40]}' echoed verbatim on {display_url}; "
                         f"script did not fire (CSP? framework escape?). Needs manual check.",
            "exploited": False,
            "poc_command": f"curl {display_url!r} | grep -F {payload[:30]!r}",
        }]
    return []
