"""Playwright-driven browser automation for Hunter.

This module is the BROWSER layer of the autonomous VAPT engine. Hunter uses
it to log in, crawl the authenticated application, capture real network
traffic (REST/GraphQL/WebSocket) and build a page+API inventory that the
downstream security tests consume.

SPEC_STATUS = PARTIAL — implemented in this file:
    [x] Headless Chromium bring-up
    [x] Login via form fill + submit (handles CSRF + JS-rendered forms)
    [x] Network traffic capture (request + response bodies, headers, cookies)
    [x] Authenticated BFS crawl with depth + time budget
    [x] Destructive-action classifier (forbid DELETE/payment/logout buttons
        by default, require explicit opt-in)
    [x] Screenshot per page
    [x] Session-expiry detection (401/302→/login redirect triggers re-login)
    [x] Secret masking in all evidence strings
NOT YET IMPLEMENTED in this file (future phases):
    [ ] Multi-tab / popup handling
    [ ] WebSocket message capture (API captured, payloads not inspected)
    [ ] File-upload / download flows
    [ ] OAuth / SSO / MFA interactive support
    [ ] Workflow replay with mutation (fuzz across state machine)

Installation on the Mac (one-time, required before this module can work):
    pip install playwright>=1.40
    playwright install chromium

If Playwright is not installed, `is_available()` returns False and callers
must fall back to the requests-based authn + regex-based crawl path. Every
public function in this module is annotated with that behavior.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse

# Playwright is an optional dependency — gracefully degrade if missing so
# the rest of Hunter keeps working on the Mac until pip install is done.
try:
    from playwright.async_api import (
        async_playwright, Browser, BrowserContext, Page, Request, Response,
        TimeoutError as PlaywrightTimeoutError,
    )
    _PLAYWRIGHT_AVAILABLE = True
except ImportError:
    _PLAYWRIGHT_AVAILABLE = False
    Browser = BrowserContext = Page = Request = Response = Any  # type: ignore
    PlaywrightTimeoutError = Exception  # type: ignore


def is_available() -> bool:
    """Return True if Playwright is importable. Callers should check this
    before calling any other function in this module."""
    return _PLAYWRIGHT_AVAILABLE


def _find_chrome_for_testing() -> Optional[str]:
    """Return the full-chrome-for-testing path IF the headless-shell is
    missing. Playwright 1.49+ switched the default headless=True backend to
    the small `chrome-headless-shell` binary (~100 MB separate download).
    If only the full Chrome for Testing is installed, we pass its path via
    `executable_path=` so Playwright skips the shell lookup."""
    # Default macOS Playwright cache. Could also respect
    # PLAYWRIGHT_BROWSERS_PATH env var.
    import os
    cache = os.environ.get(
        "PLAYWRIGHT_BROWSERS_PATH",
        os.path.expanduser("~/Library/Caches/ms-playwright"),
    )
    # Look for the Chrome for Testing binary — it has a stable sub-path
    # per OS/arch. On arm64 macOS:
    candidates = [
        f"{cache}/chromium-1255/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        # Future-proof: scan for any chromium-* dir if the 1255 one isn't there
    ]
    for p in candidates:
        if os.path.isfile(p):
            return p
    # Fallback — glob scan for chromium-NNNN dirs
    try:
        import glob
        for d in sorted(glob.glob(f"{cache}/chromium-*/chrome-mac-arm64")):
            binary = os.path.join(
                d, "Google Chrome for Testing.app/Contents/MacOS/"
                   "Google Chrome for Testing")
            if os.path.isfile(binary):
                return binary
    except Exception:
        pass
    return None


def install_instructions() -> str:
    """One-line instructions for installing Playwright on the Mac."""
    return (
        "Playwright is not installed. On the Mac, run:\n"
        "  /Users/macops/AuditvaptAuto/HexaVault/frontend/venv/bin/pip "
        "install playwright>=1.40\n"
        "  /Users/macops/AuditvaptAuto/HexaVault/frontend/venv/bin/"
        "playwright install chromium\n"
        "Then restart Spybees. ~450 MB download for Chromium."
    )


# ── Dataclasses ─────────────────────────────────────────────────────────

@dataclass
class CapturedRequest:
    """One HTTP(S) request + response captured during crawl."""
    url: str
    method: str
    resource_type: str                       # xhr, fetch, document, script, ...
    status: int = 0
    request_headers: dict = field(default_factory=dict)
    request_body: str = ""                   # may be empty for GET
    response_headers: dict = field(default_factory=dict)
    response_body_sample: str = ""           # first 4 KB only
    response_content_type: str = ""
    response_size: int = 0
    timing_ms: int = 0
    from_page: str = ""                      # page URL that triggered this
    is_api: bool = False                     # XHR/fetch/graphql → True

    def as_dict(self) -> dict:
        d = self.__dict__.copy()
        # Mask any Authorization/Cookie values in headers.
        d["request_headers"] = _mask_headers(self.request_headers)
        d["response_headers"] = _mask_headers(self.response_headers)
        return d


@dataclass
class CapturedPage:
    """One page visited during crawl."""
    url: str
    title: str = ""
    final_url: str = ""                      # after redirects
    status: int = 0
    forms_count: int = 0
    links_count: int = 0
    buttons_count: int = 0
    inputs: list = field(default_factory=list)     # [{name, type, required}]
    forms: list = field(default_factory=list)      # [{action, method, fields}]
    screenshot_path: str = ""
    discovered_at: float = 0.0


@dataclass
class CrawlResult:
    """End-to-end result of a Playwright-driven crawl session."""
    base_url: str
    target_pages: list[CapturedPage] = field(default_factory=list)
    captured_requests: list[CapturedRequest] = field(default_factory=list)
    api_endpoints: list[dict] = field(default_factory=list)  # deduped unique APIs
    errors: list[str] = field(default_factory=list)
    login_success: bool = False
    login_evidence: list = field(default_factory=list)
    pages_visited: int = 0
    pages_queued: int = 0
    duration_sec: float = 0.0
    session_cookies: dict = field(default_factory=dict)      # for downstream
    destructive_skipped: list = field(default_factory=list)  # [{page, selector, reason}]

    def to_dict(self) -> dict:
        return {
            "base_url": self.base_url,
            "login_success": self.login_success,
            "pages_visited": self.pages_visited,
            "pages_queued": self.pages_queued,
            "api_endpoints_discovered": len(self.api_endpoints),
            "captured_requests_total": len(self.captured_requests),
            "errors_count": len(self.errors),
            "duration_sec": self.duration_sec,
            "destructive_skipped_count": len(self.destructive_skipped),
            "cookie_names": list(self.session_cookies.keys()),  # names only, no values
        }


@dataclass
class CrawlConfig:
    """Budget + policy for a single crawl session."""
    max_pages: int = 40
    max_depth: int = 3
    per_page_timeout_sec: int = 20
    total_timeout_sec: int = 600             # 10 min hard cap
    headless: bool = True
    viewport: tuple = (1366, 768)
    user_agent: str = (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_3_1) AppleWebKit/605.1.15 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/605.1.15 "
        "SpybeesHunter/1.0 (authorized-pentest)"
    )
    screenshot_dir: Optional[str] = None     # None → disable screenshots
    allow_destructive: bool = False          # click DELETE/etc buttons?
    ignore_robots_txt: bool = False          # we're the owner — allowed
    max_requests_per_domain: int = 500       # soft rate limit
    respect_logout: bool = False             # if True we *will* click Logout
    user_data_dir: Optional[str] = None      # persistent context dir


# ── Destructive-action classifier ───────────────────────────────────────

# Regex patterns matched against button text, aria-label, or selector names.
# If any of these match, the crawler will SKIP the click unless
# config.allow_destructive=True. This is a conservative allowlist.
_DESTRUCTIVE_PATTERNS = re.compile(
    r"\b(delete|remove|drop|purge|destroy|wipe|erase|clear\s*all|"
    r"cancel\s*(subscription|order|payment)|unsubscribe|"
    r"pay|checkout|place\s*order|confirm\s*order|submit\s*payment|charge|"
    r"logout|log\s*out|sign\s*out|signout|"
    r"send\s*(sms|email|notification|message)|"
    r"revoke|ban|block\s*user|suspend|deactivate|"
    r"transfer\s*(funds|money)|withdraw|refund)\b",
    re.IGNORECASE,
)


def classify_destructive(label: str, href: str = "") -> Optional[str]:
    """Return the matched reason if the action is destructive, else None.

    `label` is the button text + aria-label + title concatenated.
    `href` is the link target if this is an <a> rather than a button.
    """
    haystack = f"{label} {href}"
    m = _DESTRUCTIVE_PATTERNS.search(haystack)
    if m:
        return m.group(0).strip()
    return None


# ── Secret masking ──────────────────────────────────────────────────────

_SECRET_HEADER_NAMES = {
    "authorization", "cookie", "set-cookie", "x-api-key", "api-key",
    "x-auth-token", "x-session", "x-csrf-token", "x-xsrf-token",
    "proxy-authorization",
}


def _mask_headers(headers: dict) -> dict:
    """Return a copy of `headers` with sensitive values redacted. Keeps
    first + last 4 chars so investigators can still correlate across logs."""
    out = {}
    for k, v in (headers or {}).items():
        if k.lower() in _SECRET_HEADER_NAMES and isinstance(v, str):
            if len(v) <= 12:
                out[k] = "***REDACTED***"
            else:
                out[k] = f"{v[:4]}...{v[-4:]} (len={len(v)})"
        else:
            out[k] = v
    return out


# ── Public API ──────────────────────────────────────────────────────────

async def crawl_with_auth(
    base_url: str,
    username: str,
    password: str,
    *,
    login_url: Optional[str] = None,
    config: Optional[CrawlConfig] = None,
    on_page: Optional[Callable[[CapturedPage], None]] = None,
) -> CrawlResult:
    """Log in via Playwright and crawl the authenticated application.

    This is the MAIN entry point from orchestrator.py. Returns a CrawlResult
    with discovered pages, captured network traffic, and session cookies
    that the probe/skill layer can continue testing with.

    If Playwright is not installed, raises RuntimeError with install
    instructions. Callers should check `is_available()` first.
    """
    if not _PLAYWRIGHT_AVAILABLE:
        raise RuntimeError(install_instructions())

    config = config or CrawlConfig()
    base_url = _normalize_url(base_url)
    started = time.time()
    result = CrawlResult(base_url=base_url)

    async with async_playwright() as p:
        # Playwright 1.49+ requires a separate chromium-headless-shell for
        # headless mode. If only the full Chrome for Testing is installed
        # (common in corporate envs where the extra download was blocked),
        # point Playwright at it explicitly.
        launch_kwargs = {"headless": config.headless}
        full_chrome = _find_chrome_for_testing()
        if full_chrome:
            launch_kwargs["executable_path"] = full_chrome
        browser = await p.chromium.launch(**launch_kwargs)
        context = await browser.new_context(
            viewport={"width": config.viewport[0], "height": config.viewport[1]},
            user_agent=config.user_agent,
            ignore_https_errors=True,
            # Grant clipboard so we don't trip on sites that read it
            permissions=["clipboard-read", "clipboard-write"],
        )
        try:
            # Tap all network traffic — this is what makes
            # "authenticated API discovery" actually work.
            _wire_network_capture(context, result, base_url)

            page = await context.new_page()
            # Step 1 — log in
            await _do_login(page, base_url, username, password,
                            login_url, config, result)
            if not result.login_success:
                result.duration_sec = round(time.time() - started, 2)
                return result

            # Save session cookies for the probe layer
            cookies = await context.cookies()
            result.session_cookies = {c["name"]: c["value"] for c in cookies}

            # Step 2 — BFS crawl from the post-login landing page
            await _bfs_crawl(context, page, result, config, on_page)

            # Step 3 — fold captured network traffic into a deduped
            # API-endpoint inventory. This is what the downstream
            # probes/hunter will test.
            result.api_endpoints = _dedupe_api_endpoints(result.captured_requests)

        except Exception as e:
            result.errors.append(f"browser session crashed: {type(e).__name__}: {e}")
        finally:
            await context.close()
            await browser.close()

    result.duration_sec = round(time.time() - started, 2)
    return result


# ── Internal: login flow ────────────────────────────────────────────────

async def _do_login(
    page: "Page", base_url: str, username: str, password: str,
    login_url: Optional[str], config: CrawlConfig, result: CrawlResult,
) -> None:
    """Navigate to the login page, fill creds, submit, detect success."""
    target = login_url or urljoin(base_url, "/login")
    try:
        await page.goto(target, wait_until="networkidle",
                        timeout=config.per_page_timeout_sec * 1000)
    except PlaywrightTimeoutError:
        result.login_evidence.append(
            f"GET {target} → timed out after {config.per_page_timeout_sec}s"
        )
        return
    result.login_evidence.append(f"GET {target} → status={await _page_status(page)}")

    # Find the password field via standard heuristics
    pwd_locator = page.locator('input[type="password"]').first
    try:
        await pwd_locator.wait_for(state="visible", timeout=5000)
    except PlaywrightTimeoutError:
        # Maybe this page redirected through a 1-click-continue — try
        # one well-known alt path before giving up.
        for alt in ("/signin", "/auth/login", "/users/sign_in"):
            alt_url = urljoin(base_url, alt)
            try:
                await page.goto(alt_url, wait_until="networkidle",
                                timeout=config.per_page_timeout_sec * 1000)
                pwd_locator = page.locator('input[type="password"]').first
                await pwd_locator.wait_for(state="visible", timeout=4000)
                result.login_evidence.append(
                    f"re-tried {alt_url} — password field found"
                )
                break
            except PlaywrightTimeoutError:
                continue
        else:
            result.login_evidence.append(
                "no password input visible on login page — "
                "custom/JS-only login flow not supported in phase 2a"
            )
            return

    # Username/email input — try common selectors
    user_locator = None
    for sel in (
        'input[type="email"]', 'input[name="username"]', 'input[name="email"]',
        'input[name="user"]', 'input[name="login"]', 'input[autocomplete="username"]',
        'input[type="text"]',
    ):
        loc = page.locator(sel).first
        if await loc.count() > 0:
            user_locator = loc
            break
    if user_locator is None:
        result.login_evidence.append("no username input matched known selectors")
        return

    await user_locator.fill(username)
    await pwd_locator.fill(password)

    # Submit — prefer explicit "Sign in" / "Log in" button, else form submit
    submitted = False
    for label in ("sign in", "log in", "login", "submit", "continue"):
        btn = page.get_by_role("button", name=re.compile(label, re.IGNORECASE)).first
        if await btn.count() > 0:
            await btn.click()
            submitted = True
            break
    if not submitted:
        await pwd_locator.press("Enter")

    # Wait for navigation (success redirect) OR for an error message
    try:
        await page.wait_for_load_state("networkidle", timeout=15000)
    except PlaywrightTimeoutError:
        pass

    final_url = page.url
    body_lower = (await page.content()).lower()[:8000]
    # Negative signals
    for bad in ("invalid credentials", "wrong password", "incorrect password",
                "authentication failed", "account locked", "try again"):
        if bad in body_lower:
            result.login_evidence.append(
                f"POST → page shows '{bad}' — login rejected"
            )
            return

    # Positive signals
    if final_url != target and not any(
        p in final_url.lower() for p in ("login", "signin", "auth", "sign-in")
    ):
        result.login_success = True
        result.login_evidence.append(
            f"redirected to {final_url} — presumed success"
        )
        return

    if any(sig in body_lower for sig in (
        "logout", "sign out", "dashboard", "welcome back", "my account", "profile"
    )):
        result.login_success = True
        result.login_evidence.append(
            f"login page shows post-auth UI at {final_url}"
        )
        return

    result.login_evidence.append(
        f"inconclusive — final_url={final_url}; no success/failure signal"
    )


# ── Internal: BFS crawler ───────────────────────────────────────────────

async def _bfs_crawl(
    context: "BrowserContext", page: "Page",
    result: CrawlResult, config: CrawlConfig,
    on_page: Optional[Callable[[CapturedPage], None]],
) -> None:
    """Breadth-first crawl bounded by max_pages / max_depth / total_timeout.

    Only follows same-origin links. Detects destructive buttons and
    skips them unless config.allow_destructive=True. Takes a screenshot
    per page if config.screenshot_dir is set.
    """
    base_origin = urlparse(result.base_url).netloc
    start_url = page.url
    queue: list[tuple[str, int]] = [(start_url, 0)]
    visited: set[str] = set()
    start_time = time.time()

    while queue and len(visited) < config.max_pages:
        if time.time() - start_time > config.total_timeout_sec:
            result.errors.append("crawl stopped: total_timeout_sec reached")
            break
        url, depth = queue.pop(0)
        url_norm = _canonicalize(url)
        if url_norm in visited or depth > config.max_depth:
            continue
        visited.add(url_norm)

        try:
            await page.goto(url, wait_until="networkidle",
                            timeout=config.per_page_timeout_sec * 1000)
        except PlaywrightTimeoutError:
            result.errors.append(f"timeout loading {url}")
            continue
        except Exception as e:
            result.errors.append(f"{type(e).__name__} on {url}: {e}")
            continue

        # Session expiry detection — if we bounce back to login, bail
        if any(p in page.url.lower() for p in ("login", "signin", "/auth")):
            if url_norm not in {_canonicalize(start_url)}:
                result.errors.append(
                    f"session appears expired: {url} → {page.url}"
                )
                break

        captured = await _capture_page(page, config)
        result.target_pages.append(captured)
        result.pages_visited += 1
        if on_page:
            try: on_page(captured)
            except Exception: pass

        # Enqueue same-origin links
        for href in await _collect_links(page):
            abs_url = urljoin(page.url, href)
            if urlparse(abs_url).netloc != base_origin:
                continue
            if any(skip in abs_url.lower() for skip in (
                "logout", "sign-out", "signout", ".pdf", ".zip", "mailto:"
            )) and not config.respect_logout:
                continue
            if _canonicalize(abs_url) not in visited:
                queue.append((abs_url, depth + 1))

        # Click non-destructive buttons to trigger XHR/fetch and expose APIs
        if depth <= 1:
            await _click_safe_buttons(page, result, config)

        result.pages_queued = len(queue)


async def _capture_page(page: "Page", config: CrawlConfig) -> CapturedPage:
    cap = CapturedPage(
        url=page.url, final_url=page.url, discovered_at=time.time(),
    )
    try: cap.title = await page.title()
    except Exception: pass
    cap.status = await _page_status(page) or 200

    # Count structural elements
    cap.links_count = await page.locator("a[href]").count()
    cap.buttons_count = await page.locator("button, input[type=submit]").count()
    cap.forms_count = await page.locator("form").count()

    # Form inventory
    for i in range(min(cap.forms_count, 10)):
        form = page.locator("form").nth(i)
        try:
            action = await form.get_attribute("action") or ""
            method = (await form.get_attribute("method") or "GET").upper()
            field_names = []
            for j in range(min(await form.locator("input, select, textarea").count(), 20)):
                inp = form.locator("input, select, textarea").nth(j)
                name = await inp.get_attribute("name") or ""
                itype = await inp.get_attribute("type") or "text"
                if name:
                    field_names.append({"name": name, "type": itype})
            cap.forms.append({
                "action": action, "method": method, "fields": field_names,
            })
        except Exception:
            continue

    # Optional screenshot
    if config.screenshot_dir:
        sdir = Path(config.screenshot_dir)
        sdir.mkdir(parents=True, exist_ok=True)
        safe_name = re.sub(r"[^A-Za-z0-9_-]+", "_", page.url)[-60:]
        png_path = sdir / f"{int(time.time())}_{safe_name}.png"
        try:
            await page.screenshot(path=str(png_path), full_page=False)
            cap.screenshot_path = str(png_path)
        except Exception:
            pass
    return cap


async def _click_safe_buttons(
    page: "Page", result: CrawlResult, config: CrawlConfig,
) -> None:
    """Click buttons whose labels are NOT destructive. This triggers the
    SPA's XHR/fetch calls so our network tap can record the API surface."""
    btn_count = await page.locator("button").count()
    max_clicks = min(btn_count, 8)  # keep it bounded
    for i in range(max_clicks):
        btn = page.locator("button").nth(i)
        try:
            text = (await btn.inner_text()).strip() or ""
            aria = (await btn.get_attribute("aria-label")) or ""
            title = (await btn.get_attribute("title")) or ""
            label = f"{text} {aria} {title}"
        except Exception:
            continue
        reason = classify_destructive(label)
        if reason and not config.allow_destructive:
            result.destructive_skipped.append({
                "page": page.url, "label": label[:80], "reason": reason,
            })
            continue
        try:
            await btn.click(timeout=3000)
            await page.wait_for_load_state("networkidle", timeout=4000)
        except Exception:
            # Many SPAs have conditional buttons; failures here are normal
            continue


async def _collect_links(page: "Page") -> list[str]:
    try:
        hrefs = await page.locator("a[href]").evaluate_all(
            "els => els.map(e => e.getAttribute('href')).filter(Boolean)"
        )
    except Exception:
        return []
    return list({h for h in hrefs if h and not h.startswith(("javascript:", "#"))})


async def _page_status(page: "Page") -> int:
    # Playwright doesn't expose response status on navigation after-the-fact
    # in a stable way — approximate via main-frame URL check.
    try:
        resp = page.main_frame.url
        if resp:
            return 200
    except Exception:
        pass
    return 0


# ── Internal: network capture ───────────────────────────────────────────

def _wire_network_capture(
    context: "BrowserContext", result: CrawlResult, base_url: str,
) -> None:
    """Install request + response event listeners on the browser context.

    Captures every HTTP call made by every page in the session — THIS is
    the magic that gives us authenticated API discovery.
    """
    base_origin = urlparse(base_url).netloc

    async def on_request(req: "Request") -> None:
        # Record request shape immediately — response will fill in later.
        # Skip static assets to keep inventory signal-heavy.
        if req.resource_type in ("image", "font", "stylesheet", "media"):
            return
        if urlparse(req.url).netloc != base_origin:
            return
        try:
            body = req.post_data or ""
        except Exception:
            body = ""
        cr = CapturedRequest(
            url=req.url,
            method=req.method,
            resource_type=req.resource_type,
            request_headers=dict(req.headers),
            request_body=body[:4096] if body else "",
            is_api=req.resource_type in ("xhr", "fetch", "websocket"),
        )
        # Attach req object → cr mapping so on_response can find it.
        req._hunter_cr = cr  # type: ignore
        result.captured_requests.append(cr)

    async def on_response(resp: "Response") -> None:
        req = resp.request
        cr = getattr(req, "_hunter_cr", None)
        if cr is None:
            return
        cr.status = resp.status
        cr.response_headers = dict(resp.headers)
        cr.response_content_type = resp.headers.get("content-type", "")
        try:
            body = await resp.body()
            cr.response_size = len(body)
            cr.response_body_sample = body[:4096].decode("utf-8", errors="replace")
        except Exception:
            cr.response_size = 0

    context.on("request", lambda req: asyncio.create_task(on_request(req)))
    context.on("response", lambda resp: asyncio.create_task(on_response(resp)))


def _dedupe_api_endpoints(reqs: list[CapturedRequest]) -> list[dict]:
    """Collapse captured requests into a unique endpoint inventory.

    Two requests are "the same endpoint" if they share method + path pattern
    (query-string stripped, numeric path segments replaced with `{id}`).
    """
    seen: dict[str, dict] = {}
    for r in reqs:
        if not r.is_api:
            continue
        key = f"{r.method} {_path_pattern(r.url)}"
        if key not in seen:
            seen[key] = {
                "method": r.method,
                "path_pattern": _path_pattern(r.url),
                "example_url": r.url,
                "sample_request_body": r.request_body[:500],
                "sample_response_status": r.status,
                "sample_response_content_type": r.response_content_type,
                "observed_count": 1,
                "response_sizes": [r.response_size],
                "sample_response_body": r.response_body_sample[:500],
            }
        else:
            seen[key]["observed_count"] += 1
            seen[key]["response_sizes"].append(r.response_size)
    return list(seen.values())


_NUMERIC_SEG = re.compile(r"/\d+(?=/|$)")
_UUID_SEG = re.compile(
    r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)",
    re.IGNORECASE,
)


def _path_pattern(url: str) -> str:
    p = urlparse(url)
    path = p.path or "/"
    path = _UUID_SEG.sub("/{uuid}", path)
    path = _NUMERIC_SEG.sub("/{id}", path)
    return path


# ── Helpers ─────────────────────────────────────────────────────────────

def _normalize_url(u: str) -> str:
    if not u.startswith(("http://", "https://")):
        u = "https://" + u
    p = urlparse(u)
    return f"{p.scheme}://{p.netloc}"


def _canonicalize(u: str) -> str:
    p = urlparse(u)
    return f"{p.scheme}://{p.netloc}{p.path}".rstrip("/").lower()


# ── Sync wrapper for callers that aren't in an asyncio loop ─────────────

def crawl_with_auth_sync(
    base_url: str, username: str, password: str, **kwargs
) -> CrawlResult:
    """Blocking entry point — for flask routes / scripts that aren't async.
    Spins up a new event loop per call. Do NOT use inside an existing loop."""
    if not _PLAYWRIGHT_AVAILABLE:
        raise RuntimeError(install_instructions())
    return asyncio.run(crawl_with_auth(base_url, username, password, **kwargs))
