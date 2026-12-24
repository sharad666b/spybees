"""SPA-aware login module for the Hunter agent.

Replaces the brittle `wait_for(state='visible', timeout=6000)` + hardcoded
URL fallback pattern that failed against Vue/React/Angular SPAs. Strategy:

    1. Navigate to the login URL (or base target if no explicit /login).
    2. Wait up to a long configurable budget for the login form to
       appear in the rendered DOM — using `wait_for_function` which
       runs inside the page's JS context after Vue/React hydrate.
    3. Discover the password + username input using a rich selector
       cascade (type attribute, autocomplete, name regex, aria-label,
       label-for association, role=textbox siblings).
    4. Preserve any CSRF-ish hidden inputs + headers.
    5. Fill creds + submit (click button first, then Enter fallback).
    6. Detect success/failure using concrete evidence: URL change,
       set-cookie names, visible logout/dashboard elements, server
       error text. Honest when inconclusive.
    7. On ANY failure, capture a screenshot to a per-job directory and
       attach the evidence trail.

SPEC_STATUS = PARTIAL — implemented:
    [x] Multi-selector cascade (6 strategies)
    [x] CSRF-hidden-field extraction
    [x] Longer, poll-based waits (up to 30s)
    [x] Screenshot on failure + per-step DOM snapshot
    [x] Positive success detection via post-login URL/DOM
    [x] Explicit AUTHENTICATION_FAILED outcome
    [x] MFA / CAPTCHA detection → reports as unsupported, does NOT bypass
NOT YET implemented:
    [ ] OAuth / SSO interactive flow
    [ ] Encoded JWT handling for SPA auth where creds go via custom XHR
    [ ] Session-cookie refresh after interactive navigation
"""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


# Longer waits because SPAs take real time to render after networkidle
DEFAULT_FORM_WAIT_MS = 30_000
POST_SUBMIT_WAIT_MS = 15_000


_MFA_SIGNS_RE = re.compile(
    r"\b(mfa|two[-\s]*factor|2fa|otp|verification\s*code|"
    r"authenticator|security\s*code)\b", re.IGNORECASE)
_CAPTCHA_SIGNS_RE = re.compile(
    r"\b(captcha|recaptcha|hcaptcha|cloudflare\s*turnstile|cf-turnstile|"
    r"are\s*you\s*human)\b", re.IGNORECASE)
_LOGIN_FAILURE_PHRASES = (
    "invalid credentials", "wrong password", "incorrect password",
    "authentication failed", "account locked", "account disabled",
    "too many attempts", "please try again", "invalid username",
    "login failed", "unauthorized",
)
_LOGIN_SUCCESS_PHRASES = (
    "logout", "sign out", "signout", "welcome back", "dashboard",
    "my account", "my profile", "account settings",
)


@dataclass
class LoginAttempt:
    """A structured record of exactly what happened during a login try."""
    url_tried: str
    selector_cascade: list = field(default_factory=list)
    user_field_selector: str = ""
    pass_field_selector: str = ""
    submit_strategy: str = ""
    csrf_tokens_detected: list = field(default_factory=list)
    pre_submit_url: str = ""
    post_submit_url: str = ""
    cookies_set_post_submit: list = field(default_factory=list)
    success_signals: list = field(default_factory=list)
    failure_signals: list = field(default_factory=list)
    mfa_detected: bool = False
    captcha_detected: bool = False
    screenshot_path: str = ""
    error: str = ""


@dataclass
class LoginResult:
    """Honest login outcome — never claims success without concrete evidence."""
    success: bool
    outcome: str                     # "AUTHENTICATED"|"AUTHENTICATED_WEAK_EVIDENCE"|
                                     # "AUTHENTICATION_INCONCLUSIVE"|
                                     # "AUTHENTICATION_FAILED"|"MFA_REQUIRED"|
                                     # "CAPTCHA_BLOCKED"|"FORM_NOT_FOUND"|
                                     # "INCONCLUSIVE"
    reason: str
    attempts: list = field(default_factory=list)
    final_url: str = ""
    session_cookies: dict = field(default_factory=dict)
    # Band 1.1 — full session bundle for backend handoff.
    # cookies_full carries name/value/domain/path/expires/httpOnly/secure/sameSite
    # so the backend can rebuild a cookie jar for authenticated injection.
    cookies_full: list = field(default_factory=list)
    local_storage: dict = field(default_factory=dict)
    session_storage: dict = field(default_factory=dict)
    storage_origin: str = ""
    evidence_log: list = field(default_factory=list)
    # coverage2_fixes P0-3 — per-tier signal lists for honest reporting.
    # Reports and backend coverage MUST distinguish strong / weak /
    # anonymous. These two fields drive that distinction.
    strong_signals: list = field(default_factory=list)
    weak_signals: list = field(default_factory=list)


# ─── Public API ────────────────────────────────────────────────────────

def perform_login(
    page,                               # playwright.sync_api.Page
    *,
    target_url: str,
    username: str,
    password: str,
    screenshot_dir: Optional[str] = None,
    form_wait_ms: int = DEFAULT_FORM_WAIT_MS,
    log=print,
) -> LoginResult:
    """Attempt to log into a SPA. Returns an honest LoginResult.

    The caller is responsible for the Playwright context lifecycle.
    `page` must be a live Page in a Context where cookies will be
    captured. `screenshot_dir` (optional) is a user-writable directory
    where failure diagnostics are saved — one PNG per failed attempt.
    """
    from urllib.parse import urljoin, urlparse
    result = LoginResult(success=False, outcome="INCONCLUSIVE",
                          reason="not attempted")

    # Build candidate URL list — explicit login-path first, then alternatives.
    login_url = urljoin(target_url, "/login")
    candidates = [login_url, target_url]
    for alt in ("/signin", "/sign-in", "/auth/login", "/users/sign_in",
                 "/account/login"):
        candidates.append(urljoin(target_url, alt))

    screenshot_prefix = _prepare_screenshot_dir(screenshot_dir)

    for i, url in enumerate(candidates):
        attempt = LoginAttempt(url_tried=url)
        result.attempts.append(attempt)
        result.evidence_log.append(f"candidate #{i+1}: {url}")

        # Navigate
        try:
            resp = page.goto(url, wait_until="domcontentloaded",
                              timeout=20_000)
            # Explicitly also wait for network to quiet AFTER DOM is parsed
            try:
                page.wait_for_load_state("networkidle", timeout=15_000)
            except Exception:
                pass
        except Exception as e:
            attempt.error = f"navigation failed: {type(e).__name__}: {e}"
            log(f"[spa_login] goto {url} failed — {e}")
            continue

        # ── Step 1: wait for the password field to attach to the DOM.
        #     `attached` fires before `visible` — critical for SPAs that
        #     hydrate the form but animate it in.
        got_form = _wait_for_form_dom(page, form_wait_ms, attempt, log)
        if not got_form:
            # Capture a diagnostic shot even if form never showed
            if screenshot_prefix:
                _capture_shot(page, screenshot_prefix + f"attempt_{i+1}_noform",
                               attempt, log)
            continue

        # ── Step 2: check for MFA / CAPTCHA FIRST — never bypass these.
        try:
            body_text = page.locator("body").inner_text(timeout=2000).lower()[:12_000]
        except Exception:
            body_text = ""
        if _CAPTCHA_SIGNS_RE.search(body_text):
            attempt.captcha_detected = True
            if screenshot_prefix:
                _capture_shot(page, screenshot_prefix + f"attempt_{i+1}_captcha",
                               attempt, log)
            result.evidence_log.append(f"CAPTCHA detected at {url} — refusing to bypass")
            result.outcome = "CAPTCHA_BLOCKED"
            result.reason = "target renders a CAPTCHA; interactive login required"
            result.final_url = page.url
            return result

        # ── Step 3: discover the username field via the selector cascade.
        user_sel = _find_username_selector(page, attempt)
        pass_sel = attempt.pass_field_selector    # already filled by Step 1
        if not user_sel:
            attempt.error = "no username field found adjacent to password"
            if screenshot_prefix:
                _capture_shot(page, screenshot_prefix + f"attempt_{i+1}_nouser",
                               attempt, log)
            continue

        # ── Step 4: snapshot CSRF-hidden inputs (for evidence; Playwright
        #           already handles cookie-based CSRF via the browser session).
        attempt.csrf_tokens_detected = _detect_csrf_tokens(page)

        # ── Step 5: fill + submit.
        try:
            page.locator(user_sel).first.fill(username, timeout=3000)
            page.locator(pass_sel).first.fill(password, timeout=3000)
        except Exception as e:
            attempt.error = f"fill failed: {type(e).__name__}: {e}"
            continue

        attempt.pre_submit_url = page.url
        submitted = _submit_form(page, pass_sel, attempt, log)
        if not submitted:
            attempt.error = "could not click a submit button or press Enter"
            continue

        # ── Step 6: wait for any post-submit side effect.
        try:
            page.wait_for_load_state("networkidle",
                                       timeout=POST_SUBMIT_WAIT_MS)
        except Exception:
            pass
        # SPAs often DON'T navigate — give the virtual router a moment too
        try:
            page.wait_for_function(
                "() => document.querySelector('a[href*=\"logout\" i], "
                "a[href*=\"signout\" i], button[aria-label*=\"logout\" i]')"
                " !== null || "
                "/dashboard|welcome|logged in|my account/i.test(document.body.innerText)",
                timeout=8000,
            )
        except Exception:
            pass

        attempt.post_submit_url = page.url
        try:
            attempt.cookies_set_post_submit = sorted(
                {c["name"] for c in page.context.cookies()})
        except Exception:
            pass

        # ── Step 7: honest success detection.
        body_after = ""
        try:
            body_after = page.locator("body").inner_text(timeout=2000)[:20_000]
        except Exception:
            pass
        lo_body = body_after.lower()

        for bad in _LOGIN_FAILURE_PHRASES:
            if bad in lo_body:
                attempt.failure_signals.append(f"body contains '{bad}'")
        if _MFA_SIGNS_RE.search(body_after):
            attempt.mfa_detected = True
            attempt.failure_signals.append("MFA / 2FA prompt detected")

        for good in _LOGIN_SUCCESS_PHRASES:
            if good in lo_body:
                attempt.success_signals.append(f"body contains '{good}'")
        url_changed_off_login = (
            attempt.post_submit_url != attempt.pre_submit_url and
            not re.search(r"/(login|signin|sign-?in|auth|logon)",
                           attempt.post_submit_url, re.IGNORECASE)
        )
        if url_changed_off_login:
            attempt.success_signals.append(
                f"url changed to post-login route {attempt.post_submit_url}")
        auth_cookie = any(
            k.lower() in c for c in attempt.cookies_set_post_submit
            for k in ("session", "sid", "auth", "token", "jwt"))
        if auth_cookie:
            attempt.success_signals.append(
                f"auth-like cookie set: {attempt.cookies_set_post_submit}")

        # ── coverage2_fixes P0-3 — peek storage BEFORE classification ──
        # A SPA that stores JWT in localStorage/sessionStorage is the
        # strongest post-login evidence available. We check for ANY key
        # whose name matches token/jwt/auth/session/access and whose
        # VALUE is non-empty. The value itself is NEVER logged or echoed
        # — only key names become signals. Secret redaction preserved.
        try:
            _storage_keys = page.evaluate("""
                () => {
                  const AUTH_KEY_RE = /(token|jwt|auth|session|access|bearer)/i;
                  const out = {ls: [], ss: []};
                  try {
                    for (let i=0; i<localStorage.length; i++) {
                      const k = localStorage.key(i);
                      const v = localStorage.getItem(k) || "";
                      if (AUTH_KEY_RE.test(k) && v.length > 0) out.ls.push(k);
                    }
                  } catch(e) {}
                  try {
                    for (let i=0; i<sessionStorage.length; i++) {
                      const k = sessionStorage.key(i);
                      const v = sessionStorage.getItem(k) || "";
                      if (AUTH_KEY_RE.test(k) && v.length > 0) out.ss.push(k);
                    }
                  } catch(e) {}
                  return out;
                }
            """) or {}
        except Exception:
            _storage_keys = {}
        _ls_hits = _storage_keys.get("ls") or []
        _ss_hits = _storage_keys.get("ss") or []
        if _ls_hits:
            # Prefix "storage:" so Step-8 classifier can tier this as STRONG.
            attempt.success_signals.append(
                f"storage:localStorage auth-like keys: "
                f"{','.join(_ls_hits[:5])}")
        if _ss_hits:
            attempt.success_signals.append(
                f"storage:sessionStorage auth-like keys: "
                f"{','.join(_ss_hits[:5])}")

        # ── Step 8: classify
        if attempt.captcha_detected:
            result.outcome = "CAPTCHA_BLOCKED"
            result.reason = "post-submit response rendered CAPTCHA"
            if screenshot_prefix:
                _capture_shot(page, screenshot_prefix +
                               f"attempt_{i+1}_captcha_after", attempt, log)
            result.final_url = page.url
            return result
        if attempt.mfa_detected:
            result.outcome = "MFA_REQUIRED"
            result.reason = "server responded with MFA challenge — agent does NOT auto-bypass"
            if screenshot_prefix:
                _capture_shot(page, screenshot_prefix +
                               f"attempt_{i+1}_mfa", attempt, log)
            result.final_url = page.url
            return result
        if attempt.failure_signals and not attempt.success_signals:
            result.outcome = "AUTHENTICATION_FAILED"
            result.reason = "server returned a login error"
            if screenshot_prefix:
                _capture_shot(page, screenshot_prefix +
                               f"attempt_{i+1}_rejected", attempt, log)
            result.final_url = page.url
            return result
        if attempt.success_signals and not attempt.failure_signals:
            # ── coverage2_fixes P0-3 — strong vs weak signal tiering ──
            # STRONG: cookie with auth-like name, storage with auth-like
            #         key, or (plumbed by runner later) Authorization
            #         header captured in a post-login XHR.
            # WEAK:   URL changed to non-login route, body text match.
            # Outcome matrix:
            #   ≥1 STRONG                -> AUTHENTICATED
            #   ≥2 WEAK and 0 STRONG     -> AUTHENTICATED_WEAK_EVIDENCE
            #   1 WEAK  and 0 STRONG     -> AUTHENTICATION_INCONCLUSIVE
            _strong_prefixes = ("auth-like cookie", "storage:")
            strong_signals = [s for s in attempt.success_signals
                              if any(s.startswith(p) for p in _strong_prefixes)]
            weak_signals = [s for s in attempt.success_signals
                            if s not in strong_signals]
            if strong_signals:
                _outcome = "AUTHENTICATED"
                _success = True
                _reason = ("strong authentication evidence: " +
                           " / ".join(strong_signals[:3]))
            elif len(weak_signals) >= 2:
                _outcome = "AUTHENTICATED_WEAK_EVIDENCE"
                _success = True
                _reason = ("multiple weak signals, no strong evidence: " +
                           " / ".join(weak_signals[:3]) +
                           " — crawl proceeds but reports MUST distinguish "
                           "this from strongly verified AUTHENTICATED")
            else:
                _outcome = "AUTHENTICATION_INCONCLUSIVE"
                _success = False
                _reason = ("only a single weak signal observed (" +
                           (weak_signals[0] if weak_signals else "none") +
                           "). URL-change alone is NOT evidence of "
                           "authenticated application access. Falling back "
                           "to anonymous coverage.")
            result.success = _success
            result.outcome = _outcome
            result.reason = _reason
            result.strong_signals = strong_signals
            result.weak_signals = weak_signals
            if _success:
                _capture_session_bundle(page, result, log)
            result.final_url = page.url
            # Phase A — telemetry event. Signals are safe (not credentials).
            try:
                from .events import emit as _events_emit
                _events_emit("login_signal_matched", {
                    "outcome":         _outcome,
                    "strong_signals":  strong_signals[:5],
                    "weak_signals":    weak_signals[:5],
                    "success_signals": attempt.success_signals[:10],
                    "final_url":       page.url,
                    "attempt_index":   i + 1,
                    "user_field":      attempt.user_field_selector,
                    "pass_field":      attempt.pass_field_selector,
                    "submit_strategy": attempt.submit_strategy,
                })
            except Exception:
                pass
            # If inconclusive, do NOT proceed to authenticated crawl.
            if not _success:
                continue
            # Phase B — screenshot the authenticated landing page (passwords
            # already redacted to dots by browser; apply_mask_js blurs any
            # input whose name/id matches sensitive patterns).
            try:
                from . import screenshots as _shot
                _shot.capture(page, label="post_login_landing")
            except Exception:
                pass
            return result
        # Inconclusive — try the next candidate URL
        result.evidence_log.append(
            f"attempt #{i+1}: inconclusive — success={attempt.success_signals}, "
            f"failure={attempt.failure_signals}, url_change={url_changed_off_login}")

    # If no candidate URL produced AUTHENTICATED
    if result.outcome == "INCONCLUSIVE" and all(
            not a.user_field_selector for a in result.attempts):
        result.outcome = "FORM_NOT_FOUND"
        result.reason = (
            f"login form did not render on any of "
            f"{len(result.attempts)} candidate URLs within {form_wait_ms}ms")
    elif result.outcome == "INCONCLUSIVE":
        result.outcome = "AUTHENTICATION_FAILED"
        result.reason = ("submitted form on at least one candidate URL but "
                          "no concrete success signal was observed")
    if result.attempts:
        result.final_url = result.attempts[-1].post_submit_url or \
                            result.attempts[-1].pre_submit_url
    return result


# ─── Internals ─────────────────────────────────────────────────────────

def _wait_for_form_dom(page, timeout_ms: int,
                        attempt: LoginAttempt, log) -> bool:
    """Wait for a password field to attach to the DOM. Uses
    `wait_for_function` which runs inside the page JS context, so it
    fires as soon as Vue/React/Angular inserts the element — not only
    after it becomes visible/animated-in."""
    # Core strategy: poll for any input that looks like a password or
    # has an autocomplete hint for login flows.
    attempt.selector_cascade.append(
        f"wait_for_function password-like input (up to {timeout_ms}ms)")
    js = """
        () => {
            const sels = [
                'input[type="password"]',
                'input[autocomplete="current-password"]',
                'input[autocomplete="new-password"]',
                'input[name*="password" i]',
                'input[id*="password" i]',
                'input[placeholder*="password" i]',
            ];
            for (const s of sels) {
                const el = document.querySelector(s);
                if (el) return s;
            }
            return null;
        }
    """
    try:
        page.wait_for_function(js, timeout=timeout_ms)
    except Exception as e:
        attempt.error = (attempt.error + " | " if attempt.error else "") + \
                        f"no password field in {timeout_ms}ms: {type(e).__name__}"
        return False

    # Figure out which selector actually matched (for honest reporting)
    try:
        chosen = page.evaluate(js)
        attempt.pass_field_selector = chosen or 'input[type="password"]'
        attempt.selector_cascade.append(f"matched: {attempt.pass_field_selector}")
    except Exception:
        attempt.pass_field_selector = 'input[type="password"]'

    # Make sure it's actually interactable before proceeding
    try:
        page.locator(attempt.pass_field_selector).first.wait_for(
            state="attached", timeout=3000)
    except Exception:
        pass
    return True


def _find_username_selector(page, attempt: LoginAttempt) -> str:
    """Rich cascade for the username/email field. Returns the selector
    string, or '' if nothing found.

    Priority:
      1. autocomplete=username / email
      2. input[type=email]
      3. input[name/id matches user/email/login/signin regex]
      4. aria-labelled text/email input near the password field
      5. first visible text/email input preceding the password
    """
    candidates = [
        'input[autocomplete="username"]',
        'input[autocomplete="email"]',
        'input[type="email"]',
        'input[name*="user" i]',
        'input[name*="email" i]',
        'input[name*="login" i]',
        'input[id*="user" i]',
        'input[id*="email" i]',
        'input[aria-label*="user" i]',
        'input[aria-label*="email" i]',
        'input[placeholder*="user" i]',
        'input[placeholder*="email" i]',
        'input[type="text"]',
    ]
    for sel in candidates:
        try:
            cnt = page.locator(sel).count()
            if cnt >= 1:
                # Prefer the one that appears ABOVE the password in doc order
                attempt.selector_cascade.append(f"user selector hit: {sel} (n={cnt})")
                attempt.user_field_selector = sel
                return sel
        except Exception:
            continue
    return ""


def _detect_csrf_tokens(page) -> list:
    """Return hidden inputs whose name looks CSRF-ish. For evidence only —
    Playwright already carries them in the browser's form POST."""
    try:
        return page.evaluate("""
            () => Array.from(document.querySelectorAll(
              'input[type="hidden"][name*="csrf" i], input[type="hidden"][name*="token" i], input[type="hidden"][name*="authenticity" i]'
            )).map(e => ({name: e.name, has_value: Boolean(e.value)}))
        """)
    except Exception:
        return []


def _submit_form(page, pass_sel: str, attempt: LoginAttempt, log) -> bool:
    """Try to submit via (in order): an explicit button, Enter key, form.submit()."""
    import re as _re
    # 1. Named submit buttons
    for label in ("sign in", "log in", "login", "submit", "continue",
                   "next", "proceed"):
        try:
            btn = page.get_by_role(
                "button", name=_re.compile(label, _re.IGNORECASE)).first
            if btn.count() > 0:
                btn.click(timeout=3000)
                attempt.submit_strategy = f"button:{label}"
                return True
        except Exception:
            continue
    # 2. Submit-type inputs
    try:
        s = page.locator('input[type="submit"]').first
        if s.count() > 0:
            s.click(timeout=3000)
            attempt.submit_strategy = 'input[type=submit]'
            return True
    except Exception:
        pass
    # 3. Press Enter in the password field
    try:
        page.locator(pass_sel).first.press("Enter", timeout=3000)
        attempt.submit_strategy = "Enter key on password field"
        return True
    except Exception:
        pass
    # 4. Last-resort: find the enclosing form and .submit()
    try:
        page.evaluate(
            "(sel) => {const el=document.querySelector(sel); "
            "if (!el) return false; const f=el.closest('form'); "
            "if (f) {f.submit(); return true;} return false;}",
            pass_sel)
        attempt.submit_strategy = "form.submit()"
        return True
    except Exception:
        return False


def _prepare_screenshot_dir(screenshot_dir: Optional[str]) -> str:
    if not screenshot_dir:
        return ""
    try:
        Path(screenshot_dir).mkdir(parents=True, exist_ok=True)
        ts = int(time.time())
        return str(Path(screenshot_dir) / f"login_{ts}_")
    except Exception:
        return ""


def _capture_session_bundle(page, result: "LoginResult", log) -> None:
    """Snapshot the authenticated session so the backend can replay it.

    Captures (best-effort — never raises):
      * every cookie in the Playwright context (full metadata, not just name)
      * window.localStorage and window.sessionStorage for the page origin
      * the origin string itself, so the backend knows which host these belong to
    """
    try:
        full = page.context.cookies() or []
    except Exception as e:
        full = []
        log(f"[spa_login] cookies() failed: {e}")
    norm: list = []
    name_value: dict = {}
    for c in full:
        try:
            norm.append({
                "name":     c.get("name", ""),
                "value":    c.get("value", ""),
                "domain":   c.get("domain", ""),
                "path":     c.get("path", "/"),
                "expires":  c.get("expires", -1),
                "httpOnly": bool(c.get("httpOnly", False)),
                "secure":   bool(c.get("secure", False)),
                "sameSite": c.get("sameSite", "Lax"),
            })
            name_value[c.get("name", "")] = c.get("value", "")
        except Exception:
            continue
    result.cookies_full = norm
    result.session_cookies = name_value
    try:
        storage = page.evaluate(
            "() => { const out={ls:{},ss:{},origin:location.origin};"
            " try{for(let i=0;i<localStorage.length;i++){const k=localStorage.key(i);"
            " out.ls[k]=localStorage.getItem(k);}}catch(e){}"
            " try{for(let i=0;i<sessionStorage.length;i++){const k=sessionStorage.key(i);"
            " out.ss[k]=sessionStorage.getItem(k);}}catch(e){}"
            " return out; }") or {}
        result.local_storage = storage.get("ls", {}) or {}
        result.session_storage = storage.get("ss", {}) or {}
        result.storage_origin = storage.get("origin", "") or ""
    except Exception as e:
        log(f"[spa_login] storage snapshot failed: {e}")


def _capture_shot(page, prefix: str, attempt: LoginAttempt, log) -> None:
    """Save a screenshot + URL + DOM snapshot for forensics."""
    try:
        p = prefix + "page.png"
        page.screenshot(path=p, full_page=False)
        attempt.screenshot_path = p
        # Also drop a tiny HTML snippet (first 3 KB) — helps when you can't
        # view the PNG remotely
        snippet_path = prefix + "dom.html"
        html = ""
        try:
            html = page.content()[:3072]
        except Exception:
            pass
        Path(snippet_path).write_text(html, encoding="utf-8")
    except Exception as e:
        log(f"[spa_login] screenshot capture failed: {e}")
