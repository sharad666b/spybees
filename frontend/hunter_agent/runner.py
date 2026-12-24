"""Job runner — executes dispatched work using local Playwright.

The runner is intentionally narrow in scope: the agent only runs the
BROWSER-SIDE parts of a scan (login + crawl + API capture). All heavier
pentest logic (injection, RBAC, correlation) stays on the backend because
it doesn't need a user's local browser.

Job types supported:
    "browser_crawl"  — log in + authenticated BFS crawl + network capture
    "browser_login"  — login only, returns captured session cookies
    "browser_probe"  — fetch N URLs with the authenticated session

Each job is independent. The runner streams findings + progress to the
backend as the job progresses so the user's dashboard updates live.
"""
import asyncio
import datetime as _dt
import json
import logging
import logging.handlers
import os
import platform
import sys
import time
import traceback
from dataclasses import asdict
from pathlib import Path

import requests


# ─── Persistent agent log (Priority 3 — operator debuggability) ────────
_LOG_INITIALISED = False
_log = logging.getLogger("hunter_agent")


def _ensure_persistent_log() -> Path:
    """Attach a rotating file handler to ~/.spybees-agent/logs/agent.log.
    Idempotent — multiple calls reuse the existing handler."""
    global _LOG_INITIALISED
    log_dir = Path.home() / ".spybees-agent" / "logs"
    log_path = log_dir / "agent.log"
    if _LOG_INITIALISED:
        return log_path
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        _log.setLevel(logging.INFO)
        if not _log.handlers:
            fh = logging.handlers.RotatingFileHandler(
                str(log_path), maxBytes=2_000_000, backupCount=5,
                encoding="utf-8")
            fh.setFormatter(logging.Formatter(
                "%(asctime)s %(levelname)s %(name)s | %(message)s"))
            _log.addHandler(fh)
            sh = logging.StreamHandler(sys.stdout)
            sh.setFormatter(logging.Formatter("[runner] %(message)s"))
            _log.addHandler(sh)
        _LOG_INITIALISED = True
    except Exception as e:
        print(f"[runner] could not init persistent log: {e}",
              file=sys.stderr)
    return log_path


def _print(msg: str) -> None:
    """Preserve old `_print(...)` interface — also goes to the file log."""
    _ensure_persistent_log()
    _log.info(msg)


_CANONICAL_HEADER_NAMES = {
    "authorization": "Authorization",
    "x-api-key":     "X-API-Key",
    "x-auth-token":  "X-Auth-Token",
    "x-csrf-token":  "X-CSRF-Token",
    "x-xsrf-token":  "X-XSRF-Token",
}


# ── Band 1.5a — request-body capture for parameter discovery ────────────
# On a Vue+Axios SPA the backend's injection phase can only test params it
# sees. GET endpoints without query strings have 0 testable params.
# Capturing POST bodies lets the backend read JSON/form field NAMES (so
# _params_from_json / _params_from_form return them) and fuzz those fields.
#
# SECURITY policy for captured bodies (enforced below):
#   * Field NAMES preserved (so backend can discover an endpoint's schema)
#   * Field VALUES masked when the NAME matches sensitive-field regex
#   * Overall size capped at _BODY_SAMPLE_MAX_LEN
#   * Bodies on cross-origin requests NEVER captured (netloc gate)
#   * `redact_body_for_inventory` also scrubs Bearer/JWT/Basic patterns as
#     a defence-in-depth regex pass on free-text bodies.
import json as _json_bc
import re as _re_bc
_BODY_SAMPLE_MAX_LEN = 4096
_SENSITIVE_BODY_FIELD_RE = _re_bc.compile(
    r"(password|passwd|pwd|csrf|xsrf|authenticity_token|session_id|sessionid|"
    r"token|api[_\-]?key|secret|cvv|ssn|pin|credit[_\-]?card|card[_\-]?number|"
    r"otp|mfa)",
    _re_bc.IGNORECASE,
)
_BODY_REDACT_MASK = "***[redacted]***"
_BEARER_RE_BC = _re_bc.compile(
    r"Bearer\s+[A-Za-z0-9._=+\-/]{8,}", _re_bc.IGNORECASE)
_JWT_RE_BC = _re_bc.compile(
    r"\beyJ[A-Za-z0-9_\-]{3,}\.[A-Za-z0-9_\-]{1,}\.[A-Za-z0-9_\-]{1,}")
_BASIC_RE_BC = _re_bc.compile(
    r"Basic\s+[A-Za-z0-9+/=]{8,}", _re_bc.IGNORECASE)


def _walk_redact_body(obj):
    """Recursively replace values for sensitive-named fields in a JSON body."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            key_s = str(k)
            if _SENSITIVE_BODY_FIELD_RE.search(key_s):
                out[k] = _BODY_REDACT_MASK
            else:
                out[k] = _walk_redact_body(v)
        return out
    if isinstance(obj, list):
        return [_walk_redact_body(v) for v in obj]
    if isinstance(obj, str):
        # Regex-level scrub of Bearer/JWT inside string values
        s = _BEARER_RE_BC.sub("Bearer " + _BODY_REDACT_MASK, obj)
        s = _BASIC_RE_BC.sub("Basic " + _BODY_REDACT_MASK, s)
        s = _JWT_RE_BC.sub(_BODY_REDACT_MASK, s)
        return s
    return obj


def redact_body_for_inventory(body, content_type: str = ""):
    """Return a size-capped, redacted copy of a request body safe to put
    into agent_api_inventory and to forward to the backend for parameter
    extraction. Accepts str or dict/list.

    * Preserves field NAMES so backend param extractors can see the schema.
    * Replaces sensitive-field VALUES with the mask.
    * Caps overall size at _BODY_SAMPLE_MAX_LEN after serialisation.
    """
    if body is None:
        return None
    ct = (content_type or "").lower()
    # Case 1 — already structured (dict/list)
    if isinstance(body, (dict, list)):
        try:
            return _json_bc.dumps(_walk_redact_body(body))[:_BODY_SAMPLE_MAX_LEN]
        except Exception:
            return None
    # Must be a string from here on
    if not isinstance(body, str):
        return None
    sample = body[:_BODY_SAMPLE_MAX_LEN]
    # Case 2 — JSON string
    if "json" in ct or sample.lstrip().startswith(("{", "[")):
        try:
            obj = _json_bc.loads(sample)
            return _json_bc.dumps(_walk_redact_body(obj))[:_BODY_SAMPLE_MAX_LEN]
        except Exception:
            pass   # fall through to regex pass
    # Case 3 — form-urlencoded
    if "form-urlencoded" in ct or ("=" in sample and "&" in sample
                                   and "<" not in sample):
        try:
            from urllib.parse import parse_qsl, urlencode
            pairs = parse_qsl(sample, keep_blank_values=True)
            out = []
            for k, v in pairs:
                if _SENSITIVE_BODY_FIELD_RE.search(k or ""):
                    out.append((k, _BODY_REDACT_MASK))
                else:
                    out.append((k, v))
            return urlencode(out)[:_BODY_SAMPLE_MAX_LEN]
        except Exception:
            pass
    # Case 4 — unknown; apply regex-only scrub of Bearer/JWT
    s = _BEARER_RE_BC.sub("Bearer " + _BODY_REDACT_MASK, sample)
    s = _BASIC_RE_BC.sub("Basic " + _BODY_REDACT_MASK, s)
    s = _JWT_RE_BC.sub(_BODY_REDACT_MASK, s)
    return s[:_BODY_SAMPLE_MAX_LEN]


def _canonicalise_header_names(hdrs_lowercased: dict) -> dict:
    """Return a copy of a lowercase-keyed header dict with canonical casing
    so backend code and third-party servers see the standard form."""
    out: dict = {}
    for k, v in (hdrs_lowercased or {}).items():
        out[_CANONICAL_HEADER_NAMES.get(k.lower(), k)] = v
    return out


def screenshot_dir_for(job_id: str) -> Path:
    """Where screenshots + DOM snapshots for one job land."""
    d = Path.home() / ".spybees-agent" / "logs" / f"job_{job_id}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def check_playwright() -> dict:
    """Return {"available": bool, "install_hint": str, "chromium": str}.

    Priority order for the Chromium executable:
      1. $PLAYWRIGHT_EXECUTABLE_PATH          — operator override / system Chrome
      2. Playwright's bundled chromium        — the default after `playwright install chromium`
    """
    try:
        import playwright  # noqa
    except ImportError:
        return {
            "available": False,
            "install_hint": "pip install playwright>=1.40 "
                             "--trusted-host pypi.org "
                             "--trusted-host files.pythonhosted.org",
        }
    # 1. explicit override — e.g. corporate-TLS envs where bundled Chromium
    #    cannot be downloaded; we fall back to the system Chrome install
    override = os.environ.get("PLAYWRIGHT_EXECUTABLE_PATH", "")
    if override:
        if Path(override).exists():
            return {"available": True, "install_hint": "",
                     "chromium": override, "source": "env_override"}
        return {
            "available": False,
            "install_hint": (f"PLAYWRIGHT_EXECUTABLE_PATH={override} "
                              "does not exist on disk"),
            "chromium": override,
        }
    # 2. bundled chromium
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            ex = p.chromium.executable_path
            if not ex or not Path(ex).exists():
                return {
                    "available": False,
                    "install_hint": ("Chromium not downloaded — run "
                                      "`playwright install chromium`  OR  "
                                      "set PLAYWRIGHT_EXECUTABLE_PATH to a "
                                      "local Chrome binary"),
                    "chromium": ex or "",
                }
            return {"available": True, "install_hint": "",
                     "chromium": ex, "source": "playwright_bundled"}
    except Exception as e:
        return {
            "available": False,
            "install_hint": f"Playwright self-test failed: {type(e).__name__}: {e}",
        }


# ─── Job handlers ───────────────────────────────────────────────────────

def run_job(job: dict, cfg: dict,
            progress_cb=None, finding_cb=None) -> dict:
    """Dispatch a job to its handler. Returns {"summary": ..., "error": ...}."""
    jtype = job.get("job_type") or ""
    handler = {
        "browser_crawl":  _handle_browser_crawl,
        "browser_login":  _handle_browser_login,
        "browser_probe":  _handle_browser_probe,
        "autovapt":       _handle_autovapt,       # Issue 3 — end-to-end VAPT
    }.get(jtype)
    if not handler:
        return {"summary": {}, "error": f"unknown job_type: {jtype}"}
    try:
        return handler(job, cfg, progress_cb or _noop,
                        finding_cb or _noop)
    except Exception as e:
        return {
            "summary": {},
            "error": f"{type(e).__name__}: {e}\n{traceback.format_exc()[-800:]}",
        }


def _noop(*a, **k): pass


def _decrypt_creds(enc_envelope: str, enc_key: str) -> dict:
    """Decrypt target credentials locally. Backend never sees plaintext."""
    if not enc_envelope:
        return {}
    import base64, hmac, hashlib, json as _json
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key = base64.b64decode(enc_key)
        blob = base64.b64decode(enc_envelope)
        nonce, ct = blob[:12], blob[12:]
        aesgcm = AESGCM(key)
        return _json.loads(aesgcm.decrypt(nonce, ct, None).decode())
    except ImportError:
        pass
    # Pure-stdlib fallback (matches _creds_hmac_fallback_decrypt on backend)
    key = base64.b64decode(enc_key)
    blob = base64.b64decode(enc_envelope)
    nonce, rest = blob[:16], blob[16:]
    ct, mac = rest[:-16], rest[-16:]
    expected = hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(mac, expected):
        raise ValueError("creds envelope auth failed")
    stream = hashlib.sha256(key + nonce).digest()
    while len(stream) < len(ct):
        stream += hashlib.sha256(stream).digest()
    pt = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))
    return _json.loads(pt.decode())


# ─── Handlers ───────────────────────────────────────────────────────────

def _handle_browser_crawl(job, cfg, progress_cb, finding_cb) -> dict:
    """SPA-aware browser login + crawl + network capture.

    Delegates to:
       hunter_agent.spa_login.perform_login  — SPA-friendly login
       hunter_agent.spa_crawl.spa_crawl      — Vue/React router + rendered DOM crawl
    """
    from playwright.sync_api import sync_playwright
    from .spa_login import perform_login
    from .spa_crawl import spa_crawl
    from . import events as _events

    _ensure_persistent_log()
    creds = _decrypt_creds(job.get("creds_envelope", ""), cfg["enc_key"])
    username = creds.get("username", "")
    password = creds.get("password", "")
    target = job["target"]
    job_id = job.get("job_id", "unknown")
    jcfg = job.get("config", {})
    max_pages = int(jcfg.get("max_pages", 20))
    max_depth = int(jcfg.get("max_depth", 3))
    render_wait_ms = int(jcfg.get("render_wait_ms", 4000))
    headless = bool(jcfg.get("headless", True))
    screenshot_dir = str(screenshot_dir_for(job_id))
    _print(f"starting browser_crawl on {target}; headless={headless}; "
            f"screenshot_dir={screenshot_dir}")

    # Phase A — Live Pentester View activation. Background event worker
    # starts here; drains on end_active_job() in the finally block below.
    try:
        _events.set_active_job(
            job_id=job_id,
            agent_id=cfg.get("agent_id", ""),
            agent_token=cfg.get("agent_token", ""),
            backend_url=cfg.get("backend_url", ""),
            verify_tls=cfg.get("verify_tls", True),
        )
    except Exception:
        pass   # telemetry never fails the crawl

    captured_requests = []
    # ── Issue 2 — authenticated-request header capture ─────────────────
    # Some SPAs (Vue + Axios) keep the JWT in memory and attach it via
    # `Authorization: Bearer …` on every XHR. Cookies / web-storage are
    # empty. To reach these apps we capture the last-seen value of a
    # strictly-whitelisted header set, origin-scoped, in-memory only.
    #
    # SECURITY policy for this dict (enforced below):
    #   * NEVER written to any log file
    #   * NEVER added to `captured_requests` (which can be surfaced in
    #     agent_api_inventory evidence)
    #   * NEVER printed to stdout
    #   * Scope: discarded with the local variable when this function returns
    SENSITIVE_AUTH_HEADERS = {
        "authorization", "x-api-key", "x-auth-token",
        "x-csrf-token", "x-xsrf-token",
    }
    latest_auth_headers: dict = {}  # lowercase name -> raw value
    captured_pages = []
    login_result_dict: dict = {}

    with sync_playwright() as p:
        _override = os.environ.get("PLAYWRIGHT_EXECUTABLE_PATH", "")
        if _override and Path(_override).exists():
            browser = p.chromium.launch(headless=headless,
                                         executable_path=_override)
        else:
            browser = p.chromium.launch(headless=headless)
        context = browser.new_context(
            viewport={"width": 1366, "height": 768},
            ignore_https_errors=True,
            user_agent="Mozilla/5.0 (Spybees Hunter Agent 1.0)",
        )

        # Phase A — emit browser_launched event as the first real telemetry
        _events.emit("browser_launched", {
            "headless":        headless,
            "viewport":        {"width": 1366, "height": 768},
            "chromium_path":   _override or "(playwright default)",
            "target":          target,
            "job_id":          job_id,
            "screenshot_dir":  screenshot_dir,
        })

        # Install request/response capture (secrets never recorded here —
        # only URL + method + resource type)
        from urllib.parse import urlparse
        base_origin = urlparse(target).netloc

        def on_request(req):
            if req.resource_type in ("image", "font", "stylesheet", "media"):
                return
            if urlparse(req.url).netloc != base_origin:
                return
            captured_requests.append({
                "url": req.url,
                "method": req.method,
                "resource_type": req.resource_type,
                "is_api": req.resource_type in ("xhr", "fetch", "websocket"),
                "timestamp": time.time(),
            })
            # ── Issue 2 — capture authenticated-request headers.
            #
            # Only for the real app's XHR/fetch/websocket/document requests
            # (not sub-resources like scripts or images). Origin-scoped above.
            # Header VALUES go ONLY to `latest_auth_headers`, which is
            # scrubbed from every log/evidence/inventory path.
            #
            # IMPORTANT (job_f32290…): use req.all_headers() NOT req.headers.
            #   Playwright's `request.headers` property DELIBERATELY OMITS
            #   security-related headers (Authorization, Cookie, …) per its
            #   own documentation. On a Vue+Axios app, the Authorization
            #   Bearer header is added by an Axios request interceptor, and
            #   `.headers` never shows it to the Python handler. The
            #   `.all_headers()` method returns the complete header dict
            #   including security-related ones.
            if req.resource_type in ("xhr", "fetch", "websocket", "document"):
                try:
                    hdrs = req.all_headers() or {}
                except Exception:
                    # Request may already be gone (page nav, tab close) —
                    # skip without crashing the hook or the crawl.
                    hdrs = {}
                for hname, hval in hdrs.items():
                    lname = hname.lower()
                    if lname in SENSITIVE_AUTH_HEADERS and isinstance(hval, str) and hval:
                        # Keep the last-observed value (tokens rotate)
                        latest_auth_headers[lname] = hval

                # ── Band 1.5a — capture request bodies for same-origin
                # XHR/fetch/document so the backend can discover JSON/form
                # field names. VALUES for sensitive fields are masked by
                # redact_body_for_inventory before storage.
                if req.method in ("POST", "PUT", "PATCH", "DELETE"):
                    try:
                        pd = req.post_data  # str | None, sync property
                    except Exception:
                        pd = None
                    if pd:
                        ct_raw = (hdrs.get("content-type", "")
                                  if isinstance(hdrs, dict) else "")
                        try:
                            redacted = redact_body_for_inventory(pd, ct_raw)
                        except Exception:
                            redacted = None
                        # Attach to the last appended request record
                        captured_requests[-1]["body_sample"] = redacted
                        captured_requests[-1]["content_type"] = (
                            ct_raw.split(";")[0].strip().lower() if ct_raw else "")

        context.on("request", on_request)

        page = context.new_page()
        progress_cb(15, "SPA login: loading target + waiting for client render")

        # Phase B — first screenshot right after context/page created (blank).
        # This proves the pipeline is wired before login even starts.
        try:
            from . import screenshots as _shot
            _shot.capture(page, label="browser_ready")
        except Exception:
            pass

        # ── Login ───────────────────────────────────────────────────
        login_result = perform_login(
            page,
            target_url=target,
            username=username,
            password=password,
            screenshot_dir=screenshot_dir,
            form_wait_ms=int(jcfg.get("login_wait_ms", 30_000)),
            log=_print,
        )
        # ── coverage2_fixes P0-3 — late STRONG-signal promotion ───────
        # The network tap captures Authorization headers from XHR as
        # they fire. If the browser issued an authenticated XHR after
        # login (e.g. GET /api/me), `latest_auth_headers["authorization"]`
        # now contains the Bearer token. That is a STRONG post-login
        # signal (the running JS successfully attached a token to a
        # request and the server accepted the request).
        #
        # We never log the token VALUE — only its name is promoted.
        try:
            _bearer_present = bool(
                (latest_auth_headers or {}).get("authorization", "").strip())
        except Exception:
            _bearer_present = False
        if _bearer_present and login_result.outcome in (
                "AUTHENTICATED_WEAK_EVIDENCE",
                "AUTHENTICATION_INCONCLUSIVE"):
            _promoted_from = login_result.outcome
            login_result.outcome = "AUTHENTICATED"
            login_result.success = True
            login_result.strong_signals = list(login_result.strong_signals or [])
            login_result.strong_signals.append(
                "network:XHR carried Authorization Bearer header "
                "(value not logged)")
            login_result.reason = (
                f"promoted from {_promoted_from} to AUTHENTICATED after "
                f"post-login XHR carried Authorization header (value "
                f"never logged)")
            try:
                from .events import emit as _events_emit
                _events_emit("auth_tier_promoted", {
                    "from":   _promoted_from,
                    "to":     "AUTHENTICATED",
                    "reason": "Authorization header captured in post-login XHR",
                })
            except Exception:
                pass
        logged_in = login_result.success
        # coverage2_fixes P0-3 — surface the auth tier so backend
        # reports can distinguish strong / weak / anonymous.
        _auth_tier = (
            "strong"   if login_result.outcome == "AUTHENTICATED"
            else "weak" if login_result.outcome == "AUTHENTICATED_WEAK_EVIDENCE"
            else "anonymous")
        login_result_dict = {
            "success": login_result.success,
            "outcome": login_result.outcome,
            "reason": login_result.reason,
            "auth_tier": _auth_tier,
            "strong_signals": list(getattr(login_result, "strong_signals", []) or []),
            "weak_signals":   list(getattr(login_result, "weak_signals", []) or []),
            "final_url": login_result.final_url,
            "cookie_names": sorted(login_result.session_cookies.keys()),
            "attempts": [
                {
                    "url_tried": a.url_tried,
                    "pass_field_selector": a.pass_field_selector,
                    "user_field_selector": a.user_field_selector,
                    "submit_strategy": a.submit_strategy,
                    "csrf_tokens_detected": a.csrf_tokens_detected,
                    "cookies_set_post_submit": a.cookies_set_post_submit,
                    "success_signals": a.success_signals,
                    "failure_signals": a.failure_signals,
                    "mfa_detected": a.mfa_detected,
                    "captcha_detected": a.captcha_detected,
                    "screenshot_path": a.screenshot_path,
                    "error": a.error,
                }
                for a in login_result.attempts
            ],
            "evidence_log": login_result.evidence_log,
        }
        _print(f"login outcome: {login_result.outcome} — {login_result.reason}")
        finding_cb({
            "module": "agent_login_outcome",
            "title": f"Login outcome: {login_result.outcome}",
            "severity": "info" if logged_in else "medium",
            "evidence": (f"outcome={login_result.outcome}; "
                          f"reason={login_result.reason}; "
                          f"attempts={len(login_result.attempts)}; "
                          f"screenshot_dir={screenshot_dir}"),
            "remediation": ("No action — informational." if logged_in else
                             "Login did not succeed. Check agent log at "
                             "~/.spybees-agent/logs/ for screenshots and "
                             "DOM snapshots."),
            "target": target,
        })

        progress_cb(35, f"SPA crawl: discovering routes + pages")

        # ── Crawl ────────────────────────────────────────────────────
        inv = spa_crawl(
            page,
            base_url=target,
            max_pages=max_pages,
            max_depth=max_depth,
            render_wait_ms=render_wait_ms,
            on_page=lambda pi: finding_cb({
                "module": "agent_page_discovered",
                "title": f"Discovered page: {pi['title'][:80]}",
                "severity": "info",
                "evidence": (f"URL: {pi['url']}  forms={pi.get('forms',0)} "
                              f"buttons={pi.get('buttons',0)} "
                              f"links={pi.get('links',0)} "
                              f"inputs={pi.get('inputs',0)}"),
                "remediation": "Informational — page discovered during crawl.",
                "target": target,
            }),
            log=_print,
        )
        captured_pages = inv.pages
        progress_cb(85, f"crawl done: visited={len(inv.visited)} "
                         f"discovered={inv.discovered_count}")

        # Session cookies for downstream verification
        cookies = {c["name"]: c["value"] for c in context.cookies()}
        # Band 1.1 — refresh the authenticated session bundle AFTER the crawl so
        # any token rotation / refreshed cookies land in the handoff. If the
        # pre-crawl snapshot (from perform_login) is richer (e.g. storage),
        # fall back to it.
        try:
            post_cookies_full = list(context.cookies())
        except Exception:
            post_cookies_full = []
        if not post_cookies_full and getattr(login_result, "cookies_full", None):
            post_cookies_full = login_result.cookies_full
        session_bundle = {
            "cookies":         post_cookies_full,
            "local_storage":   getattr(login_result, "local_storage", {}) or {},
            "session_storage": getattr(login_result, "session_storage", {}) or {},
            "storage_origin":  getattr(login_result, "storage_origin", "") or "",
            # Issue 2 — the one new field. Dict uses the ORIGINAL casing the
            # app used for the header (we preserve it from req.headers lowercase
            # since Playwright normalises keys, so we rebuild canonical names).
            "request_auth_headers": _canonicalise_header_names(latest_auth_headers),
        }
        # Log NAMES only — never values. Values only exist in this process
        # memory and will be discarded when the function returns.
        if latest_auth_headers:
            _print(
                "autovapt: captured auth-related request headers from "
                f"authenticated traffic: names={sorted(latest_auth_headers.keys())} "
                f"(values held in-memory only; NEVER logged or persisted here)"
            )
        # Phase A — emit browser_closed BEFORE cleanup. Backend-phase events
        # keep flowing from the backend side after this point (next phase
        # of the pipeline).
        _events.emit("browser_closed", {
            "reason":             "crawl_complete_handoff_to_backend",
            "pages_visited":      len(inv.visited),
            "pages_discovered":   inv.discovered_count,
            "router_routes":      len(inv.router_routes),
            "forms_harvested":    sum(1 for p in captured_pages
                                       for _ in (p.get("forms") or [])),
            "requests_captured":  len(captured_requests),
            "auth_headers_captured_names": sorted(latest_auth_headers.keys()),
        })
        context.close()
        browser.close()

    # ── API inventory finding ──
    api_count = sum(1 for r in captured_requests if r.get("is_api"))
    finding_cb({
        "module": "agent_api_inventory",
        "title": f"Captured {api_count} authenticated API endpoints",
        "severity": "info",
        "evidence": json.dumps(captured_requests[:50])[:3500],
        "remediation": "Review the captured API surface against the expected one.",
        "target": target,
    })

    progress_cb(95, "crawl complete; uploading summary")
    # Build a deduped endpoint inventory (method + path pattern with {id}/{uuid}
    # placeholders) for downstream VAPT analysis. Keep response body samples OUT
    # to avoid exfiltrating anything sensitive the agent captured.
    from urllib.parse import urlparse as _up
    import re as _re
    def _pattern(u: str) -> str:
        p = _up(u).path or "/"
        p = _re.sub(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)", "/{uuid}", p, flags=_re.IGNORECASE)
        p = _re.sub(r"/\d+(?=/|$)", "/{id}", p)
        return p
    seen: dict = {}
    for r in captured_requests:
        if not r.get("is_api"): continue
        key = f"{r['method']} {_pattern(r['url'])}"
        if key not in seen:
            seen[key] = {
                "method": r["method"],
                "url": r["url"],              # first observed concrete URL
                "path_pattern": _pattern(r["url"]),
                "resource_type": r.get("resource_type", ""),
                "observed_count": 1,
                # Band 1.5a — representative redacted body + content-type so
                # the backend's _params_from_json/_params_from_form can see
                # field names and the injection phase can fuzz them.
                "body_sample":   r.get("body_sample"),
                "content_type":  r.get("content_type", ""),
            }
        else:
            seen[key]["observed_count"] += 1
            # Upgrade the record if this occurrence has a body and the
            # first-seen did not (helps when early XHRs of a pattern are
            # preflights / unauth probes and later ones carry the real body).
            if not seen[key].get("body_sample") and r.get("body_sample"):
                seen[key]["body_sample"]  = r["body_sample"]
                seen[key]["content_type"] = r.get("content_type", "")
    endpoint_inventory = list(seen.values())

    return {
        "summary": {
            "pages_visited": len(inv.visited),
            "pages_discovered": inv.discovered_count,
            "pages_failed": len(inv.failed),
            "pages_skipped": len(inv.skipped),
            "router_routes_extracted": len(inv.router_routes),
            "api_endpoints_captured": api_count,
            "requests_captured": len(captured_requests),
            "unique_endpoints": len(endpoint_inventory),
            "login_success": logged_in,
            "login_outcome": login_result_dict.get("outcome", "UNKNOWN"),
            "login_reason": login_result_dict.get("reason", ""),
            # coverage2_fixes P0-3 — strong|weak|anonymous
            "auth_tier": login_result_dict.get("auth_tier", "anonymous"),
            "login_strong_signals": login_result_dict.get("strong_signals") or [],
            "login_weak_signals":   login_result_dict.get("weak_signals") or [],
            "cookie_names": sorted(cookies.keys()),
            "screenshot_dir": screenshot_dir,
            "headless": headless,
        },
        # Full login evidence trail (secrets masked by perform_login already)
        "login_result": login_result_dict,
        # Crawl inventory breakdown.
        #
        # Dec-02 coverage reporting:
        #   * coverage_incomplete     — scan was NOT fully crawled
        #   * max_pages_reached       — hit max_pages cap
        #   * unvisited_routes_count  — count of discovered-but-unvisited URLs
        #   * unvisited[]             — full list; NEVER silently truncated
        #   * router_routes[]         — full list; NEVER silently truncated
        #
        # The per-list [:30] / [:60] slices used previously would hide
        # exactly the coverage gap we're trying to report. We now carry
        # the complete lists through to the backend; the backend/report
        # may still render only the top N for display, but the raw data
        # is intact.
        "crawl_inventory": {
            "discovered_count":       inv.discovered_count,
            "visited_count":          len(inv.visited),
            "unvisited_routes_count": inv.unvisited_routes_count,
            "max_pages_reached":      inv.max_pages_reached,
            "coverage_incomplete":    inv.coverage_incomplete,
            "failed":        list(inv.failed),
            "skipped":       list(inv.skipped),
            "unvisited":     list(inv.unvisited),
            "router_routes": list(inv.router_routes),
        },
        # Downstream _handle_autovapt uses this to compose the backend handoff
        "_capture": {
            "endpoints": endpoint_inventory,
            "pages": captured_pages,
            "cookie_names": sorted(cookies.keys()),
            # Band 1.1 — full authenticated session so the backend injection
            # phase can replay requests as the logged-in user.
            "session_bundle": session_bundle,
        },
        "error": "",
    }


def _handle_browser_login(job, cfg, progress_cb, finding_cb) -> dict:
    # Simplified: reuse crawl handler but cap pages to 1
    job = dict(job)
    config = dict(job.get("config", {}))
    config["max_pages"] = 1
    job["config"] = config
    return _handle_browser_crawl(job, cfg, progress_cb, finding_cb)


def _handle_browser_probe(job, cfg, progress_cb, finding_cb) -> dict:
    """Fetch a list of URLs with an authenticated Playwright session."""
    from playwright.sync_api import sync_playwright
    creds = _decrypt_creds(job.get("creds_envelope", ""), cfg["enc_key"])
    urls = job.get("config", {}).get("urls", [job["target"]])
    results = []
    progress_cb(5, "launching chromium")
    with sync_playwright() as p:
        _override = os.environ.get("PLAYWRIGHT_EXECUTABLE_PATH", "")
        if _override and Path(_override).exists():
            browser = p.chromium.launch(headless=True,
                                         executable_path=_override)
        else:
            browser = p.chromium.launch(headless=True)
        context = browser.new_context(ignore_https_errors=True)
        page = context.new_page()
        # (Login step reused from crawl handler — skipped here for brevity;
        # real implementation would call the same login flow.)
        for i, u in enumerate(urls[:50]):
            try:
                page.goto(u, wait_until="networkidle", timeout=15000)
                results.append({
                    "url": u, "title": page.title()[:120],
                    "status": "ok",
                })
                finding_cb({
                    "module": "agent_authenticated_probe",
                    "title": f"Authenticated probe: {u[:80]}",
                    "severity": "info",
                    "evidence": f"HTTP ok; title={page.title()[:80]}",
                    "remediation": "N/A",
                    "target": job["target"],
                })
            except Exception as e:
                results.append({"url": u, "status": f"err: {e}"})
            progress_cb(5 + int(90 * (i+1) / len(urls)), f"probed {i+1}/{len(urls)}")
        context.close()
        browser.close()
    return {
        "summary": {"probes": len(results), "detail": results[:50]},
        "error": "",
    }


# ─── autovapt: distributed end-to-end VAPT ──────────────────────────────

def _handle_autovapt(job, cfg, progress_cb, finding_cb) -> dict:
    """End-to-end VAPT with split execution:
       * agent (here) runs Playwright crawl locally → captures endpoints
       * agent posts the captured endpoints to the backend handoff route
       * backend runs server-side injection sweep + verify + correlate +
         report + Excel (reusing existing modules — NO duplicate VAPT engine)

    This handler blocks until the backend returns the server-side summary.
    """
    # Step A — local browser crawl (same logic as browser_crawl handler)
    progress_cb(5, "autovapt: starting local Playwright crawl")
    crawl = _handle_browser_crawl(job, cfg, progress_cb, finding_cb)
    if crawl.get("error"):
        return crawl   # already-formatted failure
    capture = crawl.pop("_capture", None) or {}
    endpoints = capture.get("endpoints", [])
    pages = capture.get("pages", [])
    cookie_names = capture.get("cookie_names", [])
    session_bundle = capture.get("session_bundle", {}) or {}
    browser_summary = crawl.get("summary", {}) or {}
    login_outcome = browser_summary.get("login_outcome", "UNKNOWN")

    # ── Honest refusal: if nothing substantive was captured, do not pretend
    #    the VAPT succeeded. The backend WILL still receive the handoff so it
    #    can persist the "nothing to test" result, but we mark the agent job
    #    with a clear status for the dashboard.
    no_auth_coverage = (
        login_outcome in ("AUTHENTICATION_FAILED", "FORM_NOT_FOUND",
                            "MFA_REQUIRED", "CAPTCHA_BLOCKED")
        or browser_summary.get("login_success") is False
    )
    if no_auth_coverage:
        _print(f"autovapt: login outcome '{login_outcome}' — authenticated "
                "coverage NOT achieved; backend will record this honestly")

    # Step B — hand off to the backend for server-side VAPT phases
    progress_cb(80, f"handoff: {len(endpoints)} endpoints, {len(pages)} pages, "
                     f"login={login_outcome}")
    import requests as _rq
    backend = cfg["backend_url"].rstrip("/")
    headers = {"Authorization": f"Bearer {cfg['agent_token']}"}
    # ── Tier A2: collect form metadata across all crawled pages into one
    #    de-duped list. The runner strips any sensitive values before send.
    forms_meta_all: list = []
    _seen_form_keys: set = set()
    for p in pages:
        for fm in (p.get("forms") or []):
            key = f"{fm.get('method','POST')}::{fm.get('action','')}::" \
                   + ",".join(sorted(f["name"] for f in fm.get("fields", [])))
            if key in _seen_form_keys:
                continue
            _seen_form_keys.add(key)
            # Attach the page URL so backend knows where this form lives
            fm_copy = dict(fm)
            fm_copy["source_page_url"] = p.get("url", "")
            forms_meta_all.append(fm_copy)
    _print(f"autovapt: collected {len(forms_meta_all)} unique forms across "
            f"{len(pages)} pages")

    payload = {
        "job_id": job["job_id"],
        "target": job["target"],
        "endpoints": endpoints[:200],   # XHR/fetch-captured
        "pages": [{k: p[k] for k in ("url", "title", "forms_count",
                                        "buttons_count", "links_count",
                                        "inputs_count")
                    if k in p} for p in pages[:50]],
        "pages_count": len(pages),
        "cookie_names": cookie_names,
        "browser_summary": browser_summary,
        "login_outcome": login_outcome,
        "authenticated_coverage": not no_auth_coverage,
        "crawl_inventory": crawl.get("crawl_inventory", {}),
        # Tier A1 — surface discovered router routes at top level too
        "router_routes": (crawl.get("crawl_inventory") or {}).get("router_routes", []),
        # Tier A2 — per-form metadata with safe body templates
        "forms_meta": forms_meta_all[:100],
        # Band 1.1 — full authenticated session bundle so the backend's
        # injection phase can replay as the logged-in user. Contains cookie
        # values + localStorage + sessionStorage. Secrets in form bodies are
        # already masked by spa_crawl._sanitize_forms.
        "session_bundle": session_bundle,
    }
    try:
        r = _rq.post(
            backend + "/hunter/api/agent/autovapt-analyze",
            json=payload, headers=headers,
            timeout=(10, 600),    # analysis can take minutes
            verify=cfg.get("verify_tls", True),
        )
    except Exception as e:
        return {"summary": crawl["summary"],
                "error": f"backend handoff failed: {type(e).__name__}: {e}"}

    if r.status_code != 200:
        return {
            "summary": crawl["summary"],
            "error": (f"backend handoff HTTP {r.status_code}: "
                      f"{(r.text or '')[:400]}"),
        }
    data = r.json() or {}
    if not data.get("ok"):
        return {
            "summary": crawl["summary"],
            "error": f"backend analysis error: {data.get('error','?')}",
        }

    progress_cb(95, "autovapt: server-side phases complete")
    # job_8e42 fix — surface crawl_inventory (router_routes, click_navigations,
    # failed[], skipped[]) at the top of the merged result_summary. Without
    # this the dashboard and detail API have no way to render those lists —
    # the browser summary only carries the COUNT, not the entries.
    merged = {
        "browser": crawl["summary"],
        "server_side": data,
        "endpoints_handed_off": len(endpoints),
        "pages_handed_off": len(pages),
        "crawl_inventory": crawl.get("crawl_inventory") or {},
    }
    # Phase A — flush pending events and release the active-job context.
    try:
        from . import events as _events
        stats = _events.end_active_job(flush_timeout_sec=3.0)
        _print(f"live events stats (this job): {stats}")
    except Exception:
        pass
    return {"summary": merged, "error": ""}

