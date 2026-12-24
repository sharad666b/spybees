"""Live Pentester View — agent-side screenshot capture (Phase B).

Design contract — read before changing:

  * Called from the SAME thread that drives Playwright (sync_api is NOT
    thread-safe). That means we do milestone captures at specific points
    in the crawl flow — NOT a timer thread.

  * BEFORE each screenshot we inject CSS blur over any DOM element whose
    name/id matches sensitive-field patterns. Password-type inputs are
    ALREADY rendered as dots by the browser, but we still blur them for
    defence in depth (some custom widgets render passwords in plain spans
    using JS). AFTER the screenshot we restore every element's original
    inline style so the crawl is not disturbed.

  * Capture is BEST EFFORT. A failure must never break the crawl — we log
    and move on. The agent process must not be killed by a bad JPEG.

  * Transport: multipart POST to `/api/agent/screenshot`. Image bytes go
    in a `file` part, metadata (`job_id`, `seq_hint`, `label`,
    `url_at_shot`, `redactions_applied`) in form fields. No base64 bloat.

  * The backend assigns the authoritative frame `seq` and returns it in
    the response; the agent does NOT need to track it monotonically.
"""
from __future__ import annotations
import datetime as _dt
import logging
import threading
from typing import Optional

from . import events as _events


_log = logging.getLogger("hunter_agent.screenshots")

# Counter, purely informational — backend assigns real seq.
_counter_lock = threading.Lock()
_counter = 0

# Strict JPEG quality and viewport; smaller than PNG; bandwidth ~50-150 KB.
_SCREENSHOT_TYPE    = "jpeg"
_SCREENSHOT_QUALITY = 70
_UPLOAD_TIMEOUT     = (3, 15)


# ─── Redaction JS ──────────────────────────────────────────────────────

# Runs INSIDE the target page. Applies inline CSS to sensitive elements
# BEFORE a screenshot; the restore script undoes it. Uses a sentinel
# data-attribute `data-bh-shot-mask` to identify elements we modified so
# we can safely undo.
_APPLY_MASK_JS = r"""
() => {
    const pat = /(password|passwd|pwd|csrf|xsrf|authenticity|session_id|sessionid|token|api[_\-]?key|secret|cvv|ssn|pin|credit[_\-]?card|card[_\-]?number|otp|mfa|auth)/i;
    const applied = { inputs: 0, sensitive: 0 };
    // 1. password-type inputs — blur even though they already show dots
    document.querySelectorAll('input[type=password]').forEach(el => {
        if (el.hasAttribute('data-bh-shot-mask')) return;
        el.setAttribute('data-bh-shot-mask', 'blur');
        el.setAttribute('data-bh-shot-orig', el.getAttribute('style') || '');
        el.style.filter = (el.style.filter || '') + ' blur(8px)';
        applied.inputs++;
    });
    // 2. any input whose name/id/placeholder matches sensitive regex
    document.querySelectorAll('input[name], input[id], input[placeholder]').forEach(el => {
        const t = ((el.name || '') + ' ' + (el.id || '') + ' ' + (el.placeholder || '')).toLowerCase();
        if (pat.test(t) && !el.hasAttribute('data-bh-shot-mask')) {
            el.setAttribute('data-bh-shot-mask', 'blur');
            el.setAttribute('data-bh-shot-orig', el.getAttribute('style') || '');
            el.style.filter = (el.style.filter || '') + ' blur(8px)';
            applied.inputs++;
        }
    });
    // 3. explicit data-sensitive opt-in
    document.querySelectorAll('[data-sensitive]').forEach(el => {
        if (el.hasAttribute('data-bh-shot-mask')) return;
        el.setAttribute('data-bh-shot-mask', 'hide');
        el.setAttribute('data-bh-shot-orig', el.getAttribute('style') || '');
        el.style.visibility = 'hidden';
        applied.sensitive++;
    });
    return applied;
}
"""

_REMOVE_MASK_JS = r"""
() => {
    let restored = 0;
    document.querySelectorAll('[data-bh-shot-mask]').forEach(el => {
        const orig = el.getAttribute('data-bh-shot-orig');
        if (orig === null || orig === '') {
            el.removeAttribute('style');
        } else {
            el.setAttribute('style', orig);
        }
        el.removeAttribute('data-bh-shot-mask');
        el.removeAttribute('data-bh-shot-orig');
        restored++;
    });
    return restored;
}
"""


def capture(page, *, label: str) -> Optional[int]:
    """Convenience wrapper — reads context from events module's active
    job. Safe to call from any crawl point without threading cfg."""
    ctx = _events.get_active_context()
    if not ctx.get("job_id"):
        return None   # no active job — silent no-op (startup safety)
    return capture_milestone(
        page, label=label,
        job_id=ctx["job_id"],
        backend_url=ctx["backend_url"],
        agent_token=ctx["agent_token"],
        agent_id=ctx["agent_id"],
        verify_tls=ctx.get("verify_tls", True),
    )


def capture_milestone(
    page,
    *,
    label: str,
    job_id: str,
    backend_url: str,
    agent_token: str,
    agent_id: str,
    verify_tls: bool = True,
) -> Optional[int]:
    """Screenshot the current page, with redactions, and upload. Returns
    the backend-assigned seq on success, None on failure. Safe to call
    from anywhere in the agent's main thread — never raises."""
    global _counter
    try:
        # 1. Apply redactions
        mask_info = {}
        try:
            mask_info = page.evaluate(_APPLY_MASK_JS) or {}
        except Exception as e:
            _log.warning(f"screenshot mask apply failed: {e}")
            mask_info = {"inputs": 0, "sensitive": 0, "_mask_error": str(e)[:200]}

        # 2. Capture
        try:
            img_bytes = page.screenshot(
                type=_SCREENSHOT_TYPE,
                quality=_SCREENSHOT_QUALITY,
                full_page=False,
            )
        except Exception as e:
            _log.warning(f"screenshot capture failed: {e}")
            img_bytes = None

        # 3. Restore (even if capture failed — never leave the DOM modified)
        try:
            page.evaluate(_REMOVE_MASK_JS)
        except Exception as e:
            _log.warning(f"screenshot mask restore failed: {e}")

        if not img_bytes:
            # Emit an event so the operator can see we tried
            _events.emit("screenshot_failed",
                          {"label": label, "reason": "capture_returned_empty"})
            return None

        # 4. Obtain URL at shot (safe — scrub any JWT/Bearer tokens)
        try:
            url_at_shot = page.url or ""
        except Exception:
            url_at_shot = ""
        url_at_shot = _events._redact(url_at_shot)   # reuses redactor

        with _counter_lock:
            _counter += 1
            seq_hint = _counter

        # 5. Upload (best effort)
        try:
            import requests as _rq
            resp = _rq.post(
                backend_url.rstrip("/") + "/hunter/api/agent/screenshot",
                data={
                    "job_id":              job_id,
                    "seq_hint":            seq_hint,
                    "label":               label,
                    "url_at_shot":         url_at_shot,
                    "redactions_applied":  str(int(mask_info.get("inputs", 0))
                                               + int(mask_info.get("sensitive", 0))),
                    "mime":                "image/jpeg",
                },
                files={"image": ("frame.jpg", img_bytes, "image/jpeg")},
                headers={"Authorization": f"Bearer {agent_token}",
                         "X-Agent-Id":    agent_id},
                timeout=_UPLOAD_TIMEOUT,
                verify=verify_tls,
            )
        except Exception as e:
            _log.warning(f"screenshot upload failed: {e}")
            _events.emit("screenshot_failed",
                          {"label": label,
                           "reason": f"upload: {type(e).__name__}"})
            return None

        if resp.status_code != 200:
            _events.emit("screenshot_failed",
                          {"label": label,
                           "reason": f"http_{resp.status_code}"})
            return None

        try:
            data = resp.json().get("data") or {}
            seq = int(data.get("seq") or seq_hint)
        except Exception:
            seq = seq_hint

        # 6. Emit event so dashboard knows a new frame is available
        _events.emit("screenshot_available", {
            "seq":                 seq,
            "label":               label,
            "url_at_shot":         url_at_shot,
            "redactions_applied":  int(mask_info.get("inputs", 0))
                                    + int(mask_info.get("sensitive", 0)),
            "bytes":               len(img_bytes),
        })
        return seq
    except Exception as e:
        _log.warning(f"capture_milestone unexpected error: {e}")
        return None
