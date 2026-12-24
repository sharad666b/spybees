"""Live Pentester View — agent-side event emitter (Phase A).

Design contract — read before changing:

  * `emit(kind, data)` is called from anywhere in the agent. It must:
      - NEVER block the caller for more than ~1 ms
      - NEVER raise (telemetry is best-effort — a VAPT run must not break
        because the event sink is down)
      - NEVER contain unredacted secrets by the time the data leaves this
        process — we apply redact_container to every event payload below
        as defence in depth, assuming callers already pre-redact

  * The background worker thread owns network I/O. Caller just drops the
    event on a bounded queue. Queue full → oldest dropped + one
    `events_overflowed` telemetry event emitted when space frees up.

  * Rate limit at 20 events/sec to protect backend. Burst above that is
    coalesced into a single `events_rate_limited` summary event.

Call pattern::

    from .events import set_active_job, emit, end_active_job

    def _handle_autovapt(job, cfg, ...):
        set_active_job(
            job_id=job["job_id"],
            agent_id=cfg["agent_id"],
            agent_token=cfg["agent_token"],
            backend_url=cfg["backend_url"],
            verify_tls=cfg.get("verify_tls", True),
        )
        try:
            emit("browser_launched", {"headless": False, ...})
            ...
        finally:
            end_active_job()

Nothing else in the agent should touch module globals. `emit` is the
only public call for event producers.
"""
from __future__ import annotations
import datetime as _dt
import json
import queue
import re as _re
import threading
import time
from typing import Any, Optional


# ─── Module state (guarded by _state_lock) ──────────────────────────────

_state_lock = threading.Lock()
_active: dict = {
    "job_id":      None,
    "agent_id":    None,
    "agent_token": None,
    "backend_url": None,
    "verify_tls":  True,
}

_queue: "queue.Queue[dict]" = queue.Queue(maxsize=500)
_worker: Optional[threading.Thread] = None
_stop_flag = threading.Event()
_stats = {
    "emitted":    0,
    "dropped":    0,   # queue-full overflow
    "throttled":  0,   # rate-limit coalesce
    "posted":     0,   # successfully POSTed to backend
    "post_fail":  0,
}


# ─── Public API ────────────────────────────────────────────────────────

def set_active_job(
    *, job_id: str, agent_id: str, agent_token: str,
    backend_url: str, verify_tls: bool = True,
) -> None:
    """Called at the start of a job. Starts the worker thread if not alive."""
    global _worker
    with _state_lock:
        _active["job_id"]      = job_id
        _active["agent_id"]    = agent_id
        _active["agent_token"] = agent_token
        _active["backend_url"] = (backend_url or "").rstrip("/")
        _active["verify_tls"]  = bool(verify_tls)
        # Reset stats per-job for easy diagnostics
        for k in _stats: _stats[k] = 0
        _stop_flag.clear()
    if _worker is None or not _worker.is_alive():
        _worker = threading.Thread(target=_worker_loop, name="LiveEventWorker",
                                     daemon=True)
        _worker.start()


def end_active_job(flush_timeout_sec: float = 3.0) -> dict:
    """Called at the end of a job. Flushes remaining events (best effort)
    and returns per-job stats for the operator."""
    # Wait for the queue to drain or timeout
    deadline = time.time() + max(0.5, flush_timeout_sec)
    while time.time() < deadline:
        if _queue.empty(): break
        time.sleep(0.05)
    with _state_lock:
        stats = dict(_stats)
        _active["job_id"] = None   # stop accepting new emits for this job
    return stats


def emit(kind: str, data: Optional[dict] = None, *, source: str = "agent") -> None:
    """Push one event onto the queue. Non-blocking, never raises."""
    try:
        with _state_lock:
            job_id = _active["job_id"]
        if not job_id:
            return   # no active job — silently drop (legitimate at startup)
        evt = {
            "kind":   str(kind)[:60],
            "ts":     _dt.datetime.utcnow().isoformat(),
            "source": "agent" if source not in ("agent", "backend") else source,
            "data":   _redact(data or {}),
        }
        try:
            _queue.put_nowait(evt)
            _stats["emitted"] += 1
        except queue.Full:
            # Drop oldest, append new — sliding window
            try:
                _queue.get_nowait()
                _queue.put_nowait(evt)
                _stats["dropped"] += 1
            except Exception:
                _stats["dropped"] += 1
    except Exception:
        # Telemetry must NEVER crash the caller
        pass


def get_stats() -> dict:
    """Snapshot of current per-job emission counters."""
    with _state_lock:
        return dict(_stats)


def get_active_context() -> dict:
    """Snapshot of the currently-active job's agent context. Used by the
    screenshot uploader so other modules don't need to carry cfg around.
    Returns {} if no job is active."""
    with _state_lock:
        if not _active["job_id"]:
            return {}
        return dict(_active)


# ─── Redaction (defence in depth; callers should already have redacted) ─

# A compact mirror of bughunter_addon.redact — we can't import the backend
# module from the agent side, so this is the agent's own last line of
# defence. If a caller forgets to scrub, this still catches the common
# patterns.
_BEARER_RE = _re.compile(r"Bearer\s+[A-Za-z0-9._=+\-/]{8,}", _re.IGNORECASE)
_BASIC_RE  = _re.compile(r"Basic\s+[A-Za-z0-9+/=]{8,}",       _re.IGNORECASE)
_JWT_RE    = _re.compile(r"\beyJ[A-Za-z0-9_\-]{3,}\.[A-Za-z0-9_\-]{1,}\.[A-Za-z0-9_\-]{1,}")
_SENSITIVE_KEY_RE = _re.compile(
    r"(password|passwd|pwd|csrf|xsrf|authenticity_token|session_id|sessionid|"
    r"authorization|cookie|token|api[_\-]?key|secret|cvv|ssn|pin|"
    r"credit[_\-]?card|card[_\-]?number|otp|mfa)",
    _re.IGNORECASE,
)
_MASK = "***[redacted]***"


def _redact(obj: Any) -> Any:
    """Walk a nested dict/list. Mask values of keys matching sensitive
    regex; regex-scrub Bearer/JWT/Basic patterns inside strings."""
    if isinstance(obj, dict):
        out: dict = {}
        for k, v in obj.items():
            if isinstance(k, str) and _SENSITIVE_KEY_RE.search(k):
                out[k] = _MASK
            else:
                out[k] = _redact(v)
        return out
    if isinstance(obj, list):
        return [_redact(x) for x in obj]
    if isinstance(obj, str):
        s = _BEARER_RE.sub("Bearer " + _MASK, obj)
        s = _BASIC_RE.sub("Basic " + _MASK, s)
        s = _JWT_RE.sub(_MASK, s)
        # 4 KB cap per string field — telemetry should be summary, not blob
        return s[:4096]
    return obj


# ─── Background worker ────────────────────────────────────────────────

_BATCH_MAX_EVENTS       = 10
_BATCH_MAX_WAIT_SEC     = 0.3    # coalesce bursty emits
_RATE_LIMIT_WINDOW_SEC  = 1.0
_RATE_LIMIT_EVENTS      = 20
_POST_TIMEOUT           = (3, 15)
_IDLE_SLEEP_SEC         = 0.1


def _worker_loop() -> None:
    import requests   # imported here so agent without network just no-ops
    rl_bucket_ts = time.time()
    rl_bucket_count = 0
    while not _stop_flag.is_set():
        batch: list[dict] = []
        deadline = time.time() + _BATCH_MAX_WAIT_SEC
        while len(batch) < _BATCH_MAX_EVENTS and time.time() < deadline:
            try:
                evt = _queue.get(timeout=_IDLE_SLEEP_SEC)
                batch.append(evt)
            except queue.Empty:
                if batch: break   # have at least one, flush
                continue
        if not batch:
            continue
        # Rate limit
        now = time.time()
        if now - rl_bucket_ts > _RATE_LIMIT_WINDOW_SEC:
            rl_bucket_ts = now
            rl_bucket_count = 0
        remaining = _RATE_LIMIT_EVENTS - rl_bucket_count
        if remaining <= 0:
            _stats["throttled"] += len(batch)
            # Coalesce the overflow into a single telemetry event
            batch = [{
                "kind": "events_rate_limited",
                "ts":   _dt.datetime.utcnow().isoformat(),
                "source": "agent",
                "data": {"dropped_in_window": len(batch),
                         "window_sec": _RATE_LIMIT_WINDOW_SEC},
            }]
        elif len(batch) > remaining:
            kept = batch[:remaining]
            overflow = len(batch) - remaining
            _stats["throttled"] += overflow
            kept.append({
                "kind": "events_rate_limited",
                "ts":   _dt.datetime.utcnow().isoformat(),
                "source": "agent",
                "data": {"dropped_in_window": overflow,
                         "window_sec": _RATE_LIMIT_WINDOW_SEC},
            })
            batch = kept
        rl_bucket_count += len(batch)
        _post_batch(requests, batch)


def _post_batch(requests_mod, batch: list[dict]) -> None:
    with _state_lock:
        backend = _active["backend_url"]
        token   = _active["agent_token"]
        agent   = _active["agent_id"]
        job_id  = _active["job_id"]
        verify  = _active["verify_tls"]
    if not backend or not token or not job_id:
        _stats["post_fail"] += len(batch)
        return
    try:
        resp = requests_mod.post(
            backend + "/hunter/api/agent/event-batch",
            json={"job_id": job_id, "events": batch},
            headers={"Authorization": f"Bearer {token}",
                      "X-Agent-Id":   agent},
            timeout=_POST_TIMEOUT,
            verify=verify,
        )
        if resp.status_code == 200:
            _stats["posted"] += len(batch)
        else:
            _stats["post_fail"] += len(batch)
    except Exception:
        _stats["post_fail"] += len(batch)
