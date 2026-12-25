"""Scheduled recurring VAPT campaigns.

A tiny cron-like scheduler layered on top of threading.Timer + the
campaign_store. Each schedule row says "run this campaign config every
N hours against these targets with these options". The scheduler tick
runs every minute and fires any schedule whose next_run_at has passed.

Design notes:
  - Schedules persist in SQLite (reuses campaign_store's _conn()).
  - Firing a schedule calls vapt_pipeline.create_campaign() with the
    stored options — exactly as if a human clicked Launch. Each run
    therefore produces a fresh persisted campaign that the trend-diff
    module can compare against prior runs automatically.
  - The scheduler thread starts on webbox boot (import-time), is a
    daemon, and is a no-op when no schedules are registered.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any, Dict, List, Optional

from . import campaign_store

log = logging.getLogger("scheduler")

_TICK_SECONDS = 60       # sweep every minute
_RUNNER_LOCK = threading.Lock()
_runner_started = False


def _ensure_schema() -> None:
    conn = campaign_store._conn()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS schedules (
        schedule_id   TEXT PRIMARY KEY,
        name          TEXT NOT NULL,
        targets_json  TEXT NOT NULL,
        options_json  TEXT NOT NULL,
        interval_sec  INTEGER NOT NULL,
        enabled       INTEGER NOT NULL DEFAULT 1,
        next_run_at   REAL NOT NULL,
        last_run_at   REAL,
        last_campaign_id TEXT,
        created_at    REAL NOT NULL
    );
    """)


def create_schedule(
    name: str,
    targets: List[str],
    interval_sec: int,
    options: Optional[Dict[str, Any]] = None,
    enabled: bool = True,
) -> str:
    """Persist a new schedule. Returns schedule_id."""
    _ensure_schema()
    import uuid
    sid = uuid.uuid4().hex[:12]
    now = time.time()
    with campaign_store._LOCK:
        campaign_store._conn().execute(
            "INSERT INTO schedules(schedule_id, name, targets_json, options_json, "
            " interval_sec, enabled, next_run_at, created_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (sid, name, json.dumps(targets), json.dumps(options or {}),
             int(interval_sec), 1 if enabled else 0, now, now),
        )
    log.info("[scheduler] created schedule %s '%s' every %ds", sid, name, interval_sec)
    return sid


def list_schedules() -> List[Dict[str, Any]]:
    _ensure_schema()
    with campaign_store._LOCK:
        rows = campaign_store._conn().execute(
            "SELECT * FROM schedules ORDER BY created_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def delete_schedule(schedule_id: str) -> bool:
    _ensure_schema()
    with campaign_store._LOCK:
        c = campaign_store._conn().execute(
            "DELETE FROM schedules WHERE schedule_id = ?", (schedule_id,),
        )
        return c.rowcount > 0


def toggle_schedule(schedule_id: str, enabled: bool) -> bool:
    _ensure_schema()
    with campaign_store._LOCK:
        c = campaign_store._conn().execute(
            "UPDATE schedules SET enabled = ? WHERE schedule_id = ?",
            (1 if enabled else 0, schedule_id),
        )
        return c.rowcount > 0


# ── Runner ───────────────────────────────────────────────────────────────────

def _fire(row: Dict[str, Any]) -> None:
    """Launch a campaign from a schedule row. Catch everything."""
    from . import vapt_pipeline
    try:
        targets = json.loads(row.get("targets_json") or "[]")
        opts = json.loads(row.get("options_json") or "{}")
    except Exception as exc:
        log.error("[scheduler] schedule %s has malformed JSON: %s",
                  row.get("schedule_id"), exc)
        return
    if not targets:
        return
    try:
        cid = vapt_pipeline.create_campaign(
            targets=targets,
            auth_cookies=opts.get("auth_cookies") or None,
            max_vectors_per_target=int(opts.get("max_vectors_per_target", 4)),
            max_iterations_per_vector=int(opts.get("max_iterations_per_vector", 6)),
            ffuf_wordlist=opts.get("ffuf_wordlist", "common"),
            auth_flow=opts.get("auth_flow"),
        )
        with campaign_store._LOCK:
            campaign_store._conn().execute(
                "UPDATE schedules SET last_run_at = ?, last_campaign_id = ?, "
                " next_run_at = ? WHERE schedule_id = ?",
                (time.time(), cid,
                 time.time() + int(row["interval_sec"]),
                 row["schedule_id"]),
            )
        log.info("[scheduler] fired schedule %s → campaign %s",
                 row["schedule_id"], cid)
    except Exception as exc:
        log.exception("[scheduler] schedule %s fire failed: %s",
                      row.get("schedule_id"), exc)


def _run_loop() -> None:
    log.info("[scheduler] loop started (tick=%ds)", _TICK_SECONDS)
    while True:
        try:
            now = time.time()
            with campaign_store._LOCK:
                due = campaign_store._conn().execute(
                    "SELECT * FROM schedules WHERE enabled = 1 AND next_run_at <= ?",
                    (now,),
                ).fetchall()
            for row in due:
                _fire(dict(row))
        except Exception as exc:
            log.error("[scheduler] tick failed: %s", exc)
        time.sleep(_TICK_SECONDS)


def start_runner() -> None:
    """Idempotent — start one background thread per webbox lifetime."""
    global _runner_started
    with _RUNNER_LOCK:
        if _runner_started:
            return
        _runner_started = True
    _ensure_schema()
    t = threading.Thread(target=_run_loop, daemon=True, name="spybees-scheduler")
    t.start()


# Auto-start when imported
try:
    start_runner()
except Exception as exc:
    log.error("[scheduler] auto-start failed: %s", exc)
