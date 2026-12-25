"""SQLite-backed campaign persistence.

Survives webbox restarts. Stores one row per campaign, one per target, one
per finding. Uses JSON blobs for the deep structures (TargetProfile,
AttackPlan, raw finding dict) so schema changes don't force migrations
for additive fields.

Design notes:
  - Writes are fire-and-forget from the pipeline — exceptions are logged
    but never propagated, so a broken DB can't crash a campaign.
  - Reads are only used at startup (to populate in-memory `_campaigns`)
    and from the /api/campaigns list route (so old campaigns persist in
    the UI).
  - A WAL-mode connection + a module-level lock keeps writes safe across
    the several background threads the pipeline spawns.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger("campaign_store")

_DB_PATH = Path(os.environ.get(
    "BUGHUNTER_CAMPAIGN_DB",
    "/app/data/campaigns.sqlite3",
))
_LOCK = threading.RLock()
_CONN: Optional[sqlite3.Connection] = None


def _conn() -> sqlite3.Connection:
    global _CONN
    if _CONN is not None:
        return _CONN
    _DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        str(_DB_PATH),
        check_same_thread=False,
        isolation_level=None,  # autocommit
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    _init_schema(conn)
    _CONN = conn
    return conn


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS campaigns (
        campaign_id       TEXT PRIMARY KEY,
        status            TEXT NOT NULL,
        created_at        REAL NOT NULL,
        updated_at        REAL NOT NULL,
        completed_at      REAL,
        options_json      TEXT,
        auth_cookies_json TEXT,
        auth_flow_json    TEXT,
        report_html       TEXT,
        report_json       TEXT
    );

    CREATE TABLE IF NOT EXISTS targets (
        target_rowid      INTEGER PRIMARY KEY AUTOINCREMENT,
        campaign_id       TEXT NOT NULL,
        target            TEXT NOT NULL,
        status            TEXT NOT NULL,
        started_at        REAL,
        completed_at      REAL,
        error             TEXT,
        profile_json      TEXT,
        plan_json         TEXT,
        log_json          TEXT,
        updated_at        REAL NOT NULL,
        FOREIGN KEY(campaign_id) REFERENCES campaigns(campaign_id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_targets_campaign ON targets(campaign_id);

    CREATE TABLE IF NOT EXISTS findings (
        finding_id          INTEGER PRIMARY KEY AUTOINCREMENT,
        campaign_id         TEXT NOT NULL,
        target              TEXT NOT NULL,
        vector_id           TEXT,
        vuln_type           TEXT,
        severity            TEXT,
        url                 TEXT,
        exploited           INTEGER NOT NULL DEFAULT 0,
        title               TEXT,
        description         TEXT,
        evidence            TEXT,
        poc_command         TEXT,
        validation_status   TEXT,
        validation_evidence TEXT,
        raw_json            TEXT,
        created_at          REAL NOT NULL,
        FOREIGN KEY(campaign_id) REFERENCES campaigns(campaign_id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_findings_campaign ON findings(campaign_id);
    CREATE INDEX IF NOT EXISTS idx_findings_vuln ON findings(vuln_type);
    """)


# ── Write API (called from vapt_pipeline on phase changes) ────────────────────

def save_campaign(campaign) -> None:
    """Upsert the campaign row. Call after status changes."""
    try:
        with _LOCK:
            c = _conn()
            opts = {
                "auth_cookies": campaign.auth_cookies_snapshot or {},
                "auth_flow": campaign.auth_flow,
            }
            now = time.time()
            c.execute("""
                INSERT INTO campaigns(campaign_id, status, created_at, updated_at,
                                       completed_at, options_json, auth_cookies_json,
                                       auth_flow_json, report_html, report_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(campaign_id) DO UPDATE SET
                    status = excluded.status,
                    updated_at = excluded.updated_at,
                    completed_at = COALESCE(excluded.completed_at, campaigns.completed_at),
                    report_html = excluded.report_html,
                    report_json = excluded.report_json
            """, (
                campaign.campaign_id,
                campaign.status,
                campaign.created_at,
                now,
                now if campaign.status in ("done", "error", "stopped") else None,
                json.dumps(opts, default=str),
                json.dumps(campaign.auth_cookies_snapshot or {}, default=str),
                json.dumps(campaign.auth_flow or {}, default=str),
                campaign.report_html,
                campaign.report_json,
            ))
    except Exception as exc:
        log.error("[campaign_store] save_campaign failed: %s", exc)


def save_target(campaign_id: str, ct) -> None:
    """Upsert a target row (one per campaign/target pair)."""
    try:
        with _LOCK:
            c = _conn()
            profile_json = None
            if ct.profile is not None:
                profile_json = json.dumps({
                    "open_ports":      ct.profile.open_ports,
                    "technologies":    ct.profile.technologies,
                    "nuclei_findings": ct.profile.nuclei_findings,
                    "ffuf_paths":      ct.profile.ffuf_paths,
                    "errors":          ct.profile.errors,
                    "duration_sec":    ct.profile.duration_sec,
                }, default=str)
            plan_json = None
            if ct.plan is not None:
                plan_json = json.dumps({
                    "target": ct.plan.target,
                    "vectors": [
                        {
                            "id": v.id, "title": v.title, "technique": v.technique,
                            "priority": v.priority, "target_url": v.target_url,
                            "objective": v.objective, "rationale": v.rationale,
                            "max_iterations": v.max_iterations,
                        } for v in ct.plan.vectors
                    ],
                    "error": ct.plan.error,
                }, default=str)
            now = time.time()
            # Delete-then-insert because we don't have a stable PK on (campaign_id,target)
            c.execute(
                "DELETE FROM targets WHERE campaign_id = ? AND target = ?",
                (campaign_id, ct.target),
            )
            c.execute("""
                INSERT INTO targets(campaign_id, target, status, started_at,
                                    completed_at, error, profile_json, plan_json,
                                    log_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                campaign_id, ct.target, ct.status, ct.started_at,
                ct.completed_at, ct.error or "",
                profile_json, plan_json,
                json.dumps(ct.log[-500:]),  # cap last 500 lines
                now,
            ))
    except Exception as exc:
        log.error("[campaign_store] save_target failed: %s", exc)


def save_findings(campaign_id: str, target: str, findings: List[Dict]) -> None:
    """Replace all stored findings for (campaign_id, target) with the given list."""
    if not findings:
        return
    try:
        with _LOCK:
            c = _conn()
            c.execute(
                "DELETE FROM findings WHERE campaign_id = ? AND target = ?",
                (campaign_id, target),
            )
            now = time.time()
            for f in findings:
                c.execute("""
                    INSERT INTO findings(campaign_id, target, vector_id, vuln_type,
                                         severity, url, exploited, title, description,
                                         evidence, poc_command, validation_status,
                                         validation_evidence, raw_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    campaign_id, target,
                    f.get("_vector_id"), f.get("vuln_type"),
                    f.get("severity"), f.get("url"),
                    1 if f.get("exploited") else 0,
                    f.get("title"), f.get("description"),
                    (f.get("evidence") or "")[:4000],
                    f.get("poc_command"),
                    f.get("validation_status"),
                    (f.get("validation_evidence") or "")[:500],
                    json.dumps(f, default=str)[:16000],
                    now,
                ))
    except Exception as exc:
        log.error("[campaign_store] save_findings failed: %s", exc)


# ── Read API ──────────────────────────────────────────────────────────────────

def list_stored_campaigns(limit: int = 200) -> List[Dict]:
    """Return a lightweight summary of stored campaigns, newest first."""
    try:
        with _LOCK:
            c = _conn()
            rows = c.execute("""
                SELECT c.campaign_id, c.status, c.created_at, c.updated_at,
                       c.completed_at, c.report_html, c.report_json,
                       (SELECT COUNT(*) FROM findings f WHERE f.campaign_id = c.campaign_id
                        AND f.exploited = 1) AS exploited_count,
                       (SELECT COUNT(*) FROM findings f WHERE f.campaign_id = c.campaign_id)
                         AS total_findings,
                       (SELECT COUNT(*) FROM targets t WHERE t.campaign_id = c.campaign_id)
                         AS target_count
                FROM campaigns c
                ORDER BY c.created_at DESC
                LIMIT ?
            """, (limit,)).fetchall()
            return [dict(r) for r in rows]
    except Exception as exc:
        log.error("[campaign_store] list_stored_campaigns failed: %s", exc)
        return []


def load_campaign_findings(campaign_id: str) -> List[Dict]:
    """Return all findings for a stored campaign, newest first."""
    try:
        with _LOCK:
            c = _conn()
            rows = c.execute("""
                SELECT raw_json FROM findings
                WHERE campaign_id = ?
                ORDER BY created_at DESC
            """, (campaign_id,)).fetchall()
            out: List[Dict] = []
            for r in rows:
                try:
                    out.append(json.loads(r["raw_json"]))
                except Exception:
                    pass
            return out
    except Exception as exc:
        log.error("[campaign_store] load_campaign_findings failed: %s", exc)
        return []


def load_campaign_raw(campaign_id: str) -> Optional[Dict[str, Any]]:
    """Return a dict with campaign row + target rows + findings for rebuild.
    None if the campaign doesn't exist in the store.
    """
    try:
        with _LOCK:
            c = _conn()
            camp = c.execute(
                "SELECT * FROM campaigns WHERE campaign_id = ?",
                (campaign_id,),
            ).fetchone()
            if camp is None:
                return None
            targets = c.execute(
                "SELECT * FROM targets WHERE campaign_id = ? ORDER BY target_rowid",
                (campaign_id,),
            ).fetchall()
            finds = c.execute(
                "SELECT raw_json, target FROM findings WHERE campaign_id = ?",
                (campaign_id,),
            ).fetchall()
            findings_by_target: Dict[str, List[Dict]] = {}
            for row in finds:
                try:
                    findings_by_target.setdefault(row["target"], []).append(
                        json.loads(row["raw_json"])
                    )
                except Exception:
                    pass
            return {
                "campaign": dict(camp),
                "targets": [dict(t) for t in targets],
                "findings_by_target": findings_by_target,
            }
    except Exception as exc:
        log.error("[campaign_store] load_campaign_raw failed: %s", exc)
        return None


def mark_orphaned_running_as_error() -> int:
    """Called on module import — any campaign stuck in 'running' from a
    previous webbox lifetime is impossible to resume (in-memory threads are
    gone), so mark it as error and move on."""
    try:
        with _LOCK:
            c = _conn()
            cursor = c.execute(
                "UPDATE campaigns SET status='error', completed_at=? "
                "WHERE status IN ('running','queued')",
                (time.time(),),
            )
            return cursor.rowcount or 0
    except Exception as exc:
        log.error("[campaign_store] mark_orphaned_running_as_error failed: %s", exc)
        return 0
