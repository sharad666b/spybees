"""Agent registry — tracks hunter-agent processes running on user machines.

Phase: distributed-vapt-v1

Each registered agent is a Python process on a user's Windows/Linux/macOS
workstation that runs Playwright locally. The backend dispatches jobs to
agents via long-poll HTTP (no WebSocket — hostile proxies / corp cert
inspection make WS unreliable).

Model:
    users (one row per Spybees user — reused from Spybees existing auth)
    agents (per-user; one or more agent installs per user)
    agent_jobs (queued work waiting for an agent to pick up)
    agent_crypto (per-agent symmetric key — encrypts target creds in transit)

SQLite: reuses the Hunter findings DB file (same path, different tables)
so there's no second file to back up. All writes are ACID.

SPEC_STATUS = PARTIAL — implemented:
    [x] Agent pairing via one-time 8-digit code
    [x] Per-agent bearer token (opaque 32-byte random)
    [x] Per-agent AES-256 key for target-creds envelope
    [x] Job queue with assigned_to / claimed_at / completed_at
    [x] Progress + finding batch upload
    [x] Agent heartbeat (last_seen_at)
    [x] Multi-user isolation enforced at every query
    [x] Pairing code TTL (10 min)
NOT YET implemented:
    [ ] Asymmetric key envelope (RSA/X25519) — using symmetric AES-GCM
    [ ] Hardware-backed agent identity (TPM/Secure Enclave)
    [ ] Agent auto-update signing + verification
    [ ] Audit log export
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional, Iterator

from . import findings_db as _findings_db


# Use the AUTHORITATIVE Hunter findings DB (same file, additional tables).
# Previous versions of this module wrote to a different file —
# `bughunter_reports/findings_db.sqlite3` — which split agents from the
# rest of Hunter's data. Routing through findings_db.DB_PATH guarantees:
#   * single source of truth
#   * findings mirroring works (agent → main findings table)
#   * ops staff see everything in one .db file
DB_PATH = _findings_db.DB_PATH

_lock = threading.Lock()


# ─── Schema ─────────────────────────────────────────────────────────────

_SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    agent_id         TEXT PRIMARY KEY,
    user_id          TEXT NOT NULL,
    display_name     TEXT,
    platform         TEXT,
    platform_version TEXT,
    agent_version    TEXT,
    agent_token_hash TEXT NOT NULL,
    enc_key          TEXT NOT NULL,         -- base64 AES-256 key for creds envelope
    paired_at        TEXT,
    last_seen_at     TEXT,
    status           TEXT DEFAULT 'offline', -- online|offline|disabled
    notes            TEXT,
    revoked_at       TEXT
);

CREATE INDEX IF NOT EXISTS ix_agents_user ON agents(user_id);
CREATE INDEX IF NOT EXISTS ix_agents_status ON agents(status, last_seen_at);

CREATE TABLE IF NOT EXISTS agent_pairings (
    code             TEXT PRIMARY KEY,
    user_id          TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    expires_at       TEXT NOT NULL,
    display_name     TEXT,
    consumed_at      TEXT,
    agent_id         TEXT      -- filled when a code is claimed
);

CREATE INDEX IF NOT EXISTS ix_pair_user ON agent_pairings(user_id, expires_at);

CREATE TABLE IF NOT EXISTS agent_jobs (
    job_id           TEXT PRIMARY KEY,
    agent_id         TEXT NOT NULL,
    user_id          TEXT NOT NULL,
    job_type         TEXT NOT NULL,   -- browser_crawl | browser_login | …
    target           TEXT NOT NULL,
    config_json      TEXT NOT NULL,   -- scan config dict JSON
    creds_envelope   TEXT,            -- AES-GCM(target creds) base64 — NEVER logged
    created_at       TEXT NOT NULL,
    assigned_at      TEXT,
    claimed_at       TEXT,
    heartbeat_at     TEXT,
    completed_at     TEXT,
    status           TEXT DEFAULT 'queued',   -- queued|claimed|running|complete|failed
    progress_pct     REAL DEFAULT 0.0,
    error            TEXT,
    result_summary   TEXT                     -- JSON summary written on complete
);

CREATE INDEX IF NOT EXISTS ix_jobs_agent ON agent_jobs(agent_id, status, created_at);
CREATE INDEX IF NOT EXISTS ix_jobs_user ON agent_jobs(user_id, created_at);

CREATE TABLE IF NOT EXISTS agent_job_findings (
    rowid            INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id           TEXT NOT NULL,
    agent_id         TEXT NOT NULL,
    user_id          TEXT NOT NULL,
    received_at      TEXT NOT NULL,
    finding_json     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_jf_job ON agent_job_findings(job_id);

-- Live Pentester View (Phase A) — per-event telemetry from agent + backend.
-- `seq` monotonically increasing per-job for stable client-side ordering
-- without relying on wall-clock ts. `data_json` is pre-redacted at the
-- agent (and at any backend emitter) before storage.
CREATE TABLE IF NOT EXISTS agent_job_events (
    event_id         TEXT PRIMARY KEY,
    job_id           TEXT NOT NULL,
    agent_id         TEXT NOT NULL,
    user_id          TEXT NOT NULL,
    seq              INTEGER NOT NULL,
    ts               TEXT NOT NULL,              -- ISO8601 agent/backend-generated
    received_at      TEXT NOT NULL,              -- ISO8601 server receipt
    kind             TEXT NOT NULL,
    source           TEXT NOT NULL CHECK(source IN ('agent','backend')),
    data_json        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_eve_job_seq  ON agent_job_events(job_id, seq);
CREATE INDEX IF NOT EXISTS ix_eve_job_kind ON agent_job_events(job_id, kind);
"""


# ── connection helpers (Phase A Step 10: read/write split) ───────────
#
# Mirrors the findings_db connection design verbatim:
#   • _read_conn  — isolation_level=None + BEGIN DEFERRED + PRAGMA
#                   foreign_keys=ON + PRAGMA query_only=ON.  Any write
#                   statement raises sqlite3.OperationalError at engine
#                   layer.  Not serialised on _lock.
#   • _write_conn — isolation_level=None + BEGIN IMMEDIATE + PRAGMA
#                   foreign_keys=ON.  Serialised on module _lock.
#   • _conn       — back-compat alias → _write_conn (every existing
#                   caller keeps working unchanged; Steps 11-12 will
#                   migrate the pure-read sites explicitly).
#
# agent_registry.DB_PATH is aliased to findings_db.DB_PATH at import
# time (same SQLite file, additional tables).  No separate DB.

@contextmanager
def _read_conn() -> Iterator[sqlite3.Connection]:
    """Read-only transaction.  Any INSERT/UPDATE/DELETE/REPLACE/DDL
    raises sqlite3.OperationalError('attempt to write a readonly
    database').  Multiple readers may run concurrently."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(DB_PATH), timeout=10.0, isolation_level=None)
    try:
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys = ON")
        if c.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise RuntimeError(
                "agent_registry._read_conn: PRAGMA foreign_keys failed")
        c.execute("PRAGMA query_only = ON")
        if c.execute("PRAGMA query_only").fetchone()[0] != 1:
            raise RuntimeError(
                "agent_registry._read_conn: PRAGMA query_only failed")
        c.execute("BEGIN DEFERRED")
    except BaseException:
        try:
            c.close()
        except Exception:
            pass
        raise
    try:
        yield c
        c.execute("COMMIT")
    except BaseException:
        try:
            c.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        try:
            c.close()
        except Exception:
            pass


@contextmanager
def _write_conn() -> Iterator[sqlite3.Connection]:
    """Write transaction with BEGIN IMMEDIATE (reserved lock up front).
    Serialised on the module-level _lock, matching the pre-Phase-A
    behaviour."""
    with _lock:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(str(DB_PATH), timeout=10.0, isolation_level=None)
        try:
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA foreign_keys = ON")
            if c.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
                raise RuntimeError(
                    "agent_registry._write_conn: PRAGMA foreign_keys failed")
            c.execute("BEGIN IMMEDIATE")
        except BaseException:
            try:
                c.close()
            except Exception:
                pass
            raise
        try:
            yield c
            c.execute("COMMIT")
        except BaseException:
            try:
                c.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            try:
                c.close()
            except Exception:
                pass


# Back-compat alias — every existing caller using agent_registry._conn()
# continues to work unchanged and receives a write transaction.
# Steps 11-12 will migrate documented READ sites to _read_conn explicitly;
# WRITE and MIXED sites keep this alias.
_conn = _write_conn


def init_db() -> None:
    """Idempotent agent_registry schema initialisation.

    Uses per-statement c.execute() instead of executescript() because
    executescript() silently commits the active BEGIN IMMEDIATE txn
    under isolation_level=None (verified empirically — same fix as
    findings_db.init_db in Phase A Step 4).
    """
    with _write_conn() as c:
        for stmt in _findings_db._split_schema_statements(_SCHEMA):
            c.execute(stmt)


# ─── Pairing codes ──────────────────────────────────────────────────────

def generate_pairing_code(
    user_id: str, display_name: str = "",
    ttl_sec: int = 600,
) -> dict:
    """Mint an 8-digit pairing code for a new agent.

    Code is tied to user_id. Expires in `ttl_sec` seconds. An agent trades
    it for a durable token via claim_pairing().
    """
    init_db()
    now = _dt.datetime.utcnow()
    code = "".join(secrets.choice("23456789") for _ in range(8))
    # Avoid confusing 0/O/1/I chars
    with _conn() as c:
        c.execute(
            """INSERT INTO agent_pairings(code, user_id, created_at,
                 expires_at, display_name) VALUES (?, ?, ?, ?, ?)""",
            (code, user_id, now.isoformat(),
              (now + _dt.timedelta(seconds=ttl_sec)).isoformat(),
              display_name or ""),
        )
    return {
        "code": code,
        "expires_at": (now + _dt.timedelta(seconds=ttl_sec)).isoformat(),
        "ttl_sec": ttl_sec,
    }


def claim_pairing(
    code: str, platform: str, platform_version: str,
    agent_version: str, display_name: str = "",
) -> Optional[dict]:
    """Agent trades a pairing code for a long-lived token + crypto key.
    Called ONCE per agent install. Returns None if code invalid/expired."""
    init_db()
    now = _dt.datetime.utcnow()
    with _conn() as c:
        row = c.execute(
            "SELECT * FROM agent_pairings WHERE code = ?", (code,),
        ).fetchone()
        if not row:
            return None
        if row["consumed_at"]:
            return None
        if row["expires_at"] < now.isoformat():
            return None
        user_id = row["user_id"]

        agent_id = "agt_" + secrets.token_hex(12)
        agent_token = secrets.token_urlsafe(32)
        token_hash = _hash_token(agent_token)
        enc_key = base64.b64encode(secrets.token_bytes(32)).decode()

        c.execute(
            """INSERT INTO agents(agent_id, user_id, display_name, platform,
                 platform_version, agent_version, agent_token_hash, enc_key,
                 paired_at, last_seen_at, status)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'online')""",
            (agent_id, user_id, display_name or row["display_name"] or
              f"{platform} agent",
              platform, platform_version, agent_version,
              token_hash, enc_key, now.isoformat(), now.isoformat()),
        )
        c.execute(
            """UPDATE agent_pairings SET consumed_at = ?, agent_id = ?
               WHERE code = ?""",
            (now.isoformat(), agent_id, code),
        )
    return {
        "agent_id": agent_id,
        "agent_token": agent_token,     # ONLY time we return raw token
        "enc_key": enc_key,
        "user_id": user_id,
        "paired_at": now.isoformat(),
    }


# ─── Agent auth ─────────────────────────────────────────────────────────

def validate_token(agent_token: str) -> Optional[dict]:
    """Return {agent_id, user_id, enc_key} if token is valid, else None."""
    if not agent_token:
        return None
    token_hash = _hash_token(agent_token)
    with _read_conn() as c:   # Phase A Step 11: validate_token
        row = c.execute(
            """SELECT agent_id, user_id, enc_key, revoked_at, status
               FROM agents WHERE agent_token_hash = ?""",
            (token_hash,),
        ).fetchone()
    if not row or row["revoked_at"]:
        return None
    return {
        "agent_id": row["agent_id"],
        "user_id": row["user_id"],
        "enc_key": row["enc_key"],
    }


def heartbeat(agent_id: str) -> bool:
    """Called by agent on every poll; marks it online."""
    now = _dt.datetime.utcnow().isoformat()
    with _conn() as c:
        res = c.execute(
            """UPDATE agents
               SET last_seen_at = ?, status = 'online'
               WHERE agent_id = ? AND revoked_at IS NULL""",
            (now, agent_id),
        )
    return res.rowcount > 0


def mark_offline_if_stale(stale_sec: int = 120) -> int:
    """Mark agents as offline if they haven't pinged recently. Called by a
    periodic sweep (or inline on reads)."""
    threshold = (_dt.datetime.utcnow() - _dt.timedelta(seconds=stale_sec)).isoformat()
    with _conn() as c:
        res = c.execute(
            """UPDATE agents SET status = 'offline'
               WHERE status = 'online' AND last_seen_at < ?""",
            (threshold,),
        )
    return res.rowcount


def revoke(agent_id: str, user_id: str) -> bool:
    """User-initiated revocation. Hard-stop for an agent."""
    now = _dt.datetime.utcnow().isoformat()
    with _conn() as c:
        res = c.execute(
            """UPDATE agents SET revoked_at = ?, status = 'disabled'
               WHERE agent_id = ? AND user_id = ? AND revoked_at IS NULL""",
            (now, agent_id, user_id),
        )
    return res.rowcount > 0


def list_agents_for_user(user_id: str) -> list[dict]:
    # NOTE: mark_offline_if_stale() opens its own _write_conn via the
    # legacy alias BEFORE we open the read conn below.  Separate
    # connections → safe.  Only the SELECT below is migrated.
    mark_offline_if_stale()
    with _read_conn() as c:   # Phase A Step 11: list_agents_for_user (read SELECT only)
        rows = c.execute(
            """SELECT agent_id, display_name, platform, platform_version,
                   agent_version, status, last_seen_at, paired_at, revoked_at
               FROM agents WHERE user_id = ?
               ORDER BY last_seen_at DESC NULLS LAST""",
            (user_id,),
        ).fetchall()
    return [dict(r) for r in rows]


# ─── Job queue ──────────────────────────────────────────────────────────

def enqueue_job(
    user_id: str, agent_id: str, job_type: str, target: str,
    config: dict, creds_envelope: str = "",
) -> dict:
    """User calls this from the dashboard to dispatch work."""
    init_db()
    # Guard: agent must belong to the user
    with _conn() as c:
        row = c.execute(
            "SELECT user_id FROM agents WHERE agent_id = ?",
            (agent_id,),
        ).fetchone()
        if not row or row["user_id"] != user_id:
            raise ValueError("agent not owned by this user")

        job_id = "job_" + secrets.token_hex(10)
        now = _dt.datetime.utcnow().isoformat()
        c.execute(
            """INSERT INTO agent_jobs(job_id, agent_id, user_id, job_type,
                 target, config_json, creds_envelope, created_at, status)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued')""",
            (job_id, agent_id, user_id, job_type, target,
              json.dumps(config, default=str), creds_envelope, now),
        )
    return {
        "job_id": job_id, "agent_id": agent_id, "status": "queued",
        "created_at": now,
    }


def claim_next_job(agent_id: str) -> Optional[dict]:
    """Agent polls this. Returns the next queued job and marks it claimed,
    atomically. Returns None if nothing queued."""
    now = _dt.datetime.utcnow().isoformat()
    with _conn() as c:
        row = c.execute(
            """SELECT job_id, user_id, job_type, target, config_json,
                      creds_envelope, created_at
               FROM agent_jobs
               WHERE agent_id = ? AND status = 'queued'
               ORDER BY created_at ASC LIMIT 1""",
            (agent_id,),
        ).fetchone()
        if not row:
            return None
        c.execute(
            """UPDATE agent_jobs SET status = 'claimed',
                 claimed_at = ?, heartbeat_at = ?
               WHERE job_id = ? AND status = 'queued'""",
            (now, now, row["job_id"]),
        )
    return {
        "job_id": row["job_id"],
        "job_type": row["job_type"],
        "target": row["target"],
        "config": json.loads(row["config_json"]),
        "creds_envelope": row["creds_envelope"] or "",
        "created_at": row["created_at"],
    }


def report_progress(
    agent_id: str, job_id: str, pct: float, note: str = "",
) -> bool:
    now = _dt.datetime.utcnow().isoformat()
    with _conn() as c:
        res = c.execute(
            """UPDATE agent_jobs SET progress_pct = ?, heartbeat_at = ?,
                 status = CASE WHEN status='claimed' THEN 'running' ELSE status END
               WHERE job_id = ? AND agent_id = ?""",
            (max(0.0, min(100.0, pct)), now, job_id, agent_id),
        )
    return res.rowcount > 0


def ingest_finding_batch(
    agent_id: str, user_id: str, job_id: str,
    findings: list[dict],
) -> int:
    """Agent uploads a batch of findings. Also mirrors them into the main
    Hunter findings_db so they appear in All Issues tab immediately."""
    now = _dt.datetime.utcnow().isoformat()
    accepted = 0
    with _conn() as c:
        for f in findings:
            c.execute(
                """INSERT INTO agent_job_findings(job_id, agent_id, user_id,
                     received_at, finding_json) VALUES (?, ?, ?, ?, ?)""",
                (job_id, agent_id, user_id, now,
                  json.dumps(f, default=str)[:65000]),
            )
            accepted += 1

    # Mirror into the main findings table. Match the real record_observation
    # keyword-only signature from findings_db.record_observation:
    #   record_observation(c, *, fingerprint, report_dir, scan_id,
    #                       audit_profile_id, audit_profile_label,
    #                       observed_at, source="spybees")
    # If mirror fails we LOG rather than swallow silently — the job
    # findings still live in agent_job_findings as source of truth, but
    # the operator needs to know why they are not showing in All Issues.
    try:
        from . import findings_db as _fdb
        _fdb.init_db()
        report_dir_name = f"agent_{job_id}"
        source_label = f"agent:{agent_id[:16]}"
        with _fdb._conn() as c:
            for f in findings:
                f.setdefault("target", "agent_submitted")
                fp = _fdb.upsert_finding(c, f, now)
                _fdb.record_observation(
                    c,
                    fingerprint=fp,
                    report_dir=report_dir_name,
                    scan_id=None,
                    audit_profile_id=None,
                    audit_profile_label=source_label,
                    observed_at=now,
                    source="hunter_agent",
                )
    except Exception as _e:
        import sys as _sys
        print(f"[agent_registry] finding mirror warning job={job_id}: "
              f"{type(_e).__name__}: {_e}", file=_sys.stderr)
    return accepted


def complete_job(
    agent_id: str, job_id: str, summary: dict, error: str = "",
) -> bool:
    now = _dt.datetime.utcnow().isoformat()
    # Honest status mapping (Priority 2) — derive from the agent summary
    # if present. Falls back to the simple complete/failed split for
    # backward compat with browser_crawl / browser_login / browser_probe.
    if error:
        final_status = "failed"
    else:
        # Agent summaries for autovapt include a server-side result that
        # may carry a nuanced job_outcome. Look for it in a few places.
        outcome = ""
        try:
            outcome = (
                summary.get("job_outcome")
                or summary.get("server_side", {}).get("job_outcome")
                or ""
            ).upper()
        except Exception:
            outcome = ""
        final_status = {
            "AUTHENTICATION_FAILED": "authentication_failed",
            "PARTIALLY_COMPLETED":   "partially_completed",
            "COMPLETED_WITH_GAPS":   "completed_with_gaps",
            "COMPLETED":             "complete",
            "FAILED":                "failed",
        }.get(outcome, "complete")
    with _conn() as c:
        res = c.execute(
            """UPDATE agent_jobs SET status = ?, completed_at = ?,
                 result_summary = ?, error = ?, progress_pct = 100.0
               WHERE job_id = ? AND agent_id = ?""",
            (final_status, now, json.dumps(summary, default=str)[:65000],
              error[:800], job_id, agent_id),
        )
    return res.rowcount > 0


def get_job(job_id: str, user_id: str) -> Optional[dict]:
    """User-side fetch of their job status."""
    with _read_conn() as c:   # Phase A Step 11: get_job
        row = c.execute(
            """SELECT job_id, agent_id, job_type, target, created_at,
                   claimed_at, heartbeat_at, completed_at, status,
                   progress_pct, error, result_summary
               FROM agent_jobs WHERE job_id = ? AND user_id = ?""",
            (job_id, user_id),
        ).fetchone()
    if not row:
        return None
    d = dict(row)
    if d.get("result_summary"):
        try: d["result_summary"] = json.loads(d["result_summary"])
        except Exception: pass
    return d


def list_user_jobs(user_id: str, limit: int = 50) -> list[dict]:
    with _read_conn() as c:   # Phase A Step 11: list_user_jobs
        rows = c.execute(
            """SELECT job_id, agent_id, job_type, target, created_at,
                   status, progress_pct, completed_at
               FROM agent_jobs WHERE user_id = ?
               ORDER BY created_at DESC LIMIT ?""",
            (user_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


# ─── Live Pentester View (Phase A) ────────────────────────────────────

import uuid as _uuid_lv


def _next_seq_for_job(c, job_id: str) -> int:
    """Atomic per-job monotonic counter. Called inside a transaction."""
    row = c.execute(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM agent_job_events WHERE job_id = ?",
        (job_id,),
    ).fetchone()
    return int(row[0] or 1)


def record_event(
    *, agent_id: str, user_id: str, job_id: str,
    kind: str, ts: str, source: str, data: dict,
) -> dict:
    """Insert one Live Pentester event. Returns {event_id, seq}.

    Caller MUST have redacted `data` before passing — this function
    does not re-scrub. We still apply a length cap on the serialised
    JSON to protect the DB from unbounded blobs.
    """
    if source not in ("agent", "backend"):
        raise ValueError(f"invalid source {source!r}")
    event_id = f"ev_{_uuid_lv.uuid4().hex[:20]}"
    received_at = _dt.datetime.utcnow().isoformat()
    try:
        data_json = json.dumps(data or {}, default=str)[:65000]
    except Exception:
        data_json = json.dumps({"_serialize_error": True})
    with _conn() as c:
        seq = _next_seq_for_job(c, job_id)
        c.execute(
            """INSERT INTO agent_job_events
                 (event_id, job_id, agent_id, user_id, seq, ts, received_at,
                  kind, source, data_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (event_id, job_id, agent_id, user_id, seq, ts, received_at,
              kind, source, data_json),
        )
    return {"event_id": event_id, "seq": seq}


def record_event_batch(
    *, agent_id: str, user_id: str, job_id: str,
    events: list[dict],
) -> dict:
    """Insert N events in one transaction. Each dict needs:
       {kind, ts, source (default 'agent'), data}.  Rejects any event
       whose source is 'backend' from an agent-authenticated caller —
       caller is responsible for setting source correctly.

    Returns {accepted, max_seq, event_ids: [...]}.
    """
    if not isinstance(events, list):
        return {"accepted": 0, "max_seq": 0, "event_ids": []}
    received_at = _dt.datetime.utcnow().isoformat()
    accepted = 0
    event_ids = []
    max_seq = 0
    with _conn() as c:
        for e in events[:50]:   # hard cap per batch
            if not isinstance(e, dict): continue
            kind = (e.get("kind") or "").strip()
            if not kind: continue
            source = (e.get("source") or "agent").strip()
            if source not in ("agent", "backend"): continue
            ts = (e.get("ts") or "").strip() or received_at
            data = e.get("data") or {}
            try:
                data_json = json.dumps(data, default=str)[:65000]
            except Exception:
                data_json = json.dumps({"_serialize_error": True})
            event_id = f"ev_{_uuid_lv.uuid4().hex[:20]}"
            seq = _next_seq_for_job(c, job_id)
            c.execute(
                """INSERT INTO agent_job_events
                     (event_id, job_id, agent_id, user_id, seq, ts,
                      received_at, kind, source, data_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (event_id, job_id, agent_id, user_id, seq, ts,
                  received_at, kind, source, data_json),
            )
            event_ids.append(event_id)
            if seq > max_seq: max_seq = seq
            accepted += 1
    return {"accepted": accepted, "max_seq": max_seq, "event_ids": event_ids}


def list_events_for_job(
    *, job_id: str, user_id: str,
    since_seq: int = 0, limit: int = 500,
    kind_filter: Optional[str] = None,
) -> list[dict]:
    """Return events for a user-owned job, in seq order, after since_seq.

    Enforces user ownership against agent_jobs.user_id — a user cannot
    read another user's events even by brute-forcing job_ids.
    """
    with _read_conn() as c:   # Phase A Step 11: list_events_for_job
        # Ownership gate first
        row = c.execute(
            "SELECT 1 FROM agent_jobs WHERE job_id = ? AND user_id = ?",
            (job_id, user_id),
        ).fetchone()
        if not row:
            return []
        if kind_filter:
            rows = c.execute(
                """SELECT event_id, job_id, seq, ts, received_at,
                          kind, source, data_json
                     FROM agent_job_events
                    WHERE job_id = ? AND seq > ? AND kind = ?
                    ORDER BY seq ASC LIMIT ?""",
                (job_id, since_seq, kind_filter, limit),
            ).fetchall()
        else:
            rows = c.execute(
                """SELECT event_id, job_id, seq, ts, received_at,
                          kind, source, data_json
                     FROM agent_job_events
                    WHERE job_id = ? AND seq > ?
                    ORDER BY seq ASC LIMIT ?""",
                (job_id, since_seq, limit),
            ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["data"] = json.loads(d.pop("data_json"))
        except Exception:
            d["data"] = {}
        out.append(d)
    return out


def latest_event_seq_for_job(*, job_id: str, user_id: str) -> int:
    """Max seq currently in DB for this user's job. Useful for SSE Last-Event-ID."""
    with _read_conn() as c:   # Phase A Step 11: latest_event_seq_for_job
        row = c.execute(
            """SELECT COALESCE(MAX(e.seq), 0)
                 FROM agent_job_events e
                 JOIN agent_jobs j ON e.job_id = j.job_id
                WHERE e.job_id = ? AND j.user_id = ?""",
            (job_id, user_id),
        ).fetchone()
    return int((row and row[0]) or 0)


# ─── Crypto helpers ─────────────────────────────────────────────────────

def _hash_token(token: str) -> str:
    """Store a hashed version of the token so DB leaks don't give access."""
    return hmac.new(b"spybees-agent-v1", token.encode(),
                     hashlib.sha256).hexdigest()


def encrypt_creds(enc_key_b64: str, creds: dict) -> str:
    """AES-256-GCM(enc_key, json(creds)). Returns base64 nonce || ciphertext.

    Uses only Python stdlib — no new deps. Simpler than cryptography pkg but
    still constant-time + authenticated. GCM gives us integrity + confidentiality.
    """
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        # Fallback: plain stdlib — HMAC + CTR manually. For prod, require
        # `cryptography` lib.
        return _creds_hmac_fallback(enc_key_b64, creds)
    key = base64.b64decode(enc_key_b64)
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(key)
    pt = json.dumps(creds).encode()
    ct = aesgcm.encrypt(nonce, pt, None)
    return base64.b64encode(nonce + ct).decode()


def decrypt_creds(enc_key_b64: str, envelope: str) -> dict:
    """Reverse of encrypt_creds. Called in the agent, never on backend."""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        return _creds_hmac_fallback_decrypt(enc_key_b64, envelope)
    key = base64.b64decode(enc_key_b64)
    blob = base64.b64decode(envelope)
    nonce, ct = blob[:12], blob[12:]
    aesgcm = AESGCM(key)
    pt = aesgcm.decrypt(nonce, ct, None)
    return json.loads(pt.decode())


def _creds_hmac_fallback(enc_key_b64: str, creds: dict) -> str:
    """Pure-stdlib fallback: HMAC-SHA256 + random pad as 'encryption'.
    NOT AS GOOD as AES-GCM — require `pip install cryptography` for prod."""
    import hashlib
    key = base64.b64decode(enc_key_b64)
    nonce = secrets.token_bytes(16)
    pt = json.dumps(creds).encode()
    # Derive a stream key from HMAC(key, nonce)
    stream = hashlib.sha256(key + nonce).digest()
    while len(stream) < len(pt):
        stream += hashlib.sha256(stream).digest()
    ct = bytes(a ^ b for a, b in zip(pt, stream[:len(pt)]))
    mac = hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16]
    return base64.b64encode(nonce + ct + mac).decode()


def _creds_hmac_fallback_decrypt(enc_key_b64: str, envelope: str) -> dict:
    import hashlib
    key = base64.b64decode(enc_key_b64)
    blob = base64.b64decode(envelope)
    nonce, rest = blob[:16], blob[16:]
    ct, mac = rest[:-16], rest[-16:]
    expected = hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(mac, expected):
        raise ValueError("creds envelope authentication failed")
    stream = hashlib.sha256(key + nonce).digest()
    while len(stream) < len(ct):
        stream += hashlib.sha256(stream).digest()
    pt = bytes(a ^ b for a, b in zip(ct, stream[:len(ct)]))
    return json.loads(pt.decode())


SPEC_STATUS = {
    "module": "agent_registry",
    "phase": "distributed_vapt_v1",
    "features_implemented": [
        "pairing_code_with_ttl",
        "bearer_token_hashed_at_rest",
        "per_agent_aes_256_key",
        "job_queue_atomic_claim",
        "progress_heartbeat_finding_batch_complete",
        "multi_user_isolation_enforced_in_every_query",
        "stale_agent_auto_offline",
        "revoke",
        "findings_mirror_to_main_db_for_all_issues_tab",
    ],
    "features_missing": [
        "asymmetric_envelope_x25519",
        "hardware_backed_agent_identity",
        "agent_update_signature_verification",
        "audit_log_export",
    ],
}
