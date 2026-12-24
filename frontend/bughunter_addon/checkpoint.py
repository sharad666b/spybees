"""Scan-state checkpointing + pause/resume/recovery — Phase R.

Any long-running Hunter scan (crawl, injection sweep, RBAC matrix,
business-logic workflow) can register a `ScanCheckpoint`. The engine
periodically serialises progress to disk so a restart or pause doesn't lose
state — the scan picks up at the last completed unit of work.

Design:
    * One checkpoint file per scan_id, JSON on disk at CHECKPOINT_DIR
    * Checkpoint contains: {scan_id, scan_type, target, started_at,
      last_ping, config, progress, completed_units, pending_units,
      findings_so_far, state}
    * State transitions: running → paused → resumed → completed / failed
    * On daemon start, every checkpoint with state=running and stale
      last_ping is marked `recovered` and offered to the orchestrator for
      continuation (opt-in to avoid auto-restarting scans silently).

SPEC_STATUS = PARTIAL — implemented:
    [x] Per-scan checkpoint file (JSON)
    [x] record_progress / update_state / complete / fail API
    [x] list / load / delete API
    [x] pause/resume state machine
    [x] Stale-scan recovery detection (last_ping > N minutes ago)
    [x] Thread-safe atomic writes (write-then-rename)
    [x] Flask API endpoint for pause/resume/status
NOT YET implemented:
    [ ] Mid-request checkpointing (per-request state is too fine)
    [ ] Cross-process locking (one daemon only)
    [ ] Encrypted checkpoint storage
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

from .config import BUGHUNTER_REPORTS_DIR


CHECKPOINT_DIR = Path(BUGHUNTER_REPORTS_DIR) / "checkpoints"
CHECKPOINT_DIR.mkdir(parents=True, exist_ok=True)

_lock = threading.Lock()

# Terminal states
_TERMINAL = {"completed", "failed", "cancelled"}


@dataclass
class ScanCheckpoint:
    scan_id: str
    scan_type: str                           # browsercrawl|injection|rbac|...
    target: str
    started_at: float
    last_ping: float
    state: str = "running"                   # running|paused|completed|failed|cancelled|recovered
    progress_pct: float = 0.0
    completed_units: list = field(default_factory=list)   # [{unit_id, result_summary}]
    pending_units: list = field(default_factory=list)     # [{unit_id, work_spec}]
    findings_so_far: int = 0
    errors: list = field(default_factory=list)
    config: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)

    def is_stale(self, max_age_sec: int = 300) -> bool:
        return (
            self.state == "running" and
            (time.time() - self.last_ping) > max_age_sec
        )


# ─── Public API ─────────────────────────────────────────────────────────

def new_scan(scan_type: str, target: str, config: Optional[dict] = None) -> str:
    """Create a checkpoint for a new scan; return the scan_id."""
    scan_id = f"{scan_type}_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    cp = ScanCheckpoint(
        scan_id=scan_id, scan_type=scan_type, target=target,
        started_at=time.time(), last_ping=time.time(),
        config=config or {},
    )
    _save(cp)
    return scan_id


def ping(scan_id: str, progress_pct: Optional[float] = None,
         findings_so_far: Optional[int] = None,
         note: Optional[str] = None) -> bool:
    cp = load(scan_id)
    if not cp:
        return False
    cp.last_ping = time.time()
    if progress_pct is not None:
        cp.progress_pct = max(0.0, min(100.0, progress_pct))
    if findings_so_far is not None:
        cp.findings_so_far = findings_so_far
    if note:
        cp.notes.append(f"{int(time.time())}: {note}")
    _save(cp)
    return True


def record_unit_done(scan_id: str, unit_id: str,
                     result_summary: Optional[dict] = None) -> bool:
    cp = load(scan_id)
    if not cp:
        return False
    cp.completed_units.append({
        "unit_id": unit_id,
        "result_summary": result_summary or {},
        "at": time.time(),
    })
    # Remove from pending if present
    cp.pending_units = [u for u in cp.pending_units if u.get("unit_id") != unit_id]
    cp.last_ping = time.time()
    _save(cp)
    return True


def enqueue_unit(scan_id: str, unit_id: str, work_spec: dict) -> bool:
    cp = load(scan_id)
    if not cp:
        return False
    if any(u.get("unit_id") == unit_id for u in cp.pending_units):
        return False
    cp.pending_units.append({"unit_id": unit_id, "work_spec": work_spec})
    cp.last_ping = time.time()
    _save(cp)
    return True


def pause(scan_id: str) -> bool:
    cp = load(scan_id)
    if not cp or cp.state in _TERMINAL:
        return False
    cp.state = "paused"
    cp.last_ping = time.time()
    _save(cp)
    return True


def resume(scan_id: str) -> bool:
    cp = load(scan_id)
    if not cp or cp.state == "completed":
        return False
    cp.state = "running"
    cp.last_ping = time.time()
    _save(cp)
    return True


def complete(scan_id: str, final_summary: Optional[dict] = None) -> bool:
    cp = load(scan_id)
    if not cp:
        return False
    cp.state = "completed"
    cp.progress_pct = 100.0
    cp.last_ping = time.time()
    if final_summary:
        cp.notes.append(f"final: {json.dumps(final_summary)[:400]}")
    _save(cp)
    return True


def fail(scan_id: str, error: str) -> bool:
    cp = load(scan_id)
    if not cp:
        return False
    cp.state = "failed"
    cp.errors.append(error[:500])
    cp.last_ping = time.time()
    _save(cp)
    return True


def cancel(scan_id: str) -> bool:
    cp = load(scan_id)
    if not cp or cp.state in _TERMINAL:
        return False
    cp.state = "cancelled"
    cp.last_ping = time.time()
    _save(cp)
    return True


def should_continue(scan_id: str) -> bool:
    """Workers call this each loop iteration to check if they should keep
    going. Returns False if the scan was paused or cancelled externally."""
    cp = load(scan_id)
    if not cp:
        return False
    return cp.state == "running"


def load(scan_id: str) -> Optional[ScanCheckpoint]:
    p = CHECKPOINT_DIR / f"{scan_id}.json"
    if not p.exists():
        return None
    try:
        with _lock:
            data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None
    return ScanCheckpoint(**data)


def list_scans(include_terminal: bool = True,
               scan_type: Optional[str] = None) -> list[dict]:
    out = []
    for p in sorted(CHECKPOINT_DIR.glob("*.json")):
        try:
            cp = ScanCheckpoint(**json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            continue
        if not include_terminal and cp.state in _TERMINAL:
            continue
        if scan_type and cp.scan_type != scan_type:
            continue
        out.append({
            "scan_id": cp.scan_id,
            "scan_type": cp.scan_type,
            "target": cp.target,
            "state": cp.state,
            "progress_pct": cp.progress_pct,
            "started_at": cp.started_at,
            "last_ping": cp.last_ping,
            "age_sec": int(time.time() - cp.started_at),
            "findings_so_far": cp.findings_so_far,
            "pending_units": len(cp.pending_units),
            "completed_units": len(cp.completed_units),
        })
    return out


def find_stale(max_age_sec: int = 300) -> list[dict]:
    """Return checkpoints that claim state=running but haven't pinged
    recently. These are recovery candidates."""
    return [
        s for s in list_scans(include_terminal=False)
        if s["state"] == "running"
        and (time.time() - s["last_ping"]) > max_age_sec
    ]


def mark_recovered(scan_id: str) -> bool:
    """Called on daemon start for stale scans. Moves them to 'recovered'
    state — the orchestrator can decide whether to resume or cancel."""
    cp = load(scan_id)
    if not cp:
        return False
    cp.state = "recovered"
    cp.notes.append(f"{int(time.time())}: marked recovered after daemon restart")
    _save(cp)
    return True


def delete(scan_id: str) -> bool:
    p = CHECKPOINT_DIR / f"{scan_id}.json"
    if not p.exists():
        return False
    p.unlink()
    return True


# ─── Internals ──────────────────────────────────────────────────────────

def _save(cp: ScanCheckpoint) -> None:
    """Atomic write — write to .tmp then rename, so a crash never leaves
    half-written JSON on disk."""
    p = CHECKPOINT_DIR / f"{cp.scan_id}.json"
    tmp = p.with_suffix(".json.tmp")
    data = asdict(cp)
    with _lock:
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, p)


# ─── Daemon startup hook ────────────────────────────────────────────────

def on_daemon_start(max_age_sec: int = 300) -> dict:
    """Call this once when Spybees starts. Returns a summary of what was
    recovered. Does NOT auto-resume — orchestrator decides."""
    stale = find_stale(max_age_sec=max_age_sec)
    recovered = []
    for s in stale:
        if mark_recovered(s["scan_id"]):
            recovered.append(s["scan_id"])
    return {
        "scanned_at": time.time(),
        "stale_count": len(stale),
        "recovered": recovered,
        "max_age_sec": max_age_sec,
    }


SPEC_STATUS = {
    "module": "checkpoint",
    "phase": "R",
    "features_implemented": [
        "per_scan_checkpoint_file",
        "atomic_writes",
        "state_machine_running_paused_completed_failed_cancelled",
        "progress_percent_tracking",
        "completed_pending_unit_queues",
        "stale_scan_detection",
        "daemon_restart_recovery",
        "list_filter_delete",
        "should_continue_api_for_workers",
    ],
    "features_missing": [
        "mid_request_checkpointing",
        "cross_process_locking",
        "encrypted_storage",
        "distributed_scan_state",
    ],
}
