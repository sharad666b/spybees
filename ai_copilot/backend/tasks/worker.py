"""
Async scan worker + WebSocket connection manager.
No Celery/Redis — pure asyncio.
Supports single scans and bulk (1000+) targets with semaphore-limited concurrency.
"""
import asyncio
import json
import uuid
from datetime import datetime
from typing import Callable

from fastapi import WebSocket

# Max concurrent scanner subprocesses (across ALL running jobs)
_SCAN_SEMAPHORE = asyncio.Semaphore(10)

# Registry of running asyncio tasks, keyed by scan_id
_JOB_REGISTRY: dict[str, asyncio.Task] = {}


def register_job(job_id: str, task: "asyncio.Task") -> None:
    _JOB_REGISTRY[job_id] = task


def cancel_job(job_id: str) -> bool:
    """Cancel a running scan task. Returns True if task was found and cancelled."""
    task = _JOB_REGISTRY.pop(job_id, None)
    if task and not task.done():
        task.cancel()
        return True
    return False


# ── WebSocket connection manager ─────────────────────────────────────────────

class ConnectionManager:
    def __init__(self):
        self._active: list[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._active.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._active = [w for w in self._active if w is not ws]

    async def broadcast(self, data: dict) -> None:
        msg = json.dumps(data, default=str)
        dead: list[WebSocket] = []
        for ws in list(self._active):
            try:
                await ws.send_text(msg)
            except Exception:
                dead.append(ws)
        for d in dead:
            self.disconnect(d)

    async def send(self, ws: WebSocket, data: dict) -> None:
        try:
            await ws.send_text(json.dumps(data, default=str))
        except Exception:
            self.disconnect(ws)


ws_manager = ConnectionManager()


# ── helpers ───────────────────────────────────────────────────────────────────

async def _run_tool_on_target(
    tool_name: str,
    target: str,
    scan_id: str,
    on_update: Callable,
) -> list[dict]:
    """Run a single tool against a single target (semaphore-gated)."""
    from scanners.dispatcher import get_scanner

    scanner = get_scanner(tool_name)
    if not scanner:
        await on_update({"event": "scan_tool_error", "scan_id": scan_id,
                         "tool": tool_name, "error": f"Unknown scanner '{tool_name}'"})
        return []

    await on_update({"event": "scan_tool_started", "scan_id": scan_id,
                     "tool": tool_name, "target": target})

    async with _SCAN_SEMAPHORE:
        result = await scanner.run(target)

    if result.error:
        await on_update({"event": "scan_tool_error", "scan_id": scan_id,
                         "tool": tool_name, "target": target, "error": result.error})
        return []

    # Tag each finding with tool + target for CSV export
    tagged: list[dict] = []
    for f in result.findings:
        f = dict(f)
        f.setdefault("tool", tool_name)
        f.setdefault("target", target)
        f.setdefault("scan_id", scan_id)
        tagged.append(f)

    await on_update({"event": "scan_tool_done", "scan_id": scan_id,
                     "tool": tool_name, "target": target, "count": len(tagged)})
    return tagged


# ── single-scan runner ────────────────────────────────────────────────────────

async def run_scan_job(
    scan_id: str,
    targets: list[str],
    tools: list[str],
    db_session_factory,
    on_update: Callable,
) -> None:
    from ai.tp_filter import score_and_filter

    all_findings: list[dict] = []

    tasks = [
        _run_tool_on_target(tool, target, scan_id, on_update)
        for tool in tools
        for target in targets
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    for r in results:
        if isinstance(r, list):
            all_findings.extend(r)

    true_pos, _ = score_and_filter(all_findings)

    async with db_session_factory() as session:
        from models import Scan
        from sqlalchemy import select
        row = (await session.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
        if row:
            row.status = "done"
            row.findings = all_findings
            row.true_positives = true_pos
            row.completed_at = datetime.utcnow()
            await session.commit()

    _JOB_REGISTRY.pop(scan_id, None)

    await on_update({
        "event": "scan_complete",
        "scan_id": scan_id,
        "total_findings": len(all_findings),
        "true_positives": len(true_pos),
        "critical": sum(1 for f in true_pos if f.get("severity") == "critical"),
        "high":     sum(1 for f in true_pos if f.get("severity") == "high"),
    })


# ── bulk-scan runner ──────────────────────────────────────────────────────────

async def run_bulk_job(
    bulk_job_id: str,
    targets: list[str],
    tools: list[str],
    db_session_factory,
    on_update: Callable,
) -> None:
    """
    One Scan record per target; all tool×target combos run concurrently
    behind the global semaphore (max 10 subprocesses at once).
    Handles 1000+ targets without blocking the event loop.
    """
    from ai.tp_filter import score_and_filter
    from models import Scan, BulkJob
    from sqlalchemy import select

    completed = 0
    failed    = 0
    all_scan_ids: list[str] = []

    async def _process_target(target: str) -> None:
        nonlocal completed, failed

        scan_id = str(uuid.uuid4())
        all_scan_ids.append(scan_id)

        # Create scan record
        async with db_session_factory() as session:
            session.add(Scan(id=scan_id, targets=[target],
                             tool=",".join(tools), status="running"))
            await session.commit()

        await on_update({
            "event": "bulk_target_started",
            "bulk_job_id": bulk_job_id,
            "scan_id": scan_id,
            "target": target,
            "completed": completed,
            "total": len(targets),
        })

        # Run all tools for this target
        task_results = await asyncio.gather(
            *[_run_tool_on_target(tool, target, scan_id, on_update) for tool in tools],
            return_exceptions=True,
        )

        target_findings: list[dict] = []
        for r in task_results:
            if isinstance(r, list):
                target_findings.extend(r)

        true_pos, _ = score_and_filter(target_findings)

        async with db_session_factory() as session:
            row = (await session.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
            if row:
                row.status = "done"
                row.findings = target_findings
                row.true_positives = true_pos
                row.completed_at = datetime.utcnow()
                await session.commit()

        completed += 1
        percent = round(completed / len(targets) * 100)

        await on_update({
            "event": "bulk_progress",
            "bulk_job_id": bulk_job_id,
            "scan_id": scan_id,
            "target": target,
            "completed": completed,
            "total": len(targets),
            "percent": percent,
            "findings": len(target_findings),
            "true_positives": len(true_pos),
        })

        # Update BulkJob progress in DB
        async with db_session_factory() as session:
            job = (await session.execute(
                select(BulkJob).where(BulkJob.id == bulk_job_id)
            )).scalar_one_or_none()
            if job:
                job.completed_targets = completed
                job.scan_ids = list(all_scan_ids)
                await session.commit()

    # Launch all target coroutines — semaphore limits actual concurrency
    await asyncio.gather(*[_process_target(t) for t in targets], return_exceptions=True)

    # Finalise BulkJob
    async with db_session_factory() as session:
        job = (await session.execute(
            select(BulkJob).where(BulkJob.id == bulk_job_id)
        )).scalar_one_or_none()
        if job:
            job.status = "done"
            job.completed_targets = completed
            job.failed_targets = failed
            job.scan_ids = list(all_scan_ids)
            job.completed_at = datetime.utcnow()
            await session.commit()

    # Total stats across all targets
    async with db_session_factory() as session:
        scans = (await session.execute(
            select(Scan).where(Scan.id.in_(all_scan_ids))
        )).scalars().all()

    total_f  = sum(len(s.findings or []) for s in scans)
    total_tp = sum(len(s.true_positives or []) for s in scans)

    await on_update({
        "event": "bulk_complete",
        "bulk_job_id": bulk_job_id,
        "total_targets": len(targets),
        "completed_targets": completed,
        "total_findings": total_f,
        "true_positives": total_tp,
        "scan_ids": all_scan_ids,
    })
