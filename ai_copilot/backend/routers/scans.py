import asyncio
import uuid
from datetime import datetime

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlalchemy import select

from database import AsyncSessionLocal
from models import Scan, BulkJob
from tasks.worker import ws_manager, run_scan_job, run_bulk_job, register_job, cancel_job

router = APIRouter(prefix="/scans", tags=["scans"])

_ALLOWED_TOOLS = {"nmap", "nuclei", "subfinder", "amass", "httpx", "nikto"}
_MAX_BULK_TARGETS = 1000


class ScanRequest(BaseModel):
    targets: list[str]
    tools: list[str]
    scan_type: str = "full"


class BulkScanRequest(BaseModel):
    targets: list[str]
    tools: list[str] = ["nmap", "httpx", "nuclei"]


@router.get("")
async def list_scans():
    async with AsyncSessionLocal() as db:
        rows = (
            await db.execute(select(Scan).order_by(Scan.created_at.desc()).limit(100))
        ).scalars().all()
    return [
        {
            "id": s.id,
            "targets": s.targets,
            "tool": s.tool,
            "status": s.status,
            "findings_count": len(s.findings or []),
            "true_positives_count": len(s.true_positives or []),
            "created_at": s.created_at,
            "completed_at": s.completed_at,
        }
        for s in rows
    ]


@router.post("")
async def create_scan(body: ScanRequest):
    scan_id = str(uuid.uuid4())
    async with AsyncSessionLocal() as db:
        db.add(Scan(
            id=scan_id,
            targets=body.targets,
            tool=",".join(body.tools),
            status="running",
        ))
        await db.commit()

    async def _broadcast(data: dict) -> None:
        await ws_manager.broadcast(data)

    task = asyncio.create_task(
        run_scan_job(scan_id, body.targets, body.tools, AsyncSessionLocal, _broadcast)
    )
    register_job(scan_id, task)
    return {"scan_id": scan_id, "status": "running", "targets": body.targets, "tools": body.tools}


@router.get("/{scan_id}")
async def get_scan(scan_id: str):
    async with AsyncSessionLocal() as db:
        scan = (
            await db.execute(select(Scan).where(Scan.id == scan_id))
        ).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    return {
        "id": scan.id,
        "targets": scan.targets,
        "tool": scan.tool,
        "status": scan.status,
        "findings": scan.findings,
        "true_positives": scan.true_positives,
        "created_at": scan.created_at,
        "completed_at": scan.completed_at,
    }


@router.get("/{scan_id}/true-positives")
async def get_true_positives(scan_id: str):
    async with AsyncSessionLocal() as db:
        scan = (
            await db.execute(select(Scan).where(Scan.id == scan_id))
        ).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    return {"scan_id": scan_id, "true_positives": scan.true_positives or []}


@router.post("/stop/{scan_id}")
async def stop_scan(scan_id: str):
    task_cancelled = cancel_job(scan_id)
    async with AsyncSessionLocal() as db:
        scan = (
            await db.execute(select(Scan).where(Scan.id == scan_id))
        ).scalar_one_or_none()
        if not scan:
            raise HTTPException(404, "Scan not found")
        if scan.status == "running":
            scan.status = "stopped"
            scan.completed_at = datetime.utcnow()
            await db.commit()
    await ws_manager.broadcast({"event": "scan_stopped", "scan_id": scan_id})
    return {"scan_id": scan_id, "stopped": True, "task_cancelled": task_cancelled}


@router.delete("/{scan_id}")
async def delete_scan(scan_id: str):
    async with AsyncSessionLocal() as db:
        scan = (
            await db.execute(select(Scan).where(Scan.id == scan_id))
        ).scalar_one_or_none()
        if not scan:
            raise HTTPException(404, "Scan not found")
        await db.delete(scan)
        await db.commit()
    return {"deleted": scan_id}


# ── Bulk scan endpoints ───────────────────────────────────────────────────────

@router.post("/bulk")
async def create_bulk_scan(body: BulkScanRequest):
    targets = list(dict.fromkeys(t.strip().lower() for t in body.targets if t.strip()))
    tools   = [t for t in body.tools if t in _ALLOWED_TOOLS]

    if not targets:
        raise HTTPException(422, "No valid targets provided")
    if not tools:
        raise HTTPException(422, "No valid tools provided")
    if len(targets) > _MAX_BULK_TARGETS:
        raise HTTPException(422, f"Max {_MAX_BULK_TARGETS} targets per bulk job")

    bulk_id = str(uuid.uuid4())
    async with AsyncSessionLocal() as db:
        db.add(BulkJob(
            id=bulk_id,
            targets=targets,
            tools=tools,
            status="running",
            total_targets=len(targets),
        ))
        await db.commit()

    async def _broadcast(data: dict) -> None:
        await ws_manager.broadcast(data)

    asyncio.create_task(
        run_bulk_job(bulk_id, targets, tools, AsyncSessionLocal, _broadcast)
    )

    return {
        "bulk_job_id": bulk_id,
        "status": "running",
        "total_targets": len(targets),
        "tools": tools,
    }


@router.get("/bulk")
async def list_bulk_jobs():
    async with AsyncSessionLocal() as db:
        rows = (
            await db.execute(select(BulkJob).order_by(BulkJob.created_at.desc()).limit(50))
        ).scalars().all()
    return [
        {
            "id": j.id,
            "targets_count": j.total_targets,
            "tools": j.tools,
            "status": j.status,
            "completed": j.completed_targets,
            "failed": j.failed_targets,
            "percent": round(j.completed_targets / max(j.total_targets, 1) * 100),
            "created_at": j.created_at,
            "completed_at": j.completed_at,
        }
        for j in rows
    ]


@router.get("/bulk/{bulk_job_id}")
async def get_bulk_job(bulk_job_id: str):
    async with AsyncSessionLocal() as db:
        job = (
            await db.execute(select(BulkJob).where(BulkJob.id == bulk_job_id))
        ).scalar_one_or_none()
    if not job:
        raise HTTPException(404, "Bulk job not found")

    return {
        "id": job.id,
        "targets": job.targets,
        "tools": job.tools,
        "status": job.status,
        "total_targets": job.total_targets,
        "completed_targets": job.completed_targets,
        "failed_targets": job.failed_targets,
        "percent": round(job.completed_targets / max(job.total_targets, 1) * 100),
        "scan_ids": job.scan_ids or [],
        "created_at": job.created_at,
        "completed_at": job.completed_at,
    }
