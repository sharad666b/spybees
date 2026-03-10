from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy import select

from database import AsyncSessionLocal
from models import Scan, AISummary
from ai.engine import ai_engine
from utils.csv_exporter import findings_to_csv_bytes, export_domain, export_all

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/findings")
async def all_findings(severity: str | None = None):
    async with AsyncSessionLocal() as db:
        scans = (
            await db.execute(select(Scan).where(Scan.status == "done"))
        ).scalars().all()

    findings = []
    for scan in scans:
        for f in scan.true_positives or []:
            f["scan_id"] = scan.id
            f["targets"] = scan.targets
            findings.append(f)

    if severity:
        findings = [f for f in findings if f.get("severity") == severity]

    # Sort: critical → high → medium → low → info
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda x: order.get(x.get("severity", "info"), 5))

    stats = {s: sum(1 for f in findings if f.get("severity") == s)
             for s in ("critical", "high", "medium", "low", "info")}

    return {"findings": findings, "total": len(findings), "stats": stats}


@router.post("/ai-summary")
async def generate_ai_summary():
    async with AsyncSessionLocal() as db:
        scans = (
            await db.execute(select(Scan).where(Scan.status == "done"))
        ).scalars().all()

    if not scans:
        raise HTTPException(400, "No completed scans to summarize")

    all_tp: list[dict] = []
    scan_ids: list[str] = []
    for scan in scans:
        all_tp.extend(scan.true_positives or [])
        scan_ids.append(scan.id)

    # Generate AI summary
    content = await ai_engine.generate_summary(all_tp)

    critical = sum(1 for f in all_tp if f.get("severity") == "critical")
    high = sum(1 for f in all_tp if f.get("severity") == "high")

    async with AsyncSessionLocal() as db:
        summary = AISummary(
            content=content,
            total_findings=len(all_tp),
            true_positives=len(all_tp),
            critical_count=critical,
            high_count=high,
            scan_ids=scan_ids,
        )
        db.add(summary)
        await db.commit()
        await db.refresh(summary)

    return {
        "id": summary.id,
        "content": content,
        "total_findings": len(all_tp),
        "critical": critical,
        "high": high,
        "created_at": summary.created_at,
    }


@router.get("/ai-summary/latest")
async def latest_summary():
    async with AsyncSessionLocal() as db:
        summary = (
            await db.execute(
                select(AISummary).order_by(AISummary.created_at.desc()).limit(1)
            )
        ).scalar_one_or_none()

    if not summary:
        return {"content": None}

    return {
        "id": summary.id,
        "content": summary.content,
        "total_findings": summary.total_findings,
        "true_positives": summary.true_positives,
        "critical_count": summary.critical_count,
        "high_count": summary.high_count,
        "created_at": summary.created_at,
    }


@router.get("/export-all")
async def export_all_csv():
    """Stream all true-positive findings across every scan as CSV."""
    async with AsyncSessionLocal() as db:
        scans = (
            await db.execute(select(Scan).where(Scan.status == "done"))
        ).scalars().all()

    findings: list[dict] = []
    for scan in scans:
        for f in scan.true_positives or []:
            f = dict(f)
            f.setdefault("scan_id", scan.id)
            f.setdefault("target",  (scan.targets or [""])[0])
            findings.append(f)

    csv_bytes = findings_to_csv_bytes(findings)
    return StreamingResponse(
        iter([csv_bytes]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=all_domains_results.csv"},
    )


@router.get("/export/{target:path}")
async def export_target_csv(target: str):
    """Stream findings for a specific target/domain as CSV."""
    target = target.strip().lower()
    async with AsyncSessionLocal() as db:
        scans = (
            await db.execute(select(Scan).where(Scan.status == "done"))
        ).scalars().all()

    findings: list[dict] = []
    for scan in scans:
        if target not in [t.lower() for t in (scan.targets or [])]:
            continue
        for f in scan.true_positives or []:
            f = dict(f)
            f.setdefault("scan_id", scan.id)
            f.setdefault("target", target)
            findings.append(f)

    if not findings:
        raise HTTPException(404, f"No findings for target '{target}'")

    csv_bytes = findings_to_csv_bytes(findings)
    safe = target.replace("/", "_").replace(":", "_")
    return StreamingResponse(
        iter([csv_bytes]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={safe}_results.csv"},
    )


@router.get("/export-bulk/{bulk_job_id}")
async def export_bulk_csv(bulk_job_id: str):
    """Stream all findings from a bulk job as CSV."""
    from models import BulkJob

    async with AsyncSessionLocal() as db:
        job = (
            await db.execute(select(BulkJob).where(BulkJob.id == bulk_job_id))
        ).scalar_one_or_none()
    if not job:
        raise HTTPException(404, "Bulk job not found")

    scan_ids = job.scan_ids or []
    if not scan_ids:
        raise HTTPException(404, "No scans in this bulk job yet")

    async with AsyncSessionLocal() as db:
        scans = (
            await db.execute(select(Scan).where(Scan.id.in_(scan_ids)))
        ).scalars().all()

    findings: list[dict] = []
    for scan in scans:
        for f in scan.true_positives or []:
            f = dict(f)
            f.setdefault("scan_id", scan.id)
            f.setdefault("target",  (scan.targets or [""])[0])
            findings.append(f)

    csv_bytes = findings_to_csv_bytes(findings)
    return StreamingResponse(
        iter([csv_bytes]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=bulk_{bulk_job_id[:8]}_results.csv"},
    )


@router.get("/ai-summary/history")
async def summary_history(limit: int = 10):
    async with AsyncSessionLocal() as db:
        rows = (
            await db.execute(
                select(AISummary).order_by(AISummary.created_at.desc()).limit(limit)
            )
        ).scalars().all()
    return [
        {
            "id": s.id,
            "total_findings": s.total_findings,
            "critical_count": s.critical_count,
            "high_count": s.high_count,
            "created_at": s.created_at,
        }
        for s in rows
    ]
