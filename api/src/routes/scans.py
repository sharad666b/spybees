import json
from uuid import uuid4, UUID
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from fastapi import APIRouter, HTTPException, status, Depends
from redis import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from pydantic import BaseModel

from schemas import (
    ScanCreateRequest,
    ScanCreateResponse,
    ScanStatusResponse,
    ScanProgressResponse,
    JobResponse,
    ScanStatus,
    ScanType,
    JobStatus,
    ToolName,
    SCAN_TYPE_TOOLS,
    ErrorResponse,
)
from database import get_session
from models import ScanModel, JobModel, CredentialModel, ScanCredentialModel

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])

redis_client: Redis = None


def get_redis() -> Redis:
    global redis_client
    if redis_client is None:
        import os
        redis_url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
        redis_client = Redis.from_url(redis_url, decode_responses=True)
    return redis_client


def generate_job_payload(
    job_id: str,
    scan_id: str,
    tool: ToolName,
    target: str,
    scan_type: str,
    credential_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    payload = {
        "job_id": job_id,
        "scan_id": scan_id,
        "tool": tool.value,
        "target": target,
        "scan_type": scan_type,
        "preset": "standard",
        "queued_at": datetime.now(timezone.utc).isoformat(),
        "timeout_seconds": 3600,
    }
    if credential_ids:
        payload["credential_ids"] = credential_ids
    return payload


@router.post(
    "",
    response_model=ScanCreateResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        400: {"model": ErrorResponse},
        503: {"model": ErrorResponse},
    },
)
async def create_scan(
    request: ScanCreateRequest,
    session: AsyncSession = Depends(get_session),
) -> ScanCreateResponse:
    scan_id = uuid4()
    created_at = datetime.now(timezone.utc)

    # Determine tools based on scan type
    if request.scan_type == ScanType.CUSTOM:
        tools = request.tools  # Use explicitly provided tools for custom scans
    else:
        tools = SCAN_TYPE_TOOLS[request.scan_type]  # Use preset mapping

    targets = [t.value for t in request.targets]

    if request.credential_ids:
        result = await session.execute(
            select(CredentialModel).where(
                CredentialModel.credential_id.in_(request.credential_ids)
            )
        )
        found_credentials = result.scalars().all()
        found_ids = {cred.credential_id for cred in found_credentials}
        missing_ids = set(request.credential_ids) - found_ids
        if missing_ids:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Credentials not found: {[str(cid) for cid in missing_ids]}",
            )

    scan = ScanModel(
        scan_id=scan_id,
        name=request.name,
        scan_type=request.scan_type.value,
        status=ScanStatus.QUEUED.value,
        targets=targets,
        created_at=created_at,
    )
    session.add(scan)

    jobs: List[JobResponse] = []
    job_models: List[JobModel] = []
    job_payloads: List[tuple] = []

    for target in targets:
        for tool in tools:
            job_id = uuid4()

            job_model = JobModel(
                job_id=job_id,
                scan_id=scan_id,
                tool=tool.value,
                target=target,
                status=JobStatus.QUEUED.value,
                queued_at=created_at,
            )
            job_models.append(job_model)
            session.add(job_model)

            job_response = JobResponse(
                job_id=job_id,
                tool=tool,
                target=target,
                status=JobStatus.QUEUED,
                queued_at=created_at,
            )
            jobs.append(job_response)

            cred_ids_str = [str(cid) for cid in request.credential_ids] if request.credential_ids else None
            payload = generate_job_payload(
                job_id=str(job_id),
                scan_id=str(scan_id),
                tool=tool,
                target=target,
                scan_type=request.scan_type.value,
                credential_ids=cred_ids_str,
            )
            job_payloads.append((tool, payload))

    if request.credential_ids:
        for cred_id in request.credential_ids:
            scan_credential = ScanCredentialModel(
                scan_id=scan_id,
                credential_id=cred_id,
            )
            session.add(scan_credential)

    await session.flush()

    try:
        redis = get_redis()
        pipe = redis.pipeline()
        for tool, payload in job_payloads:
            queue_name = f"jobs:{tool.value}"
            pipe.lpush(queue_name, json.dumps(payload))
        pipe.execute()
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Failed to queue jobs: {str(e)}",
        )

    return ScanCreateResponse(
        scan_id=scan_id,
        name=request.name,
        scan_type=request.scan_type,
        status=ScanStatus.QUEUED,
        targets=targets,
        jobs=jobs,
        created_at=created_at,
    )


@router.get(
    "/{scan_id}",
    response_model=ScanStatusResponse,
    responses={
        404: {"model": ErrorResponse},
    },
)
async def get_scan_status(
    scan_id: str,
    session: AsyncSession = Depends(get_session),
) -> ScanStatusResponse:
    try:
        scan_uuid = UUID(scan_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid scan_id format: {scan_id}",
        )

    result = await session.execute(
        select(ScanModel)
        .options(selectinload(ScanModel.jobs))
        .where(ScanModel.scan_id == scan_uuid)
    )
    scan = result.scalar_one_or_none()

    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan {scan_id} not found",
        )

    jobs = [
        JobResponse(
            job_id=job.job_id,
            tool=ToolName(job.tool),
            target=job.target,
            status=JobStatus(job.status),
            queued_at=job.queued_at,
        )
        for job in scan.jobs
    ]

    completed_jobs = sum(1 for j in scan.jobs if j.status == JobStatus.COMPLETED.value)
    failed_jobs = sum(1 for j in scan.jobs if j.status in [JobStatus.FAILED.value, JobStatus.TIMEOUT.value])

    return ScanStatusResponse(
        scan_id=scan.scan_id,
        name=scan.name,
        scan_type=scan.scan_type,
        status=ScanStatus(scan.status),
        targets=scan.targets,
        total_jobs=len(jobs),
        completed_jobs=completed_jobs,
        failed_jobs=failed_jobs,
        jobs=jobs,
        created_at=scan.created_at,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
    )


@router.delete(
    "/{scan_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        404: {"model": ErrorResponse},
        409: {"model": ErrorResponse},
    },
)
async def delete_scan(
    scan_id: str,
    session: AsyncSession = Depends(get_session),
) -> None:
    """
    Delete a scan and all related jobs and findings.

    - Returns 404 if scan not found
    - Returns 409 if scan is currently running
    - Cascade deletes all jobs and findings
    """
    try:
        scan_uuid = UUID(scan_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid scan_id format: {scan_id}",
        )

    result = await session.execute(
        select(ScanModel).where(ScanModel.scan_id == scan_uuid)
    )
    scan = result.scalar_one_or_none()

    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan {scan_id} not found",
        )

    # Block deletion if scan is actively running
    active_states = [ScanStatus.RUNNING.value]
    if scan.status in active_states:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot delete scan {scan_id}: scan is currently {scan.status}",
        )

    # Delete scan (cascade will delete jobs and findings)
    await session.delete(scan)

    return None


# ============================================================
# Cancel Scan Endpoint (Safe Cancellation)
# ============================================================

class ScanCancelResponse(BaseModel):
    """Response for scan cancellation."""
    scan_id: UUID
    status: str
    jobs_cancelled: int
    jobs_already_terminal: int


@router.post(
    "/{scan_id}/cancel",
    response_model=ScanCancelResponse,
    responses={
        404: {"model": ErrorResponse},
        409: {"model": ErrorResponse},
    },
)
async def cancel_scan_safe(
    scan_id: str,
    session: AsyncSession = Depends(get_session),
) -> ScanCancelResponse:
    """
    Safely cancel a scan.

    Behavior:
        - Validates scan exists
        - Returns 409 if scan is already in terminal state
        - Updates scan status to cancelled
        - Updates all queued jobs to cancelled
        - Running jobs are marked cancelled (will stop after current step)
        - Removes queued jobs from Redis queues

    This is idempotent - multiple calls return the same result.
    """
    try:
        scan_uuid = UUID(scan_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid scan_id format: {scan_id}",
        )

    # Get scan with jobs
    result = await session.execute(
        select(ScanModel)
        .options(selectinload(ScanModel.jobs))
        .where(ScanModel.scan_id == scan_uuid)
    )
    scan = result.scalar_one_or_none()

    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan {scan_id} not found",
        )

    # Check if scan is already in a terminal state (but allow re-cancelling)
    terminal_states = [
        ScanStatus.COMPLETED.value,
        ScanStatus.COMPLETED_WITH_ERRORS.value,
        ScanStatus.COMPLETED_WITH_TIMEOUTS.value,
        ScanStatus.FAILED.value,
    ]
    if scan.status in terminal_states:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Scan {scan_id} already completed with status: {scan.status}",
        )

    # If already cancelled, return idempotent response
    if scan.status == ScanStatus.CANCELLED.value:
        jobs_cancelled = sum(1 for j in scan.jobs if j.status == JobStatus.CANCELLED.value)
        jobs_terminal = sum(1 for j in scan.jobs if j.status in [
            JobStatus.COMPLETED.value, JobStatus.FAILED.value, JobStatus.TIMEOUT.value
        ])
        return ScanCancelResponse(
            scan_id=scan_uuid,
            status="cancelled",
            jobs_cancelled=jobs_cancelled,
            jobs_already_terminal=jobs_terminal,
        )

    # Cancel the scan
    now = datetime.now(timezone.utc)
    scan.status = ScanStatus.CANCELLED.value
    scan.completed_at = now

    jobs_cancelled = 0
    jobs_already_terminal = 0
    jobs_to_remove_from_redis = []

    for job in scan.jobs:
        if job.status in [JobStatus.QUEUED.value, JobStatus.ASSIGNED.value]:
            # Queued/assigned jobs -> cancelled immediately
            job.status = JobStatus.CANCELLED.value
            job.completed_at = now
            job.error_message = "Scan cancelled by user"
            jobs_cancelled += 1
            jobs_to_remove_from_redis.append((job.tool, str(job.job_id)))
        elif job.status == JobStatus.RUNNING.value:
            # Running jobs -> mark cancelled (worker will check and stop)
            job.status = JobStatus.CANCELLED.value
            job.completed_at = now
            job.error_message = "Scan cancelled by user"
            jobs_cancelled += 1
        elif job.status in [JobStatus.COMPLETED.value, JobStatus.FAILED.value, JobStatus.TIMEOUT.value]:
            # Already terminal - don't touch
            jobs_already_terminal += 1

    # Flush DB changes
    await session.flush()

    # Remove queued jobs from Redis (best effort, don't fail if Redis is down)
    try:
        redis = get_redis()
        for tool, job_id in jobs_to_remove_from_redis:
            queue_name = f"jobs:{tool}"
            # Get all items from queue, filter out cancelled job, and re-add
            # This is safer than LREM which might miss items with different serialization
            try:
                # Use LRANGE to get all items
                items = redis.lrange(queue_name, 0, -1)
                for item in items:
                    try:
                        payload = json.loads(item)
                        if payload.get("job_id") == job_id:
                            redis.lrem(queue_name, 1, item)
                    except json.JSONDecodeError:
                        continue
            except Exception:
                # Best effort - continue even if Redis cleanup fails
                pass
    except Exception:
        # Redis unavailable - jobs already cancelled in DB, worker will check
        pass

    return ScanCancelResponse(
        scan_id=scan_uuid,
        status="cancelled",
        jobs_cancelled=jobs_cancelled,
        jobs_already_terminal=jobs_already_terminal,
    )


# ============================================================
# Job List Endpoint
# ============================================================

class JobDetailResponse(BaseModel):
    """Detailed job response with timestamps and error info."""
    job_id: UUID
    tool: ToolName
    target: str
    status: JobStatus
    worker_id: Optional[str] = None
    queued_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None


class JobListResponse(BaseModel):
    """Response for job list endpoint."""
    scan_id: UUID
    jobs: List[JobDetailResponse]
    total: int


@router.get(
    "/{scan_id}/jobs",
    response_model=JobListResponse,
    responses={
        404: {"model": ErrorResponse},
    },
)
async def get_scan_jobs(
    scan_id: str,
    session: AsyncSession = Depends(get_session),
) -> JobListResponse:
    """Get all jobs for a scan with detailed information."""
    try:
        scan_uuid = UUID(scan_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid scan_id format: {scan_id}",
        )

    # Verify scan exists
    result = await session.execute(
        select(ScanModel).where(ScanModel.scan_id == scan_uuid)
    )
    scan = result.scalar_one_or_none()

    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan {scan_id} not found",
        )

    # Get all jobs for the scan
    jobs_result = await session.execute(
        select(JobModel)
        .where(JobModel.scan_id == scan_uuid)
        .order_by(JobModel.queued_at)
    )
    jobs = jobs_result.scalars().all()

    job_responses = [
        JobDetailResponse(
            job_id=job.job_id,
            tool=ToolName(job.tool),
            target=job.target,
            status=JobStatus(job.status),
            worker_id=job.worker_id,
            queued_at=job.queued_at,
            started_at=job.started_at,
            completed_at=job.completed_at,
            error_message=job.error_message,
        )
        for job in jobs
    ]

    return JobListResponse(
        scan_id=scan_uuid,
        jobs=job_responses,
        total=len(job_responses),
    )


# ============================================================
# Findings Summary Endpoint
# ============================================================

class FindingsSummaryResponse(BaseModel):
    """Response for findings summary endpoint."""
    scan_id: UUID
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    total: int = 0


@router.get(
    "/{scan_id}/findings/summary",
    response_model=FindingsSummaryResponse,
    responses={
        404: {"model": ErrorResponse},
    },
)
async def get_findings_summary(
    scan_id: str,
    session: AsyncSession = Depends(get_session),
) -> FindingsSummaryResponse:
    """Get findings count by severity for a scan."""
    try:
        scan_uuid = UUID(scan_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid scan_id format: {scan_id}",
        )

    # Verify scan exists
    result = await session.execute(
        select(ScanModel).where(ScanModel.scan_id == scan_uuid)
    )
    scan = result.scalar_one_or_none()

    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan {scan_id} not found",
        )

    # Get all job IDs for this scan
    jobs_result = await session.execute(
        select(JobModel.job_id).where(JobModel.scan_id == scan_uuid)
    )
    job_ids = [row[0] for row in jobs_result.all()]

    if not job_ids:
        return FindingsSummaryResponse(scan_id=scan_uuid)

    # Count findings by severity
    from sqlalchemy import func
    from models import FindingModel

    findings_result = await session.execute(
        select(
            FindingModel.severity,
            func.count(FindingModel.id).label("count")
        )
        .where(FindingModel.job_id.in_(job_ids))
        .group_by(FindingModel.severity)
    )

    severity_counts = {row[0].lower(): row[1] for row in findings_result.all()}

    return FindingsSummaryResponse(
        scan_id=scan_uuid,
        critical=severity_counts.get("critical", 0),
        high=severity_counts.get("high", 0),
        medium=severity_counts.get("medium", 0),
        low=severity_counts.get("low", 0),
        info=severity_counts.get("info", 0),
        total=sum(severity_counts.values()),
    )


# ============================================================
# Findings List Endpoint
# ============================================================

class FindingResponse(BaseModel):
    """Individual finding response."""
    id: int
    job_id: UUID
    tool: str
    severity: str
    title: str
    # Details from the JSON field - extracted for convenience
    description: Optional[str] = None
    evidence: Optional[str] = None
    # Full details dict for any additional fields
    details: Dict[str, Any] = {}
    created_at: datetime


class FindingsListResponse(BaseModel):
    """Response for findings list endpoint."""
    scan_id: UUID
    findings: List[FindingResponse]
    total: int
    # Summary counts for convenience
    summary: Dict[str, int] = {}


@router.get(
    "/{scan_id}/findings",
    response_model=FindingsListResponse,
    responses={
        404: {"model": ErrorResponse},
    },
)
async def get_scan_findings(
    scan_id: str,
    session: AsyncSession = Depends(get_session),
) -> FindingsListResponse:
    """
    Get all findings for a scan.

    Returns findings from all jobs in the scan, ordered by severity (critical first)
    and then by creation time.
    """
    try:
        scan_uuid = UUID(scan_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid scan_id format: {scan_id}",
        )

    # Verify scan exists
    result = await session.execute(
        select(ScanModel).where(ScanModel.scan_id == scan_uuid)
    )
    scan = result.scalar_one_or_none()

    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan {scan_id} not found",
        )

    # Get all job IDs for this scan
    jobs_result = await session.execute(
        select(JobModel.job_id, JobModel.target)
        .where(JobModel.scan_id == scan_uuid)
    )
    job_data = {row[0]: row[1] for row in jobs_result.all()}
    job_ids = list(job_data.keys())

    if not job_ids:
        return FindingsListResponse(
            scan_id=scan_uuid,
            findings=[],
            total=0,
            summary={},
        )

    # Fetch all findings for these jobs
    # Order by severity (using CASE for custom ordering) then by created_at
    from sqlalchemy import case
    from models import FindingModel

    severity_order = case(
        (FindingModel.severity == "critical", 1),
        (FindingModel.severity == "high", 2),
        (FindingModel.severity == "medium", 3),
        (FindingModel.severity == "low", 4),
        (FindingModel.severity == "info", 5),
        else_=6
    )

    findings_result = await session.execute(
        select(FindingModel)
        .where(FindingModel.job_id.in_(job_ids))
        .order_by(severity_order, FindingModel.created_at.desc())
    )
    findings = findings_result.scalars().all()

    # Build response with extracted details
    finding_responses = []
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    for f in findings:
        # Extract common fields from details JSON
        details = f.details or {}
        description = details.get("description") or details.get("solution") or None
        evidence = details.get("evidence") or details.get("matched_at") or details.get("host") or None

        finding_responses.append(FindingResponse(
            id=f.id,
            job_id=f.job_id,
            tool=f.tool,
            severity=f.severity,
            title=f.title,
            description=description,
            evidence=evidence,
            details=details,
            created_at=f.created_at,
        ))

        # Count by severity
        sev = f.severity.lower()
        if sev in summary:
            summary[sev] += 1

    return FindingsListResponse(
        scan_id=scan_uuid,
        findings=finding_responses,
        total=len(finding_responses),
        summary=summary,
    )


# ============================================================
# Scan Progress Endpoint
# ============================================================

@router.get(
    "/{scan_id}/progress",
    response_model=ScanProgressResponse,
    responses={
        404: {"model": ErrorResponse},
    },
)
async def get_scan_progress(
    scan_id: str,
    session: AsyncSession = Depends(get_session),
) -> ScanProgressResponse:
    """
    Get real-time progress information for a scan.

    Returns aggregated job status data for polling-based progress updates.
    Safe for frequent polling - no heavy joins.
    """
    try:
        scan_uuid = UUID(scan_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid scan_id format: {scan_id}",
        )

    # Verify scan exists and get status
    result = await session.execute(
        select(ScanModel).where(ScanModel.scan_id == scan_uuid)
    )
    scan = result.scalar_one_or_none()

    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan {scan_id} not found",
        )

    # Aggregate job status counts
    from sqlalchemy import func

    jobs_result = await session.execute(
        select(
            JobModel.status,
            func.count(JobModel.job_id).label("count")
        )
        .where(JobModel.scan_id == scan_uuid)
        .group_by(JobModel.status)
    )

    # Build jobs_by_status dictionary
    jobs_by_status = {}
    total_jobs = 0
    completed_jobs = 0

    for row in jobs_result.all():
        status_value = row[0]
        count = row[1]
        jobs_by_status[status_value] = count
        total_jobs += count

        # Count completed jobs (including failed/timeout for progress calc)
        if status_value in [JobStatus.COMPLETED.value, JobStatus.FAILED.value, JobStatus.TIMEOUT.value, JobStatus.CANCELLED.value]:
            completed_jobs += count

    # Get list of currently running tools (unique)
    running_tools_result = await session.execute(
        select(JobModel.tool.distinct())
        .where(JobModel.scan_id == scan_uuid)
        .where(JobModel.status == JobStatus.RUNNING.value)
    )
    running_tools = [row[0] for row in running_tools_result.all()]

    # Calculate progress percentage
    if total_jobs > 0:
        progress_percent = int((completed_jobs / total_jobs) * 100)
    else:
        progress_percent = 0

    return ScanProgressResponse(
        scan_id=scan_uuid,
        scan_status=scan.status,
        total_jobs=total_jobs,
        jobs_by_status=jobs_by_status,
        running_tools=running_tools,
        completed_jobs=completed_jobs,
        progress_percent=progress_percent,
    )
