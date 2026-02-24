from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from uuid import UUID

from sqlalchemy.orm import Session

from logger import logger
from models import JobModel, FindingModel, ScanModel
from db import get_session


# ============================================================
# Scan Status Constants
# ============================================================
# These must match the ScanStatus enum in the API schemas

class ScanStatusValues:
    """Scan status string values for database operations."""
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    COMPLETED_WITH_ERRORS = "completed_with_errors"
    COMPLETED_WITH_TIMEOUTS = "completed_with_timeouts"
    FAILED = "failed"
    CANCELLED = "cancelled"


class JobStatusValues:
    """Job status string values for status checks."""
    QUEUED = "queued"
    ASSIGNED = "assigned"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"

    # Terminal states (job is done)
    TERMINAL = {COMPLETED, FAILED, TIMEOUT, CANCELLED}

    # Active states (job is in progress)
    ACTIVE = {ASSIGNED, RUNNING}


class JobPersistence:
    def update_job_status(
        self,
        job_id: str,
        status: str,
        worker_id: Optional[str] = None,
        started_at: Optional[datetime] = None,
        completed_at: Optional[datetime] = None,
        error_message: Optional[str] = None,
    ) -> bool:
        try:
            with get_session() as session:
                job = session.query(JobModel).filter(JobModel.job_id == UUID(job_id)).first()
                if not job:
                    logger.warn(f"Job not found in database", job_id=job_id)
                    return False

                job.status = status
                if worker_id:
                    job.worker_id = worker_id
                if started_at:
                    job.started_at = started_at
                if completed_at:
                    job.completed_at = completed_at
                if error_message:
                    job.error_message = error_message

                # Re-evaluate scan status after every job update
                self._update_scan_status(session, job.scan_id)
                logger.debug("Job status updated in database", job_id=job_id, status=status)
                return True
        except Exception as e:
            logger.error("Failed to update job status in database", job_id=job_id, error=str(e))
            return False

    def _update_scan_status(self, session: Session, scan_id: UUID) -> None:
        """
        Derive scan status from job statuses.

        This is the SINGLE SOURCE OF TRUTH for scan status.
        Scan status is ALWAYS computed from job statuses, never guessed.

        Rules:
            1. If any job is active (assigned/running) → scan is running
            2. If all jobs are in terminal state:
               - All completed → completed
               - Any timeout → completed_with_timeouts
               - Some completed + some failed → completed_with_errors
               - All failed → failed
            3. First job to start → scan transitions from queued to running

        Examples:
            Jobs: [completed, completed, completed]
            → Scan: completed

            Jobs: [completed, completed, failed]
            → Scan: completed_with_errors

            Jobs: [completed, timeout, failed]
            → Scan: completed_with_timeouts

            Jobs: [failed, failed, failed]
            → Scan: failed

            Jobs: [completed, running, queued]
            → Scan: running
        """
        scan = session.query(ScanModel).filter(ScanModel.scan_id == scan_id).first()
        if not scan:
            return

        # Don't modify cancelled scans
        if scan.status == ScanStatusValues.CANCELLED:
            return

        jobs = session.query(JobModel).filter(JobModel.scan_id == scan_id).all()
        if not jobs:
            return

        # Count jobs by status category
        total = len(jobs)
        completed_count = sum(1 for j in jobs if j.status == JobStatusValues.COMPLETED)
        failed_count = sum(1 for j in jobs if j.status == JobStatusValues.FAILED)
        timeout_count = sum(1 for j in jobs if j.status == JobStatusValues.TIMEOUT)
        cancelled_count = sum(1 for j in jobs if j.status == JobStatusValues.CANCELLED)
        active_count = sum(1 for j in jobs if j.status in JobStatusValues.ACTIVE)

        terminal_count = completed_count + failed_count + timeout_count + cancelled_count
        now = datetime.now(timezone.utc)

        # Determine new scan status
        if terminal_count == total:
            # All jobs are in terminal state - scan is complete
            new_status = self._derive_final_status(
                completed_count=completed_count,
                failed_count=failed_count,
                timeout_count=timeout_count,
                total=total,
            )
            if scan.status != new_status:
                scan.status = new_status
                scan.completed_at = now
                logger.info(
                    "Scan completed",
                    scan_id=str(scan_id),
                    status=new_status,
                    completed=completed_count,
                    failed=failed_count,
                    timeout=timeout_count,
                )

        elif active_count > 0 or completed_count > 0 or failed_count > 0 or timeout_count > 0:
            # At least one job has started - scan is running
            if scan.status == ScanStatusValues.QUEUED:
                scan.status = ScanStatusValues.RUNNING
                scan.started_at = now
                logger.info("Scan started", scan_id=str(scan_id))

    def _derive_final_status(
        self,
        completed_count: int,
        failed_count: int,
        timeout_count: int,
        total: int,
    ) -> str:
        """
        Derive final scan status from job counts.

        Priority:
            1. Any timeout → completed_with_timeouts
            2. All failed → failed
            3. Some completed + some failed → completed_with_errors
            4. All completed → completed

        Args:
            completed_count: Number of successfully completed jobs
            failed_count: Number of failed jobs
            timeout_count: Number of timed out jobs
            total: Total number of jobs

        Returns:
            Final scan status string
        """
        # Priority 1: Any timeout
        if timeout_count > 0:
            return ScanStatusValues.COMPLETED_WITH_TIMEOUTS

        # Priority 2: All failed
        if failed_count == total:
            return ScanStatusValues.FAILED

        # Priority 3: Mixed results (some completed, some failed)
        if completed_count > 0 and failed_count > 0:
            return ScanStatusValues.COMPLETED_WITH_ERRORS

        # Priority 4: All completed
        if completed_count == total:
            return ScanStatusValues.COMPLETED

        # Fallback (shouldn't happen if terminal_count == total)
        return ScanStatusValues.COMPLETED_WITH_ERRORS

    def is_job_cancelled(self, job_id: str) -> bool:
        """
        Check if a job has been cancelled.

        Used by worker to check cancellation status before/during execution.
        This allows graceful cancellation without killing threads.

        Returns:
            True if job status is 'cancelled', False otherwise
        """
        try:
            with get_session() as session:
                job = session.query(JobModel).filter(JobModel.job_id == UUID(job_id)).first()
                if not job:
                    return False
                return job.status == JobStatusValues.CANCELLED
        except Exception as e:
            logger.error("Failed to check job cancellation status", job_id=job_id, error=str(e))
            return False

    def is_scan_cancelled(self, scan_id: str) -> bool:
        """
        Check if a scan has been cancelled.

        Used by worker to check scan-level cancellation.

        Returns:
            True if scan status is 'cancelled', False otherwise
        """
        try:
            with get_session() as session:
                scan = session.query(ScanModel).filter(ScanModel.scan_id == UUID(scan_id)).first()
                if not scan:
                    return False
                return scan.status == ScanStatusValues.CANCELLED
        except Exception as e:
            logger.error("Failed to check scan cancellation status", scan_id=scan_id, error=str(e))
            return False

    def save_findings(
        self,
        job_id: str,
        tool: str,
        findings: List[Dict[str, Any]],
        raw_output_path: Optional[str] = None,
    ) -> int:
        if not findings:
            return 0

        try:
            with get_session() as session:
                job_uuid = UUID(job_id)
                now = datetime.now(timezone.utc)
                saved_count = 0

                for finding_data in findings:
                    finding = FindingModel(
                        job_id=job_uuid,
                        tool=tool,
                        severity=finding_data.get("severity", "info"),
                        title=finding_data.get("title", finding_data.get("name", "Unknown")),
                        details=finding_data,
                        raw_output_path=raw_output_path,
                        created_at=now,
                    )
                    session.add(finding)
                    saved_count += 1

                logger.info("Findings saved to database", job_id=job_id, tool=tool, count=saved_count)
                return saved_count
        except Exception as e:
            logger.error("Failed to save findings to database", job_id=job_id, error=str(e))
            return 0


job_persistence = JobPersistence()
