from enum import Enum
from datetime import datetime, timezone
from typing import Dict, Any, Optional
from dataclasses import dataclass


class JobStatus(str, Enum):
    QUEUED = "queued"
    ASSIGNED = "assigned"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


@dataclass
class JobState:
    job_id: str
    scan_id: str
    tool: str
    target: str
    status: JobStatus
    worker_id: str
    queued_at: datetime
    assigned_at: Optional[datetime] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    result: Optional[Dict[str, Any]] = None


class JobStateStore:
    def __init__(self):
        self._jobs: Dict[str, JobState] = {}

    def add(self, job: JobState) -> None:
        self._jobs[job.job_id] = job

    def get(self, job_id: str) -> Optional[JobState]:
        return self._jobs.get(job_id)

    def update_status(
        self,
        job_id: str,
        status: JobStatus,
        error_message: Optional[str] = None,
        result: Optional[Dict[str, Any]] = None,
    ) -> Optional[JobState]:
        job = self._jobs.get(job_id)
        if not job:
            return None
        now = datetime.now(timezone.utc)
        job.status = status
        if status == JobStatus.ASSIGNED:
            job.assigned_at = now
        elif status == JobStatus.RUNNING:
            job.started_at = now
        elif status in [JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.TIMEOUT, JobStatus.CANCELLED]:
            job.completed_at = now
            if error_message:
                job.error_message = error_message
            if result:
                job.result = result
        return job

    def list_all(self) -> Dict[str, JobState]:
        return self._jobs.copy()

    def count_by_status(self) -> Dict[str, int]:
        counts = {}
        for job in self._jobs.values():
            status = job.status.value
            counts[status] = counts.get(status, 0) + 1
        return counts


job_store = JobStateStore()
