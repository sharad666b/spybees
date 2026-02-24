import os
from typing import List


class WorkerConfig:
    def __init__(self):
        self.worker_id: str = os.environ.get("WORKER_ID", "worker-unknown")
        self.redis_url: str = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
        self.queues: List[str] = self._parse_queues()
        self.job_timeout: int = int(os.environ.get("JOB_TIMEOUT", "3600"))
        self.health_port: int = int(os.environ.get("HEALTH_PORT", "8001"))
        self.brpop_timeout: int = int(os.environ.get("BRPOP_TIMEOUT", "5"))

    def _parse_queues(self) -> List[str]:
        queues_str = os.environ.get("WORKER_QUEUES", "")
        if not queues_str:
            return ["jobs:default"]
        return [q.strip() for q in queues_str.split(",") if q.strip()]


config = WorkerConfig()
