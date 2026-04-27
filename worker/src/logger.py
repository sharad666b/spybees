import sys
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from config import config


class Logger:
    def __init__(self, worker_id: str):
        self.worker_id = worker_id

    def _format(self, level: str, message: str, **kwargs: Any) -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        parts = [f"[{timestamp}]", f"[{level.upper():5}]", f"[{self.worker_id}]", message]
        if kwargs:
            extras = " ".join(f"{k}={v}" for k, v in kwargs.items())
            parts.append(f"| {extras}")
        return " ".join(parts)

    def info(self, message: str, **kwargs: Any) -> None:
        print(self._format("info", message, **kwargs), file=sys.stdout, flush=True)

    def error(self, message: str, **kwargs: Any) -> None:
        print(self._format("error", message, **kwargs), file=sys.stderr, flush=True)

    def debug(self, message: str, **kwargs: Any) -> None:
        print(self._format("debug", message, **kwargs), file=sys.stdout, flush=True)

    def warn(self, message: str, **kwargs: Any) -> None:
        print(self._format("warn", message, **kwargs), file=sys.stdout, flush=True)

    def job_lifecycle(
        self,
        job_id: str,
        status: str,
        tool: Optional[str] = None,
        target: Optional[str] = None,
        duration_ms: Optional[int] = None,
        error: Optional[str] = None,
    ) -> None:
        kwargs: Dict[str, Any] = {"job_id": job_id, "status": status}
        if tool:
            kwargs["tool"] = tool
        if target:
            kwargs["target"] = target
        if duration_ms is not None:
            kwargs["duration_ms"] = duration_ms
        if error:
            kwargs["error"] = error
        self.info(f"Job {status}", **kwargs)


logger = Logger(config.worker_id)
