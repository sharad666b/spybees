import asyncio
import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class ScanResult:
    tool: str
    target: str
    raw_output: str = ""
    findings: list = field(default_factory=list)
    error: str = ""


class BaseScanner(ABC):
    name: str = ""
    binary: str = ""

    def is_available(self) -> bool:
        return bool(shutil.which(self.binary))

    @abstractmethod
    def build_command(self, target: str) -> list[str]:
        ...

    @abstractmethod
    def parse_output(self, raw: str, target: str) -> list[dict]:
        ...

    async def run(self, target: str, timeout: int = 300) -> ScanResult:
        if not self.is_available():
            return ScanResult(self.name, target, error=f"{self.binary} not found in PATH")

        cmd = self.build_command(target)
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            raw = stdout.decode(errors="replace")
            findings = self.parse_output(raw, target)
            return ScanResult(self.name, target, raw_output=raw, findings=findings)
        except asyncio.TimeoutError:
            return ScanResult(self.name, target, error=f"Timed out after {timeout}s")
        except Exception as exc:
            return ScanResult(self.name, target, error=str(exc))
