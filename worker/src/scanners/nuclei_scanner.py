import json
import os
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from logger import logger


PRESETS: Dict[str, List[str]] = {
    "quick": ["-severity", "high,critical"],
    "standard": ["-severity", "medium,high,critical"],
    "full": ["-severity", "low,medium,high,critical"],
}

OUTPUT_DIR = "/app/output"
TEMPLATES_DIR = os.environ.get("NUCLEI_TEMPLATES", "/opt/nuclei-templates")


@dataclass
class NucleiFinding:
    template_id: str
    name: str
    severity: str
    matched_at: str
    matcher_name: Optional[str]
    extracted_results: Optional[List[str]]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id,
            "name": self.name,
            "severity": self.severity,
            "matched_at": self.matched_at,
            "matcher_name": self.matcher_name,
            "extracted_results": self.extracted_results,
        }


@dataclass
class NucleiResult:
    success: bool
    target: str
    findings: List[NucleiFinding]
    raw_output_path: Optional[str]
    error: Optional[str]
    exit_code: Optional[int]
    duration_seconds: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "target": self.target,
            "findings": [f.to_dict() for f in self.findings],
            "findings_count": len(self.findings),
            "raw_output_path": self.raw_output_path,
            "error": self.error,
            "exit_code": self.exit_code,
            "duration_seconds": self.duration_seconds,
        }


class NucleiScanner:
    def __init__(self):
        os.makedirs(OUTPUT_DIR, exist_ok=True)

    def execute(
        self,
        job_id: str,
        target: str,
        preset: str = "standard",
        timeout_seconds: int = 3600,
    ) -> NucleiResult:
        start_time = datetime.now(timezone.utc)

        if preset not in PRESETS:
            logger.warn(f"Unknown preset '{preset}', falling back to 'standard'", job_id=job_id)
            preset = "standard"

        output_file = os.path.join(OUTPUT_DIR, f"{job_id}.jsonl")
        cmd = self._build_command(target, preset, output_file)

        logger.info("Starting Nuclei scan", job_id=job_id, target=target, preset=preset, timeout=timeout_seconds, templates_dir=TEMPLATES_DIR)

        try:
            result = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=timeout_seconds)
            duration = (datetime.now(timezone.utc) - start_time).total_seconds()

            if result.returncode != 0 and not os.path.exists(output_file):
                logger.error("Nuclei exited with non-zero code and no output", job_id=job_id, exit_code=result.returncode, stderr=result.stderr[:500] if result.stderr else None)
                return NucleiResult(success=False, target=target, findings=[], raw_output_path=None, error=result.stderr[:500] if result.stderr else f"Exit code: {result.returncode}", exit_code=result.returncode, duration_seconds=duration)

            findings = self._parse_jsonl_output(output_file, job_id)
            severity_counts = {}
            for f in findings:
                sev = f.severity.lower()
                severity_counts[sev] = severity_counts.get(sev, 0) + 1

            logger.info("Nuclei scan completed", job_id=job_id, target=target, findings_count=len(findings), severity_breakdown=severity_counts, duration_seconds=f"{duration:.2f}")

            return NucleiResult(success=True, target=target, findings=findings, raw_output_path=output_file, error=None, exit_code=result.returncode, duration_seconds=duration)

        except subprocess.TimeoutExpired:
            duration = (datetime.now(timezone.utc) - start_time).total_seconds()
            logger.error("Nuclei scan timed out", job_id=job_id, target=target, timeout=timeout_seconds)
            findings = []
            if os.path.exists(output_file):
                findings = self._parse_jsonl_output(output_file, job_id)
            return NucleiResult(success=False, target=target, findings=findings, raw_output_path=output_file if os.path.exists(output_file) else None, error=f"Timeout after {timeout_seconds} seconds", exit_code=None, duration_seconds=duration)

        except FileNotFoundError:
            duration = (datetime.now(timezone.utc) - start_time).total_seconds()
            logger.error("Nuclei binary not found", job_id=job_id)
            return NucleiResult(success=False, target=target, findings=[], raw_output_path=None, error="Nuclei binary not found in PATH", exit_code=None, duration_seconds=duration)

        except Exception as e:
            duration = (datetime.now(timezone.utc) - start_time).total_seconds()
            logger.error("Nuclei execution failed", job_id=job_id, error=str(e))
            return NucleiResult(success=False, target=target, findings=[], raw_output_path=None, error=str(e), exit_code=None, duration_seconds=duration)

    def _build_command(self, target: str, preset: str, output_file: str) -> List[str]:
        cmd = ["nuclei", "-u", target, "-jsonl", "-no-color", "-silent", "-no-update-templates", "-disable-update-check"]
        if os.path.isdir(TEMPLATES_DIR):
            cmd.extend(["-t", TEMPLATES_DIR])
        cmd.extend(PRESETS[preset])
        cmd.extend(["-o", output_file])
        return cmd

    def _parse_jsonl_output(self, jsonl_path: str, job_id: str) -> List[NucleiFinding]:
        findings: List[NucleiFinding] = []
        if not os.path.exists(jsonl_path):
            logger.warn("Nuclei JSONL output file not found", job_id=job_id, path=jsonl_path)
            return findings

        try:
            with open(jsonl_path, "r", encoding="utf-8", errors="ignore") as f:
                for line_num, line in enumerate(f, start=1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                        finding = self._parse_finding(data)
                        if finding:
                            findings.append(finding)
                    except json.JSONDecodeError as e:
                        logger.warn("Failed to parse JSONL line", job_id=job_id, line_num=line_num, error=str(e))
                        continue
            return findings
        except Exception as e:
            logger.error("Error reading Nuclei JSONL output", job_id=job_id, error=str(e))
            return findings

    def _parse_finding(self, data: Dict[str, Any]) -> Optional[NucleiFinding]:
        template_id = data.get("template-id") or data.get("templateID", "")
        info = data.get("info", {})
        name = info.get("name", template_id)
        severity = info.get("severity", "unknown")
        matched_at = data.get("matched-at") or data.get("matched", "")
        matcher_name = data.get("matcher-name") or data.get("matcher_name")
        extracted = data.get("extracted-results") or data.get("extracted_results")
        if extracted and not isinstance(extracted, list):
            extracted = [str(extracted)]

        if not template_id and not matched_at:
            return None

        return NucleiFinding(template_id=template_id, name=name, severity=severity, matched_at=matched_at, matcher_name=matcher_name, extracted_results=extracted)


nuclei_scanner = NucleiScanner()
