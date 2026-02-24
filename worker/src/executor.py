import json
import random
import time
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List

from config import config
from logger import logger
from job_state import JobState, JobStatus, job_store
from persistence import job_persistence
from scanners.nmap_scanner import nmap_scanner
from scanners.nuclei_scanner import nuclei_scanner
from scanners.openvas_scanner import openvas_scanner
from credential_resolver import credential_resolver, ResolvedCredential, CredentialResolutionError


class JobExecutor:
    def __init__(self):
        self.worker_id = config.worker_id

    def parse_job_payload(self, raw_payload: str) -> Optional[Dict[str, Any]]:
        try:
            payload = json.loads(raw_payload)
            required_fields = ["job_id", "scan_id", "tool", "target"]
            for field in required_fields:
                if field not in payload:
                    logger.error(f"Missing required field: {field}")
                    return None
            return payload
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse job payload", error=str(e))
            return None

    def create_job_state(self, payload: Dict[str, Any]) -> JobState:
        queued_at_str = payload.get("queued_at")
        if queued_at_str:
            try:
                queued_at = datetime.fromisoformat(queued_at_str.replace("Z", "+00:00"))
            except ValueError:
                queued_at = datetime.now(timezone.utc)
        else:
            queued_at = datetime.now(timezone.utc)

        job = JobState(
            job_id=payload["job_id"],
            scan_id=payload["scan_id"],
            tool=payload["tool"],
            target=payload["target"],
            status=JobStatus.ASSIGNED,
            worker_id=self.worker_id,
            queued_at=queued_at,
            assigned_at=datetime.now(timezone.utc),
        )
        job_store.add(job)
        return job

    def _resolve_credentials_for_target(
        self,
        payload: Dict[str, Any],
        target: str,
    ) -> List[ResolvedCredential]:
        """
        Resolve credentials and filter to only those matching the target scope.

        Behavior:
            - If no credential_ids in payload: returns []
            - If credentials exist but none match target: returns [], logs warning
            - If credentials match target: returns matching credentials

        Does NOT fail if credentials don't match - scan runs unauthenticated.

        Examples:
            # Payload with credentials scoped to example.com
            >>> _resolve_credentials_for_target(
            ...     {"credential_ids": ["uuid1"], "target": "api.example.com"},
            ...     "api.example.com"
            ... )
            [ResolvedCredential(scope="*.example.com")]

            # Credentials don't match target - returns empty, scan runs unauthenticated
            >>> _resolve_credentials_for_target(
            ...     {"credential_ids": ["uuid1"], "target": "other.com"},
            ...     "other.com"
            ... )
            []  # Warning logged, but job continues
        """
        credential_ids = payload.get("credential_ids", [])
        if not credential_ids:
            return []
        return credential_resolver.resolve_for_target(credential_ids, target)

    def execute(self, payload: Dict[str, Any]) -> bool:
        job = self.create_job_state(payload)
        logger.job_lifecycle(job_id=job.job_id, status="assigned", tool=job.tool, target=job.target)

        # Check if scan/job was cancelled before we start
        if job_persistence.is_scan_cancelled(job.scan_id) or job_persistence.is_job_cancelled(job.job_id):
            logger.info("Job skipped - scan/job cancelled", job_id=job.job_id, scan_id=job.scan_id)
            job_store.update_status(job.job_id, JobStatus.FAILED, error_message="Cancelled before start")
            return False

        job_store.update_status(job.job_id, JobStatus.RUNNING)
        start_time = time.time()

        job_persistence.update_job_status(
            job_id=job.job_id,
            status=JobStatus.RUNNING.value,
            worker_id=self.worker_id,
            started_at=datetime.now(timezone.utc),
        )

        logger.job_lifecycle(job_id=job.job_id, status="running", tool=job.tool, target=job.target)

        try:
            target_credentials = self._resolve_credentials_for_target(payload, job.target)
            credential_ids = payload.get("credential_ids", [])

            if credential_ids and target_credentials:
                logger.info(
                    "Credentials matched for target",
                    job_id=job.job_id,
                    target=job.target,
                    matched_count=len(target_credentials),
                )
            elif credential_ids and not target_credentials:
                logger.warn(
                    "Running scan UNAUTHENTICATED - no credentials matched target scope",
                    job_id=job.job_id,
                    target=job.target,
                    total_credentials=len(credential_ids),
                )
        except CredentialResolutionError as e:
            elapsed_ms = int((time.time() - start_time) * 1000)
            completed_at = datetime.now(timezone.utc)
            error_msg = f"Credential resolution failed: {e}"
            job_store.update_status(job.job_id, JobStatus.FAILED, error_message=error_msg)
            job_persistence.update_job_status(job_id=job.job_id, status=JobStatus.FAILED.value, completed_at=completed_at, error_message=error_msg)
            logger.job_lifecycle(job_id=job.job_id, status="failed", tool=job.tool, target=job.target, duration_ms=elapsed_ms, error=error_msg)
            return False

        tool = payload.get("tool", "").lower()

        if tool == "nmap":
            return self._execute_nmap(job, payload, start_time, target_credentials)
        elif tool == "nuclei":
            return self._execute_nuclei(job, payload, start_time, target_credentials)
        elif tool == "openvas":
            return self._execute_openvas(job, payload, start_time, target_credentials)
        else:
            return self._execute_simulated(job, start_time, target_credentials)

    def _execute_nmap(self, job: JobState, payload: Dict[str, Any], start_time: float, credentials: List[ResolvedCredential]) -> bool:
        preset = payload.get("preset", "standard")
        timeout = payload.get("timeout_seconds", config.job_timeout)

        # TODO: Pass credentials to scanner when nmap auth support is added
        result = nmap_scanner.execute(job_id=job.job_id, target=job.target, preset=preset, timeout_seconds=timeout)
        elapsed_ms = int((time.time() - start_time) * 1000)
        completed_at = datetime.now(timezone.utc)

        if result.success:
            open_ports = [p for p in result.ports if p.state == "open"]
            findings_count = len(open_ports)
            findings = [
                {"title": f"Open port {p.port}/{p.protocol}", "severity": "info", "port": p.port, "protocol": p.protocol, "service": p.service, "version": p.version, "state": p.state}
                for p in open_ports
            ]
            job_persistence.save_findings(job_id=job.job_id, tool="nmap", findings=findings, raw_output_path=result.raw_output_path)
            job_store.update_status(job.job_id, JobStatus.COMPLETED, result={"simulated": False, "findings_count": findings_count, "ports": result.to_dict()["ports"], "raw_output_path": result.raw_output_path})
            job_persistence.update_job_status(job_id=job.job_id, status=JobStatus.COMPLETED.value, completed_at=completed_at)
            logger.job_lifecycle(job_id=job.job_id, status="completed", tool=job.tool, target=job.target, duration_ms=elapsed_ms)
            return True
        else:
            is_timeout = result.error and "Timeout" in result.error
            status = JobStatus.TIMEOUT if is_timeout else JobStatus.FAILED
            job_store.update_status(job.job_id, status, error_message=result.error)
            job_persistence.update_job_status(job_id=job.job_id, status=status.value, completed_at=completed_at, error_message=result.error)
            logger.job_lifecycle(job_id=job.job_id, status=status.value, tool=job.tool, target=job.target, duration_ms=elapsed_ms, error=result.error)
            return False

    def _execute_nuclei(self, job: JobState, payload: Dict[str, Any], start_time: float, credentials: List[ResolvedCredential]) -> bool:
        preset = payload.get("preset", "standard")
        timeout = payload.get("timeout_seconds", config.job_timeout)

        # TODO: Pass credentials to scanner when nuclei auth support is added
        result = nuclei_scanner.execute(job_id=job.job_id, target=job.target, preset=preset, timeout_seconds=timeout)
        elapsed_ms = int((time.time() - start_time) * 1000)
        completed_at = datetime.now(timezone.utc)

        if result.success:
            findings_count = len(result.findings)
            findings = [
                {"title": f.name, "name": f.name, "severity": f.severity, "template_id": f.template_id, "matched_at": f.matched_at, "matcher_name": f.matcher_name, "extracted_results": f.extracted_results}
                for f in result.findings
            ]
            job_persistence.save_findings(job_id=job.job_id, tool="nuclei", findings=findings, raw_output_path=result.raw_output_path)

            severity_counts = {}
            for f in result.findings:
                sev = f.severity.lower()
                severity_counts[sev] = severity_counts.get(sev, 0) + 1

            job_store.update_status(job.job_id, JobStatus.COMPLETED, result={"simulated": False, "findings_count": findings_count, "findings": [f.to_dict() for f in result.findings], "severity_counts": severity_counts, "raw_output_path": result.raw_output_path})
            job_persistence.update_job_status(job_id=job.job_id, status=JobStatus.COMPLETED.value, completed_at=completed_at)
            logger.job_lifecycle(job_id=job.job_id, status="completed", tool=job.tool, target=job.target, duration_ms=elapsed_ms)
            return True
        else:
            is_timeout = result.error and "Timeout" in result.error
            status = JobStatus.TIMEOUT if is_timeout else JobStatus.FAILED
            partial_findings = len(result.findings) if result.findings else 0

            if partial_findings > 0:
                findings = [
                    {"title": f.name, "name": f.name, "severity": f.severity, "template_id": f.template_id, "matched_at": f.matched_at, "matcher_name": f.matcher_name, "extracted_results": f.extracted_results}
                    for f in result.findings
                ]
                job_persistence.save_findings(job_id=job.job_id, tool="nuclei", findings=findings, raw_output_path=result.raw_output_path)

            job_store.update_status(job.job_id, status, error_message=result.error, result={"simulated": False, "findings_count": partial_findings, "findings": [f.to_dict() for f in result.findings] if result.findings else [], "raw_output_path": result.raw_output_path, "partial": True} if partial_findings > 0 else None)
            job_persistence.update_job_status(job_id=job.job_id, status=status.value, completed_at=completed_at, error_message=result.error)
            logger.job_lifecycle(job_id=job.job_id, status=status.value, tool=job.tool, target=job.target, duration_ms=elapsed_ms, error=result.error)
            return False

    def _execute_openvas(self, job: JobState, payload: Dict[str, Any], start_time: float, credentials: List[ResolvedCredential]) -> bool:
        """
        Execute OpenVAS vulnerability scan.

        Supports:
            - Unauthenticated scanning (credentials=[])
            - Authenticated scanning with SSH credentials
            - Long-running scans with status polling

        Credential Mapping:
            - ssh type -> SSH credential in GVM
            - http_basic -> Not directly used by OpenVAS
            - token -> Not directly used by OpenVAS
            - api_key -> Not directly used by OpenVAS

        Flow:
            1. Pass credentials to OpenVAS scanner
            2. Scanner creates temporary GVM credentials
            3. Scanner polls until completion
            4. Results parsed and saved
            5. GVM objects cleaned up (credentials deleted)
        """
        preset = payload.get("preset", "standard")
        # OpenVAS scans can take hours - use extended timeout
        timeout = payload.get("timeout_seconds", 21600)  # 6 hours default

        # Execute OpenVAS scan with resolved credentials
        # Note: OpenVAS scanner handles credential mapping internally
        result = openvas_scanner.execute(
            job_id=job.job_id,
            target=job.target,
            preset=preset,
            timeout_seconds=timeout,
            credentials=credentials,
        )

        elapsed_ms = int((time.time() - start_time) * 1000)
        completed_at = datetime.now(timezone.utc)

        if result.success:
            findings_count = len(result.findings)

            # Convert OpenVAS findings to persistence format
            findings = [
                {
                    "title": f.name,
                    "severity": f.severity,
                    "nvt_oid": f.nvt_oid,
                    "cvss_score": f.cvss_score,
                    "description": f.description,
                    "solution": f.solution,
                    "host": f.host,
                    "port": f.port,
                    "references": f.references,
                }
                for f in result.findings
            ]

            job_persistence.save_findings(
                job_id=job.job_id,
                tool="openvas",
                findings=findings,
                raw_output_path=result.raw_output_path,
            )

            # Count by severity for summary
            severity_counts = {}
            for f in result.findings:
                sev = f.severity.lower()
                severity_counts[sev] = severity_counts.get(sev, 0) + 1

            job_store.update_status(
                job.job_id,
                JobStatus.COMPLETED,
                result={
                    "simulated": False,
                    "findings_count": findings_count,
                    "severity_counts": severity_counts,
                    "authenticated": result.authenticated,
                    "raw_output_path": result.raw_output_path,
                },
            )
            job_persistence.update_job_status(
                job_id=job.job_id,
                status=JobStatus.COMPLETED.value,
                completed_at=completed_at,
            )
            logger.job_lifecycle(
                job_id=job.job_id,
                status="completed",
                tool=job.tool,
                target=job.target,
                duration_ms=elapsed_ms,
                findings_count=findings_count,
                authenticated=result.authenticated,
            )
            return True
        else:
            is_timeout = result.error and "timed out" in result.error.lower()
            status = JobStatus.TIMEOUT if is_timeout else JobStatus.FAILED

            job_store.update_status(job.job_id, status, error_message=result.error)
            job_persistence.update_job_status(
                job_id=job.job_id,
                status=status.value,
                completed_at=completed_at,
                error_message=result.error,
            )
            logger.job_lifecycle(
                job_id=job.job_id,
                status=status.value,
                tool=job.tool,
                target=job.target,
                duration_ms=elapsed_ms,
                error=result.error,
            )
            return False

    def _execute_simulated(self, job: JobState, start_time: float, credentials: List[ResolvedCredential]) -> bool:
        try:
            sleep_time = random.uniform(1.0, 3.0)
            logger.debug(f"Simulating {job.tool} execution", job_id=job.job_id, target=job.target, sleep_seconds=f"{sleep_time:.2f}", credential_count=len(credentials))
            time.sleep(sleep_time)

            success_rate = 0.95
            success = random.random() < success_rate
            elapsed_ms = int((time.time() - start_time) * 1000)
            completed_at = datetime.now(timezone.utc)

            if success:
                job_store.update_status(job.job_id, JobStatus.COMPLETED, result={"simulated": True, "findings_count": 0})
                job_persistence.update_job_status(job_id=job.job_id, status=JobStatus.COMPLETED.value, completed_at=completed_at)
                logger.job_lifecycle(job_id=job.job_id, status="completed", tool=job.tool, target=job.target, duration_ms=elapsed_ms)
                return True
            else:
                job_store.update_status(job.job_id, JobStatus.FAILED, error_message="Simulated failure")
                job_persistence.update_job_status(job_id=job.job_id, status=JobStatus.FAILED.value, completed_at=completed_at, error_message="Simulated failure")
                logger.job_lifecycle(job_id=job.job_id, status="failed", tool=job.tool, target=job.target, duration_ms=elapsed_ms, error="Simulated failure")
                return False
        except Exception as e:
            elapsed_ms = int((time.time() - start_time) * 1000)
            completed_at = datetime.now(timezone.utc)
            job_store.update_status(job.job_id, JobStatus.FAILED, error_message=str(e))
            job_persistence.update_job_status(job_id=job.job_id, status=JobStatus.FAILED.value, completed_at=completed_at, error_message=str(e))
            logger.job_lifecycle(job_id=job.job_id, status="failed", tool=job.tool, target=job.target, duration_ms=elapsed_ms, error=str(e))
            return False


executor = JobExecutor()
