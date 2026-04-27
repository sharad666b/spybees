"""
OpenVAS / Greenbone Vulnerability Scanner Integration

This module provides integration with OpenVAS (Greenbone Vulnerability Manager)
for authenticated and unauthenticated vulnerability scanning.

Architecture:
    Worker <---> GVM API (HTTP/XML) <---> OpenVAS Scanner

Credential Mapping:
    - ssh          -> SSH credential in GVM
    - http_basic   -> HTTP Basic auth (where applicable)
    - token        -> Not directly supported by OpenVAS
    - api_key      -> Not directly supported by OpenVAS

Scan Flow:
    1. Check GVM connectivity
    2. Create target in GVM (with credentials if provided)
    3. Create scan task
    4. Start scan
    5. Poll for completion
    6. Retrieve and parse results
    7. Clean up temporary GVM objects

Security:
    - Credentials are passed to GVM API only (never logged)
    - GVM stores credentials encrypted
    - Results contain no credential data
"""

import os
import time
import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from urllib.parse import quote

import httpx

from logger import logger


# ============================================================
# Configuration
# ============================================================

OPENVAS_HOST = os.environ.get("OPENVAS_HOST", "openvas")
OPENVAS_PORT = int(os.environ.get("OPENVAS_PORT", "9392"))
OPENVAS_USER = os.environ.get("OPENVAS_USER", "admin")
OPENVAS_PASSWORD = os.environ.get("OPENVAS_PASSWORD", "admin")

# Scan configuration presets (GVM scan config IDs)
# These are standard GVM scan configs
SCAN_CONFIGS = {
    "quick": "daba56c8-73ec-11df-a475-002264764cea",      # Discovery
    "standard": "8715c877-47a0-438d-98a3-27c7a6ab2196",   # Full and fast
    "full": "74db13d6-7489-11df-91b9-002264764cea",       # Full and deep
}

# Default scan config
DEFAULT_SCAN_CONFIG = "standard"

# Polling configuration
POLL_INTERVAL_SECONDS = 30
MAX_POLL_ATTEMPTS = 720  # 6 hours at 30s intervals

# Output directory for raw results
OUTPUT_DIR = "/app/output"


# ============================================================
# Data Classes
# ============================================================

@dataclass
class OpenVASFinding:
    """Single vulnerability finding from OpenVAS scan."""
    nvt_oid: str
    name: str
    severity: str
    cvss_score: Optional[float]
    description: str
    solution: Optional[str]
    host: str
    port: Optional[str]
    references: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nvt_oid": self.nvt_oid,
            "name": self.name,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "description": self.description,
            "solution": self.solution,
            "host": self.host,
            "port": self.port,
            "references": self.references,
        }


@dataclass
class OpenVASResult:
    """Result of an OpenVAS scan execution."""
    success: bool
    target: str
    findings: List[OpenVASFinding]
    raw_output_path: Optional[str]
    error: Optional[str]
    scan_id: Optional[str]
    duration_seconds: float
    authenticated: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "target": self.target,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "raw_output_path": self.raw_output_path,
            "error": self.error,
            "scan_id": self.scan_id,
            "duration_seconds": self.duration_seconds,
            "authenticated": self.authenticated,
        }


# ============================================================
# GVM API Client
# ============================================================

class GVMClient:
    """
    Client for Greenbone Vulnerability Manager (GVM) HTTP API.

    Communicates with GSAD (Greenbone Security Assistant Daemon)
    via HTTP/XML protocol.
    """

    def __init__(
        self,
        host: str = OPENVAS_HOST,
        port: int = OPENVAS_PORT,
        username: str = OPENVAS_USER,
        password: str = OPENVAS_PASSWORD,
    ):
        self.base_url = f"http://{host}:{port}"
        self.username = username
        self.password = password
        self.session_token: Optional[str] = None
        self.client = httpx.Client(timeout=60.0)

    def _make_request(
        self,
        cmd: str,
        params: Optional[Dict[str, str]] = None,
        method: str = "GET",
    ) -> Optional[ET.Element]:
        """Make authenticated request to GVM API."""
        url = f"{self.base_url}/gmp"

        request_params = {"cmd": cmd}
        if params:
            request_params.update(params)
        if self.session_token:
            request_params["token"] = self.session_token

        try:
            if method == "GET":
                response = self.client.get(url, params=request_params)
            else:
                response = self.client.post(url, data=request_params)

            response.raise_for_status()

            # Parse XML response
            root = ET.fromstring(response.text)
            return root

        except httpx.HTTPError as e:
            logger.error("GVM HTTP request failed", cmd=cmd, error=str(e))
            return None
        except ET.ParseError as e:
            logger.error("Failed to parse GVM response", cmd=cmd, error=str(e))
            return None

    def authenticate(self) -> bool:
        """Authenticate with GVM and obtain session token."""
        try:
            response = self.client.post(
                f"{self.base_url}/gmp",
                data={
                    "cmd": "login",
                    "login": self.username,
                    "password": self.password,
                },
            )
            response.raise_for_status()

            root = ET.fromstring(response.text)

            # Extract token from response
            token_elem = root.find(".//token")
            if token_elem is not None and token_elem.text:
                self.session_token = token_elem.text
                logger.debug("GVM authentication successful")
                return True

            # Alternative: check for successful login in different response format
            status = root.get("status")
            if status and status.startswith("2"):
                # Look for token in cookies or response
                for cookie in response.cookies:
                    if "token" in cookie.lower():
                        self.session_token = response.cookies[cookie]
                        return True

            logger.error("GVM authentication failed - no token in response")
            return False

        except Exception as e:
            logger.error("GVM authentication error", error=str(e))
            return False

    def check_health(self) -> bool:
        """Check if GVM is ready to accept scans."""
        try:
            response = self.client.get(f"{self.base_url}/", timeout=10.0)
            return response.status_code == 200
        except Exception:
            return False

    def get_scan_configs(self) -> List[Dict[str, str]]:
        """Get available scan configurations."""
        root = self._make_request("get_configs")
        if root is None:
            return []

        configs = []
        for config in root.findall(".//config"):
            config_id = config.get("id")
            name_elem = config.find("name")
            name = name_elem.text if name_elem is not None else "Unknown"
            if config_id:
                configs.append({"id": config_id, "name": name})

        return configs

    def create_target(
        self,
        name: str,
        hosts: str,
        ssh_credential_id: Optional[str] = None,
        smb_credential_id: Optional[str] = None,
    ) -> Optional[str]:
        """Create a scan target in GVM."""
        params = {
            "name": name,
            "hosts": hosts,
            "port_list_id": "33d0cd82-57c6-11e1-8ed1-406186ea4fc5",  # All IANA TCP
        }

        if ssh_credential_id:
            params["ssh_credential_id"] = ssh_credential_id
        if smb_credential_id:
            params["smb_credential_id"] = smb_credential_id

        root = self._make_request("create_target", params, method="POST")
        if root is None:
            return None

        # Extract created target ID
        target_id = root.get("id")
        if not target_id:
            status_text = root.find(".//status_text")
            if status_text is not None:
                logger.error("Failed to create GVM target", error=status_text.text)
            return None

        logger.debug("GVM target created", target_id=target_id)
        return target_id

    def create_ssh_credential(
        self,
        name: str,
        username: str,
        password: str,
    ) -> Optional[str]:
        """Create SSH credential in GVM (password-based)."""
        params = {
            "name": name,
            "login": username,
            "password": password,
            "type": "up",  # Username + Password
        }

        root = self._make_request("create_credential", params, method="POST")
        if root is None:
            return None

        cred_id = root.get("id")
        if cred_id:
            logger.debug("GVM SSH credential created", credential_id=cred_id)
        return cred_id

    def create_task(
        self,
        name: str,
        target_id: str,
        config_id: str,
    ) -> Optional[str]:
        """Create a scan task in GVM."""
        # Get default scanner ID
        scanner_id = self._get_default_scanner_id()
        if not scanner_id:
            logger.error("Failed to get default scanner ID")
            return None

        params = {
            "name": name,
            "target_id": target_id,
            "config_id": config_id,
            "scanner_id": scanner_id,
        }

        root = self._make_request("create_task", params, method="POST")
        if root is None:
            return None

        task_id = root.get("id")
        if task_id:
            logger.debug("GVM task created", task_id=task_id)
        return task_id

    def _get_default_scanner_id(self) -> Optional[str]:
        """Get the default OpenVAS scanner ID."""
        root = self._make_request("get_scanners")
        if root is None:
            return None

        for scanner in root.findall(".//scanner"):
            name_elem = scanner.find("name")
            if name_elem is not None and "OpenVAS" in (name_elem.text or ""):
                return scanner.get("id")

        # Fallback to first scanner
        first_scanner = root.find(".//scanner")
        if first_scanner is not None:
            return first_scanner.get("id")

        return None

    def start_task(self, task_id: str) -> bool:
        """Start a scan task."""
        root = self._make_request("start_task", {"task_id": task_id}, method="POST")
        if root is None:
            return False

        status = root.get("status")
        return status is not None and status.startswith("2")

    def get_task_status(self, task_id: str) -> Optional[Dict[str, Any]]:
        """Get current status of a task."""
        root = self._make_request("get_tasks", {"task_id": task_id})
        if root is None:
            return None

        task = root.find(".//task")
        if task is None:
            return None

        status_elem = task.find("status")
        progress_elem = task.find("progress")

        return {
            "status": status_elem.text if status_elem is not None else "Unknown",
            "progress": int(progress_elem.text) if progress_elem is not None and progress_elem.text else 0,
        }

    def get_task_results(self, task_id: str) -> List[OpenVASFinding]:
        """Get results from a completed task."""
        # First get the report ID
        root = self._make_request("get_tasks", {"task_id": task_id})
        if root is None:
            return []

        report_elem = root.find(".//last_report/report")
        if report_elem is None:
            return []

        report_id = report_elem.get("id")
        if not report_id:
            return []

        # Get full report
        report_root = self._make_request("get_reports", {"report_id": report_id})
        if report_root is None:
            return []

        findings = []
        for result in report_root.findall(".//result"):
            nvt = result.find("nvt")
            if nvt is None:
                continue

            # Extract finding details
            nvt_oid = nvt.get("oid", "")
            name_elem = nvt.find("name")
            name = name_elem.text if name_elem is not None else "Unknown"

            severity_elem = result.find("severity")
            cvss_score = float(severity_elem.text) if severity_elem is not None and severity_elem.text else None
            severity = self._cvss_to_severity(cvss_score)

            desc_elem = result.find("description")
            description = desc_elem.text if desc_elem is not None else ""

            solution_elem = nvt.find("solution")
            solution = solution_elem.text if solution_elem is not None else None

            host_elem = result.find("host")
            host = host_elem.text if host_elem is not None else ""

            port_elem = result.find("port")
            port = port_elem.text if port_elem is not None else None

            # Extract references
            references = []
            for ref in nvt.findall(".//ref"):
                ref_id = ref.get("id")
                if ref_id:
                    references.append(ref_id)

            findings.append(OpenVASFinding(
                nvt_oid=nvt_oid,
                name=name,
                severity=severity,
                cvss_score=cvss_score,
                description=description[:2000] if description else "",
                solution=solution[:1000] if solution else None,
                host=host,
                port=port,
                references=references[:10],
            ))

        return findings

    def _cvss_to_severity(self, cvss: Optional[float]) -> str:
        """Convert CVSS score to severity string."""
        if cvss is None:
            return "info"
        if cvss >= 9.0:
            return "critical"
        if cvss >= 7.0:
            return "high"
        if cvss >= 4.0:
            return "medium"
        if cvss >= 0.1:
            return "low"
        return "info"

    def get_report_xml(self, task_id: str) -> Optional[str]:
        """Get raw XML report for a task."""
        root = self._make_request("get_tasks", {"task_id": task_id})
        if root is None:
            return None

        report_elem = root.find(".//last_report/report")
        if report_elem is None:
            return None

        report_id = report_elem.get("id")
        if not report_id:
            return None

        # Get XML format report
        report_root = self._make_request("get_reports", {
            "report_id": report_id,
            "format_id": "a994b278-1f62-11e1-96ac-406186ea4fc5",  # XML format
        })

        if report_root is not None:
            return ET.tostring(report_root, encoding="unicode")
        return None

    def delete_task(self, task_id: str) -> bool:
        """Delete a task."""
        root = self._make_request("delete_task", {"task_id": task_id}, method="POST")
        return root is not None

    def delete_target(self, target_id: str) -> bool:
        """Delete a target."""
        root = self._make_request("delete_target", {"target_id": target_id}, method="POST")
        return root is not None

    def delete_credential(self, credential_id: str) -> bool:
        """Delete a credential."""
        root = self._make_request("delete_credential", {"credential_id": credential_id}, method="POST")
        return root is not None

    def close(self):
        """Close the HTTP client."""
        self.client.close()


# ============================================================
# OpenVAS Scanner
# ============================================================

class OpenVASScanner:
    """
    OpenVAS vulnerability scanner implementation.

    Supports:
        - Unauthenticated vulnerability scanning
        - Authenticated scanning with SSH credentials
        - Multiple scan presets (quick, standard, full)
        - Long-running scan polling
        - Result parsing and severity mapping

    Example:
        >>> scanner = OpenVASScanner()
        >>> result = scanner.execute(
        ...     job_id="abc123",
        ...     target="192.168.1.1",
        ...     credentials=[ResolvedCredential(type="ssh", username="root", secret="pass", scope="*")],
        ... )
        >>> print(result.findings)
    """

    def __init__(self):
        os.makedirs(OUTPUT_DIR, exist_ok=True)

    def execute(
        self,
        job_id: str,
        target: str,
        preset: str = "standard",
        timeout_seconds: int = 21600,  # 6 hours default
        credentials: Optional[List] = None,
    ) -> OpenVASResult:
        """
        Execute an OpenVAS vulnerability scan.

        Args:
            job_id: Unique job identifier
            target: Target host/IP to scan
            preset: Scan preset (quick, standard, full)
            timeout_seconds: Maximum scan duration
            credentials: Optional list of ResolvedCredential objects

        Returns:
            OpenVASResult with findings and metadata

        Flow:
            1. Connect to GVM API
            2. Create credentials in GVM (if provided)
            3. Create target (with credential references)
            4. Create and start scan task
            5. Poll until completion
            6. Retrieve and parse results
            7. Clean up GVM objects
        """
        start_time = datetime.now(timezone.utc)
        authenticated = bool(credentials)

        # Initialize GVM client
        client = GVMClient()

        # Track created GVM objects for cleanup
        created_credential_ids: List[str] = []
        created_target_id: Optional[str] = None
        created_task_id: Optional[str] = None

        try:
            # Step 1: Check GVM health
            if not client.check_health():
                logger.error("OpenVAS not ready", job_id=job_id)
                return self._error_result(
                    target, start_time, authenticated,
                    "OpenVAS service not available"
                )

            # Step 2: Authenticate
            if not client.authenticate():
                logger.error("OpenVAS authentication failed", job_id=job_id)
                return self._error_result(
                    target, start_time, authenticated,
                    "Failed to authenticate with OpenVAS"
                )

            logger.info(
                "Starting OpenVAS scan",
                job_id=job_id,
                target=target,
                preset=preset,
                authenticated=authenticated,
            )

            # Step 3: Create credentials in GVM (if provided)
            ssh_credential_id = None
            if credentials:
                for cred in credentials:
                    if cred.type == "ssh" and cred.username:
                        cred_name = f"hexavault-{job_id}-ssh"
                        # Note: password passed to GVM API, never logged
                        ssh_credential_id = client.create_ssh_credential(
                            name=cred_name,
                            username=cred.username,
                            password=cred.secret,
                        )
                        if ssh_credential_id:
                            created_credential_ids.append(ssh_credential_id)
                            logger.debug(
                                "SSH credential created in GVM",
                                job_id=job_id,
                                credential_type="ssh",
                            )
                        break  # Use first SSH credential

            # Step 4: Create target
            target_name = f"hexavault-{job_id}"
            created_target_id = client.create_target(
                name=target_name,
                hosts=target,
                ssh_credential_id=ssh_credential_id,
            )

            if not created_target_id:
                logger.error("Failed to create GVM target", job_id=job_id)
                return self._error_result(
                    target, start_time, authenticated,
                    "Failed to create scan target in OpenVAS"
                )

            # Step 5: Create task
            config_id = SCAN_CONFIGS.get(preset, SCAN_CONFIGS[DEFAULT_SCAN_CONFIG])
            task_name = f"hexavault-scan-{job_id}"
            created_task_id = client.create_task(
                name=task_name,
                target_id=created_target_id,
                config_id=config_id,
            )

            if not created_task_id:
                logger.error("Failed to create GVM task", job_id=job_id)
                return self._error_result(
                    target, start_time, authenticated,
                    "Failed to create scan task in OpenVAS"
                )

            # Step 6: Start task
            if not client.start_task(created_task_id):
                logger.error("Failed to start GVM task", job_id=job_id)
                return self._error_result(
                    target, start_time, authenticated,
                    "Failed to start scan in OpenVAS"
                )

            logger.info("OpenVAS scan started", job_id=job_id, task_id=created_task_id)

            # Step 7: Poll for completion
            poll_start = time.time()
            max_poll_time = timeout_seconds

            while time.time() - poll_start < max_poll_time:
                status = client.get_task_status(created_task_id)

                if status is None:
                    logger.warn("Failed to get task status", job_id=job_id)
                    time.sleep(POLL_INTERVAL_SECONDS)
                    continue

                task_status = status.get("status", "").lower()
                progress = status.get("progress", 0)

                logger.debug(
                    "OpenVAS scan progress",
                    job_id=job_id,
                    status=task_status,
                    progress=progress,
                )

                if task_status == "done":
                    break
                elif task_status in ["stopped", "stop requested"]:
                    logger.warn("OpenVAS scan was stopped", job_id=job_id)
                    return self._error_result(
                        target, start_time, authenticated,
                        "Scan was stopped externally"
                    )

                time.sleep(POLL_INTERVAL_SECONDS)

            else:
                # Timeout reached
                logger.error("OpenVAS scan timed out", job_id=job_id, timeout=timeout_seconds)
                return self._error_result(
                    target, start_time, authenticated,
                    f"Scan timed out after {timeout_seconds} seconds"
                )

            # Step 8: Get results
            findings = client.get_task_results(created_task_id)
            duration = (datetime.now(timezone.utc) - start_time).total_seconds()

            # Save raw XML output
            raw_output_path = None
            raw_xml = client.get_report_xml(created_task_id)
            if raw_xml:
                raw_output_path = os.path.join(OUTPUT_DIR, f"{job_id}-openvas.xml")
                with open(raw_output_path, "w") as f:
                    f.write(raw_xml)

            # Count by severity
            severity_counts = {}
            for f in findings:
                sev = f.severity.lower()
                severity_counts[sev] = severity_counts.get(sev, 0) + 1

            logger.info(
                "OpenVAS scan completed",
                job_id=job_id,
                target=target,
                findings_count=len(findings),
                severity_counts=severity_counts,
                duration_seconds=f"{duration:.2f}",
                authenticated=authenticated,
            )

            return OpenVASResult(
                success=True,
                target=target,
                findings=findings,
                raw_output_path=raw_output_path,
                error=None,
                scan_id=created_task_id,
                duration_seconds=duration,
                authenticated=authenticated,
            )

        except Exception as e:
            logger.error("OpenVAS scan failed", job_id=job_id, error=str(e))
            return self._error_result(
                target, start_time, authenticated,
                f"Scan failed: {str(e)}"
            )

        finally:
            # Cleanup: Delete created GVM objects
            try:
                if created_task_id:
                    client.delete_task(created_task_id)
                if created_target_id:
                    client.delete_target(created_target_id)
                for cred_id in created_credential_ids:
                    client.delete_credential(cred_id)
            except Exception as e:
                logger.warn("Failed to cleanup GVM objects", error=str(e))

            client.close()

    def _error_result(
        self,
        target: str,
        start_time: datetime,
        authenticated: bool,
        error: str,
    ) -> OpenVASResult:
        """Create an error result."""
        duration = (datetime.now(timezone.utc) - start_time).total_seconds()
        return OpenVASResult(
            success=False,
            target=target,
            findings=[],
            raw_output_path=None,
            error=error,
            scan_id=None,
            duration_seconds=duration,
            authenticated=authenticated,
        )

    def check_availability(self) -> bool:
        """Check if OpenVAS is available and ready."""
        client = GVMClient()
        try:
            return client.check_health()
        finally:
            client.close()


# Singleton instance
openvas_scanner = OpenVASScanner()
