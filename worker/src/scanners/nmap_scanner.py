import os
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from logger import logger


PRESETS: Dict[str, List[str]] = {
    "quick": ["-F", "-T4"],
    "standard": ["-sV", "-sC"],
    "full": ["-sV", "-sC", "-O", "-p-"],
}

OUTPUT_DIR = "/app/output"


@dataclass
class PortResult:
    port: int
    protocol: str
    state: str
    service: str
    version: Optional[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "port": self.port,
            "protocol": self.protocol,
            "state": self.state,
            "service": self.service,
            "version": self.version,
        }


@dataclass
class NmapResult:
    success: bool
    target: str
    ports: List[PortResult]
    raw_output_path: Optional[str]
    error: Optional[str]
    exit_code: Optional[int]
    duration_seconds: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "target": self.target,
            "ports": [p.to_dict() for p in self.ports],
            "open_ports_count": len([p for p in self.ports if p.state == "open"]),
            "raw_output_path": self.raw_output_path,
            "error": self.error,
            "exit_code": self.exit_code,
            "duration_seconds": self.duration_seconds,
        }


class NmapScanner:
    def __init__(self):
        os.makedirs(OUTPUT_DIR, exist_ok=True)

    def execute(
        self,
        job_id: str,
        target: str,
        preset: str = "standard",
        timeout_seconds: int = 3600,
    ) -> NmapResult:
        start_time = datetime.now(timezone.utc)

        if preset not in PRESETS:
            logger.warn(f"Unknown preset '{preset}', falling back to 'standard'", job_id=job_id)
            preset = "standard"

        output_file = os.path.join(OUTPUT_DIR, f"{job_id}.xml")
        cmd = self._build_command(target, preset, output_file)

        logger.info("Starting Nmap scan", job_id=job_id, target=target, preset=preset, timeout=timeout_seconds)

        try:
            result = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=timeout_seconds)
            duration = (datetime.now(timezone.utc) - start_time).total_seconds()

            if result.returncode != 0:
                logger.error("Nmap exited with non-zero code", job_id=job_id, exit_code=result.returncode, stderr=result.stderr[:500] if result.stderr else None)
                return NmapResult(
                    success=False, target=target, ports=[],
                    raw_output_path=output_file if os.path.exists(output_file) else None,
                    error=result.stderr[:500] if result.stderr else f"Exit code: {result.returncode}",
                    exit_code=result.returncode, duration_seconds=duration,
                )

            ports = self._parse_xml_output(output_file, job_id)
            open_count = len([p for p in ports if p.state == "open"])
            logger.info("Nmap scan completed", job_id=job_id, target=target, open_ports=open_count, total_ports=len(ports), duration_seconds=f"{duration:.2f}")

            return NmapResult(success=True, target=target, ports=ports, raw_output_path=output_file, error=None, exit_code=0, duration_seconds=duration)

        except subprocess.TimeoutExpired:
            duration = (datetime.now(timezone.utc) - start_time).total_seconds()
            logger.error("Nmap scan timed out", job_id=job_id, target=target, timeout=timeout_seconds)
            return NmapResult(success=False, target=target, ports=[], raw_output_path=output_file if os.path.exists(output_file) else None, error=f"Timeout after {timeout_seconds} seconds", exit_code=None, duration_seconds=duration)

        except FileNotFoundError:
            duration = (datetime.now(timezone.utc) - start_time).total_seconds()
            logger.error("Nmap binary not found", job_id=job_id)
            return NmapResult(success=False, target=target, ports=[], raw_output_path=None, error="Nmap binary not found in PATH", exit_code=None, duration_seconds=duration)

        except Exception as e:
            duration = (datetime.now(timezone.utc) - start_time).total_seconds()
            logger.error("Nmap execution failed", job_id=job_id, error=str(e))
            return NmapResult(success=False, target=target, ports=[], raw_output_path=None, error=str(e), exit_code=None, duration_seconds=duration)

    def _build_command(self, target: str, preset: str, output_file: str) -> List[str]:
        cmd = ["nmap"]
        cmd.extend(PRESETS[preset])
        cmd.extend(["-oX", output_file])
        cmd.append(target)
        return cmd

    def _parse_xml_output(self, xml_path: str, job_id: str) -> List[PortResult]:
        ports: List[PortResult] = []
        if not os.path.exists(xml_path):
            logger.warn("Nmap XML output file not found", job_id=job_id, path=xml_path)
            return ports

        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()

            for host in root.findall(".//host"):
                for port_elem in host.findall(".//port"):
                    port_id = port_elem.get("portid")
                    protocol = port_elem.get("protocol", "tcp")
                    state_elem = port_elem.find("state")
                    state = state_elem.get("state", "unknown") if state_elem is not None else "unknown"

                    service_elem = port_elem.find("service")
                    if service_elem is not None:
                        service = service_elem.get("name", "unknown")
                        product = service_elem.get("product", "")
                        version = service_elem.get("version", "")
                        extrainfo = service_elem.get("extrainfo", "")
                        version_parts = [p for p in [product, version, extrainfo] if p]
                        version_str = " ".join(version_parts) if version_parts else None
                    else:
                        service = "unknown"
                        version_str = None

                    if port_id:
                        ports.append(PortResult(port=int(port_id), protocol=protocol, state=state, service=service, version=version_str))

            return ports
        except ET.ParseError as e:
            logger.error("Failed to parse Nmap XML output", job_id=job_id, error=str(e))
            return ports
        except Exception as e:
            logger.error("Error processing Nmap XML output", job_id=job_id, error=str(e))
            return ports


nmap_scanner = NmapScanner()
