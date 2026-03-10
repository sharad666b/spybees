import json
from scanners.base import BaseScanner


class HttpxScanner(BaseScanner):
    name = "httpx"
    binary = "httpx"

    def build_command(self, target: str) -> list[str]:
        return [
            "httpx", "-u", target,
            "-json", "-silent",
            "-title", "-tech-detect",
            "-status-code", "-content-length",
            "-follow-redirects",
        ]

    def parse_output(self, raw: str, target: str) -> list[dict]:
        findings = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue

            url = data.get("url", target)
            status = data.get("status-code", 0)
            title = data.get("title", "")
            techs = data.get("tech", [])
            cl = data.get("content-length", "?")

            proof_parts = [f"URL: {url}", f"Status: {status}"]
            if title:
                proof_parts.append(f"Title: {title}")
            if techs:
                proof_parts.append(f"Tech: {', '.join(techs)}")
            proof_parts.append(f"Size: {cl}")

            severity = "info"
            fix = "Review exposed web service and enforce access controls."

            # Flag admin/login paths
            if any(p in url.lower() for p in ["/admin", "/login", "/wp-admin", "/phpmyadmin"]):
                severity = "medium"
                fix = "Restrict admin interface access to trusted IPs only."

            findings.append({
                "vulnerability": "Live Web Host Discovered",
                "severity": severity,
                "proof": " | ".join(proof_parts),
                "affected_asset": url,
                "recommended_fix": fix,
            })

        return findings
