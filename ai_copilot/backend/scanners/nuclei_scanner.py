import json
from scanners.base import BaseScanner

_SEV_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
    "unknown": "info",
}


class NucleiScanner(BaseScanner):
    name = "nuclei"
    binary = "nuclei"

    def build_command(self, target: str) -> list[str]:
        return [
            "nuclei", "-u", target,
            "-json", "-silent",
            "-severity", "critical,high,medium,low",
            "-rl", "50",       # rate limit req/s
            "-timeout", "5",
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

            info = data.get("info", {})
            sev = _SEV_MAP.get(info.get("severity", "info"), "info")
            matched = data.get("matched-at", target)
            template_id = data.get("template-id", "unknown")
            tags = ", ".join(info.get("tags", []))
            remediation = (
                info.get("remediation")
                or "Apply security patches and review affected configuration."
            )

            proof_parts = [f"Template: {template_id}", f"URL: {matched}"]
            if tags:
                proof_parts.append(f"Tags: {tags}")
            if data.get("extracted-results"):
                proof_parts.append(f"Extracted: {data['extracted-results'][:1]}")

            findings.append({
                "vulnerability": info.get("name", template_id),
                "severity": sev,
                "proof": " | ".join(proof_parts),
                "affected_asset": matched,
                "recommended_fix": remediation,
            })
        return findings
