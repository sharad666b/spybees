import re
from scanners.base import BaseScanner


class AmassScanner(BaseScanner):
    name = "amass"
    binary = "amass"

    def build_command(self, target: str) -> list[str]:
        return ["amass", "enum", "-passive", "-d", target, "-timeout", "5"]

    def parse_output(self, raw: str, target: str) -> list[dict]:
        domain_re = re.compile(
            r"((?:[a-zA-Z0-9\-]+\.)*" + re.escape(target) + r")", re.I
        )
        subdomains = list(dict.fromkeys(domain_re.findall(raw)))  # unique, ordered
        return [
            {
                "vulnerability": "DNS Subdomain Enumerated",
                "severity": "info",
                "proof": f"Subdomain: {sub} (passive DNS)",
                "affected_asset": sub,
                "recommended_fix": "Audit DNS records and restrict unintended exposure.",
            }
            for sub in subdomains
        ]
