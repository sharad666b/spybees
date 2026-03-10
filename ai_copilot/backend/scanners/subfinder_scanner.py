from scanners.base import BaseScanner


class SubfinderScanner(BaseScanner):
    name = "subfinder"
    binary = "subfinder"

    def build_command(self, target: str) -> list[str]:
        return ["subfinder", "-d", target, "-silent", "-timeout", "30"]

    def parse_output(self, raw: str, target: str) -> list[dict]:
        subdomains = [line.strip() for line in raw.splitlines() if line.strip()]
        return [
            {
                "vulnerability": "Subdomain Discovered",
                "severity": "info",
                "proof": f"Subdomain: {sub}",
                "affected_asset": sub,
                "recommended_fix": "Review whether this subdomain should be publicly accessible.",
            }
            for sub in subdomains
        ]
