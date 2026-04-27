import re
from scanners.base import BaseScanner


class NmapScanner(BaseScanner):
    name = "nmap"
    binary = "nmap"

    def build_command(self, target: str) -> list[str]:
        return ["nmap", "-sV", "-sC", "--open", "-T4", "-oN", "-", target]

    def parse_output(self, raw: str, target: str) -> list[dict]:
        findings = []

        # Open ports
        port_re = re.compile(r"^(\d+)/(\w+)\s+open\s+([\w\-]+)\s*(.*)", re.M)
        for m in port_re.finditer(raw):
            port, proto, service, version = m.groups()
            version = version.strip()
            risky = service in {"ftp", "telnet", "rsh", "rlogin", "smtp", "pop3"}
            severity = "high" if risky else ("medium" if service in {"http", "https", "rdp", "vnc"} else "low")
            findings.append({
                "vulnerability": f"Open port {port}/{proto} — {service}",
                "severity": severity,
                "proof": f"Port {port} open | Service: {service} {version}",
                "affected_asset": f"{target}:{port}",
                "recommended_fix": (
                    f"Block port {port} with firewall if not required; "
                    f"restrict to trusted IPs if needed."
                ),
            })

        # NSE script CVE findings
        cve_re = re.compile(r"\|\s+(CVE-\d{4}-\d+)\s*:", re.M)
        for m in cve_re.finditer(raw):
            cve = m.group(1)
            findings.append({
                "vulnerability": f"{cve} detected by Nmap NSE",
                "severity": "high",
                "proof": f"Nmap script confirmed {cve} on {target}",
                "affected_asset": target,
                "recommended_fix": f"Apply vendor patch for {cve} immediately.",
            })

        # Weak crypto warnings
        if "diffie-hellman" in raw.lower() and "weak" in raw.lower():
            findings.append({
                "vulnerability": "Weak Diffie-Hellman key exchange",
                "severity": "medium",
                "proof": "Nmap ssl-dh-params script detected weak DH group",
                "affected_asset": target,
                "recommended_fix": "Configure server to use DH groups ≥ 2048-bit.",
            })

        return findings
