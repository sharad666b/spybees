import re
from scanners.base import BaseScanner

_HIGH_KW = re.compile(
    r"\b(xss|sql\s*inject|rce|remote\s+exec|lfi|rfi|ssrf|admin|password|credential|auth bypass)\b",
    re.I,
)
_MED_KW = re.compile(
    r"\b(backup|config|phpinfo|trace|options|put\s+method|delete\s+method|outdated|version)\b",
    re.I,
)


class NiktoScanner(BaseScanner):
    name = "nikto"
    binary = "nikto"

    def build_command(self, target: str) -> list[str]:
        return ["nikto", "-h", target, "-Format", "txt", "-nointeractive", "-Tuning", "x6"]

    def parse_output(self, raw: str, target: str) -> list[dict]:
        findings = []
        seen: set[str] = set()

        osvdb_re = re.compile(r"OSVDB-(\d+):\s*(.+)", re.M)
        item_re = re.compile(r"^\+\s+/?([\w./\-]+):\s+(.+)$", re.M)

        for m in osvdb_re.finditer(raw):
            osvdb_id, desc = m.group(1), m.group(2).strip()
            if desc in seen:
                continue
            seen.add(desc)

            if _HIGH_KW.search(desc):
                sev = "high"
            elif _MED_KW.search(desc):
                sev = "medium"
            else:
                sev = "low"

            findings.append({
                "vulnerability": f"OSVDB-{osvdb_id}: {desc[:80]}",
                "severity": sev,
                "proof": f"Nikto: {desc[:200]}",
                "affected_asset": target,
                "recommended_fix": "Apply vendor security patches and review server hardening guides.",
            })

        for m in item_re.finditer(raw):
            path, desc = m.group(1), m.group(2).strip()
            if desc in seen or len(desc) < 15:
                continue
            seen.add(desc)

            if _HIGH_KW.search(desc):
                sev = "high"
            elif _MED_KW.search(desc):
                sev = "medium"
            else:
                sev = "low"

            findings.append({
                "vulnerability": f"Exposed resource: /{path}",
                "severity": sev,
                "proof": desc[:200],
                "affected_asset": f"{target}/{path}",
                "recommended_fix": "Restrict access to sensitive paths via server config or firewall rules.",
            })

        return findings
