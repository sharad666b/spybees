"""
Regex-first intent and command parser.
Falls back to LLM only when regex cannot extract targets.
"""
import re
from dataclasses import dataclass, field

# ── tool keyword map ────────────────────────────────────────────────────────
TOOL_KEYWORDS: dict[str, list[str]] = {
    "nmap":      ["nmap", "port scan", "open ports", "service detect", "os detect"],
    "nuclei":    ["nuclei", "vulnerability scan", "cve scan", "template scan"],
    "subfinder": ["subfinder", "subdomain", "sub-domain", "subdomain enum"],
    "amass":     ["amass", "dns enum", "passive recon", "dns enumeration"],
    "httpx":     ["httpx", "http probe", "live hosts", "web discovery", "probe"],
    "nikto":     ["nikto", "web scan", "web server scan", "web vulnerabilities"],
}

SCAN_TYPE_TOOL_MAP: dict[str, list[str]] = {
    "full":  ["subfinder", "nmap", "httpx", "nuclei", "nikto"],
    "recon": ["subfinder", "amass", "httpx"],
    "vuln":  ["nuclei", "nikto"],
    "web":   ["nikto", "httpx", "nuclei"],
    "port":  ["nmap"],
}

# ── compiled patterns ───────────────────────────────────────────────────────
SCAN_TRIGGER_RE = re.compile(
    r"\b(scan|enumerate|enum|recon|probe|audit|run\s+nmap|run\s+nuclei"
    r"|run\s+nikto|run\s+subfinder|run\s+amass|run\s+httpx|pentest"
    r"|start\s+scan|port\s+scan|web\s+scan|vuln\s+scan|full\s+scan)\b",
    re.I,
)

# "scan multiple domains: a.com, b.com and c.com"
MULTI_TARGET_RE = re.compile(
    r"(?:domains?|targets?|hosts?|ips?)\s*:?\s*([a-zA-Z0-9,. _\-:/]+)",
    re.I,
)

# "scan example.com" / "test on 192.168.1.1/24"
INLINE_TARGET_RE = re.compile(
    r"(?:scan|test|recon|enum|audit|probe|check|analyze)\s+(?:on\s+|for\s+|target\s+)?"
    r"((?:[\w.-]+\.[\w]{2,}|(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?)"
    r"(?:[,\s]+(?:and\s+)?(?:[\w.-]+\.[\w]{2,}|(?:\d{1,3}\.){3}\d{1,3}))*)",
    re.I,
)

# Any bare domain / IP
DOMAIN_IP_RE = re.compile(
    r"\b((?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}"
    r"|(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?)\b"
)

SCAN_TYPE_RE = {
    "full":  re.compile(r"\b(full\s+recon|full\s+scan|complete\s+scan|pentest|comprehensive|all\s+tools)\b", re.I),
    "recon": re.compile(r"\b(recon|subdomain|enum|discovery|amass|subfinder)\b", re.I),
    "vuln":  re.compile(r"\b(vuln|vulnerability|cve|exploit|template)\b", re.I),
    "web":   re.compile(r"\b(web\s+scan|nikto|web\s+vuln|http)\b", re.I),
    "port":  re.compile(r"\b(port\s+scan|nmap|open\s+port|service\s+detect)\b", re.I),
}

# Domains to ignore in target extraction
_FP_DOMAINS = {"example.com", "localhost", "127.0.0.1", "0.0.0.0"}


@dataclass
class ParsedCommand:
    is_scan: bool = False
    tools: list = field(default_factory=list)
    targets: list = field(default_factory=list)
    scan_type: str = "full"
    needs_llm_targets: bool = False  # targets unclear, ask LLM to extract


# ── helpers ─────────────────────────────────────────────────────────────────

def _clean_targets(raw: str) -> list[str]:
    parts = re.split(r"[,\s]+(?:and\s+)?", raw)
    result = []
    for p in parts:
        p = p.strip().strip(".,").lower()
        if p and "." in p and p not in _FP_DOMAINS:
            # Basic sanity: valid domain or IP chars only
            if re.match(r"^[\w.\-/]+$", p):
                result.append(p)
    return result


def _extract_targets(text: str) -> list[str]:
    # 1. Explicit "domains: a.com, b.com"
    m = MULTI_TARGET_RE.search(text)
    if m:
        targets = _clean_targets(m.group(1))
        if targets:
            return targets

    # 2. "scan example.com and test.com"
    m = INLINE_TARGET_RE.search(text)
    if m:
        targets = _clean_targets(m.group(1))
        if targets:
            return targets

    # 3. Any domain/IP in text
    found = DOMAIN_IP_RE.findall(text)
    return [f for f in found if f not in _FP_DOMAINS]


def _detect_tools(text: str) -> list[str]:
    t = text.lower()
    return [tool for tool, kws in TOOL_KEYWORDS.items() if any(kw in t for kw in kws)]


def _detect_scan_type(text: str) -> str:
    for scan_type, pattern in SCAN_TYPE_RE.items():
        if pattern.search(text):
            return scan_type
    return "full"


# ── public API ───────────────────────────────────────────────────────────────

def parse_command(text: str) -> ParsedCommand:
    cmd = ParsedCommand()

    if not SCAN_TRIGGER_RE.search(text):
        return cmd  # Not a scan command

    cmd.is_scan = True
    cmd.targets = _extract_targets(text)
    cmd.scan_type = _detect_scan_type(text)

    explicit_tools = _detect_tools(text)
    cmd.tools = explicit_tools if explicit_tools else SCAN_TYPE_TOOL_MAP.get(cmd.scan_type, ["nmap"])

    if not cmd.targets:
        cmd.needs_llm_targets = True  # caller should invoke LLM parse

    return cmd
