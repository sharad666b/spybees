"""
Parse domains, subdomains, IPs, and CIDR ranges from free-form text or file contents.
Handles comma/space/newline separators, URLs, inline comments.
"""
import re
from urllib.parse import urlparse

# ── patterns ─────────────────────────────────────────────────────────────────

_DOMAIN_RE = re.compile(
    r'\b((?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,})\b'
)
_IP_RE = re.compile(
    r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?)\b'
)
_URL_RE = re.compile(r'https?://[^\s,]+', re.I)

_SKIP_DOMAINS = frozenset({
    "example.com", "test.com", "localhost", "domain.com",
    "yourdomain.com", "sample.com",
})
_SKIP_TLDS = frozenset({
    "png", "jpg", "jpeg", "gif", "css", "js", "ico", "svg",
    "woff", "woff2", "ttf", "eot",
})


def _valid_domain(domain: str) -> bool:
    parts = domain.lower().split(".")
    if len(parts) < 2:
        return False
    if parts[-1] in _SKIP_TLDS:
        return False
    if domain.lower() in _SKIP_DOMAINS:
        return False
    # must have at least one non-numeric label (not a pure IP)
    if all(p.isdigit() for p in parts):
        return False
    return True


def _valid_ip(ip: str) -> bool:
    # strip CIDR
    addr = ip.split("/")[0]
    parts = addr.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def parse_targets(text: str) -> list[str]:
    """
    Extract unique, valid targets from free-form text.
    Supports:  plain domains, subdomains, IPs, CIDR, URLs, CSV, one-per-line.
    Strips inline comments (#...) and blank lines.
    Returns sorted list — domains first, then IPs.
    """
    targets: set[str] = set()

    for raw_line in text.splitlines():
        # strip inline comments
        line = raw_line.split("#")[0].strip()
        if not line:
            continue

        # split on common separators (comma, semicolon, whitespace, pipe)
        tokens = re.split(r'[,;\s|]+', line)

        for token in tokens:
            token = token.strip().strip("\"'").lower()
            if not token:
                continue

            # unwrap URLs → extract hostname
            if token.startswith("http://") or token.startswith("https://"):
                try:
                    token = urlparse(token).hostname or token
                except Exception:
                    pass

            # IP / CIDR
            if _IP_RE.fullmatch(token):
                if _valid_ip(token):
                    targets.add(token)
                continue

            # domain / subdomain
            if _DOMAIN_RE.fullmatch(token) and _valid_domain(token):
                targets.add(token)

    # separate into domains and IPs for clean sorting
    domains = sorted(t for t in targets if not t[0].isdigit())
    ips     = sorted(t for t in targets if t[0].isdigit())
    return domains + ips


def parse_targets_from_bytes(data: bytes, encoding: str = "utf-8") -> list[str]:
    """Decode uploaded file bytes and parse targets."""
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError:
        text = data.decode("latin-1", errors="replace")
    return parse_targets(text)
