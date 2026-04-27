"""
Scan Runners — HexaVault VAPT Platform
========================================
Named Python wrapper functions for every permitted scanner tool.

These are the ONLY entry points through which the AI assistant (or any
automated subsystem) is allowed to launch scans.

Security guarantees
-------------------
1. **Target sanitization** — ``sanitize_target()`` rejects private/loopback
   addresses, invalid hostnames, and disallowed URI schemes before anything
   reaches the orchestrator.
2. **Tool whitelist** — only tools listed in ``ALLOWED_TOOLS`` may be invoked.
   Any unknown tool name raises ``ValueError`` immediately.
3. **Zero shell injection** — every path goes through the ScanOrchestrator
   which calls each module with ``subprocess.run(..., shell=False)``.
   ``os.system`` / ``eval`` / ``exec`` are never used.
4. **No arbitrary commands** — the caller provides a target string only;
   the module list and profile are chosen from ``ALLOWED_TOOLS``, never
   from user input.

Typical flow (called from web/app.py api_ai_chat):

    spec = run_nmap_scan("example.com")
    # spec == {"tool": "nmap", "target": "https://example.com",
    #          "modules": ["nmap_scan"], "profile": "quick"}
    # Then: run_scan_background(scan_id, spec["target"], spec["profile"],
    #                           spec["modules"], ...)
"""

import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

# ── Whitelisted tools ──────────────────────────────────────────────────────────
#
# Only the tools listed here may be invoked through the AI assistant.
# module lists must reference real files under modules/.

ALLOWED_TOOLS: Dict[str, Dict] = {
    'nmap': {
        'modules':     ['nmap_scan'],
        'profile':     'quick',
        'description': 'Network port and service scanner (nmap)',
    },
    'nikto': {
        'modules':     ['nikto_scan'],
        'profile':     'quick',
        'description': 'Web server vulnerability scanner (nikto)',
    },
    'nuclei': {
        'modules':     ['nuclei_scan'],
        'profile':     'quick',
        'description': 'Template-based CVE/vulnerability scanner (nuclei)',
    },
    'sqlmap': {
        'modules':     ['injection_tests', 'owasp_scan'],
        'profile':     'standard',
        'description': 'SQL injection detection (injection_tests + owasp_scan)',
    },
    'recon': {
        'modules':     ['subdomain_discovery', 'nmap_scan', 'security_headers', 'ssl_tls'],
        'profile':     'standard',
        'description': 'Full reconnaissance (subdomains, ports, headers, SSL)',
    },
    'full': {
        'modules':     [
            'vulnerability_scan', 'owasp_scan', 'injection_tests',
            'cors_check', 'security_headers', 'ssl_tls', 'exposure_scan',
        ],
        'profile':     'owasp',
        'description': 'Full vulnerability scan across all detection modules',
    },
}

# Mapping: ai_command_router action name → ALLOWED_TOOLS key
ACTION_TO_TOOL: Dict[str, str] = {
    'network_scan': 'nmap',
    'nikto_scan':   'nikto',
    'nuclei_scan':  'nuclei',
    'sqlmap_scan':  'sqlmap',
    'vuln_scan':    'full',
    'scan':         'recon',
}

# ── Target sanitization ───────────────────────────────────────────────────────

# Private / loopback ranges that must never be scanned
_BLOCKED_RANGES = re.compile(
    r'^('
    r'localhost'
    r'|127\.'
    r'|10\.'
    r'|192\.168\.'
    r'|172\.(1[6-9]|2\d|3[01])\.'
    r'|::1'
    r'|0\.0\.0\.0'
    r')',
    re.IGNORECASE,
)

# Allowed URI schemes — anything else is rejected
_ALLOWED_SCHEMES = frozenset({'http', 'https', ''})


def sanitize_target(raw: str) -> Tuple[bool, str, str]:
    """
    Validate and normalize a scan target string.

    Returns
    -------
    (ok, normalized_target, error_message)
      ok=True  → target is safe; normalized_target is ready to pass to the orchestrator.
      ok=False → target rejected; error_message explains why.
    """
    if not raw or not isinstance(raw, str):
        return False, '', 'Target is empty'

    raw = raw.strip().rstrip('/.,;)')

    # Inject scheme so urlparse works on bare domains/IPs
    candidate = raw if '://' in raw else f'https://{raw}'

    try:
        parsed = urlparse(candidate)
    except Exception as exc:
        return False, '', f'URL parse error: {exc}'

    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        return False, '', f'Scheme "{scheme}" is not allowed (only http / https)'

    host = parsed.hostname or ''
    if not host:
        return False, '', 'No hostname in target'

    # Block private/loopback
    if _BLOCKED_RANGES.match(host):
        return (
            False, '',
            f'Target "{host}" is in a private/loopback address range — '
            'scanning internal hosts is not permitted',
        )

    # Basic hostname sanity check
    valid_host = (
        re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9.\-]{0,251}[a-zA-Z0-9])?$', host)
        or re.match(r'^\d{1,3}(\.\d{1,3}){3}$', host)  # bare IPv4
    )
    if not valid_host:
        return False, '', f'Invalid hostname: "{host}"'

    # Reconstruct a clean URL
    port_part = f':{parsed.port}' if parsed.port else ''
    normalized = f'https://{host}{port_part}{parsed.path}'.rstrip('/')
    if scheme == 'http':
        normalized = f'http://{host}{port_part}{parsed.path}'.rstrip('/')

    return True, normalized, ''


# ── Internal launcher ──────────────────────────────────────────────────────────

def _build_launch_spec(tool: str, target: str) -> Dict:
    """
    Core builder: sanitize target + look up tool config + return a launch spec.

    The launch spec is a dict that ``web/app.py:api_ai_chat`` feeds directly
    to ``run_scan_background()``.

    Raises
    ------
    ValueError
        If the tool is not whitelisted, or the target fails sanitization.
    """
    if tool not in ALLOWED_TOOLS:
        allowed = ', '.join(sorted(ALLOWED_TOOLS))
        raise ValueError(f'Tool "{tool}" is not in the whitelist. Allowed: {allowed}')

    ok, norm_target, err = sanitize_target(target)
    if not ok:
        raise ValueError(f'Target rejected by sanitizer: {err}')

    cfg = ALLOWED_TOOLS[tool]
    return {
        'tool':    tool,
        'target':  norm_target,
        'modules': list(cfg['modules']),
        'profile': cfg['profile'],
    }


# ── Named scan runner functions ───────────────────────────────────────────────
#
# Each function is deliberately thin: validate → build spec → return.
# The actual subprocess execution is done by ScanOrchestrator (never here).

def run_nmap_scan(target: str) -> Dict:
    """
    Launch a nmap network port/service scan.

    Parameters
    ----------
    target : str   Bare domain, IP, or full URL (e.g. "example.com", "https://example.com")

    Returns
    -------
    dict   Launch spec: {"tool": "nmap", "target": "...", "modules": [...], "profile": "..."}

    Raises
    ------
    ValueError   If target is invalid / private / not whitelisted.
    """
    return _build_launch_spec('nmap', target)


def run_nikto_scan(target: str) -> Dict:
    """
    Launch a nikto web server vulnerability scan.

    Returns a launch spec dict; raises ValueError for invalid targets.
    """
    return _build_launch_spec('nikto', target)


def run_nuclei_scan(target: str) -> Dict:
    """
    Launch a nuclei template-based CVE scan.

    Returns a launch spec dict; raises ValueError for invalid targets.
    """
    return _build_launch_spec('nuclei', target)


def run_sqlmap_scan(target: str) -> Dict:
    """
    Launch a SQL injection detection scan (injection_tests + owasp_scan).

    Returns a launch spec dict; raises ValueError for invalid targets.
    """
    return _build_launch_spec('sqlmap', target)


def run_full_scan(target: str) -> Dict:
    """
    Launch a full vulnerability scan across all detection modules.

    Returns a launch spec dict; raises ValueError for invalid targets.
    """
    return _build_launch_spec('full', target)


def run_recon_scan(target: str) -> Dict:
    """
    Launch a full reconnaissance scan (subdomains, ports, headers, SSL).

    Returns a launch spec dict; raises ValueError for invalid targets.
    """
    return _build_launch_spec('recon', target)


# ── Action dispatcher ─────────────────────────────────────────────────────────

def dispatch_scan(action: str, target: str) -> Dict:
    """
    Map a router action name to the correct named scan function and execute it.

    Parameters
    ----------
    action : str   Action name from AICommandRouter (e.g. "network_scan", "nikto_scan")
    target : str   Raw target from the prompt or scan context

    Returns
    -------
    dict   Launch spec ready for run_scan_background()

    Raises
    ------
    ValueError   If action has no mapped tool, or target fails sanitization.
    """
    tool = ACTION_TO_TOOL.get(action)
    if not tool:
        allowed_actions = ', '.join(sorted(ACTION_TO_TOOL))
        raise ValueError(
            f'No tool mapped for action "{action}". '
            f'Supported actions: {allowed_actions}'
        )
    return _build_launch_spec(tool, target)
