"""
nikto_scan.py — Web server vulnerability scanner
Tool: nikto (install: apt install nikto)

Wraps the nikto CLI, parses its text output into structured findings.
"""
import os
import re
import subprocess
import tempfile
from typing import Dict, List
from urllib.parse import urlparse

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'nikto_scan'

# Keywords that bump a finding to 'high'
_HIGH_KEYWORDS = [
    'sql injection', 'remote code execution', 'rce', 'command injection',
    'file inclusion', 'directory traversal', 'path traversal',
    'authentication bypass', 'default password', 'default credentials',
    'phpinfo', 'phpmyadmin', 'webshell', '.php?',
    'cross-site scripting', 'xss', 'csrf',
    'admin interface', 'management console',
]

# Keywords that land at 'medium'
_MEDIUM_KEYWORDS = [
    'clickjacking', 'x-frame-options', 'x-xss-protection',
    'x-content-type', 'content-security-policy',
    'cors', 'cookie without', 'httponly', 'secure flag',
    'directory listing', 'backup file', 'debug', 'server banner',
    'ssl', 'tls', 'certificate', 'outdated', 'deprecated',
]


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Run nikto web server vulnerability scan against *target*.
    Returns a list of structured finding dicts.
    """
    findings: List[Dict] = []

    parsed = urlparse(target if '://' in target else 'https://' + target)
    host   = parsed.hostname or target
    scheme = parsed.scheme or 'https'
    port   = parsed.port or (443 if scheme == 'https' else 80)

    logger.info(f'[nikto] Scanning {scheme}://{host}:{port}')

    out_file = None
    try:
        with tempfile.NamedTemporaryFile(suffix='.txt', delete=False, mode='w') as f:
            out_file = f.name

        cmd = [
            'nikto',
            '-host',   f'{scheme}://{host}:{port}',
            '-output', out_file,
            '-Format', 'txt',
            '-maxtime', '180s',
            '-nointeractive',
        ]
        if scheme == 'https':
            cmd += ['-ssl']

        logger.info(f'[nikto] Running: {" ".join(cmd[:4])} …')
        subprocess.run(cmd, capture_output=True, text=True, timeout=220)

        if not os.path.exists(out_file) or os.path.getsize(out_file) < 10:
            logger.warning('[nikto] No output produced — is nikto installed?')
            return findings

        findings = _parse_nikto_output(out_file, target, logger)

    except subprocess.TimeoutExpired:
        logger.warning('[nikto] Timed out after 220 s')
    except FileNotFoundError:
        logger.error('[nikto] nikto not found. Install: apt install nikto')
    except Exception as exc:
        logger.error(f'[nikto] Unexpected error: {exc}')
    finally:
        if out_file and os.path.exists(out_file):
            os.unlink(out_file)

    logger.info(f'[nikto] Complete — {len(findings)} finding(s)')
    return findings


# ── Output parser ─────────────────────────────────────────────────────────────

def _parse_nikto_output(out_file: str, target: str, logger: WebBoxLogger) -> List[Dict]:
    """Parse nikto plain-text output into structured finding dicts."""
    findings: List[Dict] = []
    try:
        with open(out_file, 'r', encoding='utf-8', errors='replace') as fh:
            content = fh.read()
    except Exception as exc:
        logger.error(f'[nikto] Cannot read output file: {exc}')
        return findings

    for line in content.splitlines():
        line = line.strip()
        # Nikto finding lines all start with '+ '
        if not line.startswith('+ '):
            continue
        text = line[2:].strip()
        if not text:
            continue
        # Skip header / summary lines
        if any(skip in text for skip in [
            'Target IP:', 'Target Hostname:', 'Target Port:', 'Start Time:',
            'End Time:', '0 error(s)', 'item(s) reported on remote host',
            'host(s) tested', 'Nikto', '---',
        ]):
            continue

        severity = _classify_severity(text)
        title    = re.sub(r'\s+', ' ', text)[:120]

        logger.finding(severity, f'[nikto] {title}', text)
        findings.append({
            'module':      MODULE_NAME,
            'type':        'nikto_finding',
            'target':      target,
            'title':       title,
            'description': text,
            'severity':    severity,
        })

    return findings


def _classify_severity(text: str) -> str:
    lower = text.lower()
    if any(kw in lower for kw in _HIGH_KEYWORDS):
        return 'high'
    if any(kw in lower for kw in _MEDIUM_KEYWORDS):
        return 'medium'
    if re.search(r'\b(osvdb|cve)-\d+', lower):
        return 'medium'
    return 'info'
