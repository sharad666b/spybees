"""
nuclei_scan.py — Template-based CVE / vulnerability scanner
Tool: nuclei (https://github.com/projectdiscovery/nuclei)
Install: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
      or: apt install nuclei   (Kali / ParrotOS)

Runs nuclei with JSON output and parses each result line into a finding dict.
"""
import json
import os
import subprocess
import tempfile
from typing import Dict, List
from urllib.parse import urlparse

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'nuclei_scan'

# Nuclei severity strings → platform severity strings
_SEV_MAP: Dict[str, str] = {
    'critical': 'critical',
    'high':     'high',
    'medium':   'medium',
    'low':      'low',
    'info':     'info',
    'unknown':  'info',
}

# Template categories to scan (comma-separated for the -tags flag)
_DEFAULT_TAGS = 'cve,vulnerabilities,exposures,misconfiguration,technologies,default-logins'


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Run nuclei template-based vulnerability scan against *target*.
    Returns a list of structured finding dicts.
    """
    findings: List[Dict] = []
    url = target if '://' in target else f'https://{target}'

    logger.info(f'[nuclei] Scanning {url}')

    out_file = None
    try:
        with tempfile.NamedTemporaryFile(suffix='.jsonl', delete=False, mode='w') as fh:
            out_file = fh.name

        cmd = [
            'nuclei',
            '-u',          url,
            '-o',          out_file,
            '-json',
            '-silent',
            '-timeout',    '10',
            '-bulk-size',  '25',
            '-rate-limit', '100',
            '-severity',   'critical,high,medium,low',
            '-tags',       _DEFAULT_TAGS,
        ]

        logger.info(f'[nuclei] Running: nuclei -u {url} -tags {_DEFAULT_TAGS} …')
        subprocess.run(cmd, capture_output=True, text=True, timeout=320)

        if not os.path.exists(out_file):
            logger.warning('[nuclei] No output file — is nuclei installed?')
            return findings

        findings = _parse_nuclei_output(out_file, url, logger)

    except subprocess.TimeoutExpired:
        logger.warning('[nuclei] Timed out after 320 s')
    except FileNotFoundError:
        logger.error('[nuclei] nuclei not found. Install from: https://github.com/projectdiscovery/nuclei')
    except Exception as exc:
        logger.error(f'[nuclei] Unexpected error: {exc}')
    finally:
        if out_file and os.path.exists(out_file):
            os.unlink(out_file)

    logger.info(f'[nuclei] Complete — {len(findings)} finding(s)')
    return findings


# ── Output parser ─────────────────────────────────────────────────────────────

def _parse_nuclei_output(out_file: str, target: str, logger: WebBoxLogger) -> List[Dict]:
    """Parse nuclei JSONL output into structured finding dicts."""
    findings: List[Dict] = []

    try:
        with open(out_file, 'r', encoding='utf-8', errors='replace') as fh:
            lines = fh.readlines()
    except Exception as exc:
        logger.error(f'[nuclei] Cannot read output file: {exc}')
        return findings

    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue

        info     = item.get('info', {})
        title    = info.get('name', 'Unknown nuclei finding')
        sev_raw  = info.get('severity', 'info').lower()
        severity = _SEV_MAP.get(sev_raw, 'info')
        desc     = info.get('description', '')
        template = item.get('template-id', '')
        matched  = item.get('matched-at', target)
        tags     = ', '.join(info.get('tags', []))
        cve_ids  = info.get('classification', {}).get('cve-id', []) or []
        cve_str  = ', '.join(cve_ids)

        # Build a readable description
        parts = [desc] if desc else [f'Template: {template}']
        if tags:
            parts.append(f'Tags: {tags}')
        if cve_str:
            parts.append(f'CVE: {cve_str}')
        full_desc = ' | '.join(parts)

        logger.finding(severity, f'[nuclei] {title}', full_desc)
        findings.append({
            'module':      MODULE_NAME,
            'type':        'nuclei_finding',
            'target':      matched,
            'title':       title,
            'description': full_desc,
            'severity':    severity,
            'template':    template,
            'cve':         cve_str,
            'tags':        tags,
        })

    return findings
