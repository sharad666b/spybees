"""Directory Enumeration Module - dirsearch with HTTP 200 + min-size filter

Scope includes BOTH current active targets AND historical assets discovered in
previous scans, so quarterly audit visibility is consistent between periods.
"""
import json
import os
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Dict, List, Optional, Set

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

_MIN_SIZE_BYTES = 101

# Limit concurrent dirsearch subprocesses system-wide to avoid resource exhaustion
# when bulk scans run many targets in parallel.
_DIRSEARCH_SEMAPHORE = threading.Semaphore(50)

_INTERESTING_PATHS = {
    '/admin':         'Admin panel detected',
    '/administrator': 'Admin panel detected',
    '/wp-admin':      'WordPress admin panel detected',
    '/login':         'Login page detected',
    '/phpmyadmin':    'phpMyAdmin detected — potential DB admin exposure',
    '/backup':        'Backup directory detected',
    '/uploads':       'Uploads directory detected',
    '/config':        'Config directory detected',
    '/.git':          'Git repository directory exposed',
    '/.env':          'Environment file potentially exposed',
    '/api':           'API endpoint detected',
    '/swagger':       'Swagger/OpenAPI docs detected',
    '/console':       'Console/debug interface detected',
    '/debug':         'Debug endpoint detected',
    '/test':          'Test directory detected',
    '/staging':       'Staging environment detected',
    '/dev':           'Development directory detected',
}


def _collect_historical_subdomains(reports_base: Optional[Path] = None) -> Set[str]:
    """Collect all unique target URLs/subdomains from every stored report.json.

    These are included in the scan scope even if they are no longer active, to
    maintain consistent quarterly audit visibility.
    """
    if reports_base is None:
        # Default: frontend/reports/ relative to this file
        reports_base = Path(__file__).parent.parent / 'reports'

    seen: Set[str] = set()
    if not reports_base.exists():
        return seen

    for entry in reports_base.iterdir():
        if not entry.is_dir():
            continue
        jf = entry / 'report.json'
        if not jf.exists():
            continue
        try:
            with open(jf) as f:
                data = json.load(f)

            # Primary target for this scan
            target = data.get('target', '').strip()
            if target:
                seen.add(target)

            # Also collect subdomains discovered during the scan
            for finding in data.get('findings', []):
                ftype = finding.get('type', '')
                mod   = finding.get('module', '')
                if mod == 'subdomain_discovery' or ftype in ('subdomain', 'subdomain_live'):
                    sub = (finding.get('subdomain')
                           or finding.get('target')
                           or finding.get('url', '')).strip()
                    if sub:
                        seen.add(sub)
        except Exception:
            continue

    return seen


def _resolve_dirsearch_bin() -> str:
    """Return path to the dirsearch binary, raising FileNotFoundError if absent."""
    import shutil
    import sys

    candidates = [
        os.path.join(os.path.dirname(sys.executable), 'dirsearch'),
        shutil.which('dirsearch'),
        '/opt/dirsearch/dirsearch.py',
        '/usr/bin/dirsearch',
        '/usr/local/bin/dirsearch',
    ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    raise FileNotFoundError('dirsearch binary not found')


def _make_remark(path: str, size: int) -> str:
    """Generate a human-readable remark for a discovered path."""
    path_lower = path.lower().rstrip('/')
    for key, note in _INTERESTING_PATHS.items():
        if path_lower == key or path_lower.startswith(key + '/'):
            return note
    if any(ext in path_lower for ext in ('.bak', '.old', '.backup', '.save', '.orig')):
        return 'Backup file detected — may contain sensitive data'
    if any(ext in path_lower for ext in ('.sql', '.db', '.sqlite')):
        return 'Database file potentially exposed'
    if any(ext in path_lower for ext in ('.log', '.txt', '.json', '.xml', '.yaml', '.yml', '.conf', '.cfg', '.ini')):
        return 'Configuration or log file detected'
    if '.git' in path_lower:
        return 'Git artifact potentially exposed'
    if size > 1_000_000:
        return f'Large response ({size // 1024} KB) — possible data exposure'
    return ''


def _scan_single_target(
    target: str,
    dirsearch_bin: str,
    ext_str: str,
    threads: str,
    logger: WebBoxLogger,
) -> List[Dict]:
    """Run dirsearch against one target and return findings."""
    findings: List[Dict] = []
    output_file = None
    try:
        cmd_prefix = ['python3', dirsearch_bin] if dirsearch_bin.endswith('.py') else [dirsearch_bin]

        with tempfile.NamedTemporaryFile(suffix='.json', delete=False, mode='w') as tf:
            output_file = tf.name

        cmd = cmd_prefix + [
            '-u', target,
            '-e', ext_str,
            '--include-status', '200',
            '--threads', threads,
            '--output', output_file,
            '--format', 'json',
            '--no-color',
            '-q',
            '--min-response-size', str(_MIN_SIZE_BYTES),
        ]

        with _DIRSEARCH_SEMAPHORE:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)

        if proc.returncode not in (0, 1) and proc.stderr:
            logger.warning(f'[dirsearch] {target} exited {proc.returncode}: {proc.stderr[:200]}')

        if not (output_file and os.path.exists(output_file) and os.path.getsize(output_file) > 2):
            return findings

        with open(output_file, 'r') as f:
            raw = f.read().strip()

        if not raw:
            return findings

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {}
            for line in raw.splitlines():
                line = line.strip()
                if line:
                    try:
                        data = json.loads(line)
                        break
                    except json.JSONDecodeError:
                        pass

        skipped = 0
        for item in data.get('results', []):
            if item.get('status', 0) != 200:
                continue
            url    = item.get('url', '')
            size   = item.get('content-length') or item.get('size') or 0
            path   = item.get('path', url)
            size_i = int(size or 0)

            if size_i < _MIN_SIZE_BYTES:
                skipped += 1
                continue

            remark = _make_remark(path, size_i)
            logger.finding(
                'medium',
                f'Directory/File found: {path}',
                f'HTTP 200 OK | URL: {url} | Size: {size} bytes'
                + (f' | {remark}' if remark else ''),
            )
            findings.append({
                'type':           'directory_enum',
                'severity':       'medium',
                'url':            url,
                'path':           path,
                'status':         200,
                'size':           size_i,
                'content_length': size_i,
                'remarks':        remark,
            })

        if skipped:
            logger.info(f'[dirsearch] {target}: skipped {skipped} path(s) — size ≤ {_MIN_SIZE_BYTES - 1}B')

    except subprocess.TimeoutExpired:
        logger.warning(f'[dirsearch] Scan of {target} timed out after 600 seconds')
    except Exception as e:
        logger.error(f'[dirsearch] Error scanning {target}: {e}')
    finally:
        if output_file and os.path.exists(output_file):
            os.unlink(output_file)

    return findings


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """Run directory enumeration using dirsearch.

    Scope covers the requested target PLUS all historical subdomains / targets
    stored in previous report.json files, so quarterly audit visibility is
    maintained even for assets no longer in the active inventory.

    Returns HTTP 200 OK results with a minimum response size filter.
    """
    findings: List[Dict] = []

    extensions = config.get('extensions', ['php', 'html', 'js', 'txt', 'json', 'bak'])
    ext_str    = ','.join(extensions) if isinstance(extensions, list) else str(extensions)
    threads    = str(config.get('threads', 10))

    try:
        dirsearch_bin = _resolve_dirsearch_bin()
    except FileNotFoundError:
        logger.error('[dirsearch] Module not found. Install with: pip3 install dirsearch')
        return findings

    # ── Build full target scope ────────────────────────────────
    targets_to_scan: Set[str] = {target}

    include_historical = config.get('include_historical', False)
    if include_historical:
        historical = _collect_historical_subdomains()
        if historical:
            logger.info(f'[dirsearch] Including {len(historical)} historical asset(s) in scope')
            targets_to_scan.update(historical)

    logger.info(f'[dirsearch] Total scope: {len(targets_to_scan)} target(s) | '
                f'extensions: {ext_str} | min-size: {_MIN_SIZE_BYTES}B')

    # ── Scan each target ───────────────────────────────────────
    for t in sorted(targets_to_scan):
        logger.info(f'[dirsearch] Scanning {t}')
        t_findings = _scan_single_target(t, dirsearch_bin, ext_str, threads, logger)
        findings.extend(t_findings)
        logger.info(f'[dirsearch] {t}: {len(t_findings)} path(s) found')

    logger.info(f'[dirsearch] Complete — {len(findings)} total path(s) across '
                f'{len(targets_to_scan)} target(s)')
    return findings


def run_bulk(
    targets: List[str],
    engine: ScannerEngine,
    logger: WebBoxLogger,
    config: Dict,
    targets_file: Optional[str] = None,
) -> List[Dict]:
    """Bulk directory enumeration.

    If targets_file is provided, dirsearch is invoked with -l <file> for
    efficiency. Otherwise each target is scanned individually.

    Historical assets are merged into the targets list automatically.
    """
    findings: List[Dict] = []

    extensions = config.get('extensions', ['php', 'html', 'js', 'txt', 'json', 'bak'])
    ext_str    = ','.join(extensions) if isinstance(extensions, list) else str(extensions)
    threads    = str(config.get('threads', 10))

    try:
        dirsearch_bin = _resolve_dirsearch_bin()
    except FileNotFoundError:
        logger.error('[dirsearch] Module not found.')
        return findings

    # Merge historical assets
    all_targets: Set[str] = set(targets)
    if config.get('include_historical', False):
        historical = _collect_historical_subdomains()
        if historical:
            logger.info(f'[dirsearch] Merging {len(historical)} historical assets into bulk scope')
            all_targets.update(historical)

    if targets_file and os.path.isfile(targets_file):
        # Use dirsearch -l mode
        output_file = None
        try:
            with tempfile.NamedTemporaryFile(suffix='.json', delete=False, mode='w') as tf:
                output_file = tf.name

            cmd_prefix = ['python3', dirsearch_bin] if dirsearch_bin.endswith('.py') else [dirsearch_bin]
            cmd = cmd_prefix + [
                '-l', targets_file,
                '-e', ext_str,
                '--include-status', '200',
                '--threads', threads,
                '--output', output_file,
                '--format', 'json',
                '--no-color',
                '-q',
                '--min-response-size', str(_MIN_SIZE_BYTES),
            ]

            logger.info(f'[dirsearch] Bulk scan with targets file: {targets_file}')
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)

            if output_file and os.path.exists(output_file) and os.path.getsize(output_file) > 2:
                with open(output_file) as f:
                    raw = f.read().strip()
                if raw:
                    try:
                        data = json.loads(raw)
                    except json.JSONDecodeError:
                        data = {}
                    for item in data.get('results', []):
                        if item.get('status', 0) != 200:
                            continue
                        url    = item.get('url', '')
                        size   = item.get('content-length') or item.get('size') or 0
                        path   = item.get('path', url)
                        size_i = int(size or 0)
                        if size_i < _MIN_SIZE_BYTES:
                            continue
                        remark = _make_remark(path, size_i)
                        findings.append({
                            'type': 'directory_enum', 'severity': 'medium',
                            'url': url, 'path': path, 'status': 200,
                            'size': size_i, 'content_length': size_i,
                            'remarks': remark,
                        })
        except subprocess.TimeoutExpired:
            logger.warning('[dirsearch] Bulk scan timed out')
        except Exception as e:
            logger.error(f'[dirsearch] Bulk scan error: {e}')
        finally:
            if output_file and os.path.exists(output_file):
                os.unlink(output_file)
    else:
        # Fall back to per-target scanning
        for t in sorted(all_targets):
            t_findings = _scan_single_target(t, dirsearch_bin, ext_str, threads, logger)
            findings.extend(t_findings)

    logger.info(f'[dirsearch] Bulk complete — {len(findings)} path(s)')
    return findings
