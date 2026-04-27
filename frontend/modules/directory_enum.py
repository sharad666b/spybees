"""Directory Enumeration Module - dirsearch with HTTP 200 + min-size filter"""
import json
import os
import subprocess
import tempfile
from typing import Dict, List

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

# Only report paths whose response body is larger than this threshold.
# 0-byte and very small responses are almost always soft-404 pages.
_MIN_SIZE_BYTES = 101


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Run directory enumeration using dirsearch.
    Only returns HTTP 200 OK results.

    Args:
        target: Target URL
        engine: Scanner engine instance (unused - runs on host)
        logger: Logger instance
        config: Module configuration

    Returns:
        List of findings (HTTP 200 paths only)
    """
    findings = []

    extensions = config.get('extensions', ['php', 'html', 'js', 'txt', 'json', 'bak'])
    if isinstance(extensions, list):
        ext_str = ','.join(extensions)
    else:
        ext_str = str(extensions)

    threads = str(config.get('threads', 10))

    output_file = None
    try:
        with tempfile.NamedTemporaryFile(suffix='.json', delete=False, mode='w') as f:
            output_file = f.name

        # Resolve dirsearch binary — check venv, system, and known paths
        import shutil
        import sys
        dirsearch_bin = None
        candidates = [
            os.path.join(os.path.dirname(sys.executable), 'dirsearch'),  # same venv
            shutil.which('dirsearch'),
            '/opt/dirsearch/dirsearch.py',
            '/home/sharad.bade@example-target.io/Desktop/HexaVault/frontend/venv/bin/dirsearch',
        ]
        for c in candidates:
            if c and os.path.isfile(c):
                dirsearch_bin = c
                break

        if not dirsearch_bin:
            raise FileNotFoundError('dirsearch binary not found')

        # If it's a .py script, run via python3; otherwise run directly
        if dirsearch_bin.endswith('.py'):
            cmd_prefix = ['python3', dirsearch_bin]
        else:
            cmd_prefix = [dirsearch_bin]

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

        logger.info(f"[dirsearch] Starting on {target} — extensions: {ext_str}")
        logger.info(f"[dirsearch] Filtering: HTTP 200 OK, response size > {_MIN_SIZE_BYTES - 1} bytes")

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=600
        )

        if proc.returncode not in (0, 1) and proc.stderr:
            logger.warning(f"[dirsearch] Exited with code {proc.returncode}: {proc.stderr[:200]}")

        if output_file and os.path.exists(output_file) and os.path.getsize(output_file) > 2:
            with open(output_file, 'r') as f:
                raw = f.read().strip()

            if raw:
                try:
                    data = json.loads(raw)
                except json.JSONDecodeError:
                    # dirsearch sometimes writes JSONL, try line-by-line
                    data = {}
                    for line in raw.splitlines():
                        line = line.strip()
                        if line:
                            try:
                                data = json.loads(line)
                                break
                            except json.JSONDecodeError:
                                pass

                results = data.get('results', [])
                skipped_size = 0
                for item in results:
                    status = item.get('status', 0)
                    if status == 200:
                        url  = item.get('url', '')
                        size = item.get('content-length') or item.get('size') or 0
                        path = item.get('path', url)

                        # Skip empty / tiny responses — they are soft-404 pages
                        if int(size or 0) < _MIN_SIZE_BYTES:
                            skipped_size += 1
                            continue

                        logger.finding(
                            'medium',
                            f'Directory/File found: {path}',
                            f'HTTP 200 OK | URL: {url} | Size: {size} bytes'
                        )

                        findings.append({
                            'type': 'directory_enum',
                            'severity': 'medium',
                            'url': url,
                            'path': path,
                            'status': 200,
                            'size': size,
                        })

                if skipped_size:
                    logger.info(f'[dirsearch] Skipped {skipped_size} path(s) — response size ≤ {_MIN_SIZE_BYTES - 1} bytes')
        else:
            logger.info("[dirsearch] No output file produced — no 200 OK paths found")

    except subprocess.TimeoutExpired:
        logger.warning("[dirsearch] Scan timed out after 600 seconds")
    except FileNotFoundError:
        logger.error("[dirsearch] Module not found. Install with: pip3 install dirsearch")
    except Exception as e:
        logger.error(f"[dirsearch] Unexpected error: {e}")
    finally:
        if output_file and os.path.exists(output_file):
            os.unlink(output_file)

    logger.info(f"[dirsearch] Complete — {len(findings)} path(s) found (HTTP 200, size > {_MIN_SIZE_BYTES - 1}B)")
    return findings
