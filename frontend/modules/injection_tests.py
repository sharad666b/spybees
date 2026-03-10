"""
injection_tests.py — SQL injection and XSS testing
Tools: sqlmap (SQLi) + dalfox (XSS) — run only on authorised targets
"""
import json
import os
import re
import subprocess
import tempfile
from typing import Dict, List, Set
from urllib.parse import parse_qs, urlencode, urlparse

import requests

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'injection_tests'


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Test for injection vulnerabilities using sqlmap and dalfox.

    Args:
        target: Target URL
        engine: Scanner engine instance (unused — runs locally)
        logger: Logger instance
        config: Module configuration

    Returns:
        List of findings
    """
    findings: List[Dict] = []
    parsed   = urlparse(target if '://' in target else 'https://' + target)
    base_url = f'{parsed.scheme}://{parsed.netloc}'

    logger.info(f'[injection] Starting injection tests on {base_url}')

    # ── 1. Collect URLs with parameters ─────────────────────────
    injectable_urls = _collect_param_urls(base_url, logger)
    logger.info(f'[injection] Found {len(injectable_urls)} URL(s) with parameters')

    if not injectable_urls:
        logger.info('[injection] No parameterised URLs found — trying base target')
        injectable_urls = {target}

    # ── 2. SQLMap ─────────────────────────────────────────────
    for url in list(injectable_urls)[:5]:   # cap at 5 URLs
        findings.extend(_run_sqlmap(url, config, logger))

    # ── 3. Dalfox (XSS) ──────────────────────────────────────
    for url in list(injectable_urls)[:5]:
        findings.extend(_run_dalfox(url, logger))

    logger.info(f'[injection] Complete — {len(findings)} finding(s)')
    return findings


# ── Collect parameterised URLs ─────────────────────────────────

def _collect_param_urls(base_url: str, logger: WebBoxLogger) -> Set[str]:
    """Crawl target and collect URLs that have query parameters."""
    urls_with_params: Set[str] = set()
    domain = urlparse(base_url).hostname or base_url

    # Try waybackurls — filter to clean ASCII URLs only (skip percent-encoded junk)
    try:
        result = subprocess.run(
            ['waybackurls', domain],
            capture_output=True, text=True, timeout=30
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            # Only accept URLs with simple unencoded parameters
            if ('?' in line and '=' in line and domain in line
                    and '%' not in line and len(line) < 200):
                urls_with_params.add(line)
        logger.info(f'[injection] waybackurls: {len(urls_with_params)} URL(s) with clean params')
    except FileNotFoundError:
        logger.warning('[injection] waybackurls not found')
    except Exception:
        pass

    # Basic crawl of homepage — extract href links with query parameters
    try:
        resp = requests.get(base_url, timeout=8, verify=False,
                            headers={'User-Agent': 'Mozilla/5.0'})
        for match in re.finditer(r'href=["\']([^"\']+\?[^"\']+)["\']', resp.text):
            href = match.group(1)
            if href.startswith('http') and domain in href:
                urls_with_params.add(href)
            elif href.startswith('/') and '?' in href and '=' in href:
                urls_with_params.add(base_url.rstrip('/') + href)
    except Exception:
        pass

    return urls_with_params


# ── sqlmap ────────────────────────────────────────────────────

def _run_sqlmap(url: str, config: Dict, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    out_dir = None
    try:
        out_dir = tempfile.mkdtemp(prefix='sqlmap_')
        level   = str(config.get('sqlmap_level', 1))
        risk    = str(config.get('sqlmap_risk', 1))
        threads = str(config.get('threads', 3))

        cmd = [
            'sqlmap',
            '-u', url,
            '--batch',                  # never ask for user input
            '--random-agent',
            '--level', level,
            '--risk', risk,
            '--threads', threads,
            '--output-dir', out_dir,
            '--forms',                  # also test form fields
            '--crawl', '1',
            '--timeout', '10',
            '--retries', '1',
        ]

        logger.info(f'[injection] Running sqlmap on {url}')
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        output = result.stdout + result.stderr

        # Parse for injection confirmations
        for line in output.splitlines():
            line_l = line.lower().strip()
            if any(kw in line_l for kw in ('injectable', 'is vulnerable', 'payload:', 'parameter:', 'type:')):
                logger.finding('critical',
                               f'[sqlmap] SQL injection found: {url}',
                               f'Detail: {line.strip()[:200]}')
                findings.append({
                    'module': MODULE_NAME,
                    'type': 'sql_injection',
                    'target': url,
                    'detail': line.strip()[:200],
                    'severity': 'critical',
                })

    except FileNotFoundError:
        logger.error('[injection] sqlmap not found. Install: apt install sqlmap  OR  pip install sqlmap')
    except subprocess.TimeoutExpired:
        logger.warning(f'[injection] sqlmap timed out on {url}')
    except Exception as e:
        logger.warning(f'[injection] sqlmap error on {url}: {e}')
    finally:
        # Clean up sqlmap output dir
        if out_dir and os.path.exists(out_dir):
            import shutil
            shutil.rmtree(out_dir, ignore_errors=True)

    return findings


# ── dalfox ────────────────────────────────────────────────────

def _run_dalfox(url: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    out_file = None
    try:
        out_file = tempfile.mktemp(suffix='.txt')
        cmd = [
            'dalfox',
            'url', url,
            '--silence',
            '--no-spinner',
            '--output', out_file,
            '--timeout', '10',
            '--worker', '5',
        ]

        logger.info(f'[injection] Running dalfox (XSS) on {url}')
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)

        output = result.stdout + result.stderr
        if os.path.exists(out_file):
            with open(out_file) as f:
                output += f.read()

        for line in output.splitlines():
            line_l = line.lower().strip()
            if any(kw in line_l for kw in ('[poc]', 'reflected', 'xss', 'alert(')):
                logger.finding('high',
                               f'[dalfox] XSS found: {url}',
                               f'Detail: {line.strip()[:200]}')
                findings.append({
                    'module': MODULE_NAME,
                    'type': 'xss',
                    'target': url,
                    'detail': line.strip()[:200],
                    'severity': 'high',
                })

    except FileNotFoundError:
        logger.error('[injection] dalfox not found. Install: go install github.com/hahwul/dalfox/v2@latest')
    except subprocess.TimeoutExpired:
        logger.warning(f'[injection] dalfox timed out on {url}')
    except Exception as e:
        logger.warning(f'[injection] dalfox error on {url}: {e}')
    finally:
        if out_file and os.path.exists(out_file):
            os.unlink(out_file)

    return findings
