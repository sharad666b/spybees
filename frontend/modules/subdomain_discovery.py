"""
subdomain_discovery.py — Subdomain enumeration
Tools: subfinder + amass (passive) + crt.sh (HTTPS, no tool) + dnsx (live probe)
Replaces stub recon.py and provides Censys-equivalent passive intel via crt.sh + amass
"""
import json
import os
import re
import socket
import subprocess
import tempfile
import time
from typing import Dict, List, Set
from urllib.parse import urlparse

import requests

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'subdomain_discovery'

INTERESTING_PREFIXES = {
    'admin', 'api', 'staging', 'stage', 'stg', 'dev', 'development', 'test',
    'beta', 'demo', 'uat', 'qa', 'preprod', 'pre-prod', 'internal', 'int',
    'vpn', 'remote', 'ssh', 'ftp', 'mail', 'webmail', 'smtp', 'mx',
    'jira', 'confluence', 'jenkins', 'gitlab', 'git', 'svn', 'bamboo',
    'elastic', 'kibana', 'grafana', 'prometheus', 'consul', 'vault',
    'phpmyadmin', 'db', 'database', 'mysql', 'postgres', 'redis',
    'backup', 'bak', 'old', 'legacy', 's3', 'storage', 'files', 'cdn',
    'portal', 'dashboard', 'panel', 'cpanel', 'whm', 'plesk',
}


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Enumerate subdomains using multiple passive sources, then probe live ones.
    """
    findings: List[Dict] = []
    parsed = urlparse(target if '://' in target else 'https://' + target)
    domain = parsed.hostname or target
    # Strip www.
    domain = re.sub(r'^www\.', '', domain)

    logger.info(f'[subdomain] Target domain: {domain}')

    all_subs: Set[str] = set()

    # ── 1. subfinder ──────────────────────────────────────────
    all_subs.update(_run_subfinder(domain, logger))

    # ── 2. amass passive ──────────────────────────────────────
    all_subs.update(_run_amass(domain, logger))

    # ── 3. crt.sh (certificate transparency, no tool needed) ──
    all_subs.update(_query_crt_sh(domain, logger))

    logger.info(f'[subdomain] Total unique subdomains found: {len(all_subs)}')

    if not all_subs:
        logger.info('[subdomain] No subdomains discovered')
        return findings

    # ── 4. dnsx / socket probe for live subdomains ────────────
    live_subs = _probe_live_subs(list(all_subs), domain, logger)

    # ── 5. httpx probe for HTTP services ──────────────────────
    http_subs = _run_httpx(live_subs, logger)

    # ── 6. Build findings ─────────────────────────────────────
    for sub in live_subs:
        prefix = sub.split('.')[0].lower()
        is_interesting = prefix in INTERESTING_PREFIXES

        severity  = 'medium' if is_interesting else 'info'
        http_info = http_subs.get(sub, {})
        status    = http_info.get('status_code', '')
        title     = http_info.get('title', '')
        tech      = ', '.join(http_info.get('technologies', []))

        desc = (f'Subdomain: {sub} | '
                f'HTTP: {status} | '
                f'Title: {title} | '
                f'Tech: {tech or "N/A"}')

        if is_interesting:
            logger.finding(severity, f'Interesting subdomain: {sub}', desc)
        else:
            logger.finding('info', f'Subdomain discovered: {sub}', desc)

        findings.append({
            'module': MODULE_NAME,
            'type': 'subdomain',
            'target': domain,
            'subdomain': sub,
            'interesting': is_interesting,
            'http_status': status,
            'title': title,
            'technologies': http_info.get('technologies', []),
            'severity': severity,
        })

    logger.info(f'[subdomain] Complete — {len(live_subs)} live subdomain(s)')
    return findings


# ── subfinder ─────────────────────────────────────────────────

def _run_subfinder(domain: str, logger: WebBoxLogger) -> Set[str]:
    subs: Set[str] = set()
    logger.info(f'[subdomain] Running subfinder on {domain}')
    try:
        result = subprocess.run(
            ['subfinder', '-d', domain, '-silent', '-all'],
            capture_output=True, text=True, timeout=120
        )
        for line in result.stdout.splitlines():
            line = line.strip().lower()
            if line and domain in line:
                subs.add(line)
        logger.info(f'[subdomain] subfinder: {len(subs)} result(s)')
    except FileNotFoundError:
        logger.warning('[subdomain] subfinder not found — install with: go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest')
    except subprocess.TimeoutExpired:
        logger.warning('[subdomain] subfinder timed out')
    except Exception as e:
        logger.warning(f'[subdomain] subfinder error: {e}')
    return subs


# ── amass passive ─────────────────────────────────────────────

def _run_amass(domain: str, logger: WebBoxLogger) -> Set[str]:
    subs: Set[str] = set()
    logger.info(f'[subdomain] Running amass passive on {domain}')
    try:
        out_file = tempfile.mktemp(suffix='.txt')
        subprocess.run(
            ['amass', 'enum', '-passive', '-d', domain, '-o', out_file],
            capture_output=True, text=True, timeout=180
        )
        if os.path.exists(out_file):
            with open(out_file) as f:
                for line in f:
                    line = line.strip().lower()
                    if line and domain in line:
                        subs.add(line)
            os.unlink(out_file)
        logger.info(f'[subdomain] amass: {len(subs)} result(s)')
    except FileNotFoundError:
        logger.warning('[subdomain] amass not found — install with: apt install amass  OR  go install github.com/owasp-amass/amass/v4/...@latest')
    except subprocess.TimeoutExpired:
        logger.warning('[subdomain] amass timed out')
    except Exception as e:
        logger.warning(f'[subdomain] amass error: {e}')
    return subs


# ── crt.sh certificate transparency ──────────────────────────

def _query_crt_sh(domain: str, logger: WebBoxLogger) -> Set[str]:
    subs: Set[str] = set()
    logger.info(f'[subdomain] Querying crt.sh for {domain}')
    try:
        resp = requests.get(
            f'https://crt.sh/?q=%.{domain}&output=json',
            timeout=20,
            headers={'User-Agent': 'WebBox/1.0'}
        )
        if resp.status_code == 200:
            for entry in resp.json():
                name_value = entry.get('name_value', '')
                for name in name_value.splitlines():
                    name = name.strip().lower().lstrip('*.')
                    if name and domain in name:
                        subs.add(name)
        logger.info(f'[subdomain] crt.sh: {len(subs)} result(s)')
    except Exception as e:
        logger.warning(f'[subdomain] crt.sh error: {e}')
    return subs


# ── live probe ────────────────────────────────────────────────

def _probe_live_subs(subs: List[str], base_domain: str,
                     logger: WebBoxLogger) -> List[str]:
    """Try dnsx first, fall back to socket.getaddrinfo."""
    live: List[str] = []

    # Try dnsx
    try:
        inp_file = tempfile.mktemp(suffix='.txt')
        out_file = tempfile.mktemp(suffix='.txt')
        with open(inp_file, 'w') as f:
            f.write('\n'.join(subs))
        subprocess.run(
            ['dnsx', '-l', inp_file, '-silent', '-o', out_file],
            capture_output=True, timeout=60
        )
        if os.path.exists(out_file):
            with open(out_file) as f:
                live = [l.strip() for l in f if l.strip()]
        for fp in (inp_file, out_file):
            if os.path.exists(fp): os.unlink(fp)
        logger.info(f'[subdomain] dnsx: {len(live)} live subdomain(s)')
        return live
    except FileNotFoundError:
        pass  # dnsx not installed — fall back to socket
    except Exception:
        pass

    # Socket fallback
    logger.info('[subdomain] dnsx not found — using socket DNS resolution')
    for sub in subs:
        try:
            socket.getaddrinfo(sub, None)
            live.append(sub)
        except socket.gaierror:
            pass

    logger.info(f'[subdomain] DNS resolution: {len(live)} live subdomain(s)')
    return live


# ── httpx probe ───────────────────────────────────────────────

def _run_httpx(subs: List[str], logger: WebBoxLogger) -> Dict[str, Dict]:
    """Probe HTTP status, title, and technologies for live subdomains."""
    results: Dict[str, Dict] = {}
    if not subs:
        return results

    logger.info(f'[subdomain] Probing {len(subs)} subdomain(s) with httpx')
    try:
        inp_file = tempfile.mktemp(suffix='.txt')
        out_file = tempfile.mktemp(suffix='.json')
        with open(inp_file, 'w') as f:
            f.write('\n'.join(subs))
        subprocess.run(
            ['httpx', '-l', inp_file, '-silent',
             '-status-code', '-title', '-tech-detect',
             '-json', '-o', out_file,
             '-threads', '20', '-timeout', '5'],
            capture_output=True, timeout=120
        )
        if os.path.exists(out_file):
            with open(out_file) as f:
                for line in f:
                    try:
                        entry = json.loads(line.strip())
                        host  = urlparse(entry.get('url', '')).hostname or ''
                        results[host] = {
                            'status_code':  entry.get('status_code', ''),
                            'title':        entry.get('title', ''),
                            'technologies': entry.get('technologies', []),
                            'url':          entry.get('url', ''),
                        }
                    except json.JSONDecodeError:
                        pass
        for fp in (inp_file, out_file):
            if os.path.exists(fp): os.unlink(fp)
    except FileNotFoundError:
        logger.warning('[subdomain] httpx not found — skipping HTTP probe')
    except subprocess.TimeoutExpired:
        logger.warning('[subdomain] httpx timed out')
    except Exception as e:
        logger.warning(f'[subdomain] httpx error: {e}')

    return results
