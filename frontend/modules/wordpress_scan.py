"""
wordpress_scan.py — WordPress vulnerability scanning
Tool: wpscan (/usr/local/bin/wpscan) + manual checks via requests
"""
import json
import os
import re
import subprocess
import tempfile
from typing import Dict, List
from urllib.parse import urlparse

import requests

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'wordpress_scan'


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """Detect WordPress and run wpscan if present."""
    findings: List[Dict] = []
    parsed   = urlparse(target if '://' in target else 'https://' + target)
    base_url = f'{parsed.scheme}://{parsed.netloc}'

    logger.info(f'[wordpress] Checking for WordPress on {base_url}')

    # ── 1. Detect WordPress ────────────────────────────────────
    if not _is_wordpress(base_url, logger):
        logger.info('[wordpress] WordPress not detected — skipping')
        return findings

    logger.info('[wordpress] WordPress detected!')
    logger.finding('info', f'WordPress detected: {base_url}',
                   f'WordPress installation found at {base_url}')
    findings.append({
        'module': MODULE_NAME, 'type': 'cms_detected',
        'target': base_url, 'cms': 'WordPress', 'severity': 'info',
    })

    # ── 2. Manual quick checks ─────────────────────────────────
    findings.extend(_manual_wp_checks(base_url, logger))

    # ── 3. wpscan ─────────────────────────────────────────────
    findings.extend(_run_wpscan(base_url, config, logger))

    logger.info(f'[wordpress] Complete — {len(findings)} finding(s)')
    return findings


# ── WordPress detection ───────────────────────────────────────

def _is_wordpress(base_url: str, logger: WebBoxLogger) -> bool:
    checks = [
        base_url.rstrip('/') + '/wp-login.php',
        base_url.rstrip('/') + '/wp-admin/',
        base_url.rstrip('/') + '/wp-content/',
        base_url.rstrip('/') + '/wp-includes/',
        base_url.rstrip('/') + '/xmlrpc.php',
    ]
    for url in checks:
        try:
            r = requests.get(url, timeout=5, verify=False,
                             headers={'User-Agent': 'Mozilla/5.0'},
                             allow_redirects=True)
            if r.status_code in (200, 302, 301, 403):
                return True
        except Exception:
            pass
    # Also check homepage for wp-content in source
    try:
        r = requests.get(base_url, timeout=8, verify=False,
                         headers={'User-Agent': 'Mozilla/5.0'})
        if 'wp-content' in r.text or 'wp-includes' in r.text:
            return True
    except Exception:
        pass
    return False


# ── Manual WordPress checks ───────────────────────────────────

def _manual_wp_checks(base_url: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []

    checks = {
        'xmlrpc.php exposed': {
            'path': '/xmlrpc.php',
            'method': 'POST',
            'body': '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>',
            'headers': {'Content-Type': 'text/xml'},
            'detect': lambda r: r.status_code == 200 and 'methodResponse' in r.text,
            'severity': 'high',
            'desc': 'XML-RPC enabled — can be used for brute-force amplification and SSRF',
        },
        'wp-json user enumeration': {
            'path': '/wp-json/wp/v2/users',
            'method': 'GET',
            'detect': lambda r: r.status_code == 200 and 'slug' in r.text,
            'severity': 'medium',
            'desc': 'WordPress REST API exposes user list — can enumerate admin usernames',
        },
        'readme.html exposed': {
            'path': '/readme.html',
            'method': 'GET',
            'detect': lambda r: r.status_code == 200 and 'wordpress' in r.text.lower(),
            'severity': 'low',
            'desc': 'WordPress readme.html leaks version information',
        },
        'debug.log exposed': {
            'path': '/wp-content/debug.log',
            'method': 'GET',
            'detect': lambda r: r.status_code == 200 and len(r.text) > 10,
            'severity': 'high',
            'desc': 'WordPress debug.log publicly accessible — may contain sensitive data',
        },
        'wp-config backup': {
            'path': '/wp-config.php.bak',
            'method': 'GET',
            'detect': lambda r: r.status_code == 200 and ('DB_' in r.text or 'database' in r.text.lower()),
            'severity': 'critical',
            'desc': 'WordPress configuration backup exposed — contains DB credentials',
        },
    }

    session = requests.Session()
    session.verify = False
    session.headers.update({'User-Agent': 'Mozilla/5.0 WebBox/1.0'})

    for name, check in checks.items():
        url = base_url.rstrip('/') + check['path']
        try:
            if check['method'] == 'GET':
                resp = session.get(url, timeout=5)
            else:
                resp = session.post(url, data=check.get('body', ''),
                                    headers=check.get('headers', {}), timeout=5)

            if check['detect'](resp):
                severity = check['severity']
                logger.finding(severity,
                               f'WordPress issue: {name}',
                               f'URL: {url} | HTTP {resp.status_code} | {check["desc"]}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'wordpress_issue',
                    'target': url, 'issue': name, 'severity': severity,
                })
        except Exception:
            pass

    # Version detection from generator meta tag or readme
    findings.extend(_detect_wp_version(base_url, logger))

    return findings


def _detect_wp_version(base_url: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    version = None
    try:
        r = requests.get(base_url, timeout=8, verify=False,
                         headers={'User-Agent': 'Mozilla/5.0'})
        m = re.search(r'<meta name=["\']generator["\'] content=["\']WordPress ([0-9.]+)["\']',
                      r.text, re.IGNORECASE)
        if m:
            version = m.group(1)
    except Exception:
        pass
    if not version:
        try:
            r = requests.get(base_url.rstrip('/') + '/feed/', timeout=5, verify=False)
            m = re.search(r'<generator>https?://wordpress\.org/\?v=([0-9.]+)</generator>',
                          r.text)
            if m:
                version = m.group(1)
        except Exception:
            pass

    if version:
        logger.finding('info', f'WordPress version detected: {version}',
                       f'Site: {base_url} | Version: {version}')
        findings.append({
            'module': MODULE_NAME, 'type': 'wp_version',
            'target': base_url, 'version': version, 'severity': 'info',
        })

    return findings


# ── wpscan ────────────────────────────────────────────────────

def _run_wpscan(base_url: str, config: Dict, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    out_file = None
    try:
        out_file = tempfile.mktemp(suffix='.json')
        api_token = config.get('wpscan_api_token') or os.getenv('WPSCAN_API_TOKEN', '')

        cmd = [
            'wpscan',
            '--url', base_url,
            '--format', 'json',
            '--output', out_file,
            '--no-banner',
            '--random-user-agent',
            '--enumerate', 'u,vp,vt,dbe',   # users, vuln plugins, vuln themes, DB exports
        ]
        if api_token:
            cmd += ['--api-token', api_token]

        logger.info(f'[wordpress] Running wpscan on {base_url}')
        result = subprocess.run(cmd, capture_output=True, timeout=300)

        if not os.path.exists(out_file) or os.path.getsize(out_file) < 5:
            logger.warning('[wordpress] wpscan produced no output')
            return findings

        with open(out_file) as f:
            data = json.load(f)

        # WordPress version vulnerabilities
        wp_version = data.get('version', {})
        for vuln in wp_version.get('vulnerabilities', []):
            sev = _wpscan_severity(vuln)
            logger.finding(sev,
                           f'[wpscan] WordPress core vulnerability: {vuln.get("title", "Unknown")}',
                           f'References: {", ".join(vuln.get("references", {}).get("url", [])[:3])}')
            findings.append({
                'module': MODULE_NAME, 'type': 'core_vulnerability',
                'target': base_url, 'title': vuln.get('title'),
                'severity': sev,
            })

        # Plugin vulnerabilities
        for plugin_name, plugin_data in data.get('plugins', {}).items():
            for vuln in plugin_data.get('vulnerabilities', []):
                sev = _wpscan_severity(vuln)
                logger.finding(sev,
                               f'[wpscan] Plugin vulnerability: {plugin_name} — {vuln.get("title", "")}',
                               f'Plugin: {plugin_name} | '
                               f'Fixed in: {vuln.get("fixed_in", "N/A")}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'plugin_vulnerability',
                    'target': base_url, 'plugin': plugin_name,
                    'title': vuln.get('title'), 'fixed_in': vuln.get('fixed_in'),
                    'severity': sev,
                })

        # Theme vulnerabilities
        for theme_name, theme_data in data.get('themes', {}).items():
            for vuln in theme_data.get('vulnerabilities', []):
                sev = _wpscan_severity(vuln)
                logger.finding(sev,
                               f'[wpscan] Theme vulnerability: {theme_name} — {vuln.get("title", "")}',
                               f'Theme: {theme_name}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'theme_vulnerability',
                    'target': base_url, 'theme': theme_name,
                    'title': vuln.get('title'), 'severity': sev,
                })

        # User enumeration
        for user_id, user_data in data.get('users', {}).items():
            username = user_data.get('username', '')
            logger.finding('medium',
                           f'[wpscan] WordPress user enumerated: {username}',
                           f'Username: {username} | ID: {user_id}')
            findings.append({
                'module': MODULE_NAME, 'type': 'user_enumeration',
                'target': base_url, 'username': username, 'user_id': user_id,
                'severity': 'medium',
            })

    except FileNotFoundError:
        logger.warning('[wordpress] wpscan not found. Install: gem install wpscan')
    except subprocess.TimeoutExpired:
        logger.warning('[wordpress] wpscan timed out')
    except json.JSONDecodeError:
        logger.warning('[wordpress] Failed to parse wpscan JSON output')
    except Exception as e:
        logger.warning(f'[wordpress] wpscan error: {e}')
    finally:
        if out_file and os.path.exists(out_file):
            os.unlink(out_file)

    return findings


def _wpscan_severity(vuln: Dict) -> str:
    cvss = vuln.get('cvss', {})
    score = float(cvss.get('score', 5.0) if cvss else 5.0)
    if score >= 9.0: return 'critical'
    if score >= 7.0: return 'high'
    if score >= 4.0: return 'medium'
    return 'low'
