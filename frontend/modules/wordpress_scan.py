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

_SENSITIVE_FILES = [
    ('/backup.zip',             'Backup Archive Exposed',         'critical',
     'Site backup archive is publicly accessible — may contain source code, DB dumps, and credentials.',
     'Remove the backup file from the web root immediately and store backups outside the public directory.'),
    ('/website.zip',            'Backup Archive Exposed',         'critical',
     'Site backup archive (website.zip) is publicly accessible.',
     'Remove backup archives from the web root and restrict access to backup files.'),
    ('/website.tar.gz',         'Backup Archive Exposed',         'critical',
     'Compressed site archive is publicly accessible.',
     'Move archives to a non-public location and restrict web server access.'),
    ('/db.sql',                 'Database Dump Exposed',          'critical',
     'Database SQL dump is publicly accessible — contains full database contents.',
     'Remove database dumps from the web root immediately. Store them securely offline.'),
    ('/wp-config.bak',          'WordPress Config Backup Exposed','critical',
     'WordPress configuration backup is publicly accessible — contains database credentials.',
     'Delete the backup config file. Never store wp-config backups in the web root.'),
    ('/wp-config.old',          'WordPress Config Backup Exposed','critical',
     'WordPress configuration backup (.old) is publicly accessible.',
     'Delete the file immediately and audit for credential exposure.'),
    ('/wp-config.save',         'WordPress Config Backup Exposed','critical',
     'WordPress configuration save file is publicly accessible.',
     'Delete the file and rotate all database credentials.'),
    ('/wp-config.php.bak',      'WordPress Config Backup Exposed','critical',
     'WordPress configuration backup (.php.bak) is publicly accessible.',
     'Delete immediately and rotate exposed credentials.'),
    ('/wp-content/debug.log',   'Debug Log Exposed',              'high',
     'WordPress debug log is publicly accessible — may reveal internal paths, errors, and data.',
     'Disable WP_DEBUG_LOG or restrict access to wp-content/debug.log via .htaccess.'),
    ('/readme.html',            'Version Disclosure via Readme',  'low',
     'WordPress readme.html is publicly accessible and leaks version information.',
     'Delete or restrict access to readme.html and license.txt.'),
    ('/license.txt',            'Version Disclosure via License', 'info',
     'license.txt is publicly accessible.',
     'Remove or restrict access to license.txt.'),
    ('/wp-cron.php',            'wp-cron.php Accessible',         'low',
     'wp-cron.php is publicly accessible and can be abused for DoS or forced execution.',
     'Disable the built-in cron with DISABLE_WP_CRON=true and use a server cron job instead.'),
    ('/xmlrpc.php',             'XML-RPC Endpoint Exposed',       'medium',
     'XML-RPC endpoint is publicly accessible — can be abused for credential brute-force and SSRF.',
     'Disable XML-RPC if not required. Use a security plugin or .htaccess rule to block access.'),
    ('/wp-content/uploads/',    'Uploads Directory Listing',      'medium',
     'Uploads directory listing is enabled — exposes all uploaded file names.',
     'Add an index.php or disable directory listing in your web server configuration.'),
    ('/wp-includes/',           'Includes Directory Listing',     'medium',
     'wp-includes directory listing may be enabled.',
     'Disable directory browsing in web server configuration.'),
]


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """Detect WordPress and run wpscan if present."""
    findings: List[Dict] = []
    parsed   = urlparse(target if '://' in target else 'https://' + target)
    base_url = f'{parsed.scheme}://{parsed.netloc}'

    logger.info(f'[wordpress] Checking for WordPress on {base_url}')

    if not _is_wordpress(base_url, logger):
        logger.info('[wordpress] WordPress not detected — skipping')
        return findings

    logger.info('[wordpress] WordPress detected!')
    logger.finding('info', f'WordPress detected: {base_url}',
                   f'WordPress installation found at {base_url}')
    findings.append({
        'module': MODULE_NAME, 'type': 'cms_detected',
        'target': base_url, 'cms': 'WordPress', 'severity': 'info',
        'url': base_url, 'finding_type': 'CMS Detected',
        'description': 'WordPress CMS detected at this URL.',
        'recommendation': 'Keep WordPress core, plugins, and themes updated.',
    })

    findings.extend(_manual_wp_checks(base_url, logger))
    findings.extend(_sensitive_file_checks(base_url, logger))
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
    try:
        r = requests.get(base_url, timeout=8, verify=False,
                         headers={'User-Agent': 'Mozilla/5.0'})
        if 'wp-content' in r.text or 'wp-includes' in r.text:
            return True
    except Exception:
        pass
    return False


# ── Sensitive file / backup checks ───────────────────────────

def _sensitive_file_checks(base_url: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    session = requests.Session()
    session.verify = False
    session.headers.update({'User-Agent': 'Mozilla/5.0 WebBox/1.0'})

    for path, ftype, severity, desc, rec in _SENSITIVE_FILES:
        url = base_url.rstrip('/') + path
        try:
            resp = session.get(url, timeout=6, allow_redirects=False)
            if resp.status_code == 200 and len(resp.content) > 20:
                logger.finding(severity,
                               f'[wordpress] {ftype}: {path}',
                               f'URL: {url} | HTTP 200 | {desc}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'sensitive_file',
                    'target': url, 'url': url,
                    'finding_type': ftype, 'severity': severity,
                    'description': desc, 'recommendation': rec,
                })
        except Exception:
            pass
    return findings


# ── Manual WordPress checks ───────────────────────────────────

def _manual_wp_checks(base_url: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []

    checks = {
        'XML-RPC Enabled': {
            'path': '/xmlrpc.php',
            'method': 'POST',
            'body': '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>',
            'headers': {'Content-Type': 'text/xml'},
            'detect': lambda r: r.status_code == 200 and 'methodResponse' in r.text,
            'severity': 'medium',
            'finding_type': 'XML-RPC Enabled',
            'desc': 'XML-RPC endpoint is accessible — can be used for brute-force amplification and SSRF.',
            'rec': 'Disable XML-RPC if not required via .htaccess or a security plugin.',
        },
        'User Enumeration via REST API': {
            'path': '/wp-json/wp/v2/users',
            'method': 'GET',
            'detect': lambda r: r.status_code == 200 and 'slug' in r.text,
            'severity': 'medium',
            'finding_type': 'User Enumeration Possible',
            'desc': 'WordPress REST API exposes user list — attackers can enumerate admin usernames.',
            'rec': 'Restrict /wp-json/wp/v2/users to authenticated requests or disable user enumeration.',
        },
        'User Enumeration via ?author=': {
            'path': '/?author=1',
            'method': 'GET',
            'detect': lambda r: r.status_code in (200, 301, 302) and 'author' in r.url.lower() and r.url != base_url + '/?author=1',
            'severity': 'medium',
            'finding_type': 'User Enumeration via Author Parameter',
            'desc': 'WordPress ?author=N redirect reveals admin username in the URL.',
            'rec': 'Block ?author= enumeration with a security plugin or rewrite rules.',
        },
        'Debug Information Exposed': {
            'path': '/wp-content/debug.log',
            'method': 'GET',
            'detect': lambda r: r.status_code == 200 and len(r.text) > 10,
            'severity': 'high',
            'finding_type': 'Debug Log Exposed',
            'desc': 'WordPress debug.log is publicly accessible — may contain errors, internal paths, and sensitive data.',
            'rec': 'Disable WP_DEBUG_LOG in wp-config.php or restrict access to debug.log.',
        },
        'WordPress Config Backup Exposed': {
            'path': '/wp-config.php.bak',
            'method': 'GET',
            'detect': lambda r: r.status_code == 200 and ('DB_' in r.text or 'database' in r.text.lower()),
            'severity': 'critical',
            'finding_type': 'WordPress Config Backup Exposed',
            'desc': 'WordPress configuration backup exposed — contains database credentials.',
            'rec': 'Delete backup config files from the web root and rotate all database credentials.',
        },
        'Directory Listing Enabled (uploads)': {
            'path': '/wp-content/uploads/',
            'method': 'GET',
            'detect': lambda r: r.status_code == 200 and ('Index of' in r.text or 'Parent Directory' in r.text),
            'severity': 'medium',
            'finding_type': 'Open Directory Listing',
            'desc': 'Directory listing is enabled on /wp-content/uploads/ — all uploaded files are enumerable.',
            'rec': 'Add an empty index.php to uploads/ or disable Options Indexes in the web server config.',
        },
        'Directory Listing Enabled (plugins)': {
            'path': '/wp-content/plugins/',
            'method': 'GET',
            'detect': lambda r: r.status_code == 200 and ('Index of' in r.text or 'Parent Directory' in r.text),
            'severity': 'medium',
            'finding_type': 'Open Directory Listing',
            'desc': 'Directory listing is enabled on /wp-content/plugins/ — installed plugins are disclosed.',
            'rec': 'Disable directory listing in web server configuration.',
        },
        'Directory Listing Enabled (themes)': {
            'path': '/wp-content/themes/',
            'method': 'GET',
            'detect': lambda r: r.status_code == 200 and ('Index of' in r.text or 'Parent Directory' in r.text),
            'severity': 'medium',
            'finding_type': 'Open Directory Listing',
            'desc': 'Directory listing is enabled on /wp-content/themes/ — installed themes are disclosed.',
            'rec': 'Disable directory listing in web server configuration.',
        },
    }

    session = requests.Session()
    session.verify = False
    session.headers.update({'User-Agent': 'Mozilla/5.0 WebBox/1.0'})

    for name, check in checks.items():
        url = base_url.rstrip('/') + check['path']
        try:
            if check['method'] == 'GET':
                resp = session.get(url, timeout=6, allow_redirects=True)
            else:
                resp = session.post(url, data=check.get('body', ''),
                                    headers=check.get('headers', {}), timeout=6)

            if check['detect'](resp):
                severity = check['severity']
                finding_type = check.get('finding_type', name)
                desc = check['desc']
                rec  = check['rec']
                logger.finding(severity,
                               f'[wordpress] {finding_type}',
                               f'URL: {url} | HTTP {resp.status_code} | {desc}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'wordpress_issue',
                    'target': url, 'url': url,
                    'issue': name, 'finding_type': finding_type,
                    'severity': severity, 'description': desc,
                    'recommendation': rec,
                })
        except Exception:
            pass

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
            'target': base_url, 'url': base_url,
            'version': version, 'severity': 'info',
            'finding_type': 'WordPress Version Disclosed',
            'description': f'WordPress version {version} is disclosed in the page source or feed.',
            'recommendation': 'Remove the generator meta tag and keep WordPress updated to the latest version.',
        })

    return findings


# ── wpscan ────────────────────────────────────────────────────

def _run_wpscan(base_url: str, config: Dict, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    out_file = None
    try:
        out_file = tempfile.mktemp(suffix='.json')
        api_token = config.get('wpscan_api_token') or os.getenv('WPSCAN_API_TOKEN', '')

        # ap = all plugins, at = all themes, u = users, dbe = DB exports
        cmd = [
            'wpscan',
            '--url', base_url,
            '--format', 'json',
            '--output', out_file,
            '--no-banner',
            '--random-user-agent',
            '--enumerate', 'ap,at,u,dbe',
        ]
        if api_token:
            cmd += ['--api-token', api_token]

        logger.info(f'[wordpress] Running wpscan --enumerate ap,at,u,dbe on {base_url}')
        result = subprocess.run(cmd, capture_output=True, timeout=300)

        if not os.path.exists(out_file) or os.path.getsize(out_file) < 5:
            logger.warning('[wordpress] wpscan produced no output')
            return findings

        with open(out_file) as f:
            data = json.load(f)

        # ── WordPress core ────────────────────────────────────
        wp_version = data.get('version', {})
        if wp_version:
            v_number = wp_version.get('number', '')
            v_status = wp_version.get('status', '')
            if v_status == 'outdated' or v_number:
                sev = 'medium' if v_status == 'outdated' else 'info'
                desc = (f'WordPress core version {v_number} detected.'
                        + (' This version is outdated.' if v_status == 'outdated' else ''))
                logger.finding(sev, f'[wpscan] WordPress core version: {v_number}', desc)
                findings.append({
                    'module': MODULE_NAME, 'type': 'wp_core_version',
                    'target': base_url, 'url': base_url,
                    'finding_type': 'WordPress Core Version' + (' Outdated' if v_status == 'outdated' else ' Detected'),
                    'severity': sev, 'version': v_number,
                    'description': desc,
                    'recommendation': 'Update WordPress core to the latest stable version.',
                })

            for vuln in wp_version.get('vulnerabilities', []):
                sev = _wpscan_severity(vuln)
                title = vuln.get('title', 'Unknown vulnerability')
                refs = ', '.join(vuln.get('references', {}).get('url', [])[:3])
                logger.finding(sev,
                               f'[wpscan] WordPress core vulnerability: {title}',
                               f'References: {refs}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'core_vulnerability',
                    'target': base_url, 'url': base_url,
                    'finding_type': 'WordPress Core Vulnerability',
                    'title': title, 'severity': sev,
                    'description': f'WordPress core vulnerability: {title}. References: {refs}',
                    'recommendation': 'Update WordPress core to the patched version immediately.',
                })

        # ── Plugins ───────────────────────────────────────────
        for plugin_name, plugin_data in data.get('plugins', {}).items():
            p_version  = plugin_data.get('version', {}).get('number', 'unknown')
            p_location = plugin_data.get('location', '')
            p_url      = p_location or base_url

            # Report installed plugin
            logger.finding('info',
                           f'[wpscan] Plugin installed: {plugin_name} v{p_version}',
                           f'URL: {p_url}')
            findings.append({
                'module': MODULE_NAME, 'type': 'plugin_installed',
                'target': base_url, 'url': p_url,
                'finding_type': 'Plugin Installed',
                'plugin': plugin_name, 'version': p_version,
                'severity': 'info',
                'description': f'Plugin "{plugin_name}" version {p_version} is installed.',
                'recommendation': 'Keep all plugins updated and remove unused plugins.',
            })

            # Outdated check
            if plugin_data.get('outdated'):
                latest = plugin_data.get('latest_version', 'N/A')
                logger.finding('medium',
                               f'[wpscan] Outdated plugin: {plugin_name} v{p_version} (latest: {latest})',
                               f'URL: {p_url}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'plugin_outdated',
                    'target': base_url, 'url': p_url,
                    'finding_type': 'Outdated Plugin',
                    'plugin': plugin_name, 'version': p_version,
                    'latest_version': latest, 'severity': 'medium',
                    'description': f'Plugin "{plugin_name}" is outdated (installed: {p_version}, latest: {latest}).',
                    'recommendation': f'Update "{plugin_name}" to version {latest} or the latest available.',
                })

            # Vulnerabilities
            for vuln in plugin_data.get('vulnerabilities', []):
                sev   = _wpscan_severity(vuln)
                title = vuln.get('title', '')
                fixed = vuln.get('fixed_in', 'N/A')
                refs  = ', '.join(vuln.get('references', {}).get('url', [])[:3])
                logger.finding(sev,
                               f'[wpscan] Vulnerable plugin: {plugin_name} — {title}',
                               f'Fixed in: {fixed} | {refs}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'plugin_vulnerability',
                    'target': base_url, 'url': p_url,
                    'finding_type': 'Vulnerable Plugin',
                    'plugin': plugin_name, 'version': p_version,
                    'title': title, 'fixed_in': fixed,
                    'severity': sev,
                    'description': f'Plugin "{plugin_name}" has vulnerability: {title}. Fixed in: {fixed}. {refs}',
                    'recommendation': f'Update "{plugin_name}" to version {fixed} or later, or deactivate it.',
                })

        # ── Themes ────────────────────────────────────────────
        for theme_name, theme_data in data.get('themes', {}).items():
            t_version  = theme_data.get('version', {}).get('number', 'unknown')
            t_location = theme_data.get('location', '')
            t_url      = t_location or base_url

            # Report installed theme
            logger.finding('info',
                           f'[wpscan] Theme installed: {theme_name} v{t_version}',
                           f'URL: {t_url}')
            findings.append({
                'module': MODULE_NAME, 'type': 'theme_installed',
                'target': base_url, 'url': t_url,
                'finding_type': 'Theme Installed',
                'theme': theme_name, 'version': t_version,
                'severity': 'info',
                'description': f'Theme "{theme_name}" version {t_version} is installed.',
                'recommendation': 'Keep all themes updated and remove unused themes.',
            })

            # Outdated check
            if theme_data.get('outdated'):
                latest = theme_data.get('latest_version', 'N/A')
                logger.finding('medium',
                               f'[wpscan] Outdated theme: {theme_name} v{t_version} (latest: {latest})',
                               f'URL: {t_url}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'theme_outdated',
                    'target': base_url, 'url': t_url,
                    'finding_type': 'Outdated Theme',
                    'theme': theme_name, 'version': t_version,
                    'latest_version': latest, 'severity': 'medium',
                    'description': f'Theme "{theme_name}" is outdated (installed: {t_version}, latest: {latest}).',
                    'recommendation': f'Update "{theme_name}" to version {latest} or the latest available.',
                })

            # Vulnerabilities
            for vuln in theme_data.get('vulnerabilities', []):
                sev   = _wpscan_severity(vuln)
                title = vuln.get('title', '')
                fixed = vuln.get('fixed_in', 'N/A')
                refs  = ', '.join(vuln.get('references', {}).get('url', [])[:3])
                logger.finding(sev,
                               f'[wpscan] Vulnerable theme: {theme_name} — {title}',
                               f'Fixed in: {fixed}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'theme_vulnerability',
                    'target': base_url, 'url': t_url,
                    'finding_type': 'Vulnerable Theme',
                    'theme': theme_name, 'version': t_version,
                    'title': title, 'fixed_in': fixed,
                    'severity': sev,
                    'description': f'Theme "{theme_name}" has vulnerability: {title}. Fixed in: {fixed}. {refs}',
                    'recommendation': f'Update "{theme_name}" to version {fixed} or later, or switch to a patched theme.',
                })

        # ── Users ─────────────────────────────────────────────
        for user_id, user_data in data.get('users', {}).items():
            username = user_data.get('username', '')
            logger.finding('medium',
                           f'[wpscan] WordPress user enumerated: {username}',
                           f'Username: {username} | ID: {user_id}')
            findings.append({
                'module': MODULE_NAME, 'type': 'user_enumeration',
                'target': base_url, 'url': base_url,
                'finding_type': 'User Enumeration',
                'username': username, 'user_id': user_id,
                'severity': 'medium',
                'description': f'WordPress user enumerated: username="{username}", ID={user_id}.',
                'recommendation': 'Disable user enumeration via security plugins or REST API restrictions.',
            })

        # ── Security misconfiguration notices ─────────────────
        main_theme = data.get('main_theme', {})
        if main_theme:
            t_name    = main_theme.get('slug', 'active-theme')
            t_version = main_theme.get('version', {}).get('number', 'unknown')
            findings.append({
                'module': MODULE_NAME, 'type': 'theme_installed',
                'target': base_url, 'url': base_url,
                'finding_type': 'Active Theme',
                'theme': t_name, 'version': t_version,
                'severity': 'info',
                'description': f'Active theme: "{t_name}" version {t_version}.',
                'recommendation': 'Keep the active theme updated and review for known vulnerabilities.',
            })

        # Registration open check
        interesting = data.get('interesting_findings', [])
        for item in interesting:
            itype = item.get('type', '')
            iurl  = item.get('url', base_url)
            info  = item.get('to_s', '') or item.get('description', '')
            if not info:
                continue
            sev = 'info'
            ftype = 'WordPress Finding'
            rec   = 'Review this finding and assess the security impact.'
            if 'registration' in info.lower() and 'open' in info.lower():
                sev   = 'medium'
                ftype = 'Open User Registration'
                rec   = 'Disable open user registration unless required.'
            elif 'upload' in info.lower():
                sev   = 'medium'
                ftype = 'Upload Functionality'
                rec   = 'Restrict file upload types and scan uploads for malware.'
            logger.finding(sev, f'[wpscan] {ftype}', f'URL: {iurl} | {info[:200]}')
            findings.append({
                'module': MODULE_NAME, 'type': 'wordpress_misc',
                'target': iurl, 'url': iurl,
                'finding_type': ftype, 'severity': sev,
                'description': info[:500],
                'recommendation': rec,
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
