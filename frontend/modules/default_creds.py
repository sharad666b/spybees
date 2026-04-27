"""
default_creds.py — Default credential testing
Tools: requests (login panel detection + manual testing) + nuclei default-logins templates
"""
import json
import os
import re
import subprocess
import tempfile
from typing import Dict, List, Set
from urllib.parse import urljoin, urlparse

import requests

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'default_creds'

# Known admin panel paths
ADMIN_PATHS = [
    '/admin', '/admin/', '/admin/login', '/admin/index.php',
    '/login', '/login.php', '/login.html', '/signin',
    '/wp-admin', '/wp-login.php',
    '/administrator', '/administrator/index.php',
    '/phpmyadmin', '/phpmyadmin/index.php', '/pma',
    '/manager/html',     # Tomcat
    '/console',          # JBoss / WildFly
    '/jenkins',          # Jenkins
    '/grafana',          # Grafana
    '/kibana',           # Kibana
    '/portainer',        # Portainer
    '/adminer',          # Adminer
    '/roundcube',        # Roundcube Webmail
    '/cpanel', '/whm',
    '/plesk',
    '/directadmin',
    '/panel',
    '/controlpanel',
    '/management',
    '/backend',
]

DEFAULT_CREDS = [
    ('admin',     'admin'),
    ('admin',     'password'),
    ('admin',     '1234'),
    ('admin',     '12345'),
    ('admin',     '123456'),
    ('admin',     'admin123'),
    ('admin',     ''),
    ('root',      'root'),
    ('root',      'toor'),
    ('root',      'password'),
    ('root',      ''),
    ('test',      'test'),
    ('guest',     'guest'),
    ('user',      'user'),
    ('operator',  'operator'),
    ('manager',   'manager'),
    ('tomcat',    'tomcat'),
    ('tomcat',    's3cret'),
    ('tomcat',    'password'),
    ('jenkins',   'jenkins'),
    ('admin',     'changeme'),
    ('admin',     'passw0rd'),
    ('admin',     'Welcome1'),
    ('superadmin','superadmin'),
]

LOGIN_INDICATORS = [
    'password', 'passwd', 'pwd', 'login', 'signin', 'username', 'user_name',
    'email', 'credential', 'log in', 'sign in', 'authentication',
]

SUCCESS_INDICATORS_NEGATIVE = [
    'invalid', 'incorrect', 'wrong', 'failed', 'error', 'denied',
    'bad credentials', 'unauthorized', 'invalid password',
    'login failed', 'authentication failed',
]


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    findings: List[Dict] = []
    parsed   = urlparse(target if '://' in target else 'https://' + target)
    base_url = f'{parsed.scheme}://{parsed.netloc}'

    logger.info(f'[default_creds] Detecting login panels on {base_url}')

    # ── 1. Detect login panels ─────────────────────────────────
    login_panels = _detect_login_panels(base_url, logger)
    logger.info(f'[default_creds] Found {len(login_panels)} login panel(s)')

    # ── 2. Test default credentials on each panel ──────────────
    for panel in login_panels:
        findings.extend(_test_default_creds(panel, logger))

    # ── 3. nuclei default-logins templates ────────────────────
    findings.extend(_run_nuclei_default_logins(base_url, logger))

    logger.info(f'[default_creds] Complete — {len(findings)} finding(s)')
    return findings


# ── Panel detection ───────────────────────────────────────────

def _detect_login_panels(base_url: str, logger: WebBoxLogger) -> List[Dict]:
    panels: List[Dict] = []
    session = requests.Session()
    session.verify = False
    session.headers.update({'User-Agent': 'Mozilla/5.0 WebBox/1.0'})

    for path in ADMIN_PATHS:
        url = base_url.rstrip('/') + path
        try:
            resp = session.get(url, timeout=5, allow_redirects=True)
            if resp.status_code not in (200, 401, 403):
                continue

            body = resp.text.lower()
            body_snippet = resp.text[:3000]

            # Check for login form indicators
            has_login  = any(ind in body for ind in LOGIN_INDICATORS)
            has_form   = '<form' in body
            has_input  = 'type="password"' in body or "type='password'" in body

            if resp.status_code == 401:
                # HTTP Basic Auth
                auth_header = resp.headers.get('WWW-Authenticate', '')
                panels.append({
                    'url': url, 'type': 'http_basic_auth',
                    'auth_header': auth_header, 'status': 401,
                })
                logger.finding('medium',
                               f'HTTP Basic Auth login panel: {url}',
                               f'WWW-Authenticate: {auth_header}')
            elif has_form and has_input:
                panel_info = {
                    'url': url, 'type': 'web_form',
                    'status': resp.status_code,
                    'form_action': _extract_form_action(body_snippet, url),
                    'fields': _extract_form_fields(body_snippet),
                }
                panels.append(panel_info)
                logger.finding('info',
                               f'Login panel found: {url}',
                               f'HTTP {resp.status_code} | Form action: {panel_info["form_action"]}')
        except Exception:
            pass

    return panels


def _extract_form_action(html: str, default_url: str) -> str:
    m = re.search(r'<form[^>]+action=["\']([^"\']*)["\']', html, re.IGNORECASE)
    if m and m.group(1):
        return m.group(1)
    return default_url


def _extract_form_fields(html: str) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    for m in re.finditer(r'<input[^>]+name=["\']([^"\']+)["\'][^>]*>', html, re.IGNORECASE):
        name  = m.group(1)
        itype = re.search(r'type=["\']([^"\']+)["\']', m.group(0), re.IGNORECASE)
        fields[name] = itype.group(1) if itype else 'text'
    return fields


# ── Default credential testing ────────────────────────────────

def _test_default_creds(panel: Dict, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    url    = panel['url']
    ptype  = panel.get('type', 'web_form')

    if ptype == 'http_basic_auth':
        findings.extend(_test_basic_auth(url, logger))
    elif ptype == 'web_form':
        findings.extend(_test_form_login(panel, logger))

    return findings


def _test_basic_auth(url: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    for user, pwd in DEFAULT_CREDS:
        try:
            resp = requests.get(url, auth=(user, pwd), timeout=5,
                                verify=False,
                                headers={'User-Agent': 'WebBox/1.0'})
            if resp.status_code == 200:
                logger.finding('critical',
                               f'Default credentials work (HTTP Basic): {url}',
                               f'URL: {url} | Username: {user} | Password: {pwd or "(empty)"}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'default_creds_valid',
                    'target': url, 'username': user, 'password': pwd,
                    'auth_type': 'http_basic', 'severity': 'critical',
                })
                return findings  # Stop on first success
        except Exception:
            pass
    return findings


def _test_form_login(panel: Dict, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    url        = panel['url']
    form_action= panel.get('form_action', url)
    fields     = panel.get('fields', {})

    # Map field names to user/pass
    user_fields = [k for k, v in fields.items()
                   if any(x in k.lower() for x in ('user', 'email', 'login', 'name'))]
    pass_fields = [k for k, v in fields.items() if 'pass' in k.lower() or v == 'password']

    if not user_fields or not pass_fields:
        # Common fallbacks
        user_fields = ['username', 'email', 'user', 'login']
        pass_fields = ['password', 'pass', 'passwd', 'pwd']

    session = requests.Session()
    session.verify = False
    session.headers.update({'User-Agent': 'Mozilla/5.0 WebBox/1.0'})

    for user, pwd in DEFAULT_CREDS[:15]:  # limit attempts
        for uf in user_fields[:2]:
            for pf in pass_fields[:2]:
                data = {uf: user, pf: pwd}
                # Add any other form fields
                for k, v in fields.items():
                    if k not in data and v not in ('password', 'submit', 'button'):
                        data[k] = ''
                try:
                    resp = session.post(form_action, data=data,
                                        timeout=5, allow_redirects=True)
                    body = resp.text.lower()

                    # Check for success indicators
                    failed = any(ind in body for ind in SUCCESS_INDICATORS_NEGATIVE)
                    redirected_away = resp.url != form_action

                    if not failed and (resp.status_code == 200 and redirected_away):
                        logger.finding('critical',
                                       f'Default credentials work (web form): {url}',
                                       f'URL: {url} | User field: {uf}={user} | '
                                       f'Pass field: {pf}={pwd or "(empty)"} | '
                                       f'Redirected to: {resp.url}')
                        findings.append({
                            'module': MODULE_NAME, 'type': 'default_creds_valid',
                            'target': url, 'username': user, 'password': pwd,
                            'auth_type': 'form', 'severity': 'critical',
                        })
                        return findings
                except Exception:
                    pass

    return findings


# ── nuclei default-logins ─────────────────────────────────────

def _run_nuclei_default_logins(base_url: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    logger.info('[default_creds] Running nuclei default-logins templates')
    out_file = None
    try:
        out_file = tempfile.mktemp(suffix='.json')
        _TMPL_DIRS = ['/root/nuclei-templates', os.path.expanduser('~/nuclei-templates'),
                      '/opt/nuclei-templates']
        _tmpl = next((d for d in _TMPL_DIRS if os.path.isdir(d) and
                      any(os.scandir(d))), None)
        _tmpl_path = os.path.join(_tmpl, 'http', 'default-logins') if _tmpl else None
        nuclei_cmd = ['nuclei', '-u', base_url,
                      '-silent', '-j', '-o', out_file,
                      '-timeout', '10', '-rate-limit', '20',
                      '-duc', '-no-interactsh']
        if _tmpl_path and os.path.isdir(_tmpl_path):
            nuclei_cmd += ['-t', _tmpl_path]
        elif _tmpl:
            nuclei_cmd += ['-t', _tmpl, '-tags', 'default-login']
        else:
            nuclei_cmd += ['-automatic-scan']
        subprocess.run(nuclei_cmd, capture_output=True, timeout=300)
        if os.path.exists(out_file):
            with open(out_file) as f:
                for line in f:
                    try:
                        hit = json.loads(line.strip())
                        name     = hit.get('info', {}).get('name', 'Default Login')
                        severity = hit.get('info', {}).get('severity', 'critical')
                        matched  = hit.get('matched-at', base_url)
                        template = hit.get('template-id', '')
                        logger.finding(severity,
                                       f'[nuclei] Default login: {name}',
                                       f'URL: {matched} | Template: {template}')
                        findings.append({
                            'module': MODULE_NAME, 'type': 'nuclei_default_login',
                            'target': matched, 'template': template,
                            'severity': severity,
                        })
                    except json.JSONDecodeError:
                        pass
    except FileNotFoundError:
        logger.warning('[default_creds] nuclei not found — skipping nuclei check')
    except subprocess.TimeoutExpired:
        logger.warning('[default_creds] nuclei timed out')
    except Exception as e:
        logger.warning(f'[default_creds] nuclei error: {e}')
    finally:
        if out_file and os.path.exists(out_file):
            os.unlink(out_file)

    return findings
