"""
takeover_detection.py — Subdomain takeover detection
Tools: nuclei (takeovers templates) + manual CNAME dangling check
"""
import json
import os
import re
import socket
import subprocess
import tempfile
from typing import Dict, List, Set
from urllib.parse import urlparse

import requests

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'takeover_detection'

# Known services and their "unclaimed" fingerprints in HTTP responses
TAKEOVER_FINGERPRINTS = {
    'github':         ['There isn\'t a GitHub Pages site here', "doesn't exist"],
    'heroku':         ['No such app', 'herokucdn.com/error-pages/no-such-app.html'],
    'shopify':        ['Sorry, this shop is currently unavailable'],
    'fastly':         ['Fastly error: unknown domain'],
    'ghost':          ['The thing you were looking for is no longer here'],
    'surge':          ['project not found'],
    'bitbucket':      ['Repository not found'],
    'statuspage':     ['StatusPage.io | Please wait'],
    'uservoice':      ['This UserVoice subdomain is currently available!'],
    'zendesk':        ["Help Center Closed", "Oops, this help center no longer exists"],
    'wordpress':      ['Do you want to register'],
    'tumblr':         ["Whatever you were looking for doesn't live here"],
    'amazon_s3':      ['NoSuchBucket', 'The specified bucket does not exist'],
    'azure':          ['404 Web Site not found'],
    'unbounce':       ["The requested URL was not found on this server"],
    'cname_not_found':['NXDOMAIN'],
}

# CNAME patterns for known takeover-susceptible services
SUSCEPTIBLE_CNAME_PATTERNS = [
    r'\.github\.io$',
    r'\.github\.com$',
    r'\.heroku\.com$',
    r'\.herokussl\.com$',
    r'\.herokudns\.com$',
    r'\.shopify\.com$',
    r'\.fastly\.net$',
    r'\.ghost\.io$',
    r'\.surge\.sh$',
    r'\.bitbucket\.io$',
    r'\.status\.io$',
    r'\.uservoice\.com$',
    r'\.zendesk\.com$',
    r'\.wordpress\.com$',
    r'\.tumblr\.com$',
    r'\.s3\.amazonaws\.com$',
    r'\.s3-website[.-]',
    r'\.cloudfront\.net$',
    r'\.azurewebsites\.net$',
    r'\.azure\.com$',
    r'\.unbouncepages\.com$',
    r'\.netlify\.app$',
    r'\.netlify\.com$',
    r'\.vercel\.app$',
    r'\.pages\.dev$',
]


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Detect subdomain takeover vulnerabilities.
    1. Enumerate subdomains (reuses crt.sh + subfinder output from DNS)
    2. Check CNAME for dangling records
    3. Check HTTP fingerprints
    4. Run nuclei takeover templates if available
    """
    findings: List[Dict] = []
    parsed = urlparse(target if '://' in target else 'https://' + target)
    domain = re.sub(r'^www\.', '', parsed.hostname or target)

    logger.info(f'[takeover] Checking subdomain takeovers for {domain}')

    # Collect subdomains to test (quick passive enumeration)
    subs = _quick_enum(domain, logger)
    subs.add(domain)  # also test the root domain

    logger.info(f'[takeover] Testing {len(subs)} subdomain(s)')

    # ── Manual CNAME + fingerprint checks ─────────────────────
    for sub in sorted(subs):
        findings.extend(_check_cname(sub, domain, logger))
        findings.extend(_check_http_fingerprint(sub, logger))

    # ── nuclei takeover templates ──────────────────────────────
    findings.extend(_run_nuclei_takeovers(domain, subs, logger))

    logger.info(f'[takeover] Complete — {len(findings)} potential takeover(s)')
    return findings


# ── Quick subdomain enumeration ───────────────────────────────

def _quick_enum(domain: str, logger: WebBoxLogger) -> Set[str]:
    subs: Set[str] = set()
    # crt.sh
    try:
        resp = requests.get(f'https://crt.sh/?q=%.{domain}&output=json',
                            timeout=15, headers={'User-Agent': 'WebBox/1.0'})
        if resp.ok:
            for entry in resp.json():
                for name in entry.get('name_value', '').splitlines():
                    name = name.strip().lower().lstrip('*.')
                    if domain in name:
                        subs.add(name)
    except Exception:
        pass
    # subfinder
    try:
        res = subprocess.run(['subfinder', '-d', domain, '-silent'],
                             capture_output=True, text=True, timeout=60)
        for line in res.stdout.splitlines():
            if domain in line.strip():
                subs.add(line.strip().lower())
    except Exception:
        pass
    return subs


# ── CNAME dangling check ──────────────────────────────────────

def _check_cname(sub: str, base_domain: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    try:
        cname = _resolve_cname(sub)
        if not cname:
            return findings

        # Check if CNAME points to a susceptible provider
        for pattern in SUSCEPTIBLE_CNAME_PATTERNS:
            if re.search(pattern, cname, re.IGNORECASE):
                # Check if the CNAME target resolves
                cname_host = cname.rstrip('.')
                resolves = _resolves(cname_host)
                if not resolves:
                    logger.finding(
                        'critical',
                        f'Dangling CNAME — potential takeover: {sub}',
                        f'CNAME: {sub} → {cname} | Target does NOT resolve | '
                        f'Pattern matched: {pattern}'
                    )
                    findings.append({
                        'module': MODULE_NAME,
                        'type': 'dangling_cname',
                        'target': sub,
                        'cname': cname,
                        'pattern': pattern,
                        'severity': 'critical',
                    })
                else:
                    logger.finding(
                        'medium',
                        f'Susceptible CNAME (resolves but monitor): {sub}',
                        f'CNAME: {sub} → {cname} | Target resolves | '
                        f'Monitor for future takeover'
                    )
                    findings.append({
                        'module': MODULE_NAME,
                        'type': 'susceptible_cname',
                        'target': sub,
                        'cname': cname,
                        'pattern': pattern,
                        'severity': 'medium',
                    })
                break  # one match per sub is enough
    except Exception:
        pass
    return findings


# ── HTTP fingerprint check ────────────────────────────────────

def _check_http_fingerprint(sub: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    for scheme in ('https', 'http'):
        url = f'{scheme}://{sub}'
        try:
            resp = requests.get(url, timeout=5, verify=False,
                                allow_redirects=True,
                                headers={'User-Agent': 'WebBox/1.0'})
            body = resp.text.lower()
            for service, fingerprints in TAKEOVER_FINGERPRINTS.items():
                for fp in fingerprints:
                    if fp.lower() in body:
                        logger.finding(
                            'critical',
                            f'Takeover fingerprint detected — {service}: {sub}',
                            f'URL: {url} | HTTP {resp.status_code} | '
                            f'Fingerprint: "{fp}" | Service: {service}'
                        )
                        findings.append({
                            'module': MODULE_NAME,
                            'type': 'takeover_fingerprint',
                            'target': sub,
                            'url': url,
                            'service': service,
                            'fingerprint': fp,
                            'severity': 'critical',
                        })
            break  # https worked, no need to try http
        except requests.exceptions.SSLError:
            continue
        except Exception:
            break
    return findings


# ── nuclei takeover templates ─────────────────────────────────

def _run_nuclei_takeovers(domain: str, subs: Set[str],
                          logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    if not subs:
        return findings

    logger.info(f'[takeover] Running nuclei takeover templates')
    try:
        inp_file = tempfile.mktemp(suffix='.txt')
        out_file = tempfile.mktemp(suffix='.json')
        with open(inp_file, 'w') as f:
            urls = [f'https://{s}' for s in subs] + [f'http://{s}' for s in subs]
            f.write('\n'.join(urls))

        _TMPL_DIRS = ['/root/nuclei-templates', os.path.expanduser('~/nuclei-templates'),
                      '/opt/nuclei-templates']
        _tmpl = next((d for d in _TMPL_DIRS if os.path.isdir(d) and
                      any(os.scandir(d))), None)
        _tmpl_path = os.path.join(_tmpl, 'http', 'takeovers') if _tmpl else None
        nuclei_cmd = ['nuclei', '-l', inp_file,
                      '-silent', '-j', '-o', out_file,
                      '-timeout', '5', '-rate-limit', '50',
                      '-duc', '-no-interactsh']
        if _tmpl_path and os.path.isdir(_tmpl_path):
            nuclei_cmd += ['-t', _tmpl_path]
        elif _tmpl:
            nuclei_cmd += ['-t', _tmpl, '-tags', 'takeover']
        else:
            nuclei_cmd += ['-automatic-scan']
        subprocess.run(nuclei_cmd, capture_output=True, timeout=300)

        if os.path.exists(out_file):
            with open(out_file) as f:
                for line in f:
                    try:
                        hit = json.loads(line.strip())
                        name      = hit.get('info', {}).get('name', 'Takeover')
                        severity  = hit.get('info', {}).get('severity', 'critical')
                        matched   = hit.get('matched-at', '')
                        template  = hit.get('template-id', '')
                        logger.finding(severity,
                                       f'[nuclei] {name}',
                                       f'URL: {matched} | Template: {template}')
                        findings.append({
                            'module': MODULE_NAME,
                            'type': 'nuclei_takeover',
                            'target': matched,
                            'template': template,
                            'severity': severity,
                        })
                    except json.JSONDecodeError:
                        pass
    except FileNotFoundError:
        logger.warning('[takeover] nuclei not found — skipping nuclei check')
    except subprocess.TimeoutExpired:
        logger.warning('[takeover] nuclei timed out')
    except Exception as e:
        logger.warning(f'[takeover] nuclei error: {e}')
    finally:
        for fp in (inp_file, out_file):
            if os.path.exists(fp): os.unlink(fp)

    return findings


# ── DNS helpers ───────────────────────────────────────────────

def _resolve_cname(hostname: str) -> str:
    """Return CNAME record for hostname, or empty string."""
    try:
        import dns.resolver
        answers = dns.resolver.resolve(hostname, 'CNAME')
        return str(answers[0].target)
    except ImportError:
        # Fall back to host/dig subprocess
        try:
            res = subprocess.run(['host', '-t', 'CNAME', hostname],
                                 capture_output=True, text=True, timeout=5)
            m = re.search(r'is an alias for (\S+)', res.stdout)
            return m.group(1) if m else ''
        except Exception:
            return ''
    except Exception:
        return ''


def _resolves(hostname: str) -> bool:
    try:
        socket.getaddrinfo(hostname, None)
        return True
    except socket.gaierror:
        return False
