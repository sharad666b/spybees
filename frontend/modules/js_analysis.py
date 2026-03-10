"""
js_analysis.py — JavaScript file analysis for secrets and endpoints
Tools: SecretFinder (/opt/SecretFinder/), LinkFinder, gau, regex patterns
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

MODULE_NAME = 'js_analysis'

SECRET_PATTERNS = {
    'AWS Access Key':          (r'(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}', 'critical'),
    'AWS Secret Key':          (r'(?i)aws.{0,20}(?:secret|key).{0,20}["\']([A-Za-z0-9/+]{40})', 'critical'),
    'GitHub Token':            (r'ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}', 'critical'),
    'Google API Key':          (r'AIza[0-9A-Za-z\-_]{35}', 'critical'),
    'Google OAuth':            (r'[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com', 'high'),
    'Slack Token':             (r'xox[baprs]-[0-9]{12}-[0-9]{12}-[A-Za-z0-9]{24}', 'critical'),
    'Slack Webhook':           (r'https://hooks\.slack\.com/services/[A-Za-z0-9/]{44}', 'high'),
    'Stripe API Key':          (r'(?:r|s)k_(?:live|test)_[A-Za-z0-9]{24}', 'critical'),
    'Twilio API Key':          (r'SK[0-9a-fA-F]{32}', 'high'),
    'Sendgrid API Key':        (r'SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43}', 'critical'),
    'JWT Token':               (r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', 'high'),
    'Private Key':             (r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----', 'critical'),
    'Basic Auth URL':          (r'https?://[^:@]+:[^:@]+@[^/]+', 'high'),
    'Password in Variable':    (r'(?i)(?:password|passwd|pwd|secret|api_key|apikey|auth_token|access_token)\s*[=:]\s*["\'][^"\']{6,}["\']', 'high'),
    'Generic API Key':         (r'(?i)(?:api[_-]?key|apikey)\s*[=:]\s*["\']([A-Za-z0-9_\-]{20,})["\']', 'high'),
    'Mailchimp API Key':       (r'[0-9a-f]{32}-us[0-9]{1,2}', 'high'),
    'Firebase URL':            (r'https://[a-z0-9-]+\.firebaseio\.com', 'medium'),
    'Internal IP':             (r'(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)\d+\.\d+', 'medium'),
    'Email Address':           (r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', 'info'),
}

API_ENDPOINT_PATTERNS = [
    r'(?:url|path|endpoint|api)\s*[=:]\s*["\'](/(?:api|v\d|graphql|rest|admin)[^\s"\']*)["\']',
    r'(?:fetch|axios\.get|axios\.post|\.ajax)\(["\']([^"\']+)["\']',
    r'(?:GET|POST|PUT|DELETE|PATCH)\s+(["\']?)(/[^\s"\']+)\1',
    r'["\']/(api|v\d|graphql|rest)/[^"\']*["\']',
]


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Discover and analyse JavaScript files for secrets and API endpoints.
    """
    findings: List[Dict] = []
    parsed = urlparse(target if '://' in target else 'https://' + target)
    base_url = f'{parsed.scheme}://{parsed.netloc}'
    domain   = parsed.hostname or target

    logger.info(f'[js_analysis] Starting JavaScript analysis for {base_url}')

    # ── Collect JS URLs ────────────────────────────────────────
    js_urls = _collect_js_urls(base_url, domain, logger)
    logger.info(f'[js_analysis] Found {len(js_urls)} JS file(s) to analyse')

    if not js_urls:
        logger.info('[js_analysis] No JavaScript files found')
        return findings

    # ── Analyse each JS file ───────────────────────────────────
    for js_url in list(js_urls)[:100]:  # cap at 100 files
        findings.extend(_analyse_js_file(js_url, base_url, logger))

    # ── Run SecretFinder if available ─────────────────────────
    findings.extend(_run_secretfinder(js_urls, logger))

    logger.info(f'[js_analysis] Complete — {len(findings)} finding(s)')
    return findings


# ── Collect JS URLs ───────────────────────────────────────────

def _collect_js_urls(base_url: str, domain: str, logger: WebBoxLogger) -> Set[str]:
    js_urls: Set[str] = set()

    # 1. Crawl homepage for <script src> tags
    js_urls.update(_scrape_js_from_page(base_url, base_url, logger))

    # 2. gau (GetAllUrls)
    try:
        result = subprocess.run(
            ['gau', '--subs', domain],
            capture_output=True, text=True, timeout=60
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.endswith('.js') and (domain in line or line.startswith('/')):
                js_urls.add(line)
        logger.info(f'[js_analysis] gau returned {len(js_urls)} JS URL(s)')
    except FileNotFoundError:
        logger.warning('[js_analysis] gau not found — install: go install github.com/lc/gau/v2/cmd/gau@latest')
    except subprocess.TimeoutExpired:
        logger.warning('[js_analysis] gau timed out')
    except Exception as e:
        logger.warning(f'[js_analysis] gau error: {e}')

    # 3. waybackurls
    try:
        result = subprocess.run(
            ['waybackurls', domain],
            capture_output=True, text=True, timeout=60
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            if '.js' in line and domain in line:
                js_urls.add(line)
    except Exception:
        pass

    return js_urls


def _scrape_js_from_page(url: str, base_url: str, logger: WebBoxLogger) -> Set[str]:
    js_urls: Set[str] = set()
    try:
        from bs4 import BeautifulSoup
        resp = requests.get(url, timeout=10, verify=False,
                            headers={'User-Agent': 'Mozilla/5.0'})
        soup = BeautifulSoup(resp.text, 'html.parser')
        for tag in soup.find_all('script', src=True):
            src = tag['src']
            full = urljoin(base_url, src)
            if full.startswith('http'):
                js_urls.add(full)
    except Exception as e:
        logger.warning(f'[js_analysis] Page scrape error: {e}')
    return js_urls


# ── Analyse a single JS file ──────────────────────────────────

def _analyse_js_file(js_url: str, base_url: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    try:
        resp = requests.get(js_url, timeout=10, verify=False,
                            headers={'User-Agent': 'Mozilla/5.0'})
        if resp.status_code != 200:
            return findings
        content = resp.text
    except Exception:
        return findings

    # Secret patterns
    for secret_name, (pattern, severity) in SECRET_PATTERNS.items():
        matches = re.findall(pattern, content)
        for match in set(matches):
            match_str = match if isinstance(match, str) else match[0] if match else ''
            if len(match_str) < 4:
                continue

            # Live API validation — confirms or disproves the finding immediately
            verified, v_note = _validate_secret(secret_name, match_str)

            # Downgrade severity for disproved findings (revoked/invalid)
            effective_severity = severity
            if verified is False:
                effective_severity = 'info'

            desc = (f'JS File: {js_url} | '
                    f'Pattern: {secret_name} | '
                    f'Match (truncated): {match_str[:60]}... | '
                    f'Validation: {v_note}')
            logger.finding(effective_severity,
                           f'Secret detected in JS: {secret_name}',
                           desc)
            findings.append({
                'module': MODULE_NAME,
                'type': 'js_secret',
                'target': js_url,
                'secret_type': secret_name,
                'match': match_str[:80],
                'severity': effective_severity,
                'verified': verified,
                'verification_note': v_note,
            })

    # API endpoints
    found_endpoints: Set[str] = set()
    for pattern in API_ENDPOINT_PATTERNS:
        for m in re.finditer(pattern, content, re.IGNORECASE):
            ep = m.group(1) if m.lastindex and m.group(1) else m.group(0)
            ep = ep.strip('"\' ')
            if ep and ep not in found_endpoints:
                found_endpoints.add(ep)
                full_url = urljoin(base_url, ep) if ep.startswith('/') else ep
                logger.finding('info',
                               f'API endpoint in JS: {ep}',
                               f'JS File: {js_url} | Endpoint: {full_url}')
                findings.append({
                    'module': MODULE_NAME,
                    'type': 'js_endpoint',
                    'target': js_url,
                    'endpoint': ep,
                    'full_url': full_url,
                    'severity': 'info',
                })

    return findings


# ── Live API key validation ───────────────────────────────────
#
# Called immediately after a secret is found in a JS file.
# Sets finding['verified'] + finding['verification_note'] so the
# validator pipeline applies its +25 / -35 confidence adjustments.
#
# Deliberately does NOT authenticate against AWS (could trigger
# security alarms) and does NOT POST to Slack webhooks (side effects).

_validated_cache: dict = {}  # token → (verified, note) — avoid re-checking same value


def _validate_secret(secret_type: str, token: str) -> tuple:
    """
    Returns (verified: bool|None, note: str).
    Results are cached per token value to avoid redundant network calls.
    """
    cache_key = f'{secret_type}:{token[:40]}'
    if cache_key in _validated_cache:
        return _validated_cache[cache_key]

    result = _do_validate(secret_type, token)
    _validated_cache[cache_key] = result
    return result


def _do_validate(secret_type: str, token: str) -> tuple:
    try:
        if secret_type == 'GitHub Token':
            resp = requests.get(
                'https://api.github.com/user',
                headers={'Authorization': f'token {token}',
                         'User-Agent': 'HexaVault-Verifier'},
                timeout=6,
            )
            if resp.status_code == 200:
                login = resp.json().get('login', 'unknown')
                return True, f'GitHub token VALID — authenticates as: {login}'
            return False, f'GitHub token invalid/revoked (HTTP {resp.status_code})'

        elif secret_type == 'Google API Key':
            # Test against Geocoding API (requires key, returns 400 not 403 for bad key)
            resp = requests.get(
                'https://maps.googleapis.com/maps/api/geocode/json',
                params={'address': 'test', 'key': token},
                timeout=6,
            )
            if resp.status_code == 200:
                status_field = resp.json().get('status', '')
                if status_field in ('OK', 'ZERO_RESULTS', 'INVALID_REQUEST'):
                    return True, f'Google API key VALID (Geocoding API: {status_field})'
                if status_field == 'REQUEST_DENIED':
                    return False, 'Google API key invalid or revoked (REQUEST_DENIED)'
                if status_field == 'OVER_DAILY_LIMIT':
                    return True, 'Google API key VALID but over quota'
            if resp.status_code == 403:
                return None, 'Google API key exists but this API is restricted (403)'
            return False, f'Google API key rejected (HTTP {resp.status_code})'

        elif secret_type == 'Stripe API Key':
            resp = requests.get(
                'https://api.stripe.com/v1/balance',
                headers={'Authorization': f'Bearer {token}'},
                timeout=6,
            )
            if resp.status_code == 200:
                return True, 'Stripe API key VALID — balance endpoint accessible'
            if resp.status_code == 401:
                return False, 'Stripe API key invalid or revoked (401 Unauthorized)'
            return None, f'Stripe API returned HTTP {resp.status_code}'

        elif secret_type == 'Slack Token':
            resp = requests.post(
                'https://slack.com/api/auth.test',
                headers={'Authorization': f'Bearer {token}'},
                timeout=6,
            )
            data = resp.json()
            if data.get('ok'):
                team = data.get('team', 'unknown')
                user = data.get('user', 'unknown')
                return True, f'Slack token VALID — workspace: {team}, user: {user}'
            return False, f'Slack token invalid: {data.get("error", "unknown error")}'

        elif secret_type == 'Sendgrid API Key':
            resp = requests.get(
                'https://api.sendgrid.com/v3/user/profile',
                headers={'Authorization': f'Bearer {token}'},
                timeout=6,
            )
            if resp.status_code == 200:
                return True, 'SendGrid API key VALID'
            if resp.status_code == 401:
                return False, 'SendGrid API key invalid (401 Unauthorized)'
            return None, f'SendGrid API returned HTTP {resp.status_code}'

        elif secret_type == 'Firebase URL':
            firebase_url = token.rstrip('/') + '/.json'
            resp = requests.get(firebase_url, timeout=6)
            if resp.status_code == 200:
                return True, 'Firebase database PUBLICLY READABLE (no auth required)'
            if resp.status_code in (401, 403):
                return False, 'Firebase database requires authentication — not publicly accessible'
            return None, f'Firebase returned HTTP {resp.status_code}'

        elif secret_type == 'Slack Webhook':
            return None, 'Slack webhook URL found — manual verification required (not auto-tested)'

        elif secret_type in ('AWS Access Key', 'AWS Secret Key'):
            return None, 'AWS key pattern matched — manual verification required (auto-auth avoided)'

        elif secret_type == 'Twilio API Key':
            return None, 'Twilio key pattern matched — account SID required for validation'

        elif secret_type == 'JWT Token':
            # Decode header + payload without verifying signature
            import base64 as _b64
            parts = token.split('.')
            if len(parts) == 3:
                try:
                    payload_b64 = parts[1] + '=' * (-len(parts[1]) % 4)
                    payload = json.loads(_b64.urlsafe_b64decode(payload_b64))
                    exp = payload.get('exp')
                    if exp:
                        import time as _time
                        if _time.time() > exp:
                            return False, 'JWT token is EXPIRED'
                        return True, 'JWT token is not yet expired (signature not verified)'
                    return None, 'JWT token found — no expiry claim, manual review needed'
                except Exception:
                    pass
            return None, 'JWT token found — could not decode payload'

        else:
            return None, f'No live validation available for: {secret_type}'

    except Exception as e:
        return None, f'Validation request failed: {e}'


# ── SecretFinder ──────────────────────────────────────────────

def _run_secretfinder(js_urls: Set[str], logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    secretfinder = '/opt/SecretFinder/SecretFinder.py'

    if not os.path.exists(secretfinder):
        logger.warning('[js_analysis] SecretFinder not at /opt/SecretFinder/ — skipping')
        return findings

    for js_url in list(js_urls)[:30]:  # cap SecretFinder runs
        try:
            result = subprocess.run(
                ['python3', secretfinder, '-i', js_url, '-o', 'cli'],
                capture_output=True, text=True, timeout=30
            )
            output = result.stdout + result.stderr
            # Parse output lines that look like findings
            for line in output.splitlines():
                line = line.strip()
                if line and '[' in line and ']' in line and len(line) > 10:
                    # SecretFinder output format: [type] value
                    logger.finding('high',
                                   f'SecretFinder hit in {os.path.basename(js_url)}',
                                   f'JS: {js_url} | Finding: {line[:200]}')
                    findings.append({
                        'module': MODULE_NAME,
                        'type': 'secretfinder',
                        'target': js_url,
                        'finding': line[:200],
                        'severity': 'high',
                    })
        except subprocess.TimeoutExpired:
            pass
        except Exception as e:
            logger.warning(f'[js_analysis] SecretFinder error on {js_url}: {e}')

    return findings
