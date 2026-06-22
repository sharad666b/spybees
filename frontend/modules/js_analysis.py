"""
js_analysis.py — JavaScript file analysis for secrets and sensitive disclosures
Tools: SecretFinder (/opt/SecretFinder/), gau, waybackurls, regex patterns

Detects:
  - Credentials & Secrets (API keys, tokens, private keys, passwords)
  - PII (names, phone numbers, email addresses, account/customer/user/order IDs)
  - Business-Sensitive (internal URLs, staging/dev URLs, DB refs, cloud storage)
  - Third-Party Service credentials (cloud keys, payment gateways, messaging tokens)
"""
import json
import os
import re
import subprocess
import tempfile
from typing import Dict, List, Set, Tuple
from urllib.parse import urljoin, urlparse

import requests

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'js_analysis'

# ── Secret / credential patterns ─────────────────────────────
SECRET_PATTERNS: Dict[str, Tuple[str, str, str, str]] = {
    # (regex, severity, finding_type, recommendation)

    # --- Credentials & Secrets ---
    'AWS Access Key': (
        r'(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}',
        'critical', 'AWS Access Key',
        'Revoke the AWS access key immediately and rotate credentials. Remove from source code.',
    ),
    'AWS Secret Key': (
        r'(?i)aws.{0,20}(?:secret|key).{0,20}["\']([A-Za-z0-9/+]{40})',
        'critical', 'AWS Secret Key',
        'Revoke the AWS secret key and rotate all IAM credentials immediately.',
    ),
    'GitHub Token': (
        r'ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}',
        'critical', 'GitHub Personal Access Token',
        'Revoke the GitHub token immediately at https://github.com/settings/tokens',
    ),
    'Google API Key': (
        r'AIza[0-9A-Za-z\-_]{35}',
        'critical', 'Google API Key',
        'Restrict the API key in Google Cloud Console and rotate if exposed.',
    ),
    'Google OAuth': (
        r'[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com',
        'high', 'Google OAuth Client ID',
        'Review OAuth scopes and rotate the client secret if compromised.',
    ),
    'Slack Token': (
        r'xox[baprs]-[0-9]{12}-[0-9]{12}-[A-Za-z0-9]{24}',
        'critical', 'Slack API Token',
        'Revoke the Slack token immediately in your Slack workspace settings.',
    ),
    'Slack Webhook': (
        r'https://hooks\.slack\.com/services/[A-Za-z0-9/]{44}',
        'high', 'Slack Webhook URL',
        'Revoke and regenerate the Slack webhook URL.',
    ),
    'Stripe API Key': (
        r'(?:r|s)k_(?:live|test)_[A-Za-z0-9]{24}',
        'critical', 'Stripe API Key',
        'Revoke the Stripe key in the Stripe dashboard immediately.',
    ),
    'Twilio API Key': (
        r'SK[0-9a-fA-F]{32}',
        'high', 'Twilio API Key',
        'Revoke the Twilio key and update your application configuration.',
    ),
    'Sendgrid API Key': (
        r'SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43}',
        'critical', 'SendGrid API Key',
        'Revoke the SendGrid API key and rotate your email service credentials.',
    ),
    'JWT Token': (
        r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}',
        'high', 'JWT Token',
        'Do not store JWT tokens in client-side JS. Use HttpOnly cookies and short expiry.',
    ),
    'Bearer Token': (
        r'(?i)(?:authorization|bearer)\s*[=:]\s*["\']Bearer\s+([A-Za-z0-9\-_\.]{20,})["\']',
        'high', 'Bearer Token',
        'Remove hardcoded Bearer tokens from source code. Use environment variables.',
    ),
    'Private Key': (
        r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
        'critical', 'Private Key',
        'Revoke and replace the private key immediately. Never store private keys in source code.',
    ),
    'Basic Auth URL': (
        r'https?://[^:@\s]+:[^:@\s]+@[^/\s]+',
        'high', 'Credentials in URL',
        'Remove credentials from URLs. Use environment variables or a secrets manager.',
    ),
    'Password in Variable': (
        r'(?i)(?:password|passwd|pwd|secret|api_key|apikey|auth_token|access_token)\s*[=:]\s*["\'][^"\']{6,}["\']',
        'high', 'Hardcoded Password / Secret',
        'Remove hardcoded credentials and use environment variables or a secrets vault.',
    ),
    'Generic API Key': (
        r'(?i)(?:api[_-]?key|apikey)\s*[=:]\s*["\']([A-Za-z0-9_\-]{20,})["\']',
        'high', 'API Key',
        'Remove API keys from client-side code and proxy API calls through a backend.',
    ),
    'Encryption Key': (
        r'(?i)(?:encryption_key|encrypt_key|secret_key|signing_key|hmac_key)\s*[=:]\s*["\']([A-Za-z0-9+/=_\-]{16,})["\']',
        'critical', 'Encryption / Signing Key',
        'Rotate the key immediately and store it in a secrets manager, not in source code.',
    ),
    'Mailchimp API Key': (
        r'[0-9a-f]{32}-us[0-9]{1,2}',
        'high', 'Mailchimp API Key',
        'Revoke and regenerate the Mailchimp API key.',
    ),
    'Firebase URL': (
        r'https://[a-z0-9-]+\.firebaseio\.com',
        'medium', 'Firebase Database URL',
        'Ensure Firebase security rules require authentication. Test for public read/write access.',
    ),
    'PayPal Client ID': (
        r'(?i)paypal[_\-\.]?(?:client[_\-]?id|key)\s*[=:]\s*["\']([A-Za-z0-9_\-]{20,})["\']',
        'high', 'PayPal Client ID / Key',
        'Ensure PayPal keys are restricted to approved domains and never expose secret keys.',
    ),
    'Razorpay Key': (
        r'(?:rzp_live|rzp_test)_[A-Za-z0-9]{14}',
        'critical', 'Razorpay API Key',
        'Revoke the live Razorpay key immediately and rotate credentials.',
    ),
    'Shopify Token': (
        r'shpat_[a-fA-F0-9]{32}|shpss_[a-fA-F0-9]{32}|shppa_[a-fA-F0-9]{32}',
        'critical', 'Shopify Access Token',
        'Revoke the Shopify token in your Partner/Admin dashboard.',
    ),
    'Telegram Bot Token': (
        r'[0-9]{8,10}:[A-Za-z0-9_\-]{35}',
        'high', 'Telegram Bot Token',
        'Revoke the bot token via BotFather and regenerate.',
    ),

    # --- PII ---
    'Email Address': (
        r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}',
        'low', 'Email Address Disclosure',
        'Remove personal email addresses from client-side code.',
    ),
    'Phone Number': (
        r'(?<!\d)(?:\+?1[\s\-.]?)?(?:\([0-9]{3}\)|[0-9]{3})[\s\-.]?[0-9]{3}[\s\-.]?[0-9]{4}(?!\d)',
        'low', 'Phone Number Disclosure',
        'Remove personal or internal phone numbers from client-side code.',
    ),
    'Indian Mobile Number': (
        r'(?<!\d)(?:\+91[\s\-]?)?[6-9][0-9]{9}(?!\d)',
        'low', 'Mobile Number Disclosure',
        'Remove mobile numbers from client-side code to protect user privacy.',
    ),
    'Account Number': (
        r'(?i)(?:account[_\-]?(?:no|number|id|num))\s*[=:]\s*["\']([0-9A-Za-z\-]{6,})["\']',
        'medium', 'Account Number Disclosure',
        'Do not embed account numbers in client-side code.',
    ),
    'Customer ID': (
        r'(?i)(?:customer[_\-]?id|cust[_\-]?id)\s*[=:]\s*["\']([A-Za-z0-9\-]{4,})["\']',
        'low', 'Customer ID Disclosure',
        'Avoid hardcoding customer identifiers in JavaScript.',
    ),
    'User ID': (
        r'(?i)(?:user[_\-]?id|uid|userid)\s*[=:]\s*["\']([0-9A-Za-z\-]{4,})["\']',
        'low', 'User ID Disclosure',
        'Avoid hardcoding user identifiers in client-side code.',
    ),
    'Order ID': (
        r'(?i)(?:order[_\-]?id|order[_\-]?no|ord[_\-]?id)\s*[=:]\s*["\']([0-9A-Za-z\-]{4,})["\']',
        'low', 'Order ID Disclosure',
        'Avoid hardcoding order identifiers in client-side code.',
    ),
    'Employee ID': (
        r'(?i)(?:employee[_\-]?id|emp[_\-]?id|staff[_\-]?id)\s*[=:]\s*["\']([A-Za-z0-9\-]{3,})["\']',
        'low', 'Employee ID Disclosure',
        'Remove employee identifiers from client-side code.',
    ),

    # --- Business-Sensitive ---
    'Internal IP': (
        r'(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)\d+\.\d+',
        'medium', 'Internal IP Address Disclosure',
        'Remove internal IP addresses from client-side code to avoid network topology exposure.',
    ),
    'Staging URL': (
        r'(?i)https?://(?:staging|stage|stg|uat|preprod|pre-prod)[.\-][a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}',
        'medium', 'Staging/UAT URL Disclosure',
        'Avoid referencing staging environments from production client-side code.',
    ),
    'Development URL': (
        r'(?i)https?://(?:dev|develop|development|local|localhost|127\.0\.0\.1)[.\-:][a-zA-Z0-9.\-:/]+',
        'medium', 'Development URL Disclosure',
        'Remove development/localhost URLs from production JavaScript.',
    ),
    'Test Environment URL': (
        r'(?i)https?://(?:test|testing|qa|sandbox)[.\-][a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}',
        'medium', 'Test Environment URL Disclosure',
        'Do not reference test environments from production client-side code.',
    ),
    'Database Reference': (
        r'(?i)(?:mongodb|mysql|postgres|postgresql|redis|memcache|cassandra|mssql|oracle)\s*[=:]\s*["\']([^"\']{8,})["\']',
        'high', 'Database Connection String Disclosure',
        'Remove all database connection strings from client-side code immediately.',
    ),
    'Cloud Storage Reference': (
        r'(?i)(?:s3\.amazonaws\.com|blob\.core\.windows\.net|storage\.googleapis\.com)/[A-Za-z0-9\-_./]+',
        'medium', 'Cloud Storage Reference',
        'Ensure cloud storage buckets are not publicly writable. Review bucket ACLs.',
    ),
    'Internal API Endpoint': (
        r'(?i)(?:url|endpoint|baseUrl|api_url|apiUrl|base_url)\s*[=:]\s*["\']https?://[^"\']{5,}["\']',
        'low', 'Internal API Endpoint Disclosed',
        'Avoid hardcoding absolute internal API endpoints in client-side code.',
    ),
}

API_ENDPOINT_PATTERNS = [
    r'(?:url|path|endpoint|api)\s*[=:]\s*["\'](/(?:api|v\d|graphql|rest|admin)[^\s"\']*)["\']',
    r'(?:fetch|axios\.get|axios\.post|\.ajax)\(["\']([^"\']+)["\']',
    r'(?:GET|POST|PUT|DELETE|PATCH)\s+(["\']?)(/[^\s"\']+)\1',
    r'["\']/(api|v\d|graphql|rest)/[^"\']*["\']',
]

_SEV_ORDER = ['info', 'low', 'medium', 'high', 'critical']


def _mask_value(val: str, secret_type: str) -> str:
    """Partially mask a sensitive value for safe inclusion in reports."""
    if not val:
        return val
    # Keep first 4 and last 4 chars, mask the middle
    if len(val) <= 10:
        return val[:2] + '*' * (len(val) - 2)
    keep = max(4, len(val) // 6)
    return val[:keep] + '*' * (len(val) - keep * 2) + val[-keep:]


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """Discover and analyse JavaScript files for sensitive disclosures."""
    findings: List[Dict] = []
    parsed   = urlparse(target if '://' in target else 'https://' + target)
    base_url = f'{parsed.scheme}://{parsed.netloc}'
    domain   = parsed.hostname or target

    logger.info(f'[js_analysis] Starting JavaScript analysis for {base_url}')

    js_urls = _collect_js_urls(base_url, domain, logger)
    logger.info(f'[js_analysis] Found {len(js_urls)} JS file(s) to analyse')

    if not js_urls:
        logger.info('[js_analysis] No JavaScript files found')
        return findings

    for js_url in list(js_urls)[:100]:
        findings.extend(_analyse_js_file(js_url, base_url, logger))

    findings.extend(_run_secretfinder(js_urls, logger))

    logger.info(f'[js_analysis] Complete — {len(findings)} finding(s)')
    return findings


# ── Collect JS URLs ───────────────────────────────────────────

def _collect_js_urls(base_url: str, domain: str, logger: WebBoxLogger) -> Set[str]:
    js_urls: Set[str] = set()

    js_urls.update(_scrape_js_from_page(base_url, base_url, logger))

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
            src  = tag['src']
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

    # Secret / disclosure patterns
    for secret_name, (pattern, severity, finding_type, recommendation) in SECRET_PATTERNS.items():
        matches = re.findall(pattern, content)
        for match in set(matches):
            match_str = match if isinstance(match, str) else (match[0] if match else '')
            if len(match_str) < 4:
                continue

            # Validate where a live check is implemented
            verified, v_note = _validate_secret(secret_name, match_str)

            # Downgrade disproved findings
            effective_severity = severity
            if verified is False:
                effective_severity = 'info'

            masked = _mask_value(match_str, secret_name)
            desc   = (f'JS file: {js_url} | '
                      f'Pattern: {secret_name} | '
                      f'Evidence (masked): {masked} | '
                      f'Validation: {v_note}')

            logger.finding(effective_severity,
                           f'{finding_type} in JS: {secret_name}',
                           desc)
            findings.append({
                'module':             MODULE_NAME,
                'type':               'js_secret',
                'target':             js_url,
                'secret_type':        secret_name,
                'finding_type':       finding_type,
                'match':              match_str[:80],
                'matched_value':      masked,
                'severity':           effective_severity,
                'verified':           verified,
                'verification_note':  v_note,
                'description':        desc,
                'recommendation':     recommendation,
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
                    'module':         MODULE_NAME,
                    'type':           'js_endpoint',
                    'target':         js_url,
                    'finding_type':   'API Endpoint Disclosed',
                    'endpoint':       ep,
                    'full_url':       full_url,
                    'severity':       'info',
                    'matched_value':  ep,
                    'description':    f'API endpoint found in JS file: {js_url} — {full_url}',
                    'recommendation': 'Review whether internal API endpoints should be exposed in client-side code.',
                })

    return findings


# ── Live API key validation ───────────────────────────────────

_validated_cache: dict = {}


def _validate_secret(secret_type: str, token: str) -> tuple:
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

    for js_url in list(js_urls)[:30]:
        try:
            result = subprocess.run(
                ['python3', secretfinder, '-i', js_url, '-o', 'cli'],
                capture_output=True, text=True, timeout=30
            )
            output = result.stdout + result.stderr
            for line in output.splitlines():
                line = line.strip()
                if line and '[' in line and ']' in line and len(line) > 10:
                    logger.finding('high',
                                   f'SecretFinder hit in {os.path.basename(js_url)}',
                                   f'JS: {js_url} | Finding: {line[:200]}')
                    findings.append({
                        'module':         MODULE_NAME,
                        'type':           'secretfinder',
                        'target':         js_url,
                        'finding_type':   'SecretFinder Detection',
                        'finding':        line[:200],
                        'matched_value':  line[:80],
                        'severity':       'high',
                        'description':    f'SecretFinder detected a potential secret in {js_url}: {line[:200]}',
                        'recommendation': 'Review the finding manually and remove any exposed secrets from source code.',
                    })
        except subprocess.TimeoutExpired:
            pass
        except Exception as e:
            logger.warning(f'[js_analysis] SecretFinder error on {js_url}: {e}')

    return findings
