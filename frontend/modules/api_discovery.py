"""
api_discovery.py — API endpoint discovery and security testing
Tools: katana (crawler) + requests (manual probing) + arjun (parameter discovery)
"""
import hashlib
import json
import os
import re
import subprocess
import tempfile
from typing import Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

import requests

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'api_discovery'

API_PATH_PATTERNS = [
    r'/api/', r'/v\d+/', r'/graphql', r'/rest/', r'/swagger',
    r'/openapi', r'/docs/', r'\.json$', r'/oauth', r'/auth/',
    r'/token', r'/users/', r'/admin/', r'/internal/',
]

HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD']

GRAPHQL_INTROSPECTION = '''{"query":"{__schema{queryType{name}}}"}'''

# Common API paths to probe directly
WORDLIST_API_PATHS = [
    '/api', '/api/v1', '/api/v2', '/api/v3',
    '/swagger.json', '/swagger.yaml', '/swagger/index.html',
    '/openapi.json', '/openapi.yaml', '/api-docs', '/api-docs.json',
    '/graphql', '/graphiql', '/playground',
    '/rest', '/rest/v1', '/rest/v2',
    '/health', '/healthz', '/status', '/ping',
    '/metrics', '/actuator', '/actuator/health',
    '/.well-known/openid-configuration',
    '/oauth/token', '/oauth2/token', '/auth/token',
    '/api/users', '/api/user', '/api/me',
    '/api/admin', '/admin/api',
    '/wp-json/wp/v2',
]


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """Crawl target with katana, probe for API endpoints, test for misconfigurations."""
    findings: List[Dict] = []
    parsed  = urlparse(target if '://' in target else 'https://' + target)
    base_url = f'{parsed.scheme}://{parsed.netloc}'

    logger.info(f'[api_discovery] Starting API discovery on {base_url}')

    # Baseline soft-404 fingerprint — probe a random path once so we can
    # skip wordlist hits that are just the SPA returning its homepage HTML.
    soft404 = _get_soft404_baseline(base_url)
    if soft404['is_soft404_site']:
        logger.info('[api_discovery] Soft-404 detected — filtering wordlist results by content')

    # ── 1. Crawl with katana ───────────────────────────────────
    endpoints = _crawl_katana(base_url, logger)

    # ── 2. Direct wordlist probe ───────────────────────────────
    endpoints.update(_probe_wordlist(base_url, soft404, logger))

    logger.info(f'[api_discovery] {len(endpoints)} endpoint(s) discovered')

    # ── 3. Filter API-looking endpoints ───────────────────────
    api_endpoints: Set[str] = set()
    for ep in endpoints:
        for pattern in API_PATH_PATTERNS:
            if re.search(pattern, ep, re.IGNORECASE):
                api_endpoints.add(ep)
                break

    logger.info(f'[api_discovery] {len(api_endpoints)} API endpoint(s) to test')

    # ── 4. Security tests on each endpoint ────────────────────
    for ep in sorted(api_endpoints):
        findings.extend(_test_endpoint(ep, base_url, logger))

    # ── 5. GraphQL introspection check ────────────────────────
    findings.extend(_check_graphql(base_url, logger))

    # ── 6. Swagger / OpenAPI exposure ─────────────────────────
    findings.extend(_check_swagger(base_url, logger))

    logger.info(f'[api_discovery] Complete — {len(findings)} finding(s)')
    return findings


# ── katana crawler ────────────────────────────────────────────

def _crawl_katana(base_url: str, logger: WebBoxLogger) -> Set[str]:
    endpoints: Set[str] = set()
    logger.info(f'[api_discovery] Crawling with katana')
    try:
        out_file = tempfile.mktemp(suffix='.txt')
        subprocess.run(
            ['katana', '-u', base_url, '-silent',
             '-jc',               # JavaScript crawling
             '-kf', 'all',        # known files
             '-d', '3',           # depth 3
             '-o', out_file,
             '-timeout', '10'],
            capture_output=True, timeout=180
        )
        if os.path.exists(out_file):
            with open(out_file) as f:
                for line in f:
                    line = line.strip()
                    if line.startswith('http'):
                        endpoints.add(line)
            os.unlink(out_file)
        logger.info(f'[api_discovery] katana: {len(endpoints)} URL(s)')
    except FileNotFoundError:
        logger.warning('[api_discovery] katana not found — install: go install github.com/projectdiscovery/katana/cmd/katana@latest')
    except subprocess.TimeoutExpired:
        logger.warning('[api_discovery] katana timed out')
    except Exception as e:
        logger.warning(f'[api_discovery] katana error: {e}')
    return endpoints


# ── Soft-404 baseline ─────────────────────────────────────────

def _get_soft404_baseline(base_url: str) -> dict:
    result = {'is_soft404_site': False, 'hash': None, 'size': 0}
    probe = base_url.rstrip('/') + '/_hexavault_probe_xyzzy_nonexistent_api_path_'
    try:
        r = requests.get(probe, timeout=5, verify=False,
                         headers={'User-Agent': 'WebBox/1.0'},
                         allow_redirects=True)
        if r.status_code == 200 and len(r.content) > 0:
            result['is_soft404_site'] = True
            result['hash'] = hashlib.md5(r.content[:8192]).hexdigest()
            result['size'] = len(r.content)
    except Exception:
        pass
    return result


def _is_soft404(resp, soft404: dict) -> bool:
    if len(resp.content) <= 100:
        return True
    if soft404['is_soft404_site'] and soft404['hash']:
        h = hashlib.md5(resp.content[:8192]).hexdigest()
        if h == soft404['hash']:
            return True
        if abs(len(resp.content) - soft404['size']) < 500:
            return True
    return False


# ── wordlist probe ────────────────────────────────────────────

def _probe_wordlist(base_url: str, soft404: dict, logger: WebBoxLogger) -> Set[str]:
    endpoints: Set[str] = set()
    skipped = 0
    for path in WORDLIST_API_PATHS:
        url = base_url.rstrip('/') + path
        try:
            resp = requests.get(url, timeout=5, verify=False,
                                headers={'User-Agent': 'WebBox/1.0'},
                                allow_redirects=False)
            sc = resp.status_code
            if sc not in (200, 201, 401, 403):
                continue
            # For 200 responses, reject soft-404 pages (SPA/CDN returning homepage)
            if sc in (200, 201) and _is_soft404(resp, soft404):
                skipped += 1
                continue
            # For 200 JSON/XML responses verify content type matches an API
            if sc in (200, 201):
                ct = resp.headers.get('Content-Type', '').lower()
                body = resp.text[:300].lower()
                is_api_content = ('json' in ct or 'xml' in ct or
                                  body.lstrip().startswith(('{', '[', '<?xml')))
                is_api_doc = any(k in body for k in
                                 ('swagger', 'openapi', '"paths"', '"info"',
                                  'introspection', '__schema'))
                if not is_api_content and not is_api_doc:
                    skipped += 1
                    continue
            endpoints.add(url)
        except Exception:
            pass
    if skipped:
        logger.info(f'[api_discovery] Wordlist: skipped {skipped} soft-404/HTML path(s)')
    return endpoints


# ── Endpoint security tests ───────────────────────────────────

def _test_endpoint(ep: str, base_url: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []

    try:
        # ─ Test unauthenticated access
        resp_noauth = requests.get(ep, timeout=5, verify=False,
                                   headers={'User-Agent': 'WebBox/1.0'})
        status = resp_noauth.status_code

        if status == 200:
            ct = resp_noauth.headers.get('Content-Type', '')
            if 'json' in ct or 'xml' in ct:
                logger.finding('high',
                               f'Unauthenticated API access: {ep}',
                               f'HTTP 200 OK | Content-Type: {ct} | '
                               f'Size: {len(resp_noauth.content)} bytes')
                findings.append({
                    'module': MODULE_NAME, 'type': 'unauth_access',
                    'target': ep, 'status': status, 'content_type': ct,
                    'severity': 'high',
                })

        # ─ HTTP method enumeration (only on 200/401/403 endpoints)
        if status in (200, 401, 403, 405):
            allowed = _check_http_methods(ep, logger)
            risky   = [m for m in allowed if m in ('PUT', 'DELETE', 'PATCH')]
            if risky:
                logger.finding('high',
                               f'Dangerous HTTP methods allowed: {", ".join(risky)} on {ep}',
                               f'URL: {ep} | Allowed: {", ".join(allowed)}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'dangerous_methods',
                    'target': ep, 'methods': risky, 'severity': 'high',
                })

        # ─ IDOR probe (numeric IDs in path)
        if re.search(r'/\d+(?:/|$)', ep):
            findings.extend(_test_idor(ep, logger))

    except Exception:
        pass

    return findings


def _check_http_methods(url: str, logger: WebBoxLogger) -> List[str]:
    allowed: List[str] = []
    try:
        resp = requests.options(url, timeout=5, verify=False,
                                headers={'User-Agent': 'WebBox/1.0'})
        allow_header = resp.headers.get('Allow', '')
        if allow_header:
            return [m.strip() for m in allow_header.split(',') if m.strip()]
    except Exception:
        pass
    # Manual probe
    for method in ('PUT', 'DELETE', 'PATCH'):
        try:
            r = requests.request(method, url, timeout=4, verify=False,
                                 headers={'User-Agent': 'WebBox/1.0'})
            if r.status_code not in (405, 501):
                allowed.append(method)
        except Exception:
            pass
    return allowed


def _test_idor(ep: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    # Try adjacent numeric IDs
    match = re.search(r'/(\d+)(?:/|$)', ep)
    if not match:
        return findings
    original_id = int(match.group(1))
    for test_id in [original_id - 1, original_id + 1, 1, 0]:
        test_url = ep.replace(f'/{original_id}', f'/{test_id}', 1)
        try:
            r = requests.get(test_url, timeout=4, verify=False,
                             headers={'User-Agent': 'WebBox/1.0'})
            if r.status_code == 200 and len(r.content) > 50:
                logger.finding('high',
                               f'Potential IDOR: {test_url}',
                               f'Original: {ep} | Test ID: {test_id} | '
                               f'HTTP 200 | Size: {len(r.content)} bytes')
                findings.append({
                    'module': MODULE_NAME, 'type': 'idor',
                    'target': test_url, 'original': ep,
                    'test_id': test_id, 'severity': 'high',
                })
                break
        except Exception:
            pass
    return findings


# ── GraphQL introspection ─────────────────────────────────────

def _check_graphql(base_url: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    for path in ('/graphql', '/graphiql', '/api/graphql', '/v1/graphql'):
        url = base_url.rstrip('/') + path
        try:
            resp = requests.post(
                url, json=json.loads(GRAPHQL_INTROSPECTION),
                timeout=5, verify=False,
                headers={'Content-Type': 'application/json',
                         'User-Agent': 'WebBox/1.0'}
            )
            if resp.status_code == 200:
                data = resp.json()
                if 'data' in data or '__schema' in str(data):
                    logger.finding('medium',
                                   f'GraphQL introspection enabled: {url}',
                                   f'URL: {url} | Introspection returns schema data | '
                                   f'Attackers can enumerate all queries and mutations')
                    findings.append({
                        'module': MODULE_NAME, 'type': 'graphql_introspection',
                        'target': url, 'severity': 'medium',
                    })
        except Exception:
            pass
    return findings


# ── Swagger / OpenAPI ─────────────────────────────────────────

def _check_swagger(base_url: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    swagger_paths = [
        '/swagger.json', '/swagger.yaml', '/swagger/index.html',
        '/openapi.json', '/openapi.yaml', '/api-docs', '/api-docs.json',
        '/v2/api-docs', '/v3/api-docs',
    ]
    for path in swagger_paths:
        url = base_url.rstrip('/') + path
        try:
            resp = requests.get(url, timeout=5, verify=False,
                                headers={'User-Agent': 'WebBox/1.0'})
            if resp.status_code == 200:
                ct = resp.headers.get('Content-Type', '')
                body = resp.text[:200]
                if ('swagger' in body.lower() or 'openapi' in body.lower()
                        or 'paths' in body.lower()):
                    logger.finding('medium',
                                   f'API documentation exposed: {url}',
                                   f'URL: {url} | HTTP 200 | '
                                   f'API schema publicly accessible')
                    findings.append({
                        'module': MODULE_NAME, 'type': 'swagger_exposed',
                        'target': url, 'severity': 'medium',
                    })
        except Exception:
            pass
    return findings
