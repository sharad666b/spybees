"""
idor_scan.py — Real Authenticated IDOR Detection Engine
========================================================

MODES:
  passive      No credentials. Discovers endpoints via katana/gau/waybackurls
               and fuzzes numeric IDs unauthenticated.
               Detects: broken object-level access on public endpoints.

  auth_unauth  Provide ONE session cookie (User A). Crawls as User A, collects
               real object IDs from response bodies, then replays each object
               request WITHOUT any credentials.
               Detects: endpoints that should require auth but don't.

  dual_user    Provide TWO session cookies (User A + User B). Crawls as User A,
               mines real object IDs from responses, then accesses each object
               using User B's session.
               Detects: TRUE horizontal IDOR — User B reads User A's private data.

HOW IT WORKS (dual_user — the gold standard):
  1. Crawl as User A → collect all endpoints + IDs
  2. For every endpoint that returned a 200 with User A:
       → replay same URL with User B's session
       → compare: if User B also gets 200 with real data = confirmed IDOR

EVIDENCE CLASSIFICATION:
  [CRITICAL] dual_user: User B gets 200 for User A's private object with PII
  [HIGH]     dual_user: User B gets 200 for User A's object (no PII, but data present)
  [HIGH]     auth_unauth: 403→200 or protected object accessible without any auth
  [MEDIUM]   passive: body size/content delta when changing numeric ID
  [INFO]     404→200 for fuzzed ID (possible enumeration)

REQUIRED CONFIG KEYS (passed via scan config dict):
  idor_mode         str  'passive' | 'auth_unauth' | 'dual_user'  (default: passive)
  idor_cookie_a     str  User A session cookie, e.g. 'session=abc; csrf=xyz'
  idor_cookie_b     str  User B session cookie (required for dual_user mode)
  idor_header_a     str  Optional header, e.g. 'Authorization: Bearer eyJ...'
  idor_header_b     str  Optional header for User B (dual_user only)

TOOLS (all free / open-source):
  katana       github.com/projectdiscovery/katana      (active JS-aware crawler)
  gau          github.com/lc/gau                       (passive historical URLs)
  waybackurls  github.com/tomnomnom/waybackurls         (Wayback Machine)
"""

import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from difflib import SequenceMatcher
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'idor_scan'

# ── Tunable constants ────────────────────────────────────────────────────────
REQUEST_TIMEOUT      = 8      # seconds per HTTP request
MAX_ENDPOINTS        = 500    # cap on discovered URLs to fuzz
MAX_MINED_IDS        = 200    # cap on IDs mined from response bodies
BODY_MINE_DEPTH      = 5      # max recursion depth into JSON for ID mining
SIZE_DELTA_THRESHOLD = 60     # bytes: body size change that signals different object
SIMILARITY_THRESHOLD = 0.90   # SequenceMatcher ratio below which bodies differ

# Param names that are object references
IDOR_PARAM_NAMES: Set[str] = {
    'id', 'uid', 'uuid', 'user_id', 'userId', 'account_id', 'accountId',
    'order_id', 'orderId', 'invoice_id', 'invoiceId', 'file_id', 'fileId',
    'doc_id', 'docId', 'document_id', 'record_id', 'recordId', 'item_id',
    'itemId', 'product_id', 'productId', 'ticket_id', 'ticketId',
    'message_id', 'messageId', 'post_id', 'postId', 'comment_id', 'commentId',
    'report_id', 'reportId', 'profile_id', 'profileId', 'customer_id',
    'customerId', 'employee_id', 'employeeId', 'project_id', 'projectId',
    'transaction_id', 'transactionId', 'payment_id', 'paymentId',
    'resource_id', 'resourceId', 'object_id', 'objectId',
    'ref', 'reference', 'key', 'token', 'slug', 'name', 'username',
}

IDOR_KEY_SUFFIXES = ('_id', 'Id', '_uuid', '_ref', '_key')

# PII regex patterns — finding these in a cross-user response = confirmed IDOR
PII_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ('email',    re.compile(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}')),
    ('phone',    re.compile(r'(?:phone|mobile|cell|tel)["\']?\s*:\s*["\']?[\d\s\-\+\(\)]{7,}')),
    ('password', re.compile(r'"(?:password|passwd|pwd|secret|api_key|api_secret|access_token)"')),
    ('ssn',      re.compile(r'(?:ssn|national_id|sin|nino|passport)["\']?\s*:\s*["\']?[\w\-]+')),
    ('address',  re.compile(r'"(?:address|street|city|zip|postal_code|dob|date_of_birth)"')),
    ('credit',   re.compile(r'"(?:card_number|credit_card|cvv|expiry)"')),
]

# Numeric fuzz strategy
NUMERIC_OFFSETS   = [-2, -1, 1, 2, 3]
NUMERIC_ABSOLUTES = [0, 1, 2, 100, 9999]

# String fuzz values
STRING_FUZZ_VALUES = ['admin', 'root', 'me', 'self', '0', '1', 'null', 'test', 'guest']


# ═══════════════════════════════════════════════════════════════════════════════
# Entry Point
# ═══════════════════════════════════════════════════════════════════════════════

def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Main IDOR scan entry point.
    Reads mode + credentials from config, runs appropriate testing pipeline.
    """
    findings: List[Dict] = []
    parsed   = urlparse(target if '://' in target else 'https://' + target)
    base_url = f'{parsed.scheme}://{parsed.netloc}'
    domain   = parsed.hostname or target

    # ── Read config ──────────────────────────────────────────────────────────
    mode       = config.get('idor_mode', 'passive').lower()
    cookie_a   = (config.get('idor_cookie_a') or '').strip()
    cookie_b   = (config.get('idor_cookie_b') or '').strip()
    header_a   = (config.get('idor_header_a') or '').strip()
    header_b   = (config.get('idor_header_b') or '').strip()

    # Validate mode requirements
    if mode == 'dual_user' and not (cookie_a or header_a):
        logger.error('[idor] dual_user mode requires User A credentials (idor_cookie_a or idor_header_a)')
        return findings
    if mode == 'dual_user' and not (cookie_b or header_b):
        logger.warning('[idor] dual_user mode: no User B credentials provided — falling back to auth_unauth mode')
        mode = 'auth_unauth'
    if mode == 'auth_unauth' and not (cookie_a or header_a):
        logger.warning('[idor] auth_unauth mode: no credentials provided — falling back to passive mode')
        mode = 'passive'

    logger.info(f'[idor] Mode: {mode.upper()} | Target: {base_url}')

    # ── Build sessions ───────────────────────────────────────────────────────
    session_a = _make_session(cookie_a, header_a)  # authenticated as User A
    session_b = None  # unauth (auth_unauth) or User B (dual_user)

    if mode == 'dual_user':
        session_b = _make_session(cookie_b, header_b)
        _log_jwt_context(cookie_a or header_a, 'User A', logger)
        _log_jwt_context(cookie_b or header_b, 'User B', logger)
    elif mode == 'auth_unauth':
        session_b = _make_session('', '')  # empty = unauthenticated
        _log_jwt_context(cookie_a or header_a, 'User A', logger)

    # ── Phase 1: Endpoint Discovery ──────────────────────────────────────────
    logger.info('[idor] Phase 1: Discovering endpoints')

    all_urls: Set[str] = set()
    all_urls.update(_run_katana(base_url, session_a, logger))
    all_urls.update(_run_gau(domain, logger))
    all_urls.update(_run_waybackurls(domain, logger))

    logger.info(f'[idor] {len(all_urls)} unique URL(s) discovered total')

    # ── Phase 2: ID Collection ───────────────────────────────────────────────
    logger.info('[idor] Phase 2: Collecting object IDs')

    # IDs from URL structure (path segments + query params)
    url_candidates = _extract_url_candidates(all_urls, base_url)
    logger.info(f'[idor] {len(url_candidates)} URL-based IDOR candidate(s)')

    # IDs from response bodies (authenticated crawl gives real IDs)
    body_candidates: List[Dict] = []
    if mode in ('auth_unauth', 'dual_user') and session_a:
        logger.info('[idor] Mining response bodies for real object IDs')
        body_candidates = _mine_body_ids(all_urls, session_a, base_url, logger)
        logger.info(f'[idor] {len(body_candidates)} body-mined IDOR candidate(s)')

    # Merge all candidates, deduplicate by pattern key
    all_candidates = _dedupe_candidates(url_candidates + body_candidates)
    logger.info(f'[idor] {len(all_candidates)} deduplicated candidate(s) to test')

    if not all_candidates:
        logger.info('[idor] No testable candidates found')
        return findings

    # ── Phase 3: Cross-User Testing ──────────────────────────────────────────
    logger.info(f'[idor] Phase 3: Testing {min(len(all_candidates), MAX_ENDPOINTS)} candidate(s)')

    tested = 0
    for cand in all_candidates[:MAX_ENDPOINTS]:
        result = _test_candidate(cand, session_a, session_b, mode, logger)
        if result:
            findings.extend(result)
        tested += 1
        if tested % 25 == 0:
            logger.info(f'[idor] Tested {tested}/{min(len(all_candidates), MAX_ENDPOINTS)} | '
                        f'{len(findings)} finding(s) so far')

    logger.info(f'[idor] Complete — {len(findings)} IDOR finding(s)')
    return findings


# ═══════════════════════════════════════════════════════════════════════════════
# Session Builder
# ═══════════════════════════════════════════════════════════════════════════════

def _make_session(cookie_str: str, auth_header: str) -> requests.Session:
    """
    Build a requests.Session with:
      - Cookie header from cookie_str (e.g. "session=abc; csrf=xyz")
      - Authorization header from auth_header (e.g. "Authorization: Bearer eyJ...")
      - Standard browser User-Agent
    """
    s = requests.Session()
    s.headers.update({
        'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 '
                      '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept': 'application/json, text/html, */*',
        'Accept-Language': 'en-US,en;q=0.9',
    })
    s.verify = False

    if cookie_str:
        # Parse "key=val; key2=val2" into proper cookie jar
        for part in cookie_str.split(';'):
            part = part.strip()
            if '=' in part:
                k, v = part.split('=', 1)
                s.cookies.set(k.strip(), v.strip())

    if auth_header:
        # "Authorization: Bearer eyJ..." → header dict
        if ':' in auth_header:
            k, v = auth_header.split(':', 1)
            s.headers[k.strip()] = v.strip()

    return s


def _log_jwt_context(cred_str: str, label: str, logger: WebBoxLogger):
    """Decode JWT payload (no verification) to show user context in logs."""
    try:
        jwt_match = re.search(r'eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+', cred_str)
        if not jwt_match:
            return
        payload_b64 = jwt_match.group().split('.')[1]
        # Pad base64
        padded = payload_b64 + '=' * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        sub    = payload.get('sub') or payload.get('user_id') or payload.get('uid') or payload.get('id')
        email  = payload.get('email') or payload.get('username') or payload.get('name')
        expiry = payload.get('exp')
        logger.info(f'[idor] {label} JWT: sub={sub}, email={email}, exp={expiry}')
    except Exception:
        pass


# ═══════════════════════════════════════════════════════════════════════════════
# Phase 1: Endpoint Discovery
# ═══════════════════════════════════════════════════════════════════════════════

def _run_katana(base_url: str, session: requests.Session,
                logger: WebBoxLogger) -> Set[str]:
    """Active JS-aware crawler. Passes auth cookies via -H flag."""
    urls: Set[str] = set()
    logger.info('[idor] katana: crawling (authenticated)' if session.cookies else '[idor] katana: crawling')

    # Build cookie string for katana's -H flag
    cookie_header_parts = []
    for name, val in session.cookies.items():
        cookie_header_parts.append(f'{name}={val}')
    cookie_str = '; '.join(cookie_header_parts)

    cmd = [
        'katana', '-u', base_url, '-silent',
        '-jc',            # JavaScript crawling
        '-kf', 'all',     # known files
        '-d', '4',        # depth
        '-c', '5',        # concurrency
        '-rl', '20',      # rate limit requests/sec
        '-timeout', '8',
        '-ef', 'css,png,jpg,gif,svg,ico,woff,ttf,eot,mp4,mp3,pdf',
    ]

    # Inject auth cookie
    auth_header = session.headers.get('Authorization', '')
    if cookie_str:
        cmd += ['-H', f'Cookie: {cookie_str}']
    if auth_header:
        cmd += ['-H', f'Authorization: {auth_header}']

    try:
        out_file = tempfile.mktemp(suffix='.txt')
        cmd += ['-o', out_file]
        subprocess.run(cmd, capture_output=True, timeout=240)
        if os.path.exists(out_file):
            with open(out_file) as f:
                for line in f:
                    line = line.strip()
                    if line.startswith('http'):
                        urls.add(line)
            os.unlink(out_file)
        logger.info(f'[idor] katana: {len(urls)} URL(s)')
    except FileNotFoundError:
        logger.warning('[idor] katana not found — '
                       'install: go install github.com/projectdiscovery/katana/cmd/katana@latest')
    except subprocess.TimeoutExpired:
        logger.warning('[idor] katana timed out after 4 minutes')
    except Exception as e:
        logger.warning(f'[idor] katana error: {e}')
    return urls


def _run_gau(domain: str, logger: WebBoxLogger) -> Set[str]:
    """Passive: fetch known URLs from Wayback Machine, CommonCrawl, AlienVault OTX."""
    urls: Set[str] = set()
    logger.info(f'[idor] gau: fetching historical URLs for {domain}')
    try:
        result = subprocess.run(
            ['gau', '--subs', domain, '--threads', '5',
             '--blacklist', 'css,png,jpg,gif,svg,ico,woff,ttf,eot,mp4,mp3,pdf'],
            capture_output=True, text=True, timeout=120,
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith('http'):
                urls.add(line)
        logger.info(f'[idor] gau: {len(urls)} URL(s)')
    except FileNotFoundError:
        logger.warning('[idor] gau not found — '
                       'install: go install github.com/lc/gau/v2/cmd/gau@latest')
    except subprocess.TimeoutExpired:
        logger.warning('[idor] gau timed out')
    except Exception as e:
        logger.warning(f'[idor] gau error: {e}')
    return urls


def _run_waybackurls(domain: str, logger: WebBoxLogger) -> Set[str]:
    """Passive: fetch archived URLs from Wayback Machine."""
    urls: Set[str] = set()
    logger.info(f'[idor] waybackurls: fetching archive for {domain}')
    try:
        result = subprocess.run(
            ['waybackurls', domain],
            capture_output=True, text=True, timeout=90,
        )
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith('http'):
                urls.add(line)
        logger.info(f'[idor] waybackurls: {len(urls)} URL(s)')
    except FileNotFoundError:
        logger.warning('[idor] waybackurls not found — '
                       'install: go install github.com/tomnomnom/waybackurls@latest')
    except subprocess.TimeoutExpired:
        logger.warning('[idor] waybackurls timed out')
    except Exception as e:
        logger.warning(f'[idor] waybackurls error: {e}')
    return urls


# ═══════════════════════════════════════════════════════════════════════════════
# Phase 2: ID Collection
# ═══════════════════════════════════════════════════════════════════════════════

def _extract_url_candidates(urls: Set[str], base_url: str) -> List[Dict]:
    """
    Extract IDOR candidates purely from URL structure.
    Two types:
      path_id   — /api/users/123  or  /api/orders/uuid-here
      query_param — ?user_id=123  or  ?id=456
    """
    candidates: List[Dict] = []
    base_host = urlparse(base_url).netloc

    _numeric_re = re.compile(r'/(\d{1,12})(?:/|$)')
    _uuid_re    = re.compile(
        r'/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$)', re.I
    )

    for url in urls:
        try:
            p = urlparse(url)
        except Exception:
            continue
        if base_host and base_host not in p.netloc:
            continue

        # Path: numeric IDs
        for m in _numeric_re.finditer(p.path):
            val = m.group(1)
            candidates.append(_make_candidate(url, 'path_id', 'numeric', None, val))

        # Path: UUIDs
        for m in _uuid_re.finditer(p.path):
            val = m.group(1)
            candidates.append(_make_candidate(url, 'path_id', 'uuid', None, val))

        # Query params
        qs = parse_qs(p.query, keep_blank_values=False)
        for param, values in qs.items():
            if param.lower() in {k.lower() for k in IDOR_PARAM_NAMES}:
                val = values[0]
                id_type = _classify_id(val)
                candidates.append(_make_candidate(url, 'query_param', id_type, param, val))

    return candidates


def _mine_body_ids(urls: Set[str], session: requests.Session,
                   base_url: str, logger: WebBoxLogger) -> List[Dict]:
    """
    Fetch each discovered URL with User A's session.
    Parse JSON response bodies and recursively extract fields that look like
    object IDs (field names ending in _id, Id, _uuid, etc.)
    Returns candidate dicts with the real URL + real ID from the response.
    """
    candidates: List[Dict] = []
    base_host = urlparse(base_url).netloc
    count = 0

    for url in list(urls)[:MAX_ENDPOINTS]:
        try:
            p = urlparse(url)
        except Exception:
            continue
        if base_host and base_host not in p.netloc:
            continue

        try:
            resp = session.get(url, timeout=REQUEST_TIMEOUT, allow_redirects=True)
        except Exception:
            continue

        if resp.status_code != 200:
            continue

        ct = resp.headers.get('Content-Type', '')
        if 'json' not in ct:
            continue

        try:
            body = resp.json()
        except Exception:
            continue

        # Recursively mine IDs from the JSON body
        mined = _mine_json_ids(body, depth=0)
        for field_name, field_val in mined:
            id_type = _classify_id(str(field_val))
            if id_type == 'numeric' and int(field_val) <= 0:
                continue
            # Build a candidate where the ID appears in the response
            # We'll substitute it into the URL for testing
            cand = _make_candidate(url, 'body_mined', id_type, field_name, str(field_val))
            cand['source_url']   = url
            cand['body_field']   = field_name
            candidates.append(cand)
            count += 1
            if count >= MAX_MINED_IDS:
                return candidates

    return candidates


def _mine_json_ids(obj, depth: int) -> List[Tuple[str, any]]:
    """
    Recursively scan a JSON object/array and return (field_name, value) pairs
    where the field name suggests an object reference.
    """
    if depth > BODY_MINE_DEPTH:
        return []

    results = []

    if isinstance(obj, dict):
        for key, val in obj.items():
            key_lower = key.lower()
            # Check if key suggests an ID field
            is_id_field = (
                key_lower == 'id'
                or any(key.endswith(suf) for suf in IDOR_KEY_SUFFIXES)
                or key_lower in {k.lower() for k in IDOR_PARAM_NAMES}
            )
            if is_id_field and isinstance(val, (int, str)) and val not in ('', None):
                results.append((key, val))
            elif isinstance(val, (dict, list)):
                results.extend(_mine_json_ids(val, depth + 1))

    elif isinstance(obj, list):
        for item in obj[:10]:  # only first 10 array elements
            results.extend(_mine_json_ids(item, depth + 1))

    return results


def _classify_id(val: str) -> str:
    if re.fullmatch(r'\d+', val):
        return 'numeric'
    if re.fullmatch(
        r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', val, re.I
    ):
        return 'uuid'
    return 'string'


def _make_candidate(url: str, ctype: str, id_type: str,
                    param: Optional[str], original_id: str) -> Dict:
    p = urlparse(url)
    if ctype == 'query_param' and param:
        pattern_key = f'{p.scheme}://{p.netloc}{p.path}?{param}=*'
    else:
        pattern_key = re.sub(re.escape(original_id), '*', url, count=1)
    return {
        'url':         url,
        'type':        ctype,
        'id_type':     id_type,
        'param':       param,
        'original_id': original_id,
        'pattern_key': pattern_key,
    }


def _dedupe_candidates(candidates: List[Dict]) -> List[Dict]:
    """Remove structurally identical candidates (same pattern_key)."""
    seen: Set[str] = set()
    result: List[Dict] = []
    for c in candidates:
        pk = c.get('pattern_key', c['url'])
        if pk not in seen:
            seen.add(pk)
            result.append(c)
    return result


# ═══════════════════════════════════════════════════════════════════════════════
# Phase 3: Cross-User Testing
# ═══════════════════════════════════════════════════════════════════════════════

def _test_candidate(cand: Dict, session_a: requests.Session,
                    session_b: Optional[requests.Session],
                    mode: str, logger: WebBoxLogger) -> List[Dict]:
    """
    For a given candidate:
      - Fetch baseline with session_a (or no session in passive mode)
      - Generate fuzz values
      - For each fuzz value:
          passive    : probe with no session
          auth_unauth: baseline with session_a, probe with session_b (no auth)
          dual_user  : baseline with session_a, probe with session_b (User B)
      - Compare and return findings
    """
    findings: List[Dict] = []
    original_url = cand['url']
    original_id  = cand['original_id']
    id_type      = cand['id_type']

    # Determine which session to use for baseline
    baseline_session = session_a if session_a else requests.Session()

    # ── Baseline (User A or unauthenticated) ─────────────────────────────────
    baseline = _safe_fetch(original_url, baseline_session)
    if baseline is None:
        return findings

    # Only continue if baseline is reachable and meaningful
    if baseline['status'] not in (200, 403, 401):
        return findings

    # ── Generate fuzz values ──────────────────────────────────────────────────
    if mode == 'passive':
        # In passive mode, fuzz the ID in the URL itself
        fuzz_values = _generate_fuzz_values(original_id, id_type)
        probe_session = requests.Session()
        probe_session.verify = False
    elif mode == 'auth_unauth':
        # Test same URL (original ID) without auth
        fuzz_values = [original_id]   # replay exact URL
        probe_session = session_b  # empty / unauth session
    elif mode == 'dual_user':
        # Test same URL (original ID) with User B
        fuzz_values = [original_id]   # replay exact URL with User B
        probe_session = session_b
        # Also fuzz numeric IDs to find other objects
        if id_type == 'numeric':
            extra = _generate_fuzz_values(original_id, 'numeric')
            fuzz_values = fuzz_values + extra
    else:
        return findings

    # ── Probe loop ────────────────────────────────────────────────────────────
    for fuzz_val in fuzz_values:
        probe_url = _build_probe_url(cand, fuzz_val)
        if not probe_url:
            continue

        # In auth/dual mode replaying same URL — don't skip it
        if probe_url == original_url and fuzz_val != original_id:
            continue

        probe = _safe_fetch(probe_url, probe_session)
        if probe is None:
            continue

        finding = _compare(
            baseline, probe,
            original_url, probe_url,
            original_id, fuzz_val,
            cand, mode,
        )
        if finding:
            logger.finding(
                finding['severity'],
                f'[IDOR] {finding["title"]}',
                finding['description'],
            )
            findings.append(finding)
            break  # one confirmed finding per endpoint pattern

    return findings


def _generate_fuzz_values(original: str, id_type: str) -> List[str]:
    if id_type == 'numeric':
        n = int(original)
        candidates = []
        for offset in NUMERIC_OFFSETS:
            v = n + offset
            if v > 0:
                candidates.append(str(v))
        for abs_val in NUMERIC_ABSOLUTES:
            if str(abs_val) != original:
                candidates.append(str(abs_val))
        return list(dict.fromkeys(candidates))[:8]  # dedupe, cap

    elif id_type == 'uuid':
        parts = original.split('-')
        if len(parts) == 5:
            return [
                '00000000-0000-0000-0000-000000000001',
                '00000000-0000-0000-0000-000000000002',
                f'{parts[0]}-{parts[1]}-{parts[2]}-{parts[3]}-000000000001',
            ]
        return []

    else:  # string/slug
        return [v for v in STRING_FUZZ_VALUES if v != original][:6]


def _build_probe_url(cand: Dict, fuzz_val: str) -> Optional[str]:
    original_url = cand['url']
    original_id  = cand['original_id']

    if cand['type'] in ('path_id', 'body_mined'):
        p        = urlparse(original_url)
        new_path = p.path.replace(f'/{original_id}', f'/{fuzz_val}', 1)
        if new_path == p.path:
            new_path = re.sub(re.escape(original_id), fuzz_val, p.path, count=1)
        return urlunparse(p._replace(path=new_path))

    elif cand['type'] == 'query_param':
        p   = urlparse(original_url)
        qs  = parse_qs(p.query, keep_blank_values=False)
        param = cand['param']
        if param in qs:
            qs[param] = [fuzz_val]
        new_query = urlencode({k: v[0] for k, v in qs.items()})
        return urlunparse(p._replace(query=new_query))

    return None


# ═══════════════════════════════════════════════════════════════════════════════
# HTTP Fetch
# ═══════════════════════════════════════════════════════════════════════════════

def _safe_fetch(url: str, session: requests.Session) -> Optional[Dict]:
    """GET the URL and return a structured response dict; None on network error."""
    try:
        resp = session.get(url, timeout=REQUEST_TIMEOUT, allow_redirects=True)
        body = resp.text
        try:
            json_body = resp.json()
        except Exception:
            json_body = None

        return {
            'status':      resp.status_code,
            'body':        body,
            'json':        json_body,
            'size':        len(resp.content),
            'hash':        hashlib.md5(body.encode(errors='replace')).hexdigest(),
            'json_keys':   _top_keys(json_body),
            'pii':         _find_pii(body),
            'ct':          resp.headers.get('Content-Type', ''),
        }
    except Exception:
        return None


def _top_keys(obj) -> Set[str]:
    if isinstance(obj, dict):
        return set(obj.keys())
    if isinstance(obj, list) and obj and isinstance(obj[0], dict):
        return set(obj[0].keys())
    return set()


def _find_pii(body: str) -> List[str]:
    found = []
    for label, pat in PII_PATTERNS:
        if pat.search(body):
            found.append(label)
    return found


# ═══════════════════════════════════════════════════════════════════════════════
# Response Comparison Engine
# ═══════════════════════════════════════════════════════════════════════════════

def _compare(
    baseline: Dict, probe: Dict,
    original_url: str, probe_url: str,
    original_id: str, fuzz_id: str,
    cand: Dict, mode: str,
) -> Optional[Dict]:
    """
    Compare baseline (User A) vs probe (User B / unauth / fuzz).

    Signal matrix by mode:
    ┌─────────────────────────────────────────────────────────────────┐
    │ Mode       │ Signal                          │ Severity         │
    ├────────────┼─────────────────────────────────┼──────────────────┤
    │ dual_user  │ User B gets 200 + PII           │ CRITICAL         │
    │ dual_user  │ User B gets 200 + data present  │ HIGH             │
    │ auth_unauth│ Unauth gets 200 (was 403/401)   │ HIGH             │
    │ auth_unauth│ Unauth gets 200 (was 200 authed)│ HIGH             │
    │ passive    │ 403→200 on fuzzed ID            │ HIGH             │
    │ passive    │ Body hash differs significantly  │ MEDIUM           │
    │ passive    │ 404→200 for fuzzed ID           │ MEDIUM           │
    └─────────────────────────────────────────────────────────────────┘
    """
    base_status  = baseline['status']
    probe_status = probe['status']
    size_delta   = abs(probe['size'] - baseline['size'])

    evidence = [
        f'Mode: {mode.upper()}',
        f'Original URL: {original_url}  (ID={original_id})',
        f'Probe URL:    {probe_url}  (ID={fuzz_id})',
        f'Baseline: HTTP {base_status} | {baseline["size"]} bytes',
        f'Probe:    HTTP {probe_status} | {probe["size"]} bytes',
    ]

    severity   = 'info'
    confidence = 'low'
    title      = ''

    # ── dual_user / auth_unauth signals ──────────────────────────────────────
    if mode in ('dual_user', 'auth_unauth'):

        if probe_status == 200 and probe['pii']:
            severity   = 'critical' if mode == 'dual_user' else 'high'
            confidence = 'confirmed'
            who = 'User B' if mode == 'dual_user' else 'unauthenticated request'
            title = (f'CONFIRMED IDOR — {who} accessed private object with PII: '
                     f'{_short(probe_url)}')
            evidence.append(f'PII types found in response: {", ".join(probe["pii"])}')
            evidence.append(f'Body excerpt: {probe["body"][:300]}')

        elif probe_status == 200 and probe['size'] > 50:
            severity   = 'high'
            confidence = 'high'
            who = 'User B' if mode == 'dual_user' else 'unauthenticated request'
            title = f'IDOR — {who} can access object: {_short(probe_url)}'
            evidence.append(f'Response body excerpt: {probe["body"][:200]}')
            if probe['json_keys']:
                evidence.append(f'JSON fields returned: {sorted(probe["json_keys"])}')

        elif probe_status in (401, 403) and probe_status != base_status:
            # Correctly blocked — not a finding
            return None

        else:
            return None

    # ── passive signals ───────────────────────────────────────────────────────
    elif mode == 'passive':

        if base_status == 403 and probe_status == 200 and probe['size'] > 50:
            severity   = 'high'
            confidence = 'high'
            title = f'IDOR — Auth bypass (403→200) for ID={fuzz_id}: {_short(probe_url)}'
            evidence.append('Signal: 403→200 status transition indicates access control bypass')

        elif probe_status == 200 and probe['pii']:
            severity   = 'high'
            confidence = 'high'
            title = f'IDOR — PII exposure for ID={fuzz_id}: {_short(probe_url)}'
            evidence.append(f'PII in response: {", ".join(probe["pii"])}')

        elif (base_status == 200 and probe_status == 200
              and baseline['hash'] != probe['hash']
              and size_delta > SIZE_DELTA_THRESHOLD and probe['size'] > 50):
            sim = SequenceMatcher(
                None, baseline['body'][:2000], probe['body'][:2000]
            ).ratio()
            if sim < SIMILARITY_THRESHOLD:
                severity   = 'medium'
                confidence = 'medium'
                title = (f'IDOR — Different object returned for ID={fuzz_id}: '
                         f'{_short(probe_url)}')
                evidence.append(
                    f'Signal: size delta={size_delta}B, similarity={sim:.2%}'
                )

        elif (baseline['json_keys'] and probe['json_keys']
              and baseline['json_keys'] != probe['json_keys']
              and probe_status == 200):
            added   = probe['json_keys'] - baseline['json_keys']
            removed = baseline['json_keys'] - probe['json_keys']
            severity   = 'medium'
            confidence = 'medium'
            title = f'IDOR — JSON schema changed for ID={fuzz_id}: {_short(probe_url)}'
            evidence.append(f'JSON keys added={added}, removed={removed}')

        elif base_status == 404 and probe_status == 200 and probe['size'] > 80:
            severity   = 'info'
            confidence = 'low'
            title = f'IDOR — Object exists for ID={fuzz_id}: {_short(probe_url)}'
            evidence.append(f'Signal: 404→200 with {probe["size"]}B body')

        else:
            return None

    if not title:
        return None

    description = ' | '.join(evidence)

    return {
        'module':          MODULE_NAME,
        'type':            'idor',
        'idor_mode':       mode,
        'subtype':         cand['type'],
        'id_type':         cand['id_type'],
        'target':          probe_url,
        'original_url':    original_url,
        'original_id':     original_id,
        'fuzz_id':         fuzz_id,
        'baseline_status': base_status,
        'probe_status':    probe_status,
        'baseline_size':   baseline['size'],
        'probe_size':      probe['size'],
        'size_delta':      size_delta,
        'pii_detected':    probe['pii'],
        'json_keys_base':  sorted(baseline['json_keys']),
        'json_keys_probe': sorted(probe['json_keys']),
        'body_excerpt':    probe['body'][:400],
        'confidence':      confidence,
        'severity':        severity,
        'title':           title,
        'description':     description,
        'evidence':        evidence,
        'remediation':     _remediation(mode, severity),
    }


# ═══════════════════════════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _short(url: str, n: int = 80) -> str:
    return url[:n] + '…' if len(url) > n else url


def _remediation(mode: str, severity: str) -> str:
    if mode == 'dual_user' and severity in ('critical', 'high'):
        return (
            'CONFIRMED horizontal privilege escalation. '
            'Implement server-side ownership checks: verify that the '
            'authenticated user (JWT sub / session user_id) is the owner of the '
            'requested object BEFORE returning data. '
            'Use indirect reference maps or a dedicated authorization layer '
            '(e.g. OPA, Casbin, or framework-level policies). '
            'Never trust the ID sent by the client — always re-validate ownership '
            'against the database.'
        )
    if mode == 'auth_unauth' and severity == 'high':
        return (
            'Endpoint is accessible without authentication. '
            'Enforce authentication middleware on ALL object-level routes. '
            'Verify the session is present and valid before processing object lookups.'
        )
    return (
        'Manually verify: confirm that the probe response contains data belonging '
        'to a different user/account. Implement resource-level ownership checks '
        'in the backend controller or service layer.'
    )
