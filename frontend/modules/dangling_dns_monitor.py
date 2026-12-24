"""
dangling_dns_monitor.py — Scheduled dangling-DNS / subdomain-takeover monitor.

Detection only. Every check here is a read-only DNS query or a passive HTTP
GET — this module never registers, claims, or otherwise interacts with any
of the cloud resource names it flags. Claiming a flagged name would be live
exploitation against production traffic, not detection, and is explicitly
out of scope.

Reuses whatever subdomain list spybees already has for the target (this same
scan's subdomain_discovery results if it ran first, otherwise the most recent
past report's subdomain_discovery results, otherwise a lightweight crt.sh
lookup) rather than re-enumerating from scratch.

Persists state across runs in scan_logs/dangling_dns_state.json so repeat
(e.g. scheduled) runs can tell a genuinely new dangling record apart from one
already known, and can auto-resolve one that stops reproducing. An admin's
manual "false_positive" call on a record is preserved across runs and is
never silently reopened by a rescan.
"""
import json
import re
import subprocess
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import requests

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'dangling_dns_monitor'

_FRONTEND_DIR = Path(__file__).resolve().parent.parent
_STATE_FILE = _FRONTEND_DIR / 'scan_logs' / 'dangling_dns_state.json'
_STATE_LOCK = threading.Lock()

# Independent public resolvers — a dangling-CNAME finding requires BOTH to
# agree the target has no A record, so a single resolver's transient blip
# never produces a finding on its own.
RESOLVERS = ('1.1.1.1', '8.8.8.8')

_HIGH_RISK_KEYWORDS = ('login', 'auth', 'sso', 'account', 'payment', 'checkout', 'pay', 'admin')

# (pattern, service_key, display_name). Patterns starting with "SUBSTR:" are
# matched as a plain substring (for fragments like s3-website that appear
# mid-hostname, e.g. bucket.s3-website-us-east-1.amazonaws.com); everything
# else is matched as a case-insensitive domain suffix.
SERVICE_PATTERNS: List[Tuple[str, str, str]] = [
    (r'\.elasticbeanstalk\.com\.?$',        'elasticbeanstalk', 'AWS Elastic Beanstalk'),
    (r'\.s3\.amazonaws\.com\.?$',           's3',                'AWS S3'),
    ('SUBSTR:s3-website',                    's3',                'AWS S3 (static website)'),
    (r'\.github\.io\.?$',                    'github_pages',      'GitHub Pages'),
    (r'\.herokuapp\.com\.?$',                'heroku',            'Heroku'),
    (r'\.herokudns\.com\.?$',                'heroku',            'Heroku'),
    (r'\.azurewebsites\.net\.?$',            'azure_webapps',     'Azure Web Apps'),
    (r'\.cloudapp\.net\.?$',                 'azure_cloudapp',    'Azure Cloud Service'),
    (r'\.cloudapp\.azure\.com\.?$',          'azure_cloudapp',    'Azure Cloud Service'),
    (r'\.trafficmanager\.net\.?$',           'azure_tm',          'Azure Traffic Manager'),
    (r'\.wordpress\.com\.?$',                'wordpress',         'WordPress.com'),
    (r'\.myshopify\.com\.?$',                'shopify',           'Shopify'),
    (r'\.zendesk\.com\.?$',                  'zendesk',           'Zendesk'),
    (r'\.statuspage\.io\.?$',                'statuspage',        'StatusPage.io'),
    (r'\.surge\.sh\.?$',                     'surge',             'Surge.sh'),
    (r'\.bitbucket\.io\.?$',                 'bitbucket',         'Bitbucket Pages'),
    (r'\.wpengine\.com\.?$',                 'wpengine',          'WP Engine'),
    (r'\.pantheonsite\.io\.?$',              'pantheon',          'Pantheon'),
    (r'\.unbounce\.com\.?$',                 'unbounce',          'Unbounce'),
    (r'\.desk\.com\.?$',                     'desk',              'Desk.com'),
    (r'\.helpjuice\.com\.?$',                'helpjuice',         'Helpjuice'),
    (r'\.helpscoutdocs\.com\.?$',            'helpscout',         'Help Scout Docs'),
    (r'\.ghost\.io\.?$',                     'ghost',             'Ghost.io'),
    (r'\.tumblr\.com\.?$',                   'tumblr',            'Tumblr'),
    (r'\.cargocollective\.com\.?$',          'cargocollective',   'Cargo Collective'),
    (r'\.readme\.io\.?$',                    'readme',            'ReadMe.io'),
    (r'\.intercom\.help\.?$',                'intercom',          'Intercom'),
    (r'\.uservoice\.com\.?$',                'uservoice',         'UserVoice'),
    (r'\.fastly\.net\.?$',                   'fastly',            'Fastly'),
    (r'\.netlify\.app\.?$',                  'netlify',           'Netlify'),
    (r'\.vercel\.app\.?$',                   'vercel',            'Vercel'),
    (r'\.firebaseapp\.com\.?$',              'firebase',          'Firebase'),
    (r'\.appspot\.com\.?$',                  'appengine',         'Google App Engine'),
    (r'\.cloudfront\.net\.?$',               'cloudfront',        'AWS CloudFront'),
]

# "Classic claimable" tier -> MEDIUM (per spec). CloudFront -> LOW (per spec,
# distribution IDs aren't user-guessable post-2018). Everything else matched
# but not in either set defaults to MEDIUM too — it's still a listed
# takeover-vulnerable service, just not called out with its own tier.
_CLASSIC_SERVICES = {'elasticbeanstalk', 's3', 'github_pages', 'heroku', 'shopify', 'netlify', 'vercel', 'firebase'}
_CLOUDFRONT_SERVICE = 'cloudfront'

# AWS ELB hostnames are auto-generated per-resource, not user-chosen or
# guessable — explicitly never flagged even if dangling.
_ELB_EXCLUDE_RE = re.compile(r'\.elb\.amazonaws\.com\.?$', re.IGNORECASE)


# ── Main entry point ──────────────────────────────────────────────────────────
def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    parsed = urlparse(target if '://' in target else 'https://' + target)
    domain = re.sub(r'^www\.', '', parsed.hostname or target).lower()

    logger.info(f'[dangling-dns] Checking dangling DNS records for {domain}')

    subs = _reused_subdomains(domain, logger)
    subs.add(domain)
    logger.info(f'[dangling-dns] Testing {len(subs)} subdomain(s)')

    brand_keywords = [k.lower() for k in (config.get('brand_keywords') or [domain.split('.')[0]])]

    findings: List[Dict] = []
    for sub in sorted(subs):
        try:
            f = _check_subdomain(sub, brand_keywords, logger)
        except Exception as e:
            logger.warning(f'[dangling-dns] error checking {sub}: {e}')
            continue
        if f:
            findings.append(f)

    findings = _reconcile_state(domain, findings, logger)

    for f in findings:
        logger.finding(f['severity'], f['title'], f['description'])

    logger.info(f'[dangling-dns] Complete — {len(findings)} open finding(s)')
    return findings


# ── Per-subdomain check ────────────────────────────────────────────────────────
def _check_subdomain(sub: str, brand_keywords: List[str], logger: WebBoxLogger) -> Optional[Dict]:
    cname = _lookup_cname(sub)
    if cname:
        cname_clean = cname.rstrip('.')
        if _ELB_EXCLUDE_RE.search(cname_clean):
            return None  # auto-generated ELB hostname — never exploitable this way

        service_key, service_name = _match_service(cname_clean)
        if not service_key:
            return None  # CNAME target isn't a known takeover-vulnerable service

        all_empty, confirming = _dual_resolver_check(cname_clean, 'A')
        if not all_empty:
            return None  # target still resolves (or resolvers disagree) — not dangling

        severity = _severity_for(sub, service_key)
        logger.info(f'[dangling-dns] {sub} -> {cname_clean} ({service_name}) — dangling, '
                    f'confirmed by {", ".join(confirming)}')
        return _build_finding(sub, 'CNAME', cname_clean, service_name,
                               'nxdomain_both_resolvers', confirming, severity)

    # No CNAME — check for a plain-A-record content mismatch (IP reassigned by
    # the cloud provider to an unrelated third party).
    a_records = _lookup_a(sub)
    if not a_records:
        return None
    mismatch, evidence = _content_mismatch_check(sub, brand_keywords)
    if not mismatch:
        return None
    severity = _severity_for(sub, None, content_mismatch=True)
    return _build_finding(sub, 'A', a_records[0], '', 'content_mismatch', [], severity,
                           extra_notes=evidence)


def _severity_for(sub: str, service_key: Optional[str], content_mismatch: bool = False) -> str:
    if any(kw in sub.lower() for kw in _HIGH_RISK_KEYWORDS):
        return 'high'
    if content_mismatch:
        return 'low'
    if service_key == _CLOUDFRONT_SERVICE:
        return 'low'
    return 'medium'  # covers the "classic claimable" tier and everything else matched


def _build_finding(sub: str, record_type: str, target_or_ip: str, matched_service: str,
                    resolution_status: str, verified_resolvers: List[str], severity: str,
                    extra_notes: str = '') -> Dict:
    title = f'Dangling {record_type} record: {sub}'
    if matched_service:
        title = f'Dangling {record_type} → {matched_service}: {sub}'

    parts = [f'{record_type} target: {target_or_ip}']
    if matched_service:
        parts.append(f'Service: {matched_service}')
    parts.append(f'Resolution: {resolution_status}')
    if verified_resolvers:
        parts.append(f'Verified via: {", ".join(verified_resolvers)}')
    if extra_notes:
        parts.append(extra_notes)
    description = ' | '.join(parts)

    return {
        'module':             MODULE_NAME,
        'type':               'dangling_dns',
        'target':             sub,
        'subdomain':          sub,
        'record_type':        record_type,
        'target_or_ip':       target_or_ip,
        'matched_service':    matched_service,
        'resolution_status':  resolution_status,
        'verified_resolvers': verified_resolvers,
        'severity':           severity,
        'title':              title,
        'description':        description,
    }


def _match_service(cname: str) -> Tuple[str, str]:
    cname_l = cname.lower()
    for pattern, key, name in SERVICE_PATTERNS:
        if pattern.startswith('SUBSTR:'):
            if pattern[7:] in cname_l:
                return key, name
        elif re.search(pattern, cname_l):
            return key, name
    return '', ''


# ── Content-mismatch check for plain A records (no CNAME) ─────────────────────
def _content_mismatch_check(sub: str, brand_keywords: List[str]) -> Tuple[bool, str]:
    for scheme in ('https', 'http'):
        try:
            resp = requests.get(
                f'{scheme}://{sub}', timeout=8, verify=False, allow_redirects=True,
                headers={'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/1.0)'},
            )
        except requests.exceptions.SSLError:
            continue
        except Exception:
            return False, ''

        if resp.status_code >= 400:
            return False, ''  # can't confidently judge a mismatch off an error page

        body = resp.text
        title_m = re.search(r'<title[^>]*>(.*?)</title>', body, re.IGNORECASE | re.DOTALL)
        title = (title_m.group(1).strip() if title_m else '')[:150]
        haystack = (title + ' ' + body[:5000]).lower()

        if any(kw in haystack for kw in brand_keywords if kw):
            return False, ''  # brand keyword present — looks legitimate

        return True, f'HTTP {resp.status_code} | Title: "{title}" | no brand keyword match in page content'

    return False, ''


# ── DNS helpers ─────────────────────────────────────────────────────────────────
def _lookup_cname(hostname: str) -> str:
    """Single cheap probe (default resolver) — just to see if a CNAME exists
    at all, before the expensive dual-resolver verification runs."""
    try:
        import dns.resolver
        try:
            answers = dns.resolver.resolve(hostname, 'CNAME', lifetime=6)
            return str(answers[0].target)
        except Exception:
            return ''
    except ImportError:
        try:
            res = subprocess.run(['dig', '+short', 'CNAME', hostname],
                                  capture_output=True, text=True, timeout=6)
            lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
            return lines[0] if lines else ''
        except Exception:
            return ''


def _lookup_a(hostname: str) -> List[str]:
    try:
        import dns.resolver
        try:
            answers = dns.resolver.resolve(hostname, 'A', lifetime=6)
            return [str(a) for a in answers]
        except Exception:
            return []
    except ImportError:
        try:
            res = subprocess.run(['dig', '+short', 'A', hostname],
                                  capture_output=True, text=True, timeout=6)
            return [l.strip() for l in res.stdout.splitlines() if l.strip()]
        except Exception:
            return []


def _query_via_resolver(hostname: str, record_type: str, resolver_ip: str,
                         timeout: int = 6) -> Optional[List[str]]:
    """Returns a list of answers, [] for a confirmed-empty/NXDOMAIN result, or
    None if this resolver couldn't be reached (an inconclusive result never
    counts toward "both resolvers agree it's dangling")."""
    try:
        import dns.resolver
        import dns.exception
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = [resolver_ip]
        try:
            answers = r.resolve(hostname, record_type, lifetime=timeout)
            return [str(a) for a in answers]
        except dns.resolver.NXDOMAIN:
            return []
        except dns.resolver.NoAnswer:
            return []
        except dns.exception.DNSException:
            pass  # fall through to dig
    except ImportError:
        pass

    try:
        res = subprocess.run(
            ['dig', f'@{resolver_ip}', '+short', record_type, hostname],
            capture_output=True, text=True, timeout=timeout,
        )
        if res.returncode != 0:
            return None
        lines = [l.strip() for l in res.stdout.splitlines() if l.strip() and not l.startswith(';')]
        return lines
    except Exception:
        return None


def _dual_resolver_check(hostname: str, record_type: str) -> Tuple[bool, List[str]]:
    """True only if EVERY configured resolver independently confirms an empty
    result — a single resolver's transient failure or disagreement never
    produces a finding."""
    confirming: List[str] = []
    for resolver_ip in RESOLVERS:
        result = _query_via_resolver(hostname, record_type, resolver_ip)
        if result == []:
            confirming.append(resolver_ip)
        elif result is None or result:
            return False, confirming  # resolved, or this resolver was unreachable — inconclusive
    return len(confirming) == len(RESOLVERS), confirming


# ── Reused subdomain sourcing (never re-enumerates if spybees already has it) ──
def _reused_subdomains(domain: str, logger: WebBoxLogger) -> Set[str]:
    subs: Set[str] = set()

    # 1. Same scan pass: subdomain_discovery already ran earlier in this exact
    #    profile and its findings are sitting in the shared logger.
    try:
        for f in logger.get_findings():
            if f.get('module') == 'subdomain_discovery' and f.get('subdomain'):
                subs.add(f['subdomain'].lower())
    except Exception:
        pass
    if subs:
        logger.info(f"[dangling-dns] Reused {len(subs)} subdomain(s) from this scan's subdomain_discovery")
        return subs

    # 2. Most recent past report for this domain that has subdomain_discovery data.
    subs = _subdomains_from_past_reports(domain, logger)
    if subs:
        return subs

    # 3. Last resort — a lightweight crt.sh lookup (no external tool dependency).
    logger.info('[dangling-dns] No prior subdomain enumeration found — falling back to crt.sh')
    return _quick_crtsh(domain, logger)


def _subdomains_from_past_reports(domain: str, logger: WebBoxLogger) -> Set[str]:
    subs: Set[str] = set()
    reports_dir = _FRONTEND_DIR / 'reports'
    if not reports_dir.exists():
        return subs
    try:
        candidates = sorted(
            (p for p in reports_dir.iterdir() if p.is_dir() and p.name.startswith(domain)),
            key=lambda p: p.stat().st_mtime, reverse=True,
        )
    except Exception:
        return subs

    for report_dir in candidates[:5]:
        report_file = report_dir / 'report.json'
        if not report_file.exists():
            continue
        try:
            with open(report_file) as f:
                data = json.load(f)
            for finding in data.get('findings', []):
                if finding.get('module') == 'subdomain_discovery' and finding.get('subdomain'):
                    subs.add(finding['subdomain'].lower())
        except Exception:
            continue
        if subs:
            logger.info(f'[dangling-dns] Reused {len(subs)} subdomain(s) from prior report {report_dir.name}')
            break
    return subs


def _quick_crtsh(domain: str, logger: WebBoxLogger) -> Set[str]:
    subs: Set[str] = set()
    try:
        resp = requests.get(
            f'https://crt.sh/?q=%.{domain}&output=json', timeout=15,
            headers={'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/1.0)'},
        )
        if resp.ok:
            for entry in resp.json():
                for name in entry.get('name_value', '').splitlines():
                    name = name.strip().lower().lstrip('*.')
                    if domain in name and len(name) <= 253:
                        subs.add(name)
    except Exception:
        pass
    logger.info(f'[dangling-dns] crt.sh fallback: {len(subs)} subdomain(s)')
    return subs


# ── Persistent cross-run state (diffing) ────────────────────────────────────────
def _load_state() -> Dict:
    try:
        if _STATE_FILE.exists():
            with open(_STATE_FILE) as f:
                return json.load(f)
    except Exception:
        pass
    return {}


def _save_state(state: Dict):
    _STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = _STATE_FILE.with_suffix('.tmp')
    with open(tmp, 'w') as f:
        json.dump(state, f, indent=2)
    tmp.replace(_STATE_FILE)


def _reconcile_state(domain: str, current_findings: List[Dict], logger: WebBoxLogger) -> List[Dict]:
    """Merges this run's findings into the persistent store: preserves
    first_detected_at and a manually-set false_positive status across runs,
    stamps last_checked_at, and auto-resolves anything that was open but
    didn't reappear this run. Returns current_findings enriched in place —
    the module's return value stays scoped to *this run*; resolved history
    lives only in the state file for the admin dashboard's diff view."""
    with _STATE_LOCK:
        state = _load_state()
        domain_state = state.setdefault(domain, {})
        now = datetime.utcnow().isoformat() + 'Z'
        seen_keys = set()
        new_count = 0

        for f in current_findings:
            key = f"{f['subdomain']}|{f['record_type']}"
            seen_keys.add(key)
            prior = domain_state.get(key)
            if prior:
                f['first_detected_at'] = prior.get('first_detected_at', now)
                f['status'] = prior.get('status') if prior.get('status') == 'false_positive' else 'open'
                f['notes'] = prior.get('notes', '')
            else:
                f['first_detected_at'] = now
                f['status'] = 'open'
                f['notes'] = ''
                new_count += 1
            f['last_checked_at'] = now
            domain_state[key] = dict(f)

        for key, prior in domain_state.items():
            if key not in seen_keys and prior.get('status') == 'open':
                prior['status'] = 'resolved'
                prior['last_checked_at'] = now

        state[domain] = domain_state
        _save_state(state)

    if new_count:
        logger.info(f'[dangling-dns] {new_count} newly-appeared dangling record(s) for {domain}')
    return current_findings
