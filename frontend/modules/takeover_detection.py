"""
takeover_detection.py — Subdomain takeover detection
Tools: nuclei (takeover templates) + structured CNAME + HTTP + resource validation
"""
import json
import os
import re
import socket
import subprocess
import tempfile
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import requests

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'takeover_detection'

# ── Provider registry ─────────────────────────────────────────────────────────
#
# Each entry: (cname_regex, service_key, display_name)
# Order matters — first match wins, so put more-specific patterns first.

PROVIDER_MAP: List[Tuple[str, str, str]] = [
    # AWS S3 (multiple endpoint styles)
    (r'\.s3\.amazonaws\.com\.?$',                           'amazon_s3',  'AWS S3'),
    (r'\.s3-website[.-][a-z0-9-]+\.amazonaws\.com\.?$',    'amazon_s3',  'AWS S3'),
    (r'\.s3\.[a-z0-9-]+\.amazonaws\.com\.?$',              'amazon_s3',  'AWS S3'),
    # AWS Elastic Beanstalk — environment name prefixes are globally unique
    # per region and become claimable by anyone once the environment is
    # deleted. No HTTP fingerprint exists for this (a deleted environment
    # stops resolving in DNS entirely — nothing to fetch), so detection
    # relies solely on the existing dangling-CNAME check in _full_check().
    (r'\.elasticbeanstalk\.com\.?$',                 'elastic_beanstalk', 'AWS Elastic Beanstalk'),
    # GitHub Pages
    (r'\.github\.io\.?$',                                   'github',     'GitHub Pages'),
    (r'\.github\.com\.?$',                                  'github',     'GitHub Pages'),
    # Heroku
    (r'\.herokudns\.com\.?$',                               'heroku',     'Heroku'),
    (r'\.herokussl\.com\.?$',                               'heroku',     'Heroku'),
    (r'\.heroku\.com\.?$',                                  'heroku',     'Heroku'),
    # Netlify
    (r'\.netlify\.app\.?$',                                 'netlify',    'Netlify'),
    (r'\.netlify\.com\.?$',                                 'netlify',    'Netlify'),
    # Vercel
    (r'\.vercel\.app\.?$',                                  'vercel',     'Vercel'),
    # Azure
    (r'\.azurewebsites\.net\.?$',                           'azure',      'Azure Web Apps'),
    (r'\.azure\.com\.?$',                                   'azure',      'Azure'),
    (r'\.trafficmanager\.net\.?$',                          'azure',      'Azure Traffic Manager'),
    # Cloudflare Pages
    (r'\.pages\.dev\.?$',                                   'cloudflare', 'Cloudflare Pages'),
    # Fastly
    (r'\.fastly\.net\.?$',                                  'fastly',     'Fastly'),
    # Ghost
    (r'\.ghost\.io\.?$',                                    'ghost',      'Ghost.io'),
    # Surge.sh
    (r'\.surge\.sh\.?$',                                    'surge',      'Surge.sh'),
    # Bitbucket
    (r'\.bitbucket\.io\.?$',                                'bitbucket',  'Bitbucket Pages'),
    # StatusPage
    (r'\.statuspage\.io\.?$',                               'statuspage', 'StatusPage.io'),
    (r'\.status\.io\.?$',                                   'statuspage', 'StatusPage.io'),
    # UserVoice
    (r'\.uservoice\.com\.?$',                               'uservoice',  'UserVoice'),
    # Zendesk
    (r'\.zendesk\.com\.?$',                                 'zendesk',    'Zendesk'),
    # WordPress
    (r'\.wordpress\.com\.?$',                               'wordpress',  'WordPress'),
    # Tumblr
    (r'\.tumblr\.com\.?$',                                  'tumblr',     'Tumblr'),
    # Shopify
    (r'\.shopify\.com\.?$',                                 'shopify',    'Shopify'),
    # Unbounce
    (r'\.unbouncepages\.com\.?$',                           'unbounce',   'Unbounce'),
    # CloudFront (CDN, harder to take over — Candidate only)
    (r'\.cloudfront\.net\.?$',                              'cloudfront', 'AWS CloudFront'),
]

# ── HTTP fingerprints per service ─────────────────────────────────────────────
#
# Each service maps to a list of (fingerprint_string, require_status_codes).
# require_status_codes: if non-empty, the HTTP response code must be in the set.
# This prevents false positives from sites that embed these strings legitimately.

TAKEOVER_FINGERPRINTS: Dict[str, List[Tuple[str, Set[int]]]] = {
    'amazon_s3':  [
        ('NoSuchBucket',                          {400, 403, 404}),
        ('The specified bucket does not exist',   {400, 403, 404}),
        ('NoSuchKey',                             {404}),
    ],
    'github':     [
        ("There isn't a GitHub Pages site here", {404}),
        ('For root URLs (like http://example.com/) you must provide an index', {404}),
    ],
    'heroku':     [
        ('No such app',                           {404}),
        ('herokucdn.com/error-pages/no-such-app', {404}),
    ],
    'netlify':    [
        ('Not Found - Request ID',                {404}),
        ('Page Not Found | Netlify',              {404}),
    ],
    'vercel':     [
        ('The deployment could not be found',     {404}),
        ('This Deployment has been disabled',     {404}),
    ],
    'azure':      [
        ('404 Web Site not found',                {404}),
        ('Microsoft Azure App Service',           {404}),
    ],
    'fastly':     [
        ('Fastly error: unknown domain',          {500, 503}),
    ],
    'ghost':      [
        ('The thing you were looking for is no longer here', {404}),
    ],
    'surge':      [
        ('project not found',                     {404}),
    ],
    'bitbucket':  [
        ('Repository not found',                  {404}),
    ],
    'statuspage': [
        ('StatusPage.io | Please wait',           {200}),
    ],
    'uservoice':  [
        ('This UserVoice subdomain is currently available!', {200, 404}),
    ],
    'zendesk':    [
        ('Help Center Closed',                    {200, 404}),
        ('Oops, this help center no longer exists', {200, 404}),
    ],
    'wordpress':  [
        ('Do you want to register',               {200, 404}),
    ],
    'tumblr':     [
        ("Whatever you were looking for doesn't live here", {404}),
    ],
    'shopify':    [
        ('Sorry, this shop is currently unavailable', {200, 404}),
    ],
    'unbounce':   [
        ('The requested URL was not found on this server', {404}),
    ],
}


# ── Main entry point ──────────────────────────────────────────────────────────

def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Detect subdomain takeover vulnerabilities using structured validation:
      1. Enumerate subdomains (passive: crt.sh + subfinder)
      2. DNS/CNAME check → identify susceptible provider
      3. HTTP fingerprint check (only for CNAME-matched subdomains)
      4. Resource validation (e.g. S3 bucket existence)
      5. nuclei takeover templates
    """
    findings: List[Dict] = []
    parsed = urlparse(target if '://' in target else 'https://' + target)
    domain = re.sub(r'^www\.', '', parsed.hostname or target)

    logger.info(f'[takeover] Checking subdomain takeovers for {domain}')

    subs = _quick_enum(domain, logger)
    subs |= _load_external_subdomains(config, domain, logger)
    subs.add(domain)
    logger.info(f'[takeover] Testing {len(subs)} subdomain(s)')

    for sub in sorted(subs):
        findings.extend(_full_check(sub, logger))

    findings.extend(_run_nuclei_takeovers(domain, subs, logger))

    logger.info(f'[takeover] Complete — {len(findings)} finding(s)')
    return findings


def _load_external_subdomains(config: Dict, domain: str, logger: WebBoxLogger) -> Set[str]:
    """
    Optionally load a pre-built subdomain list (one hostname per line) and
    merge it with live discovery. This exists because passive discovery
    (crt.sh + subfinder) can badly undercount subdomains for domains that
    use wildcard certificates — verified subdomains known to exist from
    other tooling should still get tested here.

    Additive only: if config['subdomain_list_path'] isn't set, or the file
    can't be read, this changes nothing about existing behavior.
    """
    path = (config or {}).get('subdomain_list_path')
    if not path or not os.path.isfile(path):
        return set()

    loaded: Set[str] = set()
    try:
        with open(path) as f:
            for line in f:
                sub = line.strip().lower().rstrip('.')
                if not sub or sub.startswith('#'):
                    continue
                # Only keep entries that actually belong to the domain being
                # scanned, so a shared multi-brand list can't cause this run
                # to test subdomains of an unrelated domain.
                if sub == domain or sub.endswith('.' + domain):
                    loaded.add(sub)
    except Exception as e:
        logger.info(f'[takeover] Could not read subdomain_list_path: {e}')
        return set()

    if loaded:
        logger.info(f'[takeover] Loaded {len(loaded)} subdomain(s) from external list')
    return loaded


# ── Full validation pipeline per subdomain ────────────────────────────────────

def _full_check(sub: str, logger: WebBoxLogger) -> List[Dict]:
    """
    Run the complete 4-step validation for one subdomain:
      Step 1: Resolve CNAME
      Step 2: Identify provider from CNAME
      Step 3: HTTP fingerprint + resource validation (only when CNAME matches)
      Step 4: Emit finding with accurate status
    """
    findings: List[Dict] = []

    # ── Step 1: DNS / CNAME resolution ───────────────────────────
    cname, nxdomain = _resolve_cname_full(sub)

    # NXDOMAIN with no CNAME — not vulnerable, skip
    if nxdomain and not cname:
        return findings

    if not cname:
        return findings

    # ── Step 2: Provider identification ──────────────────────────
    service_key, provider_name = _identify_provider(cname)
    if not service_key:
        # CNAME points to a non-susceptible destination
        return findings

    logger.info(f'[takeover] {sub} → {cname} ({provider_name})')

    # ── Step 3a: Check whether the CNAME target itself resolves ──
    cname_host = cname.rstrip('.')
    cname_resolves = _resolves(cname_host)

    # ── Step 3b: HTTP fingerprint + resource validation ───────────
    fp_hit, fp_text, http_status = _http_fingerprint(sub, service_key)
    resource_missing, resource_proof = _resource_validate(cname, service_key)

    # ── Step 4: Classify status ───────────────────────────────────
    #
    # Vulnerable  → definitive evidence the resource is unclaimed:
    #   • CNAME doesn't resolve (dangling DNS)
    #   • HTTP fingerprint matched with correct status code
    #   • Resource validation confirmed missing (e.g. NoSuchBucket)
    #
    # Candidate   → CNAME points to susceptible provider but no error
    #               confirmed yet (resource may still exist)
    #
    # Safe        → not emitted (no finding added)

    if not cname_resolves:
        # Dangling CNAME — target no longer resolves.
        #
        # Severity depends on whether the provider's resource name is
        # actually user-chosen/claimable by a third party. Most providers
        # here are (S3 bucket names, EB environment names, GitHub Pages
        # repos, etc.) — critical. CloudFront distribution IDs are
        # auto-generated per-distribution and not requestable by name, so a
        # dangling CloudFront CNAME is much more likely to just be an
        # orphaned/broken link than an exploitable takeover — downgraded
        # accordingly so it doesn't crowd out real critical findings.
        NOT_NAME_CLAIMABLE = {'cloudfront'}
        severity = 'medium' if service_key in NOT_NAME_CLAIMABLE else 'critical'
        proof = f'CNAME {sub} → {cname} | Target does NOT resolve'
        finding_type = 'dangling_cname'
        validation_status = 'Vulnerable'
        logger.finding(severity,
                       f'Dangling CNAME — potential takeover: {sub}',
                       f'{proof} | Provider: {provider_name}')

    elif fp_hit or resource_missing:
        # HTTP or resource confirms unclaimed
        parts = []
        if fp_hit:
            parts.append(f'HTTP {http_status}: "{fp_text}"')
        if resource_missing and resource_proof:
            parts.append(resource_proof)
        proof = f'CNAME {sub} → {cname} | Provider: {provider_name} | {" | ".join(parts)}'
        severity = 'critical'
        finding_type = 'takeover_fingerprint'
        validation_status = 'Vulnerable'
        logger.finding(severity,
                       f'Takeover confirmed — {provider_name}: {sub}',
                       proof)

    else:
        # CNAME resolves, no error fingerprint — monitor
        proof = f'CNAME {sub} → {cname} | Provider: {provider_name} | Resource appears active'
        severity = 'medium'
        finding_type = 'susceptible_cname'
        validation_status = 'Candidate'
        logger.finding(severity,
                       f'Susceptible CNAME (monitor): {sub}',
                       proof)

    findings.append({
        'module':            MODULE_NAME,
        'type':              finding_type,
        'target':            sub,
        'cname':             cname,
        'service':           service_key,
        'provider':          provider_name,
        'severity':          severity,
        'validation_status': validation_status,
        'proof':             proof,
    })
    return findings


# ── Provider identification ───────────────────────────────────────────────────

def _identify_provider(cname: str) -> Tuple[str, str]:
    """Return (service_key, display_name) for a CNAME, or ('', '') if not susceptible."""
    for pattern, key, name in PROVIDER_MAP:
        if re.search(pattern, cname, re.IGNORECASE):
            return key, name
    return '', ''


# ── HTTP fingerprint check ────────────────────────────────────────────────────

def _http_fingerprint(sub: str, service_key: str) -> Tuple[bool, str, int]:
    """
    Fetch sub over HTTPS (fall back to HTTP) and check for service-specific
    error fingerprints.

    Returns (matched: bool, fingerprint_text: str, http_status: int)
    """
    fingerprints = TAKEOVER_FINGERPRINTS.get(service_key, [])
    if not fingerprints:
        return False, '', 0

    for scheme in ('https', 'http'):
        url = f'{scheme}://{sub}'
        try:
            resp = requests.get(
                url, timeout=8, verify=False,
                allow_redirects=True,
                headers={'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/1.0)'},
            )
            body = resp.text
            code = resp.status_code

            for fp_text, required_codes in fingerprints:
                if fp_text.lower() in body.lower():
                    if not required_codes or code in required_codes:
                        return True, fp_text, code
            # HTTPS responded (even without match) — no need to try HTTP
            return False, '', code

        except requests.exceptions.SSLError:
            # HTTPS failed with SSL error — try HTTP
            continue
        except requests.exceptions.ConnectionError:
            break
        except Exception:
            break

    return False, '', 0


# ── Resource validation ───────────────────────────────────────────────────────

def _resource_validate(cname: str, service_key: str) -> Tuple[Optional[bool], str]:
    """
    For services where we can directly probe the resource, verify whether it
    exists on the provider's infrastructure.

    Returns (missing: bool|None, proof: str)
      True  → resource confirmed missing (vulnerable)
      False → resource exists (safe)
      None  → cannot determine
    """
    if service_key == 'amazon_s3':
        return _validate_s3(cname)
    if service_key == 'github':
        return _validate_github_pages(cname)
    if service_key == 'heroku':
        return _validate_heroku(cname)
    return None, ''


def _validate_s3(cname: str) -> Tuple[Optional[bool], str]:
    """Check if an S3 bucket pointed to by CNAME actually exists."""
    cname_clean = cname.rstrip('.')

    # Extract bucket name: bucket.s3.amazonaws.com  OR  bucket.s3-website-us-east-1.amazonaws.com
    bucket = None
    m = re.match(r'^([^.]+)\.s3', cname_clean, re.IGNORECASE)
    if m:
        bucket = m.group(1)

    if not bucket:
        return None, ''

    urls_to_try = [
        f'http://{bucket}.s3.amazonaws.com/',
        f'https://s3.amazonaws.com/{bucket}/',
    ]
    for url in urls_to_try:
        try:
            resp = requests.get(url, timeout=8,
                                headers={'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/1.0)'})
            body = resp.text
            if 'NoSuchBucket' in body or 'The specified bucket does not exist' in body:
                return True, f'S3 bucket "{bucket}" does not exist (NoSuchBucket)'
            if resp.status_code in (200, 403):
                # 403 = bucket exists but access denied (not takeable)
                return False, f'S3 bucket "{bucket}" exists (HTTP {resp.status_code})'
        except Exception:
            continue

    return None, f'Could not verify S3 bucket "{bucket}"'


def _validate_github_pages(cname: str) -> Tuple[Optional[bool], str]:
    """Check if a GitHub Pages CNAME target has an active repository behind it."""
    # github.io CNAMEs: username.github.io  OR  org.github.io
    cname_clean = cname.rstrip('.')
    m = re.match(r'^([^.]+)\.github\.io$', cname_clean, re.IGNORECASE)
    if not m:
        return None, ''

    username = m.group(1)
    api_url = f'https://api.github.com/users/{username}'
    try:
        resp = requests.get(api_url, timeout=8,
                            headers={'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/1.0)'})
        if resp.status_code == 404:
            return True, f'GitHub user/org "{username}" does not exist'
        if resp.status_code == 200:
            return False, f'GitHub user/org "{username}" exists'
    except Exception:
        pass
    return None, f'Could not verify GitHub user "{username}"'


def _validate_heroku(cname: str) -> Tuple[Optional[bool], str]:
    """
    Probe the Heroku app URL. Heroku returns 'No such app' for unclaimed apps.
    This is a lightweight check — we just look at the CNAME host directly.
    """
    # Already covered by HTTP fingerprint; resource-level check is equivalent
    return None, ''


# ── DNS helpers ───────────────────────────────────────────────────────────────

def _resolve_cname_full(hostname: str) -> Tuple[str, bool]:
    """
    Resolve CNAME for hostname using dnspython → dig → nslookup → host.

    Returns (cname: str, nxdomain: bool)
      cname    — the CNAME target, empty string if none/error
      nxdomain — True if domain definitely does not exist
    """
    # ── Try dnspython first (most reliable) ──────────────────────
    try:
        import dns.resolver
        import dns.exception
        try:
            answers = dns.resolver.resolve(hostname, 'CNAME')
            return str(answers[0].target), False
        except dns.resolver.NXDOMAIN:
            return '', True
        except dns.resolver.NoAnswer:
            # Domain exists but has no CNAME record
            return '', False
        except dns.exception.DNSException:
            pass  # fall through to subprocess methods
    except ImportError:
        pass

    # ── dig ──────────────────────────────────────────────────────
    cname = _dig_cname(hostname)
    if cname is not None:
        return cname, False

    # ── nslookup ─────────────────────────────────────────────────
    cname = _nslookup_cname(hostname)
    if cname is not None:
        return cname, False

    # ── host ─────────────────────────────────────────────────────
    cname = _host_cname(hostname)
    if cname is not None:
        return cname, False

    return '', False


def _dig_cname(hostname: str) -> Optional[str]:
    """
    Run: dig +short CNAME <hostname>
    Returns the CNAME target string, empty string if no CNAME, or None on error.
    """
    try:
        res = subprocess.run(
            ['dig', '+short', 'CNAME', hostname],
            capture_output=True, text=True, timeout=8,
        )
        output = res.stdout.strip()
        if not output:
            return ''  # No CNAME record
        # dig +short CNAME returns lines like "target.domain.com."
        # Take first non-empty line
        for line in output.splitlines():
            line = line.strip()
            if line and not line.startswith(';'):
                return line
        return ''
    except FileNotFoundError:
        return None  # dig not installed
    except Exception:
        return None


def _nslookup_cname(hostname: str) -> Optional[str]:
    """
    Run: nslookup -type=CNAME <hostname>
    Returns the CNAME target string, empty string if no CNAME, or None on error.
    """
    try:
        res = subprocess.run(
            ['nslookup', '-type=CNAME', hostname],
            capture_output=True, text=True, timeout=8,
        )
        output = res.stdout
        # nslookup output format:
        #   <hostname>    canonical name = <cname>
        m = re.search(r'canonical name\s*=\s*(\S+)', output, re.IGNORECASE)
        if m:
            return m.group(1).rstrip('.')
        # Check for NXDOMAIN
        if 'NXDOMAIN' in output or 'can\'t find' in output.lower():
            return ''
        return None
    except FileNotFoundError:
        return None
    except Exception:
        return None


def _host_cname(hostname: str) -> Optional[str]:
    """
    Run: host -t CNAME <hostname>
    Returns the CNAME target string, empty string if no CNAME, or None on error.
    """
    try:
        res = subprocess.run(
            ['host', '-t', 'CNAME', hostname],
            capture_output=True, text=True, timeout=8,
        )
        output = res.stdout
        m = re.search(r'is an alias for\s+(\S+)', output, re.IGNORECASE)
        if m:
            return m.group(1).rstrip('.')
        if 'NXDOMAIN' in output or 'not found' in output.lower():
            return ''
        return None
    except FileNotFoundError:
        return None
    except Exception:
        return None


def _resolves(hostname: str) -> bool:
    """Return True if hostname has any DNS A/AAAA record."""
    try:
        socket.getaddrinfo(hostname, None)
        return True
    except socket.gaierror:
        return False


# ── Quick subdomain enumeration ───────────────────────────────────────────────

def _quick_enum(domain: str, logger: WebBoxLogger) -> Set[str]:
    subs: Set[str] = set()

    # crt.sh (certificate transparency)
    try:
        resp = requests.get(
            f'https://crt.sh/?q=%.{domain}&output=json',
            timeout=15,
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

    # subfinder
    try:
        res = subprocess.run(
            ['subfinder', '-d', domain, '-silent'],
            capture_output=True, text=True, timeout=60,
        )
        for line in res.stdout.splitlines():
            line = line.strip().lower()
            if domain in line:
                subs.add(line)
    except Exception:
        pass

    return subs


# ── nuclei takeover templates ─────────────────────────────────────────────────

def _run_nuclei_takeovers(domain: str, subs: Set[str],
                          logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    if not subs:
        return findings

    logger.info('[takeover] Running nuclei takeover templates')
    inp_file = out_file = ''
    try:
        inp_file = tempfile.mktemp(suffix='.txt')
        out_file = tempfile.mktemp(suffix='.json')
        with open(inp_file, 'w') as f:
            urls = [f'https://{s}' for s in subs] + [f'http://{s}' for s in subs]
            f.write('\n'.join(urls))

        _TMPL_DIRS = [
            '/root/nuclei-templates',
            os.path.expanduser('~/nuclei-templates'),
            '/opt/nuclei-templates',
        ]
        _tmpl = next(
            (d for d in _TMPL_DIRS if os.path.isdir(d) and any(os.scandir(d))),
            None,
        )
        _tmpl_path = os.path.join(_tmpl, 'http', 'takeovers') if _tmpl else None

        nuclei_cmd = [
            'nuclei', '-l', inp_file,
            '-silent', '-j', '-o', out_file,
            '-timeout', '8', '-rate-limit', '30',
            '-duc', '-no-interactsh',
        ]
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
                        hit      = json.loads(line.strip())
                        name     = hit.get('info', {}).get('name', 'Takeover')
                        severity = hit.get('info', {}).get('severity', 'critical')
                        matched  = hit.get('matched-at', '')
                        template = hit.get('template-id', '')
                        logger.finding(severity,
                                       f'[nuclei] {name}',
                                       f'URL: {matched} | Template: {template}')
                        findings.append({
                            'module':            MODULE_NAME,
                            'type':              'nuclei_takeover',
                            'target':            matched,
                            'cname':             '',
                            'service':           '',
                            'provider':          '',
                            'severity':          severity,
                            'validation_status': 'Vulnerable',
                            'proof':             f'nuclei template: {template}',
                            'template':          template,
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
            if fp and os.path.exists(fp):
                try:
                    os.unlink(fp)
                except Exception:
                    pass

    return findings
