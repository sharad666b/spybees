"""
HTTP Re-Verification Engine — HexaVault VAPT Platform
======================================================
Re-tests each finding with a live HTTP (or socket/DNS) probe and adds:
  finding['verified']           → True | False | None
  finding['verification_note']  → human-readable explanation

Runs concurrently via ThreadPoolExecutor(max_workers=8).
Per-finding timeout: 10 s.  Total cap: 120 s.
"""

import re
import ssl
import socket
import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Tuple

import urllib3
import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── GitHub token patterns ─────────────────────────────────────────────────────
_TOKEN_PATTERNS = [
    re.compile(r'ghp_[A-Za-z0-9]{36}'),          # Classic PAT
    re.compile(r'gho_[A-Za-z0-9]{36}'),          # OAuth token
    re.compile(r'ghs_[A-Za-z0-9]{36}'),          # App token
    re.compile(r'github_pat_[A-Za-z0-9_]{82}'),  # Fine-grained PAT
]

# ── SQL error patterns ────────────────────────────────────────────────────────
_SQL_ERROR_RE = re.compile(
    r'sql\s+syntax|unclosed\s+quotation|ORA-\d+|pg_query|'
    r'mysql_fetch|syntax\s+error.*near|microsoft.*odbc.*sql|'
    r'you\s+have\s+an\s+error\s+in\s+your\s+sql|'
    r'warning.*mysql.*|division\s+by\s+zero|supplied\s+argument.*mysql',
    re.IGNORECASE,
)

# ── Takeover signatures ───────────────────────────────────────────────────────
_TAKEOVER_SIGS = {
    'github':       "There isn't a GitHub Pages site here",
    'heroku':       'No such app',
    'shopify':      'Sorry, this shop is currently unavailable',
    'fastly':       'unknown domain',
    'surge':        'project not found',
    's3':           'NoSuchBucket',
    'azurewebsites': 'web app is stopped',
    'wordpress':    'Do you want to register',
    'readme':       'Project doesnt exist',
    'cargo':        'There is no app here',
    'launchrock':   "It looks like you may have taken a wrong turn",
    'unbounce':     'The requested URL was not found on this server',
    'tumblr':       'Whatever you were looking for doesn',
    'ghost':        'The thing you were looking for is no longer here',
}

# ── Header name map (keyword in title → header name) ─────────────────────────
_HEADER_MAP = {
    'x-frame-options':          'X-Frame-Options',
    'content-security-policy':  'Content-Security-Policy',
    'strict-transport-security': 'Strict-Transport-Security',
    'x-content-type':           'X-Content-Type-Options',
    'x-xss-protection':         'X-XSS-Protection',
    'referrer-policy':          'Referrer-Policy',
    'permissions-policy':       'Permissions-Policy',
    'feature-policy':           'Feature-Policy',
    'x-permitted-cross-domain': 'X-Permitted-Cross-Domain-Policies',
    'cross-origin-embedder':    'Cross-Origin-Embedder-Policy',
    'cross-origin-opener':      'Cross-Origin-Opener-Policy',
    'cross-origin-resource':    'Cross-Origin-Resource-Policy',
}


class ReVerifier:
    """
    Live HTTP re-verifier for scan findings.

    Usage:
        rev = ReVerifier(logger, timeout=10)
        findings = rev.verify_all(findings, target)
    """

    def __init__(self, logger, timeout: int = 10):
        self.logger  = logger
        self.timeout = timeout

        self.session = requests.Session()
        self.session.verify  = False
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (compatible; HexaVault-Verifier/1.0)',
        })

    # ── Public API ────────────────────────────────────────────────────────────

    def verify_all(self, findings: List[Dict], target: str) -> List[Dict]:
        """Verify all findings concurrently; returns the same list enriched."""
        if not findings:
            return findings

        with ThreadPoolExecutor(max_workers=8) as ex:
            futures = {
                ex.submit(self._safe_verify, f, target): f
                for f in findings
            }
            for fut in as_completed(futures, timeout=120):
                finding = futures[fut]
                try:
                    result = fut.result(timeout=12)
                    finding['verified']           = result['verified']
                    finding['verification_note']  = result['note']
                except Exception as e:
                    finding['verified']          = None
                    finding['verification_note'] = f'Verification error: {e}'

        return findings

    # ── Dispatch ──────────────────────────────────────────────────────────────

    def _safe_verify(self, finding: Dict, target: str) -> Dict:
        """Wrapper that catches all exceptions from _verify_one."""
        try:
            return self._verify_one(finding, target)
        except Exception as e:
            return {'verified': None, 'note': f'Verifier exception: {e}'}

    def _verify_one(self, finding: Dict, target: str) -> Dict:
        module = (finding.get('module') or '').lower()

        dispatch = {
            'security_headers': self._verify_security_header,
            'cors_check':       self._verify_cors,
            'ssl_tls':          self._verify_ssl,
            'directory_enum':   self._verify_path,
            'exposure_scan':    self._verify_path,
            'api_discovery':    self._verify_path,
            'api_security':     self._verify_path,
            'vulnerability_scan': self._verify_path,
            'info_disclosure':  self._verify_info_disclosure,
            'injection_tests':  self._verify_injection,
            'subdomain_discovery': self._verify_subdomain,
            'takeover_detection':  self._verify_takeover,
            'default_creds':    self._verify_default_creds,
            'wordpress_scan':   self._verify_wordpress,
            'nmap_scan':        self._verify_nmap_port,
            'github_secrets':   self._verify_github_token,
            'cloud_exposure':   self._verify_cloud_bucket,
        }

        fn = dispatch.get(module)
        if fn is None:
            return {'verified': None, 'note': f'No HTTP verifier for module: {module}'}

        return fn(finding, target)

    # ── URL helper ────────────────────────────────────────────────────────────

    def _get_url(self, finding: Dict, target: str) -> str:
        """
        Resolve the best URL to probe for this finding.
        Priority: finding['url'] > finding['target'] >
                  first https?:// in description > target
        """
        for key in ('url', 'target'):
            val = finding.get(key) or ''
            if val.startswith('http'):
                return val.rstrip('/')

        desc = finding.get('description') or ''
        m = re.search(r'https?://[^\s\'"<>]+', desc)
        if m:
            return m.group(0).rstrip('/')

        return (target or '').rstrip('/')

    # ── Per-module verifiers ──────────────────────────────────────────────────

    def _verify_security_header(self, finding: Dict, target: str) -> Dict:
        """Check if the reported missing header is indeed absent."""
        url   = self._get_url(finding, target)
        title = (finding.get('title') or '').lower()

        header_name = None
        for keyword, name in _HEADER_MAP.items():
            if keyword in title:
                header_name = name
                break

        if header_name is None:
            return {'verified': None, 'note': 'Could not identify missing header from title'}

        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            present = any(
                h.lower() == header_name.lower()
                for h in resp.headers
            )
            if not present:
                return {'verified': True,  'note': f'{header_name} still absent (HTTP {resp.status_code})'}
            return {'verified': False, 'note': f'{header_name} now present — possible false positive'}
        except Exception as e:
            return {'verified': None, 'note': f'Request failed: {e}'}

    def _verify_cors(self, finding: Dict, target: str) -> Dict:
        """Send a cross-origin request and check ACAO response header."""
        url = self._get_url(finding, target)
        probe_origin = 'https://evil-reverify.com'
        try:
            resp = self.session.get(
                url,
                headers={'Origin': probe_origin},
                timeout=self.timeout,
                allow_redirects=True,
            )
            acao = resp.headers.get('Access-Control-Allow-Origin', '')
            acac = resp.headers.get('Access-Control-Allow-Credentials', '')
            if acao == '*':
                return {'verified': True,
                        'note': 'ACAO: * (wildcard) confirmed'}
            if acao and (acao == probe_origin or acao.strip() == probe_origin):
                cred_note = ' + credentials allowed' if acac.lower() == 'true' else ''
                return {'verified': True,
                        'note': f'ACAO reflects evil origin{cred_note}'}
            return {'verified': False,
                    'note': f'No permissive ACAO header found (ACAO={acao!r})'}
        except Exception as e:
            return {'verified': None, 'note': f'Request failed: {e}'}

    def _verify_ssl(self, finding: Dict, target: str) -> Dict:
        """Check TLS certificate and protocol version via raw SSL socket."""
        url   = self._get_url(finding, target)
        title = (finding.get('title') or '').lower()

        # Parse host/port
        m = re.match(r'https?://([^/:]+)(?::(\d+))?', url)
        if not m:
            return {'verified': None, 'note': 'Cannot parse host from URL'}
        host = m.group(1)
        port = int(m.group(2) or 443)

        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert    = ssock.getpeercert()
                    version = ssock.version()
                    cipher  = ssock.cipher()

            # Expired certificate
            if 'expired' in title or 'expir' in title:
                not_after_str = cert.get('notAfter', '') if cert else ''
                if not_after_str:
                    not_after = datetime.datetime.strptime(
                        not_after_str, '%b %d %H:%M:%S %Y %Z'
                    )
                    if not_after < datetime.datetime.utcnow():
                        return {'verified': True,
                                'note': f'Certificate expired on {not_after.date()}'}
                    return {'verified': False,
                            'note': f'Certificate valid until {not_after.date()}'}

            # Deprecated TLS version
            if 'tls 1.0' in title or 'tls1.0' in title:
                if version and '1.0' in version:
                    return {'verified': True,  'note': f'Server negotiated TLS {version}'}
                return {'verified': False, 'note': f'Server negotiated {version}, not TLS 1.0'}

            if 'tls 1.1' in title or 'tls1.1' in title:
                if version and '1.1' in version:
                    return {'verified': True,  'note': f'Server negotiated TLS {version}'}
                return {'verified': False, 'note': f'Server negotiated {version}, not TLS 1.1'}

            # Self-signed / weak cipher — report cipher info
            if 'self-signed' in title or 'weak cipher' in title:
                return {'verified': None,
                        'note': f'TLS {version}, cipher={cipher[0] if cipher else "?"} (manual review needed)'}

            return {'verified': None, 'note': f'TLS {version} — no specific rule matched'}

        except ssl.SSLError as e:
            return {'verified': True, 'note': f'SSL error confirms finding: {e}'}
        except Exception as e:
            return {'verified': None, 'note': f'SSL probe failed: {e}'}

    def _verify_path(self, finding: Dict, target: str) -> Dict:
        """GET the path and classify by status code."""
        url = self._get_url(finding, target)
        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            sc   = resp.status_code
            if sc == 200:
                return {'verified': True,
                        'note': f'Path returned HTTP 200 — resource exists'}
            if sc in (401, 403):
                return {'verified': None,
                        'note': f'HTTP {sc} — resource protected, existence confirmed but inconclusive'}
            if sc == 404:
                return {'verified': False,
                        'note': f'HTTP 404 — resource no longer found (possible false positive)'}
            return {'verified': None,
                    'note': f'HTTP {sc} — inconclusive'}
        except Exception as e:
            return {'verified': None, 'note': f'Request failed: {e}'}

    def _verify_info_disclosure(self, finding: Dict, target: str) -> Dict:
        """Re-fetch URL and regex for server banners, internal IPs, stack traces."""
        url = self._get_url(finding, target)
        patterns = re.compile(
            r'Apache/\d|nginx/\d|PHP/\d|ASP\.NET|IIS/\d|'
            r'\b10\.\d+\.\d+\.\d+\b|\b192\.168\.\d+\.\d+\b|'
            r'Traceback \(most recent call\)|at \w+\.java:\d+|'
            r'Microsoft\..*Exception|System\.Web\.',
            re.IGNORECASE,
        )
        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            matches = patterns.findall(resp.text[:50000])
            if matches:
                sample = matches[0][:80]
                return {'verified': True,
                        'note': f'Disclosure pattern found: {sample!r}'}
            return {'verified': False,
                    'note': 'No info disclosure patterns found in response'}
        except Exception as e:
            return {'verified': None, 'note': f'Request failed: {e}'}

    def _verify_injection(self, finding: Dict, target: str) -> Dict:
        """Probe for SQLi (error-based) or XSS (reflected)."""
        url   = self._get_url(finding, target)
        title = (finding.get('title') or '').lower()

        # Choose probe type
        if 'xss' in title or 'cross-site' in title or 'cross site' in title:
            return self._probe_xss(url)
        return self._probe_sqli(url)

    def _probe_sqli(self, url: str) -> Dict:
        """Append a single-quote to common params and check for SQL errors."""
        probe_url = url
        if '?' in url:
            probe_url = url + "'"
        else:
            probe_url = url + "?id='"
        try:
            resp = self.session.get(probe_url, timeout=self.timeout, allow_redirects=True)
            if _SQL_ERROR_RE.search(resp.text[:30000]):
                return {'verified': True,
                        'note': 'SQL error string detected in response to quote injection'}
            return {'verified': False,
                    'note': 'No SQL error patterns in response'}
        except Exception as e:
            return {'verified': None, 'note': f'Request failed: {e}'}

    def _probe_xss(self, url: str) -> Dict:
        """Send a reflected XSS payload and check if it appears in response."""
        payload = '<script>alert(1)</script>'
        probe_url = url
        if '?' in url:
            probe_url = url + '&q=' + payload
        else:
            probe_url = url + '?q=' + payload
        try:
            resp = self.session.get(probe_url, timeout=self.timeout, allow_redirects=True)
            if payload in resp.text or '<script>alert(1)' in resp.text:
                return {'verified': True,
                        'note': 'XSS payload reflected unencoded in response'}
            return {'verified': False,
                    'note': 'XSS payload not found unencoded in response'}
        except Exception as e:
            return {'verified': None, 'note': f'Request failed: {e}'}

    def _verify_subdomain(self, finding: Dict, target: str) -> Dict:
        """DNS resolution + HTTP HEAD to verify subdomain is live."""
        url   = self._get_url(finding, target)
        title = (finding.get('title') or '').lower()
        desc  = (finding.get('description') or '').lower()

        # Extract hostname from url or description
        host = None
        m = re.match(r'https?://([^/:]+)', url)
        if m:
            host = m.group(1)
        if not host:
            m2 = re.search(r'([a-z0-9-]+\.[a-z0-9.-]+\.[a-z]{2,})', desc)
            if m2:
                host = m2.group(1)

        if not host:
            return {'verified': None, 'note': 'Could not extract hostname from finding'}

        try:
            ip = socket.gethostbyname(host)
        except socket.gaierror:
            return {'verified': False, 'note': f'{host} does not resolve (DNS NXDOMAIN)'}

        # HTTP check
        try:
            resp = self.session.head(
                f'http://{host}', timeout=self.timeout, allow_redirects=True
            )
            return {'verified': True,
                    'note': f'{host} resolves to {ip}, HTTP {resp.status_code}'}
        except Exception:
            return {'verified': True,
                    'note': f'{host} resolves to {ip} but HTTP HEAD failed (may be HTTPS-only)'}

    def _verify_takeover(self, finding: Dict, target: str) -> Dict:
        """Check response body against known service takeover signatures."""
        url = self._get_url(finding, target)
        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            body = resp.text[:20000]
            for service, sig in _TAKEOVER_SIGS.items():
                if sig.lower() in body.lower():
                    return {'verified': True,
                            'note': f'Takeover signature for {service!r} found in response'}
            return {'verified': False,
                    'note': 'No known takeover signatures found in response'}
        except Exception as e:
            return {'verified': None, 'note': f'Request failed: {e}'}

    def _verify_default_creds(self, finding: Dict, target: str) -> Dict:
        """
        Extract credentials from description and POST to login endpoint.
        Looks for success keywords in the response.
        """
        url  = self._get_url(finding, target)
        desc = finding.get('description') or ''

        # Extract username/password from description patterns like "admin:admin"
        cred_match = re.search(
            r'(?:username|user|login)[:\s]+([^\s/,]+)[,\s]+(?:password|pass)[:\s]+([^\s/,]+)',
            desc, re.IGNORECASE
        )
        if not cred_match:
            simple = re.search(r'(\w+):(\w+)', desc)
            if not simple:
                return {'verified': None, 'note': 'Could not extract credentials from description'}
            username, password = simple.group(1), simple.group(2)
        else:
            username, password = cred_match.group(1), cred_match.group(2)

        success_re = re.compile(
            r'logout|sign\s*out|dashboard|welcome|my\s*account|profile|'
            r'admin\s*panel|successfully\s*logged|access\s*granted',
            re.IGNORECASE,
        )

        try:
            resp = self.session.post(
                url,
                data={'username': username, 'password': password,
                      'user': username, 'pass': password,
                      'email': username},
                timeout=self.timeout,
                allow_redirects=True,
            )
            if resp.status_code in (200, 302) and success_re.search(resp.text[:10000]):
                return {'verified': True,
                        'note': f'Login succeeded with {username}:{password}'}
            return {'verified': False,
                    'note': f'Login with {username}:{password} did not show success indicators'}
        except Exception as e:
            return {'verified': None, 'note': f'Request failed: {e}'}

    def _verify_wordpress(self, finding: Dict, target: str) -> Dict:
        """
        WordPress-specific verification:
        - XML-RPC: POST system.listMethods
        - Version: GET /readme.html or wp-login.php
        """
        url   = self._get_url(finding, target)
        title = (finding.get('title') or '').lower()

        if 'xml-rpc' in title or 'xmlrpc' in title:
            xmlrpc_url = re.sub(r'/+$', '', url) + '/xmlrpc.php'
            payload = '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>'
            try:
                resp = self.session.post(
                    xmlrpc_url,
                    data=payload,
                    headers={'Content-Type': 'text/xml'},
                    timeout=self.timeout,
                )
                if resp.status_code == 200 and 'methodResponse' in resp.text:
                    return {'verified': True,
                            'note': 'xmlrpc.php responded with valid XML-RPC method list'}
                return {'verified': False,
                        'note': f'xmlrpc.php returned HTTP {resp.status_code}'}
            except Exception as e:
                return {'verified': None, 'note': f'Request failed: {e}'}

        # Version disclosure via readme
        if 'version' in title or 'readme' in title:
            base = re.sub(r'/+$', '', url)
            for path in ('/readme.html', '/readme.txt', '/README.html'):
                try:
                    resp = self.session.get(
                        base + path, timeout=self.timeout, allow_redirects=True
                    )
                    if resp.status_code == 200 and 'wordpress' in resp.text.lower():
                        ver_m = re.search(r'Version\s+(\d+\.\d[\d.]*)', resp.text, re.IGNORECASE)
                        ver = ver_m.group(1) if ver_m else 'unknown'
                        return {'verified': True,
                                'note': f'WordPress readme accessible, version {ver}'}
                except Exception:
                    continue
            return {'verified': False, 'note': 'WordPress readme not accessible'}

        # Generic WordPress path check
        return self._verify_path(finding, url)

    def _verify_nmap_port(self, finding: Dict, target: str) -> Dict:
        """TCP connect to reported open port."""
        url   = self._get_url(finding, target)
        desc  = (finding.get('description') or '').lower()
        title = (finding.get('title') or '').lower()

        # Extract port from title/description
        port_match = re.search(r'\bport\s+(\d{1,5})\b', f'{title} {desc}', re.IGNORECASE)
        if not port_match:
            port_match = re.search(r'\b(\d{1,5})/tcp\b', f'{title} {desc}')
        if not port_match:
            return {'verified': None, 'note': 'Could not extract port number from finding'}

        port = int(port_match.group(1))
        if not (1 <= port <= 65535):
            return {'verified': None, 'note': f'Invalid port number: {port}'}

        # Extract host
        host_m = re.match(r'https?://([^/:]+)', url)
        host   = host_m.group(1) if host_m else target.replace('https://', '').replace('http://', '').split('/')[0]

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                return {'verified': True,
                        'note': f'TCP port {port} on {host} is open'}
            return {'verified': False,
                    'note': f'TCP port {port} on {host} is closed/filtered (errno={result})'}
        except Exception as e:
            return {'verified': None, 'note': f'Socket probe failed: {e}'}

    def _verify_github_token(self, finding: Dict, target: str) -> Dict:
        """Extract GitHub token from description and probe api.github.com."""
        desc = finding.get('description') or ''

        token = None
        for pattern in _TOKEN_PATTERNS:
            m = pattern.search(desc)
            if m:
                token = m.group(0)
                break

        if not token:
            return {'verified': None, 'note': 'No GitHub token pattern found in description'}

        try:
            resp = requests.get(
                'https://api.github.com/user',
                headers={'Authorization': f'token {token}',
                         'User-Agent': 'HexaVault-Verifier'},
                timeout=self.timeout,
            )
            if resp.status_code == 200:
                login = resp.json().get('login', 'unknown')
                return {'verified': True,
                        'note': f'GitHub token valid — authenticates as: {login}'}
            if resp.status_code == 401:
                return {'verified': False,
                        'note': 'GitHub token revoked or invalid (HTTP 401)'}
            return {'verified': None,
                    'note': f'api.github.com returned HTTP {resp.status_code}'}
        except Exception as e:
            return {'verified': None, 'note': f'GitHub API probe failed: {e}'}

    def _verify_cloud_bucket(self, finding: Dict, target: str) -> Dict:
        """GET the bucket URL and check for public access or protected response."""
        url = self._get_url(finding, target)
        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            if resp.status_code == 200:
                # Check for bucket listing XML
                if any(tag in resp.text for tag in ['<ListBucketResult', '<Contents>', 'Key>']):
                    return {'verified': True,
                            'note': f'Bucket listing publicly accessible (HTTP 200)'}
                return {'verified': True,
                        'note': f'Bucket URL returns HTTP 200 — publicly readable'}
            if resp.status_code == 403:
                return {'verified': False,
                        'note': 'Bucket is protected (HTTP 403 Forbidden)'}
            if resp.status_code == 404:
                return {'verified': False,
                        'note': 'Bucket not found (HTTP 404) — possible false positive'}
            return {'verified': None,
                    'note': f'HTTP {resp.status_code} — inconclusive'}
        except Exception as e:
            return {'verified': None, 'note': f'Request failed: {e}'}
