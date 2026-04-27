"""
Recon Engine — HexaVault VAPT Platform
=======================================
Performs reconnaissance on a target before the main scan begins.

Discovers the attack surface:
  * Open ports and services       (via nmap)
  * Web server technology stack   (via HTTP banner + Wappalyzer-lite patterns)
  * Interesting paths / endpoints (via custom HTTP crawler + common path probing)
  * Subdomains                    (via passive crt.sh query)
  * API endpoints                 (via path pattern detection)

Output format (standardised recon_result dict)::

    {
        "target":           "https://example.com",
        "hostname":         "example.com",
        "ports":            [80, 443, 8080],
        "services":         [{"port": 80, "service": "http", "version": "nginx/1.18"}],
        "technologies":     ["nginx", "PHP 8.1", "WordPress 6.0"],
        "discovered_paths": ["/admin", "/api", "/backup", "/wp-login.php"],
        "subdomains":       ["api.example.com", "admin.example.com"],
        "api_endpoints":    ["/api/v1/users", "/api/v1/products"],
        "waf_detected":     false,
        "cdn_detected":     null,
        "recon_duration":   12.4
    }

Usage::

    from core.recon_engine import ReconEngine
    result = ReconEngine(logger=logger).run("https://example.com")
"""

import re
import socket
import subprocess
import time
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests

# ── Common paths to probe ─────────────────────────────────────────────────────
_COMMON_PATHS = [
    '/admin', '/administrator', '/login', '/wp-login.php',
    '/wp-admin', '/phpmyadmin', '/dashboard', '/panel',
    '/api', '/api/v1', '/api/v2', '/api/v3', '/graphql',
    '/swagger', '/swagger-ui.html', '/api-docs', '/openapi.json',
    '/backup', '/backup.zip', '/backup.tar.gz', '/db.sql',
    '/.env', '/.git/HEAD', '/config.php', '/web.config',
    '/robots.txt', '/sitemap.xml', '/.well-known/security.txt',
    '/server-status', '/server-info', '/status', '/health',
    '/actuator', '/actuator/health', '/actuator/env',
    '/console', '/debug', '/trace', '/metrics',
    '/upload', '/uploads', '/files', '/static', '/assets',
    '/phpinfo.php', '/info.php', '/test.php',
]

# ── Technology fingerprint patterns ──────────────────────────────────────────
_TECH_PATTERNS = [
    # Server headers
    (r'nginx[/ ]([\d.]+)?',          'nginx'),
    (r'apache[/ ]([\d.]+)?',         'Apache'),
    (r'microsoft-iis[/ ]([\d.]+)?',  'IIS'),
    (r'lighttpd',                     'lighttpd'),
    (r'cloudflare',                   'Cloudflare CDN'),
    # PHP
    (r'x-powered-by:\s*php[/ ]([\d.]+)?', 'PHP'),
    # Frameworks
    (r'x-powered-by:\s*express',     'Express.js'),
    (r'x-powered-by:\s*asp\.net',    'ASP.NET'),
    (r'set-cookie:.*laravel_session', 'Laravel'),
    (r'set-cookie:.*django',         'Django'),
    (r'set-cookie:.*rails',          'Ruby on Rails'),
    # CMS
    (r'/wp-content/',                 'WordPress'),
    (r'joomla',                       'Joomla'),
    (r'drupal',                       'Drupal'),
    # JS frameworks (body patterns)
    (r'react\.production\.min\.js',   'React.js'),
    (r'vue\.min\.js|vue@',            'Vue.js'),
    (r'angular',                      'Angular'),
    (r'jquery[/ -]([\d.]+)',          'jQuery'),
    # CDNs / WAFs
    (r'cf-ray',                       'Cloudflare'),
    (r'x-amz-',                       'AWS'),
    (r'x-cache:.*cloudfront',        'AWS CloudFront'),
    (r'x-sucuri-id',                  'Sucuri WAF'),
    (r'x-waf-',                       'WAF detected'),
]

# WAF detection indicators
_WAF_INDICATORS = [
    'cf-ray', 'x-sucuri-id', 'x-waf-', '__cfduid',
    'x-fw-hash', 'x-denied-reason', 'x-litespeed-cache',
    'x-webcomp',
]

# CDN detection
_CDN_MAP = {
    'cloudflare': 'Cloudflare',
    'x-amz-cf-id': 'AWS CloudFront',
    'x-fastly': 'Fastly',
    'x-akamai': 'Akamai',
    'x-cache-hits': 'Varnish/CDN',
}

# Common high-risk ports to probe
_COMMON_PORTS = [21, 22, 23, 25, 53, 80, 443, 445, 3306, 3389, 5432, 6379,
                 8080, 8443, 8888, 9200, 9300, 27017]

_REQUEST_TIMEOUT = 8
_UA = 'Mozilla/5.0 (HexaVault-Recon/2.0)'


class ReconEngine:
    """
    Attack surface reconnaissance engine.

    Parameters
    ----------
    logger : WebBoxLogger or None
    timeout : per-request HTTP timeout (seconds)
    """

    def __init__(self, logger=None, timeout: int = _REQUEST_TIMEOUT):
        self.logger  = logger
        self.timeout = timeout
        self._session = requests.Session()
        self._session.headers.update({'User-Agent': _UA})
        self._session.verify = False

    # ── Public API ─────────────────────────────────────────────────────────

    def run(self, target: str, config: Optional[Dict] = None) -> Dict:
        """
        Run full reconnaissance on *target*.

        Parameters
        ----------
        target : URL or bare hostname
        config : optional config dict (supports 'aggressive': bool)

        Returns
        -------
        recon_result dict
        """
        cfg       = config or {}
        t_start   = time.time()
        parsed    = urlparse(target if '://' in target else f'https://{target}')
        hostname  = parsed.hostname or target
        scheme    = parsed.scheme or 'https'
        base_url  = f'{scheme}://{hostname}'

        self._log('info', f'[Recon] Starting reconnaissance on {hostname}')

        result: Dict = {
            'target':           target,
            'hostname':         hostname,
            'base_url':         base_url,
            'ports':            [],
            'services':         [],
            'technologies':     [],
            'discovered_paths': [],
            'subdomains':       [],
            'api_endpoints':    [],
            'waf_detected':     False,
            'cdn_detected':     None,
            'recon_duration':   0.0,
        }

        # 1. Port discovery
        self._log('info', '[Recon] Probing ports…')
        result['ports'], result['services'] = self._probe_ports(hostname, cfg)

        # 2. Technology fingerprinting (from HTTP headers + body)
        self._log('info', '[Recon] Fingerprinting technologies…')
        techs, waf, cdn = self._fingerprint_tech(base_url)
        result['technologies'] = techs
        result['waf_detected'] = waf
        result['cdn_detected'] = cdn

        # 3. Path discovery
        self._log('info', '[Recon] Probing common paths…')
        result['discovered_paths'], result['api_endpoints'] = self._probe_paths(base_url)

        # 4. Passive subdomain discovery (crt.sh)
        self._log('info', '[Recon] Querying crt.sh for subdomains…')
        result['subdomains'] = self._passive_subdomains(hostname)

        result['recon_duration'] = round(time.time() - t_start, 2)
        self._log('info',
            f'[Recon] Done — {len(result["ports"])} ports, '
            f'{len(result["technologies"])} techs, '
            f'{len(result["discovered_paths"])} paths, '
            f'{len(result["subdomains"])} subdomains '
            f'({result["recon_duration"]}s)'
        )
        return result

    # ── Port probing ────────────────────────────────────────────────────────

    def _probe_ports(self, hostname: str, cfg: Dict):
        """
        Probe common ports via TCP socket connect.
        Falls back to nmap if available.
        """
        open_ports = []
        services   = []

        # Try nmap first (richer output)
        if self._has_nmap():
            open_ports, services = self._nmap_ports(hostname, cfg)
            if open_ports:
                return open_ports, services

        # Fallback: TCP socket probe
        for port in _COMMON_PORTS:
            try:
                with socket.create_connection((hostname, port), timeout=1.5):
                    open_ports.append(port)
                    services.append({
                        'port':    port,
                        'service': self._guess_service(port),
                        'version': '',
                    })
            except (socket.timeout, ConnectionRefusedError, OSError):
                pass

        return open_ports, services

    def _nmap_ports(self, hostname: str, cfg: Dict):
        """Run nmap and parse output."""
        open_ports = []
        services   = []
        try:
            ports_arg = '-p-' if cfg.get('aggressive') else '-p 21,22,23,25,53,80,443,445,3306,3389,5432,6379,8080,8443,27017'
            cmd = ['nmap', '-sV', '--open', '-T4', ports_arg, hostname, '-oG', '-']
            out = subprocess.check_output(cmd, timeout=60, stderr=subprocess.DEVNULL, text=True)
            # Parse grepable output: "80/open/tcp//http//nginx/"
            for m in re.finditer(r'(\d+)/open/tcp//([^/]*)//([^/]*)', out):
                port, svc, version = int(m.group(1)), m.group(2), m.group(3)
                open_ports.append(port)
                services.append({'port': port, 'service': svc, 'version': version.strip()})
        except Exception:
            pass
        return open_ports, services

    @staticmethod
    def _has_nmap() -> bool:
        try:
            subprocess.check_output(['nmap', '--version'], stderr=subprocess.DEVNULL, timeout=3)
            return True
        except Exception:
            return False

    @staticmethod
    def _guess_service(port: int) -> str:
        return {
            21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns',
            80: 'http', 443: 'https', 445: 'smb', 3306: 'mysql',
            3389: 'rdp', 5432: 'postgresql', 6379: 'redis',
            8080: 'http-alt', 8443: 'https-alt', 8888: 'http-alt',
            9200: 'elasticsearch', 27017: 'mongodb',
        }.get(port, 'unknown')

    # ── Technology fingerprinting ───────────────────────────────────────────

    def _fingerprint_tech(self, base_url: str):
        """Detect technologies from HTTP headers and page body."""
        techs   = set()
        waf     = False
        cdn     = None
        try:
            resp = self._session.get(base_url, timeout=self.timeout, allow_redirects=True)
            headers_str = '\n'.join(f'{k}: {v}' for k, v in resp.headers.items()).lower()
            body        = (resp.text or '')[:30000].lower()
            combined    = headers_str + '\n' + body

            for pattern, tech in _TECH_PATTERNS:
                if re.search(pattern, combined, re.IGNORECASE):
                    techs.add(tech)

            # WAF detection
            for indicator in _WAF_INDICATORS:
                if indicator in headers_str:
                    waf = True
                    break

            # CDN detection
            for header_frag, cdn_name in _CDN_MAP.items():
                if header_frag in headers_str:
                    cdn = cdn_name
                    break

        except Exception:
            pass

        return sorted(techs), waf, cdn

    # ── Path discovery ──────────────────────────────────────────────────────

    def _probe_paths(self, base_url: str):
        """Probe common paths; return (accessible_paths, api_endpoints)."""
        # Get a baseline fingerprint for soft-404 detection
        from core.baseline_store import BaselineStore
        baseline = BaselineStore.get_or_create(base_url, self._session)

        discovered  = []
        api_endpoints = []
        api_patterns = re.compile(r'/api[/ ]|/graphql|/swagger|/openapi|/v\d+/', re.I)

        for path in _COMMON_PATHS:
            url = urljoin(base_url, path)
            try:
                resp = self._session.get(url, timeout=self.timeout,
                                         allow_redirects=False)
                # Ignore baseline-matching soft-404s
                if BaselineStore.is_soft_404(resp, baseline):
                    continue
                # Accept 200, 301, 302, 401, 403 (all indicate the path exists)
                if resp.status_code in (200, 301, 302, 401, 403):
                    discovered.append(path)
                    if api_patterns.search(path):
                        api_endpoints.append(path)
            except Exception:
                continue

        return discovered, api_endpoints

    # ── Subdomain discovery (passive) ───────────────────────────────────────

    def _passive_subdomains(self, hostname: str) -> List[str]:
        """Query crt.sh certificate transparency logs."""
        subdomains = set()
        try:
            r = requests.get(
                f'https://crt.sh/?q=%25.{hostname}&output=json',
                timeout=10,
                headers={'User-Agent': _UA},
            )
            if r.status_code == 200:
                for entry in r.json():
                    name = entry.get('name_value', '')
                    for sub in name.split('\n'):
                        sub = sub.strip().lstrip('*.')
                        if sub.endswith(f'.{hostname}') and sub != hostname:
                            subdomains.add(sub)
        except Exception:
            pass
        return sorted(subdomains)[:100]

    # ── Helpers ─────────────────────────────────────────────────────────────

    def _log(self, level: str, msg: str) -> None:
        if not self.logger:
            return
        try:
            getattr(self.logger, level, self.logger.info)(msg)
        except Exception:
            pass

    def __del__(self):
        try:
            self._session.close()
        except Exception:
            pass
