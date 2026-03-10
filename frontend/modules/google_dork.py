"""
google_dork.py — Google dork automation for sensitive file/page discovery
Tool: googlesearch-python (pip install googlesearch-python) — 100% free, no API key
"""
import re
import time
from typing import Dict, List
from urllib.parse import urlparse

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'google_dork'

# Dork templates — {domain} replaced at runtime
DORKS = [
    # Exposed files
    ('site:{domain} ext:sql',                              'critical', 'SQL database dump exposed'),
    ('site:{domain} ext:bak',                             'high',     'Backup file indexed by Google'),
    ('site:{domain} ext:env',                             'critical', '.env file indexed by Google'),
    ('site:{domain} ext:log',                             'medium',   'Log file indexed by Google'),
    ('site:{domain} ext:xml',                             'low',      'XML file indexed by Google'),
    ('site:{domain} filetype:pdf',                        'info',     'PDF documents indexed'),
    # Admin panels
    ('site:{domain} inurl:admin',                         'medium',   'Admin panel in URL'),
    ('site:{domain} inurl:login',                         'info',     'Login page indexed'),
    ('site:{domain} inurl:dashboard',                     'medium',   'Dashboard indexed'),
    ('site:{domain} inurl:config',                        'high',     'Config path indexed'),
    ('site:{domain} inurl:phpinfo',                       'high',     'phpinfo() page indexed'),
    # Directory listing
    ('site:{domain} intitle:"Index of /"',                'high',     'Directory listing enabled'),
    ('site:{domain} intitle:"Apache2 Ubuntu Default Page"','low',     'Default server page'),
    # Exposed credentials
    ('"@{domain}" password',                              'critical', 'Credentials mentioning domain indexed'),
    ('site:{domain} intext:"password" filetype:txt',      'critical', 'Plaintext passwords indexed'),
    # Error pages / debug info
    ('site:{domain} intext:"Fatal error"',                'medium',   'PHP fatal error exposed'),
    ('site:{domain} intext:"Warning: mysql"',             'high',     'MySQL error exposed'),
    ('site:{domain} intext:"stack trace"',                'medium',   'Stack trace exposed'),
    # Version disclosure
    ('site:{domain} intext:"powered by"',                 'info',     'Technology fingerprint indexed'),
    # Test/dev pages
    ('site:{domain} inurl:test',                          'medium',   'Test pages publicly indexed'),
    ('site:{domain} inurl:dev',                           'medium',   'Dev environment indexed'),
    ('site:{domain} inurl:staging',                       'medium',   'Staging environment indexed'),
    # Exposed API keys / tokens
    ('"site:{domain}" "api_key"',                         'critical', 'API key reference indexed'),
    ('"site:{domain}" "access_token"',                    'critical', 'Access token reference indexed'),
    # Pastebin / GitHub leaks (not site: — broader search)
    ('pastebin.com "{domain}" password',                  'high',     'Domain credentials on Pastebin'),
    ('github.com "{domain}" secret',                      'high',     'Domain secrets on GitHub'),
]


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Run Google dork queries against the target domain.
    Uses googlesearch-python (rate-limited to avoid blocks).
    """
    findings: List[Dict] = []
    parsed = urlparse(target if '://' in target else 'https://' + target)
    domain = re.sub(r'^www\.', '', parsed.hostname or target)

    logger.info(f'[google_dork] Running dorks against {domain}')

    aggressive = config.get('aggressive', False)
    dorks_to_run = DORKS if aggressive else DORKS[:15]  # quick mode: first 15

    try:
        from googlesearch import search as google_search
    except ImportError:
        logger.error('[google_dork] googlesearch-python not installed. Run: pip install googlesearch-python')
        return findings

    for dork_template, severity, description in dorks_to_run:
        query = dork_template.format(domain=domain)
        results = _safe_google_search(query, logger)

        if results:
            logger.finding(severity,
                           f'Google dork hit: {description}',
                           f'Query: {query}\nResults:\n' +
                           '\n'.join(f'  - {r}' for r in results[:5]))
            for result_url in results:
                findings.append({
                    'module': MODULE_NAME,
                    'type': 'google_dork',
                    'target': domain,
                    'query': query,
                    'url': result_url,
                    'description': description,
                    'severity': severity,
                })

        # Rate limit — be polite to Google (2-4 seconds between queries)
        time.sleep(3)

    logger.info(f'[google_dork] Complete — {len(findings)} result(s) across {len(dorks_to_run)} dorks')
    return findings


def _safe_google_search(query: str, logger: WebBoxLogger) -> List[str]:
    """Run a single Google search query with error handling."""
    try:
        from googlesearch import search as google_search
        results = list(google_search(
            query,
            num_results=5,
            sleep_interval=2,
            lang='en',
        ))
        return results
    except Exception as e:
        err = str(e).lower()
        if '429' in err or 'too many' in err or 'captcha' in err:
            logger.warning('[google_dork] Rate limited by Google — sleeping 30s')
            time.sleep(30)
        return []
