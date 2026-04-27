"""
Correlation Engine — HexaVault VAPT Platform
=============================================
Multi-Scanner Correlation: when several independent scanning modules detect
similar vulnerabilities on the same host, their agreement is evidence of a
real finding.  This engine groups findings cross-module and boosts the
confidence score accordingly before the ValidationEngine runs.

Confidence boost table
----------------------
1 scanner (no agreement) →  +0  (baseline, no change)
2 scanners agree         → +20  (moderately more confident)
3+ scanners agree        → +30  (highly correlated)

Grouping key
------------
(target_netloc, vuln_category)

``vuln_category`` is derived from the finding's ``type`` field via the
``_VULN_CATEGORY`` map.  Types that are not mapped fall into the ``other``
bucket and are treated as independent — they still receive scanner_count=1
so downstream code can safely read the field.

Fields added to every finding
------------------------------
scanner_count          int       — unique module count in the group
correlated_modules     List[str] — module names that form the group
scanner_agreement_boost int      — confidence boost (0 / 20 / 30)

Usage (called by ScanOrchestrator after GlobalValidationEngine)::

    from core.correlation_engine import CorrelationEngine
    findings = CorrelationEngine().correlate(findings)
"""

from collections import defaultdict
from typing import Dict, List
from urllib.parse import urlparse

# ── Vulnerability category map ────────────────────────────────────────────────
#
# Maps lower-case finding type → semantic category used for grouping.
# Multiple modules that produce findings in the same category on the same host
# are considered corroborating evidence.

_VULN_CATEGORY: Dict[str, str] = {
    # Injection family
    'sql_injection':    'injection',
    'sqli':             'injection',
    'xss':              'injection',
    'cross-site scripting': 'injection',
    'ssti':             'injection',
    'ssrf':             'injection',
    'rce':              'injection',
    'command_injection':'injection',
    'xxe':              'injection',
    'lfi':              'injection',
    'rfi':              'injection',
    # Network
    'open_port':        'network',
    'risky_port':       'network',
    'os_detection':     'network',
    'cve_reference':    'network',
    # Configuration
    'cors':             'configuration',
    'cors_misconfig':   'configuration',
    'missing_header':   'configuration',
    'weak_header':      'configuration',
    # Cryptography
    'ssl':              'crypto',
    'tls':              'crypto',
    'cipher':           'crypto',
    'certificate':      'crypto',
    'weak_cipher':      'crypto',
    'expired_cert':     'crypto',
    # Reconnaissance
    'subdomain':        'recon',
    'takeover':         'recon',
    'dns':              'recon',
    # Authentication / Authorization
    'idor':             'authentication',
    'insecure direct object': 'authentication',
    'default_credentials': 'authentication',
    'broken_auth':      'authentication',
    'session':          'authentication',
    # Exposure / Information Disclosure
    'exposed_secret':   'exposure',
    'exposed_file':     'exposure',
    'leaked_credentials': 'exposure',
    'info_disclosure':  'exposure',
    'directory_listing': 'exposure',
    'backup_file':      'exposure',
    'config_file':      'exposure',
    # Generic vulnerability scan
    'nuclei_finding':   'vuln',
    'vulnerability':    'vuln',
}

# Confidence boost per number of corroborating scanners (capped at 3+)
_AGREEMENT_BOOST: Dict[int, int] = {1: 0, 2: 20, 3: 30}


def _category(finding_type: str) -> str:
    """Return the vulnerability category for *finding_type* (lowercase)."""
    ft = (finding_type or '').lower().strip()
    # Direct lookup first
    if ft in _VULN_CATEGORY:
        return _VULN_CATEGORY[ft]
    # Partial-match fallback (e.g. "cors_misconfig" matches 'cors')
    for key, cat in _VULN_CATEGORY.items():
        if key in ft or ft in key:
            return cat
    return 'other'


def _netloc(finding: Dict) -> str:
    """Extract the hostname from a finding's url or target field."""
    raw = finding.get('url') or finding.get('target') or ''
    if not raw:
        return ''
    if '://' not in raw:
        raw = 'https://' + raw
    return urlparse(raw).netloc or ''


class CorrelationEngine:
    """
    Multi-scanner correlation engine.

    Stateless — create a new instance per scan run or reuse freely.
    """

    def correlate(self, findings: List[Dict]) -> List[Dict]:
        """
        Enrich *findings* with cross-module correlation metadata.

        Parameters
        ----------
        findings : list of finding dicts (after GlobalValidationEngine dedup)

        Returns
        -------
        The same list, every element enriched with:
          - scanner_count          (int)
          - correlated_modules     (List[str])
          - scanner_agreement_boost (int)
        """
        if not findings:
            return findings

        # ── Step 1: Build groups ──────────────────────────────────────────────
        # group_key → set of (module_name)
        groups: Dict[tuple, set] = defaultdict(set)
        # group_key → list of finding indices
        group_idx: Dict[tuple, List[int]] = defaultdict(list)

        for idx, f in enumerate(findings):
            host = _netloc(f)
            cat  = _category(f.get('type', ''))
            key  = (host, cat)
            groups[key].add(f.get('module', 'unknown'))
            group_idx[key].append(idx)

        # ── Step 2: Annotate findings ─────────────────────────────────────────
        for key, module_set in groups.items():
            n     = len(module_set)
            boost = _AGREEMENT_BOOST.get(min(n, 3), 30)
            mods  = sorted(module_set)

            for idx in group_idx[key]:
                f = findings[idx]
                f['scanner_count']           = n
                f['correlated_modules']      = mods
                f['scanner_agreement_boost'] = boost

                # Pre-apply the boost so ValidationEngine sees it
                # (ValidationEngine will also call _score_scanner_agreement which
                #  reads scanner_count, so the total effect is visible in the score)
                existing = f.get('confidence_score')
                if isinstance(existing, (int, float)):
                    f['confidence_score'] = min(100, int(existing) + boost)

        # ── Step 3: Default fields for ungrouped findings ─────────────────────
        for f in findings:
            if 'scanner_count' not in f:
                f['scanner_count']           = 1
                f['correlated_modules']      = [f.get('module', 'unknown')]
                f['scanner_agreement_boost'] = 0

        return findings
