"""
Evidence Verifier — HexaVault VAPT Platform
============================================
Batch proof-of-concept verification engine.

For each verifiable finding (SQL injection, XSS, SSRF, IDOR, CORS,
exposed files, open redirect) this module calls the appropriate test
method from AIExploitEngine and enriches the finding with:

  exploited         bool    — True if PoC confirmed
  exploit_evidence  dict    — Full evidence dict from AIExploitEngine
  verified          bool    — True if PoC confirmed (mirrors exploited)

Only findings with confidence_score ≥ 50 are considered (cheaper to
skip low-confidence findings). At most max_verify findings are tested
(default 15) to keep scan time bounded. Tests run in a
ThreadPoolExecutor(max_workers=4) for parallelism.

Usage::

    from core.evidence_verifier import EvidenceVerifier
    findings = EvidenceVerifier(logger).verify_batch(findings, target)
"""

import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional
from urllib.parse import urlparse

# Mapping: lower-cased finding type substring → AIExploitEngine vuln_type
_TYPE_MAP = {
    'sql_injection':        'sql_injection',
    'sqli':                 'sql_injection',
    'sql injection':        'sql_injection',
    'sql error':            'sql_injection',
    'xss':                  'xss',
    'cross-site scripting': 'xss',
    'cross site scripting': 'xss',
    'script injection':     'xss',
    'html injection':       'xss',
    'ssrf':                 'ssrf',
    'server side request':  'ssrf',
    'server-side request':  'ssrf',
    'request forgery':      'ssrf',
    'idor':                 'idor',
    'insecure direct object': 'idor',
    'object reference':     'idor',
    'cors':                 'cors',
    'cross-origin':         'cors',
    'cross origin':         'cors',
    'exposed_file':         'exposed_files',
    'exposed file':         'exposed_files',
    'config file':          'exposed_files',
    'env file':             'exposed_files',
    'backup file':          'exposed_files',
    'file disclosure':      'exposed_files',
    'directory listing':    'exposed_files',
    'open_redirect':        'open_redirect',
    'open redirect':        'open_redirect',
    'redirect vuln':        'open_redirect',
    'unvalidated redirect': 'open_redirect',
}

# Severity order for prioritisation
_SEV_ORDER = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}


def _map_type(finding: Dict) -> Optional[str]:
    """Return the exploit type for a finding, or None if not verifiable."""
    raw = (finding.get('type', '') or '').lower().strip()
    title = (finding.get('title', '') or '').lower()
    combined = raw + ' ' + title

    # Direct hit on type field
    if raw in _TYPE_MAP:
        return _TYPE_MAP[raw]

    # Substring search across combined type+title
    for key, exploit_type in _TYPE_MAP.items():
        if key in combined:
            return exploit_type

    return None


def _target_url(finding: Dict, fallback: str) -> str:
    """Return the best URL to use for verification."""
    url = finding.get('url') or finding.get('target') or fallback
    if not url:
        return fallback
    if '://' not in url:
        url = 'https://' + url
    return url


class EvidenceVerifier:
    """
    Batch evidence verification engine.

    Parameters
    ----------
    logger : WebBoxLogger (or None)
    timeout : per-request timeout in seconds (default 15)
    """

    def __init__(self, logger=None, timeout: int = 15):
        self.logger  = logger
        self.timeout = timeout
        self._lock   = threading.Lock()

    # ── Public API ─────────────────────────────────────────────────────────

    def verify_batch(
        self,
        findings: List[Dict],
        target: str,
        max_verify: int = 15,
    ) -> List[Dict]:
        """
        Run PoC verification on verifiable findings.

        Parameters
        ----------
        findings   : full findings list (all findings from all modules)
        target     : base target URL used as fallback when finding has no url
        max_verify : maximum number of findings to verify (default 15)

        Returns
        -------
        The same list — verifiable findings are enriched in-place.
        """
        if not findings:
            return findings

        # Select candidates: verifiable type AND confidence_score >= 50
        candidates = []
        for idx, f in enumerate(findings):
            exploit_type = _map_type(f)
            if not exploit_type:
                continue
            score = f.get('confidence_score', 50)
            # Accept findings that haven't been confidence-scored yet (score == None)
            if score is not None and score < 50:
                continue
            candidates.append((idx, f, exploit_type))

        # Sort by severity (critical first), then by confidence descending
        candidates.sort(key=lambda t: (
            _SEV_ORDER.get((t[1].get('severity', 'info') or 'info').lower(), 4),
            -(t[1].get('confidence_score') or 50),
        ))

        # Limit to max_verify
        to_verify = candidates[:max_verify]

        if not to_verify:
            return findings

        self._log('info', f'Evidence Verifier — verifying {len(to_verify)} findings…')

        # Run verification in parallel
        with ThreadPoolExecutor(max_workers=4, thread_name_prefix='ev_verifier') as pool:
            futs = {
                pool.submit(self._verify_one, idx, f, exploit_type, target): (idx, exploit_type)
                for idx, f, exploit_type in to_verify
            }
            for fut in as_completed(futs):
                idx, exploit_type = futs[fut]
                try:
                    evidence = fut.result()
                    with self._lock:
                        self._apply_evidence(findings[idx], evidence)
                except Exception as exc:
                    self._log('warning', f'Evidence verify failed [{exploit_type}]: {exc}')

        # Summary
        confirmed = sum(1 for f in findings if f.get('exploit_evidence', {}).get('status') == 'confirmed')
        self._log('info', f'Evidence Verifier done — {confirmed}/{len(to_verify)} confirmed')

        return findings

    # ── Internals ──────────────────────────────────────────────────────────

    def _verify_one(self, idx: int, finding: Dict, exploit_type: str, fallback_target: str) -> Dict:
        """Call AIExploitEngine for a single finding. Returns evidence dict."""
        from core.ai_exploit_engine import AIExploitEngine
        url = _target_url(finding, fallback_target)
        return AIExploitEngine(timeout=self.timeout).run(exploit_type, url, finding)

    @staticmethod
    def _apply_evidence(finding: Dict, evidence: Dict) -> None:
        """Merge evidence into finding dict."""
        if not evidence:
            return
        status = evidence.get('status', 'error')
        finding['exploit_evidence'] = evidence
        finding['exploited']        = (status == 'confirmed')
        # Mirror into 'verified' so ValidationEngine can also read it
        if status == 'confirmed':
            finding['verified']           = True
            finding['verification_note']  = evidence.get('proof', 'PoC confirmed')
        elif status == 'not_vulnerable':
            finding['verified']           = False
            finding['verification_note']  = 'PoC returned not_vulnerable'
        # inconclusive / error → leave verified unchanged

    def _log(self, level: str, msg: str) -> None:
        if not self.logger:
            return
        try:
            getattr(self.logger, level, self.logger.info)(msg)
        except Exception:
            pass
