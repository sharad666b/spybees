"""
Confidence Engine — HexaVault VAPT Platform
============================================
Standalone confidence scoring engine that consolidates all scoring
signals into a single, final confidence_score (0-100) per finding.

Scoring formula
---------------
confidence_score =
    base_scanner_score          (from module reliability table)
  + payload_verification        (exploit evidence status)
  + multi_scanner_correlation   (scanner_count agreement)
  + evidence_strength           (HTTP verification, CVE, description quality)
  + sensitive_data_exposure     (critical data found during PoC)
  - false_positive_penalties    (vague language, unverified HTTP probe)

Classification thresholds
--------------------------
  ≥ 90  →  TRUE_POSITIVE
  60-89 →  UNVERIFIED
  < 60  →  FALSE_POSITIVE

This engine is called after CorrelationEngine (which sets scanner_count)
and EvidenceVerifier (which sets exploit_evidence / exploited) but before
the final ValidationEngine pass. It effectively replaces / supersedes the
ValidationEngine's _compute_score() by storing its result in
`confidence_score` so ValidationEngine._classify() just reads it.

Usage::

    from core.confidence_engine import ConfidenceEngine
    findings = ConfidenceEngine().score(findings, logger=logger)
"""

import re
from typing import Dict, List, Optional

# ── Module reliability base scores (0-100) ────────────────────────────────────
_MODULE_BASE: Dict[str, int] = {
    'security_headers':    90,
    'ssl_tls':             88,
    'cors_check':          87,
    'directory_enum':      83,
    'nmap_scan':           82,
    'info_disclosure':     82,
    'subdomain_discovery': 85,
    'default_creds':       84,
    'api_discovery':       78,
    'exposure_scan':       75,
    'wordpress_scan':      73,
    'takeover_detection':  76,
    'vulnerability_scan':  72,
    'api_security':        70,
    'owasp_scan':          68,
    'injection_tests':     68,
    'idor_scan':           62,
    'js_analysis':         60,
    'openvas_scan':        70,
    'github_secrets':      55,
    'cloud_exposure':      52,
    'google_dork':         38,
    'recon':               65,
    'nikto_scan':          72,
    'nuclei_scan':         75,
}

# ── Severity score modifiers ──────────────────────────────────────────────────
_SEVERITY_MOD: Dict[str, int] = {
    'critical': -5,
    'high':      0,
    'medium':    3,
    'low':       6,
    'info':      9,
}

# ── Evidence keyword patterns ─────────────────────────────────────────────────
_EVIDENCE_RE = re.compile(
    r'status[:\s]+20\d'
    r'|found at[:\s]+https?://'
    r'|accessible\s+(file|path)'
    r'|payload[:\s]+'
    r'|response[:\s]+'
    r'|confirmed'
    r'|CVE-\d{4}-\d+'
    r'|injected'
    r'|extracted'
    r'|authenticated'
    r'|login\s+succeeded'
    r'|error[:\s]+(sql|mysql|oracle|postgresql|sqlite)'
    r'|<script'
    r'|oast\.'
    r'|interactsh',
    re.IGNORECASE,
)

_VAGUE_RE = re.compile(
    r'\bpotential\b|\bpossible\b|\bmight\b|\bcould\b'
    r'|\bperhaps\b|\bsuspected\b|\bprobably\b',
    re.IGNORECASE,
)


class ConfidenceEngine:
    """
    Calculates and writes final confidence_score for each finding.
    Call score() after CorrelationEngine and EvidenceVerifier have run.
    """

    def score(
        self,
        findings: List[Dict],
        logger=None,
    ) -> List[Dict]:
        """
        Compute and write confidence_score + validation_status for each finding.

        Parameters
        ----------
        findings : list of finding dicts (already enriched by correlation + evidence)
        logger   : optional WebBoxLogger

        Returns
        -------
        The same list, with confidence_score and validation_status updated.
        """
        if not findings:
            return findings

        tp = fp = un = 0
        for f in findings:
            score  = self._compute(f)
            status = self._classify(score)
            f['confidence_score']  = score
            f['validation_status'] = status
            if status == 'true_positive':    tp += 1
            elif status == 'false_positive': fp += 1
            else:                            un += 1

        if logger:
            total = len(findings)
            try:
                logger.info(
                    f'Confidence Engine: {total} findings → '
                    f'{tp} TRUE POSITIVE / {un} UNVERIFIED / {fp} FALSE POSITIVE'
                )
            except Exception:
                pass

        return findings

    # ── Core formula ───────────────────────────────────────────────────────

    def _compute(self, f: Dict) -> int:
        module = f.get('module', '') or ''
        title  = f.get('title',  '') or ''
        desc   = f.get('description', '') or ''
        sev    = (f.get('severity', 'info') or 'info').lower()
        combo  = f'{title} {desc}'

        # 1. Base score (module reliability)
        score = _MODULE_BASE.get(module, 65)

        # 2. Severity modifier
        score += _SEVERITY_MOD.get(sev, 0)

        # 3. Evidence bonuses (up to +18)
        score += min(len(_EVIDENCE_RE.findall(combo)) * 6, 18)

        # 4. Description length / specificity
        dl = len(desc.strip())
        if dl >= 200: score += 10
        elif dl >= 100: score += 6
        elif dl >= 40:  score += 2
        elif dl < 15:   score -= 15
        elif dl < 30:   score -= 8

        # 5. URL in description (+5)
        if re.search(r'https?://', desc):
            score += 5

        # 6. CVE reference (+8)
        if 'CVE-' in combo:
            score += 8

        # 7. CVSS score bonus
        cvss = float(f.get('cvss_score') or 0)
        if cvss >= 9.0:   score += 10
        elif cvss >= 7.0: score += 6
        elif cvss >= 4.0: score += 3

        # 8. Exploitation signals
        if f.get('exploited'):
            score += 25   # PoC confirmed
        elif f.get('exploit_evidence'):
            ev = f.get('exploit_evidence') or {}
            ev_status = ev.get('status', '')
            if ev_status == 'confirmed':
                score += 25
            elif ev_status == 'inconclusive':
                score += 5
            elif ev_status == 'not_vulnerable':
                score -= 20
            # Response difference bonus
            resp = ev.get('response') or {}
            if resp.get('status_code') in (200, 500) and resp.get('excerpt'):
                score += 8
            # Sensitive data bonus
            sens = ev.get('sensitive_data') or []
            if sens:
                sevs = {s.get('severity', 'low') for s in sens}
                if 'critical' in sevs:   score += 20
                elif 'high' in sevs:     score += 15
                elif 'medium' in sevs:   score += 8
                else:                    score += 3

        # 9. HTTP re-verification result
        verified = f.get('verified')
        if verified is True:   score += 25
        elif verified is False: score -= 35

        # 10. Multi-scanner agreement (from CorrelationEngine)
        scanner_count = f.get('scanner_count', 1)
        if scanner_count == 2:   score += 15
        elif scanner_count >= 3: score += 25

        # 11. Vague language penalty
        score -= len(_VAGUE_RE.findall(combo)) * 10

        # 12. Tool-specific bonuses
        score += self._tool_bonus(f, title.lower(), desc.lower())

        return max(0, min(100, score))

    @staticmethod
    def _tool_bonus(f: Dict, title_l: str, desc_l: str) -> int:
        bonus = 0
        # Deterministic header check
        if any(h in title_l for h in [
            'x-frame-options', 'content-security-policy', 'x-content-type',
            'strict-transport-security', 'x-xss-protection', 'referrer-policy',
            'permissions-policy', 'missing security header',
        ]):
            bonus += 12
        # SSL factual
        if any(k in title_l for k in [
            'expired certificate', 'self-signed', 'weak cipher',
            'deprecated tls', 'ssl certificate', 'tls 1.0', 'tls 1.1',
        ]):
            bonus += 10
        # CORS with evidence
        if 'cors' in title_l and ('*' in desc_l or 'evil' in desc_l or 'null' in desc_l):
            bonus += 10
        # Sensitive file with 200 proof
        if ('exposed' in title_l or 'accessible' in title_l) and 'status: 200' in desc_l:
            bonus += 12
        # Alive subdomain
        if 'subdomain' in title_l and ('alive' in desc_l or 'resolved' in desc_l):
            bonus += 8
        # Google dork penalty
        if f.get('module') == 'google_dork':
            bonus -= 15
        # Cloud bucket public
        if f.get('module') == 'cloud_exposure' and 'public' in desc_l:
            bonus += 10
        # GitHub secret with actual key
        if f.get('module') == 'github_secrets':
            import re
            bonus += (12 if re.search(r'[A-Za-z0-9+/]{20,}', desc_l) else -8)
        return bonus

    @staticmethod
    def _classify(score: int) -> str:
        if score >= 90: return 'true_positive'
        if score >= 60: return 'unverified'
        return 'false_positive'


def score_findings(findings: List[Dict], logger=None) -> List[Dict]:
    """Module-level convenience wrapper."""
    return ConfidenceEngine().score(findings, logger=logger)
