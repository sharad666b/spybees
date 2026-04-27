"""
Validation Engine — HexaVault VAPT Platform
============================================
Scores each finding 0-100 and classifies it as:
  true_positive  (≥ 90)
  unverified     (60 – 89)
  false_positive (< 60)

Design principles
-----------------
* No second full-tool pass (would double scan time).
* Rule-based scoring uses evidence already captured in the finding dict
  (description, title, module, severity, cvss_score, exploited flag).
* Deterministic checks (headers, SSL, CORS) score very high because the
  finding is binary — either the header is missing or it is not.
* Pattern-matching modules (github_secrets, google_dork, js_analysis)
  score lower because they have naturally higher false-positive rates.
* Evidence bonuses reward specific payloads / response details.
* The engine is deliberately conservative: it prefers "unverified" over
  prematurely discarding a real finding.
"""

import re
from typing import Dict, List

# ── Per-module base confidence (0-100) ───────────────────────────────────────
# Deterministic checks start high; pattern-matching / OSINT checks start low.
_MODULE_BASE: Dict[str, int] = {
    # Fully deterministic — header/cert/protocol is present or absent
    'security_headers':    90,
    'ssl_tls':             88,
    'cors_check':          87,
    'directory_enum':      83,
    # Highly reliable
    'nmap_scan':           82,
    'info_disclosure':     82,
    'subdomain_discovery': 85,
    'default_creds':       84,   # login succeeded = strong evidence
    'api_discovery':       78,
    'exposure_scan':       75,
    'wordpress_scan':      73,
    'takeover_detection':  76,
    # Template / heuristic based
    'vulnerability_scan':  72,   # nuclei templates vary in quality
    'api_security':        70,
    'owasp_scan':          68,
    'injection_tests':     68,   # needs payload + response confirmation
    'idor_scan':           62,   # response comparison may mismatch benignly
    # Pattern matching — inherently higher FP rate
    'js_analysis':         60,
    'openvas_scan':        70,
    # OSINT — high FP by nature
    'github_secrets':      55,
    'cloud_exposure':      52,
    'google_dork':         38,
    'recon':               65,
}

# Keywords that indicate concrete evidence in description/title
_EVIDENCE_PATTERNS = [
    r'status[:\s]+20\d',           # HTTP 200/201 etc.
    r'found at[:\s]+https?://',     # direct URL evidence
    r'accessible\s+(file|path)',
    r'payload[:\s]+',
    r'response[:\s]+',
    r'confirmed',
    r'CVE-\d{4}-\d+',              # CVE reference
    r'injected',
    r'extracted',
    r'dumped',
    r'authenticated',
    r'login\s+succeeded',
    r'credentials\s+(valid|accepted)',
    r'open\s+redirect',
    r'error[:\s]+(sql|mysql|oracle|postgresql|sqlite)',  # DB error message
    r'<script',                    # actual XSS payload reflected
    r'oast\.',                    # out-of-band callback domain
    r'burpcollaborator',
    r'interactsh',
]
_EVIDENCE_RE = re.compile('|'.join(_EVIDENCE_PATTERNS), re.IGNORECASE)

# Vague / uncertain language that reduces confidence
_VAGUE_PATTERNS = [
    r'\bpotential\b',
    r'\bpossible\b',
    r'\bmight\b',
    r'\bcould\b',
    r'\bperhaps\b',
    r'\bsuspected\b',
    r'\bprobably\b',
]
_VAGUE_RE = re.compile('|'.join(_VAGUE_PATTERNS), re.IGNORECASE)

# Severity → score modifier
_SEVERITY_MOD: Dict[str, int] = {
    'critical': -5,   # high bar to confirm
    'high':      0,
    'medium':    3,
    'low':       6,
    'info':      9,   # informational is usually accurate
}


class ValidationEngine:
    """
    Scores and classifies findings after all detection modules have run.
    Call validate_findings() once per scan.
    """

    def validate_findings(
        self,
        findings: List[Dict],
        target: str = '',
        logger=None,
    ) -> List[Dict]:
        """
        Enrich each finding with:
          confidence_score  (int 0-100)
          validation_status (str: true_positive | unverified | false_positive)

        Existing fields are never removed.
        """
        if not findings:
            return findings

        tp = fp = un = 0
        for finding in findings:
            score  = self._compute_score(finding)
            status = self._classify(score)
            finding['confidence_score']   = score
            finding['validation_status']  = status
            if status == 'true_positive':   tp += 1
            elif status == 'false_positive': fp += 1
            else:                            un += 1

        if logger:
            total = len(findings)
            logger.info(
                f'Validation complete: {total} findings — '
                f'{tp} true positive, {un} unverified, {fp} false positive'
            )
        return findings

    # ── Internal scoring ──────────────────────────────────────────────────────

    def _compute_score(self, finding: Dict) -> int:
        module  = finding.get('module', '') or ''
        title   = finding.get('title',  '') or ''
        desc    = finding.get('description', '') or ''
        sev     = (finding.get('severity', 'info') or 'info').lower()

        # 1. Base score from module reliability
        score = _MODULE_BASE.get(module, 65)

        # 2. Severity modifier
        score += _SEVERITY_MOD.get(sev, 0)

        # 3. Evidence bonuses
        combined = f'{title} {desc}'
        evidence_hits = len(_EVIDENCE_RE.findall(combined))
        score += min(evidence_hits * 6, 18)  # up to +18 for rich evidence

        # 4. Description length (proxy for specificity)
        desc_len = len(desc.strip())
        if desc_len >= 200:
            score += 10
        elif desc_len >= 100:
            score += 6
        elif desc_len >= 40:
            score += 2
        elif desc_len < 15:
            score -= 15
        elif desc_len < 30:
            score -= 8

        # 5. URL in description (concrete target evidence)
        if re.search(r'https?://', desc):
            score += 5

        # 6. CVE reference in title/description
        if 'CVE-' in combined:
            score += 8

        # 7. CVSS score available
        cvss = float(finding.get('cvss_score') or 0)
        if cvss >= 9.0:
            score += 10
        elif cvss >= 7.0:
            score += 6
        elif cvss >= 4.0:
            score += 3

        # 8. Exploitation confirmed (from exploit_engine)
        if finding.get('exploited'):
            score += 20

        # 9. Exploit evidence attached
        if finding.get('exploit_evidence'):
            score += 12

        # 9b. HTTP re-verification result
        verified = finding.get('verified')
        if verified is True:
            score += 25
        elif verified is False:
            score -= 35

        # 10. Vague language penalty
        vague_hits = len(_VAGUE_RE.findall(combined))
        score -= vague_hits * 10

        # 11. Tool-specific bonuses
        score += self._tool_specific_bonus(finding, title, desc)

        # 12. Enterprise: multi-scanner agreement (CorrelationEngine)
        score += self._score_scanner_agreement(finding)

        # 13. Enterprise: PoC exploit evidence (EvidenceVerifier)
        score += self._score_exploit_evidence(finding)

        # 14. Enterprise: response behavior difference
        score += self._score_response_difference(finding)

        # 15. Enterprise: sensitive data exposure during PoC
        score += self._score_sensitive_data(finding)

        return max(0, min(100, score))

    # ── Enterprise scoring additions ──────────────────────────────────────────

    @staticmethod
    def _score_scanner_agreement(f: Dict) -> int:
        """Bonus for multi-scanner agreement (populated by CorrelationEngine)."""
        count = min(f.get('scanner_count', 1), 3)
        return {1: 0, 2: 15, 3: 25}.get(count, 25)

    @staticmethod
    def _score_exploit_evidence(f: Dict) -> int:
        """Bonus / penalty based on EvidenceVerifier PoC result."""
        ev = f.get('exploit_evidence') or {}
        status = ev.get('status', '')
        if status == 'confirmed':      return 25
        if status == 'inconclusive':   return  5
        if status == 'not_vulnerable': return -20
        return 0

    @staticmethod
    def _score_response_difference(f: Dict) -> int:
        """Bonus if exploit response showed meaningful content change."""
        ev = f.get('exploit_evidence') or {}
        r  = ev.get('response') or {}
        if r.get('status_code') in (200, 500) and r.get('excerpt'):
            return 8
        return 0

    @staticmethod
    def _score_sensitive_data(f: Dict) -> int:
        """Bonus for sensitive data found during PoC verification."""
        ev   = f.get('exploit_evidence') or {}
        sens = ev.get('sensitive_data') or []
        if not sens:
            return 0
        sevs = {s.get('severity', 'low') for s in sens}
        if 'critical' in sevs: return 20
        if 'high'     in sevs: return 15
        if 'medium'   in sevs: return  8
        return 3

    def _tool_specific_bonus(self, finding: Dict, title: str, desc: str) -> int:
        """Additional bonus/penalty based on specific finding patterns."""
        bonus = 0
        title_lower = title.lower()
        desc_lower  = desc.lower()

        # Missing security header — purely deterministic
        if any(h in title_lower for h in [
            'x-frame-options', 'content-security-policy', 'x-content-type',
            'strict-transport-security', 'x-xss-protection', 'referrer-policy',
            'permissions-policy', 'missing security header',
        ]):
            bonus += 12

        # SSL/TLS factual findings
        if any(k in title_lower for k in [
            'expired certificate', 'self-signed', 'weak cipher', 'deprecated tls',
            'ssl certificate', 'tls 1.0', 'tls 1.1',
        ]):
            bonus += 10

        # CORS misconfiguration with origin proof
        if 'cors' in title_lower and ('*' in desc or 'null' in desc or 'evil.com' in desc):
            bonus += 10

        # Sensitive file with HTTP 200 proof
        if ('exposed' in title_lower or 'accessible' in title_lower) and 'status: 200' in desc_lower:
            bonus += 12

        # Subdomain confirmed alive (DNS/HTTP)
        if 'subdomain' in title_lower and ('alive' in desc_lower or 'resolved' in desc_lower):
            bonus += 8

        # Google dork — very high FP, extra penalty
        if finding.get('module') == 'google_dork':
            bonus -= 15

        # Cloud bucket that is truly public (explicit "publicly accessible")
        if finding.get('module') == 'cloud_exposure' and 'public' in desc_lower:
            bonus += 10

        # GitHub secret with actual key value (long hex/base64 strings)
        if finding.get('module') == 'github_secrets':
            if re.search(r'[A-Za-z0-9+/]{20,}', desc):
                bonus += 12   # looks like a real credential
            else:
                bonus -= 8

        return bonus

    def _classify(self, score: int) -> str:
        if score >= 90:
            return 'true_positive'
        if score >= 60:
            return 'unverified'
        return 'false_positive'


# ── Convenience function ──────────────────────────────────────────────────────

def run_validation(findings: List[Dict], target: str = '', logger=None) -> List[Dict]:
    """Module-level shortcut used by orchestrator."""
    return ValidationEngine().validate_findings(findings, target, logger)
