"""
Global Validation Engine — HexaVault VAPT Platform
===================================================
Runs BEFORE the rule-based validator.py.  Two responsibilities:

1. Deduplication
   Identical findings (same module + type + title + URL + parameter) are
   merged into a single entry that tracks ``instance_count`` and
   ``duplicate_urls``.  The canonical entry keeps the highest-severity
   occurrence.

2. HTTP Re-Verification  (delegates to core.verifier.ReVerifier)
   Every finding gets a live HTTP probe → ``verified`` (True/False/None)
   and ``verification_note``.  Results feed directly into validator.py
   confidence scores (+25 / −35).
"""

import hashlib
import re
from typing import Dict, List
from urllib.parse import urlparse


# ── URL normalisation ──────────────────────────────────────────────────────


def _normalise_url(url: str) -> str:
    """Strip query-string and fragment, lower-case the path."""
    try:
        p = urlparse(url)
        return f"{p.scheme}://{p.netloc}{p.path}".lower().rstrip('/')
    except Exception:
        return (url or '').lower()


def _fingerprint(finding: Dict) -> str:
    """Return 16-char hex deduplication fingerprint for a finding."""
    module  = finding.get('module', '') or ''
    ftype   = finding.get('type', '')   or ''
    title   = (finding.get('title', '') or '')[:60]
    url     = _normalise_url(
        finding.get('url', '') or finding.get('target', '') or ''
    )
    param   = finding.get('parameter', '') or finding.get('param', '') or ''
    raw     = f"{module}|{ftype}|{title}|{url}|{param}"
    return hashlib.md5(raw.encode()).hexdigest()[:16]


# ── Severity ordering (lower = more severe) ───────────────────────────────

_SEV_ORDER = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}


class GlobalValidationEngine:
    """
    Run after all detection modules complete, before rule-based scoring.

    Usage::

        engine = GlobalValidationEngine(logger, timeout=10)
        findings = engine.process(findings, target)
    """

    def __init__(self, logger, timeout: int = 10):
        self.logger  = logger
        self.timeout = timeout

    # ── Public entry point ──────────────────────────────────────────────

    def process(self, findings: List[Dict], target: str) -> List[Dict]:
        """
        1. Deduplicate findings.
        2. HTTP re-verification via ReVerifier.
        Returns enriched (possibly shorter) findings list.
        """
        if not findings:
            return findings

        # Step 1 — Deduplication
        before   = len(findings)
        findings = self._deduplicate(findings)
        after    = len(findings)
        dupes    = before - after
        if dupes:
            self.logger.info(
                f'  [GlobalValidation] Deduplicated {dupes} duplicate(s) → {after} unique findings'
            )
        else:
            self.logger.info(
                f'  [GlobalValidation] No duplicates found ({after} findings)'
            )

        # Step 2 — HTTP Re-Verification
        self.logger.info('  [GlobalValidation] HTTP re-verification starting…')
        try:
            from core.verifier import ReVerifier
            rev      = ReVerifier(self.logger, timeout=self.timeout)
            findings = rev.verify_all(findings, target)
            confirmed = sum(1 for f in findings if f.get('verified') is True)
            disproved = sum(1 for f in findings if f.get('verified') is False)
            inconcl   = sum(1 for f in findings if f.get('verified') is None)
            self.logger.success(
                f'  Re-verification: {confirmed} confirmed, '
                f'{disproved} disproved, {inconcl} inconclusive'
            )
        except Exception as e:
            self.logger.error(f'  HTTP re-verification error: {e}')

        return findings

    # ── Deduplication ────────────────────────────────────────────────────

    def _deduplicate(self, findings: List[Dict]) -> List[Dict]:
        """
        Merge findings with identical fingerprints.

        The canonical entry keeps:
          - Highest-severity occurrence (critical > high > medium > low > info)
          - All duplicate URLs in ``duplicate_urls`` list
          - ``instance_count`` = total occurrences
          - ``fingerprint``    = 16-char hex key
        """
        seen: Dict[str, Dict] = {}   # fingerprint → canonical finding

        for f in findings:
            fp = _fingerprint(f)
            f['fingerprint'] = fp

            if fp not in seen:
                f.setdefault('instance_count', 1)
                f.setdefault('duplicate_urls', [])
                seen[fp] = f
            else:
                canon = seen[fp]
                canon['instance_count'] = canon.get('instance_count', 1) + 1

                dup_url = f.get('url') or f.get('target', '')
                if dup_url and dup_url not in canon.get('duplicate_urls', []):
                    canon.setdefault('duplicate_urls', []).append(dup_url)

                # Promote severity if this occurrence is more severe
                cur_sev = (canon.get('severity', 'info') or 'info').lower()
                new_sev = (f.get('severity', 'info') or 'info').lower()
                if _SEV_ORDER.get(new_sev, 4) < _SEV_ORDER.get(cur_sev, 4):
                    canon['severity'] = new_sev

                # Keep richer description if this one is longer
                cur_desc = canon.get('description', '') or ''
                new_desc = f.get('description', '')    or ''
                if len(new_desc) > len(cur_desc):
                    canon['description'] = new_desc

        return list(seen.values())
