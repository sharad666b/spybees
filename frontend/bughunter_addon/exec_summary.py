"""LLM-written executive summary for VAPT reports.

Takes the final (post-validation + FP-filter) findings list and produces
a 3-4 paragraph non-technical narrative suitable for executives and
compliance teams. Focuses on business risk + headline numbers, not
technical details.

The generated text goes into campaign.executive_summary and renders at
the top of the HTML/PDF report before the technical sections.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List

from . import llm_dispatch

log = logging.getLogger("exec_summary")


_SYSTEM = """You are a senior security auditor writing a VAPT report for an executive audience.
Write a concise executive summary — 3 short paragraphs maximum. Audience: CISO, board, non-technical.
Tone: professional, measured, direct. No scare tactics, no jargon.

Output ONLY the summary text as Markdown. No headings, no code fences, no preamble.
Structure:
  Paragraph 1 (1-2 sentences): scope + headline risk ("Of N targets tested, X exploitable
    critical issues were confirmed, affecting <systems>.").
  Paragraph 2 (2-3 sentences): the specific business-impact risk per confirmed issue class.
    Translate technical vulns to outcomes (data theft / takeover / ransom / outage).
  Paragraph 3 (1-2 sentences): recommended next actions. Concrete, time-boxed.
"""


def generate(campaign, max_tokens: int = 600) -> str:
    """Return the executive summary string. Empty string on any failure
    (callers should handle a missing summary gracefully)."""
    try:
        findings = [f for ct in campaign.targets for f in ct.all_findings]
        confirmed = [f for f in findings if f.get("exploited")]
        sev_counts: Dict[str, int] = {}
        vuln_types: Dict[str, int] = {}
        for f in confirmed:
            s = (f.get("severity") or "unknown").lower()
            sev_counts[s] = sev_counts.get(s, 0) + 1
            vt = (f.get("vuln_type") or "").lower() or "unknown"
            vuln_types[vt] = vuln_types.get(vt, 0) + 1

        target_names = [ct.target for ct in campaign.targets]
        duration = round(campaign.total_duration_sec / 60, 1)

        # Keep the prompt short — executives don't need the full wall of evidence
        facts = (
            f"Scope: {len(target_names)} target(s): {', '.join(target_names[:5])}"
            f"{'...' if len(target_names) > 5 else ''}.\n"
            f"Duration: {duration} min.\n"
            f"Total findings: {len(findings)}.\n"
            f"Confirmed exploited: {len(confirmed)}.\n"
            f"Severity breakdown (confirmed only): {sev_counts}.\n"
            f"Vulnerability classes (confirmed only): {vuln_types}.\n"
        )
        # Add the top 3 confirmed findings so the LLM can be specific
        if confirmed:
            facts += "Top confirmed findings:\n"
            for f in confirmed[:3]:
                facts += (
                    f"  - [{f.get('severity','?')}] {f.get('vuln_type','?')} at "
                    f"{(f.get('url') or '?')[:80]}: {(f.get('title') or '')[:100]}\n"
                )

        prompt = (
            f"{facts}\n"
            f"Write the executive summary for this engagement."
        )

        text = llm_dispatch.generate_text(
            prompt=prompt, system=_SYSTEM,
            num_predict=max_tokens, temperature=0.2,
        )
        return (text or "").strip()
    except llm_dispatch.LLMDispatchError as exc:
        log.warning("[exec_summary] llm failed: %s", exc)
        return ""
    except Exception as exc:
        log.exception("[exec_summary] unexpected error")
        return ""
