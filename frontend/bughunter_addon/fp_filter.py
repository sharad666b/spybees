"""Second-opinion false-positive filter.

After PoC validation marks findings confirmed=True, this module asks the
LLM one more question: "Given the URL, evidence, and reproducer, does
this look like a real exploit or a false positive?"

The LLM returns {confidence: high|medium|low, reasoning: str}. A `low`
verdict flips `exploited=False`, pushing the finding into the suspected
section of the report. `medium` keeps it confirmed but tags the output.
`high` stays confirmed.

Why a second pass after signature validation:
  - Signatures are deterministic and fast but noisy on edge cases
    (tool output that coincidentally contains root:x:0:0: in docs, etc.)
  - LLM reads the evidence in context and can tell a genuine
    /etc/passwd dump from a help page that mentions /etc/passwd
  - Keeps analyst's "confirmed" bucket clean without manual review
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable, Dict, List, Optional

from . import llm_dispatch

log = logging.getLogger("fp_filter")


_SYSTEM = """You are a senior penetration tester reviewing another analyst's findings.
For each finding you must decide: is this a REAL exploit or a FALSE POSITIVE?

Reply ONLY with a JSON object (no prose, no markdown):
{"confidence": "high|medium|low", "reasoning": "<one sentence>"}

Rules:
- high: evidence shows concrete exploitation (shell output, DB data dump,
  rendered XSS payload, file contents), and URL + PoC align with vuln_type.
- medium: plausible exploit but evidence is partial or could be a help/docs page.
- low: evidence is a login page, a form, help text, scanner noise, or does
  not match the claimed vuln_type.
"""


def _assess_one(finding: Dict[str, Any], timeout_hint: int = 30) -> Dict[str, Any]:
    url = finding.get("url", "") or ""
    vt = finding.get("vuln_type", "") or ""
    sev = finding.get("severity", "") or ""
    evidence = (finding.get("evidence", "") or "")[:1200]
    poc = finding.get("poc_command", "") or ""
    val_evi = finding.get("validation_evidence", "") or ""

    prompt = (
        f"FINDING UNDER REVIEW:\n"
        f"vuln_type: {vt}\n"
        f"severity: {sev}\n"
        f"url: {url}\n"
        f"reproducer: {poc}\n"
        f"replay-validator said: {val_evi}\n\n"
        f"agent evidence (first 1200 chars):\n{evidence}\n\n"
        f"Classify this finding."
    )

    try:
        raw = llm_dispatch.generate_text(
            prompt=prompt, system=_SYSTEM, num_predict=300, temperature=0.0,
        )
    except llm_dispatch.LLMDispatchError as exc:
        return {"confidence": "medium", "reasoning": f"llm error: {exc}"}

    # Extract JSON object from reply
    m = re.search(r"\{[\s\S]*?\}", raw)
    if not m:
        return {"confidence": "medium", "reasoning": "llm returned no JSON"}
    try:
        obj = json.loads(m.group(0))
    except (json.JSONDecodeError, ValueError):
        return {"confidence": "medium", "reasoning": "llm returned malformed JSON"}

    conf = (obj.get("confidence") or "medium").lower()
    if conf not in ("high", "medium", "low"):
        conf = "medium"
    return {
        "confidence": conf,
        "reasoning": str(obj.get("reasoning", ""))[:400],
    }


def filter_findings(
    findings: List[Dict[str, Any]],
    on_progress: Optional[Callable[[str], None]] = None,
) -> Dict[str, int]:
    """Review every exploited finding in-place. Demotes low-confidence ones.

    Mutates each finding to add `fp_confidence` + `fp_reasoning`. If
    confidence=low, sets `exploited=False` and leaves `validation_status`
    alone (so the report's Suspected section picks it up).
    """
    counts = {"high": 0, "medium": 0, "low": 0, "skipped": 0}
    for i, f in enumerate(findings, 1):
        if not f.get("exploited"):
            counts["skipped"] += 1
            continue
        if on_progress:
            try:
                on_progress(
                    f"FP-filter {i}/{len(findings)}: {f.get('vuln_type','?')} "
                    f"@ {(f.get('url') or '?')[:60]}"
                )
            except Exception:
                pass
        verdict = _assess_one(f)
        f["fp_confidence"] = verdict["confidence"]
        f["fp_reasoning"]  = verdict["reasoning"]
        if verdict["confidence"] == "low":
            f["exploited"] = False
        counts[verdict["confidence"]] = counts.get(verdict["confidence"], 0) + 1
    return counts
