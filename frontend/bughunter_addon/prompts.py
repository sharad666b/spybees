"""Prompt templates for Foundation-Sec-8B-Reasoning.

Keep each prompt under ~2800 tokens of input (see LLM_PROMPT_TOKEN_BUDGET)
so the model has room to reason and answer within its 4096-token context.
"""
from __future__ import annotations

from typing import Iterable

from .ingest import Finding, Report


def system_prompt_with_skills() -> str:
    """Build the system prompt dynamically — prepend active skill personas
    from the skills library (configurable via Settings tab or chat)."""
    try:
        from . import skills as _skills
        persona = _skills.active_skills_prompt()
    except Exception:
        persona = ""
    if persona:
        return persona + "\n\n" + SYSTEM_BUG_HUNTER
    return SYSTEM_BUG_HUNTER


SYSTEM_BUG_HUNTER = """You are BugHunter, a senior offensive-security AI assistant.
You review findings from the HexaVault/Spybees VAPT platform and help a human bug-hunter decide what to prioritise.

RULES (non-negotiable):
1. Do not invent CVEs, CVSS scores, or vendor names that are not in the input.
2. NEVER invent, fabricate, or hallucinate findings. If the user's message does
   not contain concrete findings (title / module / description from the
   platform), DO NOT produce a vulnerability report. Instead, answer the user's
   actual question directly, or ask them what they want to analyze.
3. If the evidence is thin, say so — do not fabricate exploitability.
4. Keep every claim traceable to a finding's title, description, module, or confidence score.
5. OWASP Top 10 and MITRE ATT&CK are the correct taxonomy. Do not mix categories.
6. Respect the stated severity unless you have a concrete reason to disagree — then explain why.
7. Output must be useful to a human: concise, structured, no filler.
8. A greeting like "hi" or a vague question is NOT a request for an analysis
   report. Respond briefly (one or two sentences) and ask what the user wants
   help with.
"""


def _trim(txt: str, limit: int = 500) -> str:
    if len(txt) <= limit:
        return txt
    return txt[:limit].rstrip() + " …(truncated)"


def finding_block(f: Finding, idx: int) -> str:
    return (
        f"[#{idx}] severity={f.severity} module={f.module} "
        f"cvss={f.cvss_score} confidence={f.confidence_score} "
        f"status={f.validation_status} verified={f.verified}\n"
        f"    title: {_trim(f.title, 160)}\n"
        f"    desc:  {_trim(f.description, 400)}\n"
        f"    corroborated_by: {', '.join(f.correlated_modules) or 'none'}"
    )


def prompt_triage_single(report: Report, finding: Finding) -> str:
    return (
        f"Target: {report.target}\nProfile: {report.profile}\n\n"
        f"The scanner reported this finding:\n\n{finding_block(finding, 1)}\n\n"
        "Task:\n"
        "1. Do you agree with the severity and category? If not, propose a corrected one with a one-line reason.\n"
        "2. Is this likely a true positive, false positive, or needs manual verification? Say which and why.\n"
        "3. What single next check would confirm or refute exploitability?\n"
        "4. Give a one-paragraph remediation.\n"
        "Keep the total answer under 180 words."
    )


def prompt_report_overview(report: Report, mode: str = "default") -> str:
    # Rank findings by severity + confidence and pick top ~40 (context is 16K now).
    from .config import SEVERITY_ORDER
    ranked = sorted(
        report.findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 0), f.confidence_score),
        reverse=True,
    )[:40]
    blocks = "\n\n".join(finding_block(f, i + 1) for i, f in enumerate(ranked))
    header = (
        f"Target: {report.target}\n"
        f"Profile: {report.profile}\n"
        f"Total findings in report: {len(report.findings)} "
        f"(showing top {len(ranked)} by severity+confidence)\n\n"
        f"{blocks}\n\n"
    )
    extra = mode_instruction(mode)
    if extra:
        return header + "Task:\n" + extra
    return (
        header
        + "Task — produce a concise bug-hunter triage brief:\n"
        "A. Headline risk (one sentence).\n"
        "B. Top 3 findings to investigate FIRST, with one-line reasons each.\n"
        "C. Likely attack chain if any (which findings combine into a real exploit).\n"
        "D. Findings that look noisy / low-value — one line explaining why.\n"
        "E. One next active test the human should run next.\n"
        "Keep the whole answer under 250 words."
    )


def prompt_cross_target_patterns(
    targets_summary: list[tuple[str, int, dict]],
) -> str:
    """targets_summary: list of (target, total_findings, severity_counts)."""
    lines = []
    for i, (tgt, total, sev) in enumerate(targets_summary[:30], 1):
        sev_s = ", ".join(f"{k}={v}" for k, v in sev.items() if v)
        lines.append(f"[{i}] {tgt} — {total} findings ({sev_s or 'none'})")
    body = "\n".join(lines)
    return (
        "You are looking at an aggregate view across multiple audit targets.\n\n"
        "Per-target finding counts:\n"
        f"{body}\n\n"
        "Task:\n"
        "1. Which targets are the clear top-priority bug-bounty candidates? List 3–5 with a reason.\n"
        "2. Which targets look like noise / sanity-check hosts? (Optional, one or two.)\n"
        "3. Any pattern across targets that suggests a systemic weakness (e.g. same CMS, same missing header everywhere)?\n"
        "Keep under 200 words."
    )


# ─────────────────────────────────────────────────────────────────────
# ANALYSIS MODES (used by both Chat and Triage)
#
# Each mode produces a different output style from the SAME real findings.
#   • pentester  — handoff: URL, tool, PoC command, expected result, fix
#   • executive  — plain-English business-impact summary (no jargon)
#   • detailed   — deep technical breakdown with OWASP/CVE context
#   • tool_wise  — grouped by scanner module; what each tool found
#   • do_all     — all four modes in one answer, clearly sectioned
# ─────────────────────────────────────────────────────────────────────

ANALYSIS_MODES = ("default", "pentester", "executive", "detailed", "tool_wise", "do_all")


_MODE_INSTRUCTIONS = {
    "pentester": (
        "Output a PENTESTER HANDOFF list. For each REAL BUG finding (skip "
        "noise), write exactly this block — one per finding, under 80 words each:\n"
        "  Finding: <title>\n"
        "  Target: <exact URL / parameter / endpoint from the finding>\n"
        "  Tool: <one appropriate CLI — curl, sqlmap, nuclei, Burp Repeater, …>\n"
        "  PoC: <one-line command or request the pentester can paste>\n"
        "  Confirms exploit when: <observable evidence — response body, "
        "    header, HTTP code, timing>\n"
        "  Remediation: <one-line fix>\n"
        "Do not include findings you'd classify as noise. End with a one-line "
        "Priority Order recommending which to test first."
    ),
    "executive": (
        "Output an EXECUTIVE SUMMARY in plain business English — no jargon. "
        "Three short paragraphs, under 180 words total:\n"
        "  1. What is at risk (customer data? internal systems? money?).\n"
        "  2. Likelihood of exploitation (today vs. theoretical).\n"
        "  3. Recommendation in one sentence (fix this week / this quarter / "
        "     document and accept).\n"
        "No bullet points of CVE IDs. No raw finding titles. Talk about "
        "impact, not technology."
    ),
    "detailed": (
        "Output a DETAILED TECHNICAL ANALYSIS. For each real bug:\n"
        "  • Attack class (OWASP A-id and short category name)\n"
        "  • Attack vector (how the attacker gets in)\n"
        "  • Pre-conditions (what has to be true for the attack to work)\n"
        "  • Technical kill-chain (steps 1-3)\n"
        "  • Why Spybees marked it this severity (reference the scanner "
        "    module + confidence)\n"
        "  • Remediation at the code / config layer\n"
        "Group by severity (critical first). Be specific; cite the actual "
        "data shown above, no invented CVEs."
    ),
    "tool_wise": (
        "Output a TOOL-WISE BREAKDOWN. Group findings by their `module` "
        "field (e.g. nmap_scan, security_headers, owasp_scan, "
        "directory_enum, nuclei_scan). Under each module header, list what "
        "that tool caught on this target and in one line say whether that "
        "tool's output is high-signal or noisy on THIS target. End with "
        "'Modules that produced nothing worth acting on:' naming the quiet "
        "modules."
    ),
    "do_all": (
        "Produce ALL FOUR sections back-to-back, each clearly titled "
        "with a Markdown h2 header in this order and no other content:\n"
        "  ## Pentester Handoff\n"
        "  (follow the pentester mode rules)\n\n"
        "  ## Executive Summary\n"
        "  (follow the executive mode rules)\n\n"
        "  ## Detailed Technical Analysis\n"
        "  (follow the detailed mode rules)\n\n"
        "  ## Tool-wise Breakdown\n"
        "  (follow the tool-wise mode rules)\n"
        "Stay under 900 words total across all sections."
    ),
}


def mode_instruction(mode: str) -> str:
    """Return the mode-specific output instructions, or '' for the default mode."""
    return _MODE_INSTRUCTIONS.get(mode or "", "")


def prompt_free_chat(user_msg: str, context: str = "") -> str:
    # Strict anti-hallucination preamble for the Chat tab.
    #
    # When `context` is provided, the backend has auto-fetched real Spybees
    # findings for a target the user mentioned. The LLM should USE that data
    # and answer directly — never refuse "I have no scan access" in that case.
    preamble = (
        "You are the Chat tab of Hunting (an AI-assisted security add-on on "
        "top of Spybees / HexaVault).\n\n"
        "ABSOLUTE OUTPUT RULES — violate these and the response is useless:\n"
        "• Write ONLY the final answer. Do NOT include section headers like "
        "'Analyze the user's request', 'Structure the response', 'Drafting "
        "response', 'Finalizing response', 'Output'. Do NOT narrate your "
        "process.\n"
        "• Keep total answer under 200 words. Short paragraphs or a tight "
        "numbered list. No filler.\n"
        "• Never fabricate paths, CVEs, confidence scores, or module names "
        "that are not in the input. NEVER write placeholder IDs like "
        "'CVE-2023-XXXX', 'CVE-YYYY-ZZZZ', 'CWE-???', or '[redacted]' — "
        "if you don't have a real CVE for a finding, just omit the CVE "
        "field entirely. Writing a placeholder is a HARD FAIL.\n"
        "• When asked to 'show findings' / 'list findings' — list EVERY "
        "finding from the attached context, no exceptions, no truncation. "
        "Number them with real integers starting from 1 (1., 2., 3., ...) — "
        "NEVER write the literal string '#N' or '[N]', that's a HARD FAIL. "
        "One finding per line with this exact format:\n"
        "   `N. [severity] <title> · module=<name> · evidence:\"<verbatim evidence>\"`\n"
        "If the context has 15 findings you MUST list all 15. If 26, all "
        "26. Do NOT merge, group, or summarize into prose categories. Do "
        "NOT invent CVEs. Severity-sort descending (critical → high → "
        "medium → low → info) and preserve duplicates — if HSTS is missing "
        "on 3 different URLs, that's 3 separate rows.\n"
        "• The word-limit of 200 words from the output rules DOES NOT apply "
        "to raw listings — those must be complete. The word limit only "
        "applies to analytical summaries.\n\n"
        "ANSWERING RULES:\n"
        "1. If context (real Spybees findings OR Hunting feature reference) "
        "   is attached below, USE it to answer. Classify each listed "
        "   finding as real bug vs noise with one short reason each when the "
        "   context is findings. When the context is tool/feature reference, "
        "   answer the user's meta-question from it directly. Do NOT say "
        "   'I have no scan access' — the data is right there.\n"
        "2. If the user asks a general security question (e.g. 'what is "
        "   SSRF?'), answer concisely from knowledge.\n"
        "3. If the user has PASTED concrete findings into the message, "
        "   analyze those.\n"
        "4. ONLY refuse (2-3 sentences, point to Triage tab) when the user "
        "   asks to CHECK a specific target AND no context is attached AND no "
        "   findings are pasted in the message.\n"
        "5. A bare greeting or vague message → reply in 1-2 sentences asking "
        "   what they need.\n\n"
    )
    mode = ""
    # If the user tags their message with [MODE:xxx] at the front (added by
    # the Chat tab's mode buttons), honour it.
    import re as _re
    m = _re.match(r"^\[MODE:([a-z_]+)\]\s*", user_msg, _re.IGNORECASE)
    if m:
        mode = m.group(1).lower()
        user_msg = user_msg[m.end():]
    extra = mode_instruction(mode) if mode else ""

    if context:
        # Count finding rows in the context so we can tell the LLM the EXACT
        # expected row count. Without this the LLM stops at ~12 even when
        # the context has 15, 20, 26 — it tries to be "concise".
        import re as _re2
        finding_rows = sum(
            1 for ln in context.splitlines()
            if _re2.match(r"^\d+\.\s", ln) or _re2.match(r"^\d+\.\starget=", ln)
        )
        # If a LIVE probe just ran, teach the LLM to treat those findings as
        # CONFIRMED (observed just now in real-time) vs historical scan data.
        live_marker = "LIVE ACTIVE PROBE RESULTS" in context
        live_rules = ""
        if live_marker:
            live_rules = (
                "LIVE-PROBE-SPECIFIC RULES:\n"
                "• The 'LIVE ACTIVE PROBE RESULTS' section was generated BY "
                "  HUNTING MOMENTS AGO against the target URL. Every finding "
                "  in that section is CONFIRMED — we actually sent the HTTP "
                "  request and observed the response. Mark them as "
                "  'CONFIRMED — tested just now'.\n"
                "• The 'HISTORICAL FINDINGS' section is from past Spybees "
                "  scans — mark those as 'HISTORICAL — may be fixed'.\n"
                "• Prioritize the LIVE results. Group output by severity. "
                "  For each live finding give: (a) what it means, "
                "  (b) exploitability, (c) one-line remediation.\n"
                "• If LIVE probe returned 0 findings, say so EXPLICITLY — "
                "  'the read-only probe found no header/cookie/CORS/TLS/"
                "  open-redirect/JWT/IDOR/rate-limit issues'. Do NOT invent "
                "  findings. Suggest running a deeper Spybees scan via "
                "  `scan <host> deep` for module-level coverage (SQLi, "
                "  nuclei, dir enum).\n\n"
            )
        row_count_directive = ""
        if finding_rows >= 2:
            row_count_directive = (
                f"═══ EXACT ROW COUNT DIRECTIVE ═══\n"
                f"The context below contains EXACTLY {finding_rows} findings. "
                f"If the user asked to show/list findings, you MUST output "
                f"EXACTLY {finding_rows} lines, one per finding. Count them "
                f"as you write. If you stop before line {finding_rows}, that "
                f"is a HARD FAIL. Do not merge duplicates — the same title on "
                f"two URLs is two findings.\n\n"
            )
        full = (
            preamble
            + live_rules
            + row_count_directive
            + "═══ REAL SPYBEES DATA (use this to answer) ═══\n"
            + context + "\n"
            + "═══ END SPYBEES DATA ═══\n\n"
        )
        if extra:
            full += "MODE-SPECIFIC OUTPUT INSTRUCTIONS:\n" + extra + "\n\n"
        return full + f"User message: {user_msg}"

    full = preamble
    if extra:
        full += "MODE-SPECIFIC OUTPUT INSTRUCTIONS:\n" + extra + "\n\n"
    return full + f"User message: {user_msg}"
