"""High-level analysis flows. Each flow is a pure function that returns a
structured dict + a markdown string. The CLI is the only layer that prints."""
from __future__ import annotations

import datetime as _dt
from pathlib import Path
from typing import Optional

from . import llm, prompts
from .config import (
    BUGHUNTER_REPORTS_DIR,
    DEFAULT_MAX_REPORTS,
    SEVERITY_ORDER,
)
from .ingest import Report, iter_reports, collect_summary


# ── helpers ───────────────────────────────────────────────────────────────

def _ensure_output_dir() -> Path:
    BUGHUNTER_REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    return BUGHUNTER_REPORTS_DIR


def _ts() -> str:
    return _dt.datetime.now().strftime("%Y%m%d_%H%M%S")


def _safe_slug(text: str) -> str:
    out = []
    for ch in text[:60]:
        out.append(ch if ch.isalnum() or ch in "-_." else "_")
    return "".join(out).strip("_") or "unnamed"


# ── Flows ─────────────────────────────────────────────────────────────────

def analyze_portfolio(
    *,
    target_filter: Optional[str] = None,
    limit: int = DEFAULT_MAX_REPORTS,
    min_severity: str = "medium",
    profile_id: Optional[str] = None,
    profile_label: Optional[str] = None,
) -> dict:
    """Mine every (recent) Spybees report, build an overview, call the LLM
    for a cross-target bug-hunting brief."""
    reports: list[Report] = list(
        iter_reports(
            target_filter=target_filter,
            limit=limit,
            min_severity=min_severity,
            profile_id=profile_id,
            profile_label=profile_label,
        )
    )
    summary = collect_summary(reports)

    # Build per-target severity counters for the LLM prompt.
    per_target: dict[str, dict[str, int]] = {}
    per_target_total: dict[str, int] = {}
    for r in reports:
        t = r.target
        per_target_total[t] = per_target_total.get(t, 0) + len(r.findings)
        for f in r.findings:
            per_target.setdefault(t, {})[f.severity] = (
                per_target.setdefault(t, {}).get(f.severity, 0) + 1
            )
    ranked = sorted(
        per_target_total.items(), key=lambda kv: kv[1], reverse=True
    )
    targets_summary = [
        (t, total, per_target.get(t, {})) for t, total in ranked
    ]

    llm_text = ""
    llm_meta: dict = {}
    try:
        resp = llm.generate(
            prompts.prompt_cross_target_patterns(targets_summary),
            system=prompts.SYSTEM_BUG_HUNTER,
            num_predict=1800,
        )
        llm_text = resp.final
        llm_meta = {
            "duration_sec": round(resp.duration_sec, 2),
            "prompt_tokens": resp.prompt_tokens,
            "eval_tokens": resp.eval_tokens,
        }
    except llm.LLMError as e:
        llm_text = f"_LLM call failed: {e}_"

    return {
        "mode": "portfolio",
        "filter": target_filter,
        "profile_id": profile_id,
        "profile_label": profile_label,
        "reports_considered": len(reports),
        "summary": summary,
        "top_targets": targets_summary[:30],
        "ai_brief": llm_text,
        "ai_meta": llm_meta,
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
    }


def triage_report(target_or_dir: str, analysis_mode: str = "default") -> dict:
    """Re-triage one Spybees report (by directory name or target substring)."""
    # Prefer the newest match THAT HAS findings; fall back to newest if all empty.
    matches: list[Report] = []
    for r in iter_reports(target_filter=target_or_dir, limit=10, min_severity="info"):
        matches.append(r)
        if r.findings:
            break
    if not matches:
        return {
            "mode": "triage",
            "analysis_mode": analysis_mode,
            "error": f"no Spybees report found matching '{target_or_dir}'",
        }
    r = next((m for m in matches if m.findings), matches[0])
    if not r.findings:
        return {
            "mode": "triage",
            "analysis_mode": analysis_mode,
            "report_dir": r.report_dir_name,
            "target": r.target,
            "findings": 0,
            "ai_brief": "_No findings in this report — nothing to triage._",
        }

    llm_text = ""
    llm_meta: dict = {}
    try:
        # Mode=do_all needs more output budget.
        npred = 3200 if analysis_mode == "do_all" else 1800
        resp = llm.generate(
            prompts.prompt_report_overview(r, mode=analysis_mode),
            system=prompts.SYSTEM_BUG_HUNTER,
            num_predict=npred,
        )
        llm_text = resp.final
        llm_meta = {
            "duration_sec": round(resp.duration_sec, 2),
            "prompt_tokens": resp.prompt_tokens,
            "eval_tokens": resp.eval_tokens,
        }
    except llm.LLMError as e:
        llm_text = f"_LLM call failed: {e}_"

    sev_counts: dict[str, int] = {}
    for f in r.findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    return {
        "mode": "triage",
        "target": r.target,
        "report_dir": r.report_dir_name,
        "profile": r.profile,
        "start_time": r.start_time,
        "findings": len(r.findings),
        "severity_counts": sev_counts,
        "ai_brief": llm_text,
        "ai_meta": llm_meta,
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
    }


def health() -> dict:
    out = {"endpoint": llm.LLM_BASE_URL, "model": llm.LLM_MODEL}
    out["reachable"] = llm.is_reachable()
    if out["reachable"]:
        try:
            tags = llm.list_tags()
            out["models_available"] = [t.get("name") for t in tags]
            out["target_model_loaded"] = any(
                (t.get("name") or "").startswith(llm.LLM_MODEL.split(":")[0])
                for t in tags
            )
        except Exception as e:
            out["list_tags_error"] = str(e)
    return out


# ── Output helpers ────────────────────────────────────────────────────────

def write_markdown(result: dict, label: str) -> Path:
    out_dir = _ensure_output_dir()
    fn = f"{_ts()}_{result.get('mode', 'result')}_{_safe_slug(label)}.md"
    path = out_dir / fn
    path.write_text(render_markdown(result), encoding="utf-8")
    return path


def render_markdown(result: dict) -> str:
    mode = result.get("mode", "result")
    lines: list[str] = []
    lines.append(f"# BugHunter — {mode}")
    lines.append("")
    lines.append(f"_Generated: {result.get('generated_at', '')}_")
    lines.append("")
    lines.append(
        "> AI-generated output. Manual verification required before acting on any claim."
    )
    lines.append("")

    if mode == "portfolio":
        s = result["summary"]
        lines.append(f"**Reports considered:** {result['reports_considered']}")
        if result.get("filter"):
            lines.append(f"**Filter:** `{result['filter']}`")
        lines.append("")
        lines.append("## Aggregate")
        lines.append(f"- Total findings: {s['findings']}")
        lines.append(f"- True positives: {s['true_positive']}")
        lines.append(f"- False positives: {s['false_positive']}")
        lines.append(f"- Unverified: {s['unverified']}")
        if s["by_severity"]:
            lines.append("- By severity:")
            for sev in ("critical", "high", "medium", "low", "info"):
                if sev in s["by_severity"]:
                    lines.append(f"    - {sev}: {s['by_severity'][sev]}")
        if s["by_module"]:
            lines.append("- Top modules producing findings:")
            for mod, n in sorted(
                s["by_module"].items(), key=lambda kv: kv[1], reverse=True
            )[:10]:
                lines.append(f"    - {mod}: {n}")
        lines.append("")
        lines.append("## Top targets (by finding count)")
        for t, total, sev in result.get("top_targets", [])[:15]:
            sev_s = ", ".join(f"{k}={v}" for k, v in sev.items() if v) or "none"
            lines.append(f"- `{t}` — {total} ({sev_s})")
        lines.append("")
        lines.append("## AI brief")
        lines.append(result.get("ai_brief") or "_(empty)_")

    elif mode == "triage":
        if "error" in result:
            lines.append(f"**Error:** {result['error']}")
        else:
            lines.append(f"**Target:** `{result['target']}`")
            lines.append(f"**Report dir:** `{result['report_dir']}`")
            lines.append(f"**Profile:** {result.get('profile') or '(none)'}")
            lines.append(f"**Started:** {result.get('start_time') or '(unknown)'}")
            lines.append(f"**Findings:** {result['findings']}")
            sc = result.get("severity_counts") or {}
            if sc:
                lines.append(
                    "**Severity breakdown:** "
                    + ", ".join(f"{k}={v}" for k, v in sc.items() if v)
                )
            lines.append("")
            lines.append("## AI brief")
            lines.append(result.get("ai_brief") or "_(empty)_")

    elif mode == "health":
        lines.append(f"- Endpoint: `{result['endpoint']}`")
        lines.append(f"- Model: `{result['model']}`")
        lines.append(f"- Reachable: **{result['reachable']}**")
        if "models_available" in result:
            lines.append(f"- Target model loaded: {result.get('target_model_loaded')}")
            lines.append("- Models on server:")
            for m in result.get("models_available", []):
                lines.append(f"    - `{m}`")

    if result.get("ai_meta"):
        m = result["ai_meta"]
        lines.append("")
        lines.append(
            f"_LLM: {m.get('prompt_tokens')} prompt tokens, "
            f"{m.get('eval_tokens')} output tokens, "
            f"{m.get('duration_sec')}s_"
        )

    return "\n".join(lines) + "\n"
