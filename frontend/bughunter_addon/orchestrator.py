"""Epic F — autonomous orchestrator + report synthesis.

One chat command (`autopentest <target>`) chains the whole audit pipeline:

    1. Reachability probe
    2. Single-URL probe with user's auth
    3. Autonomous hunt (endpoint discovery + per-endpoint probe)
    4. Verifier pass (re-prove every candidate)
    5. DB ingest + fingerprint dedup
    6. State machine recompute
    7. LLM: write exec / technical / pentester-handoff reports
    8. Return paths + summary

Takes ~3-5 minutes synchronously. Not a replacement for a 2-hour Spybees
`deep` scan — this is the *fast loop*: the thing you run when a dev lands a
change and you want an answer before the PR lands, not next quarter.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urlparse

from . import findings_db, hunter, llm, probes, prompts, verifier
from .config import BUGHUNTER_REPORTS_DIR


@dataclass
class AutoPentestReport:
    target: str
    started_at: str
    duration_sec: float = 0.0
    findings_total: int = 0
    by_severity: dict = field(default_factory=dict)
    by_verdict: dict = field(default_factory=dict)
    reports: dict = field(default_factory=dict)      # label → file path
    endpoints_discovered: int = 0
    endpoints_probed: int = 0
    attack_chain: str = ""
    executive_summary: str = ""
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "started_at": self.started_at,
            "duration_sec": self.duration_sec,
            "findings_total": self.findings_total,
            "by_severity": self.by_severity,
            "by_verdict": self.by_verdict,
            "reports": self.reports,
            "endpoints_discovered": self.endpoints_discovered,
            "endpoints_probed": self.endpoints_probed,
            "attack_chain": self.attack_chain,
            "executive_summary": self.executive_summary,
            "errors": self.errors,
        }


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_")[:80] or "target"


def _ensure_dir() -> Path:
    d = BUGHUNTER_REPORTS_DIR / "pentest"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _collect_findings_for_target(target: str) -> list[dict]:
    """Pull everything we now know about this target from the DB (post-hunt,
    post-verify). Already deduplicated by fingerprint."""
    host = urlparse(target).netloc or target.replace("https://", "").replace("http://", "")
    return findings_db.list_findings(target=host, limit=500, order="severity")


def _render_executive(target: str, findings: list[dict], llm_summary: str,
                      stats: dict) -> str:
    sev = stats.get("by_severity", {})
    crit = sev.get("critical", 0)
    high = sev.get("high", 0)
    tp = stats.get("by_verdict", {}).get("true_positive", 0)
    reg = sum(1 for f in findings if f.get("state") == "regression")
    return (
        f"# Executive summary — {target}\n\n"
        f"_Generated {_dt.datetime.now().isoformat(timespec='seconds')} by Hunter._\n\n"
        f"## Headline\n\n"
        f"- **{crit}** critical and **{high}** high severity issues currently affecting this target.\n"
        f"- **{tp}** findings confirmed real by live re-verification.\n"
        f"- **{reg}** findings are **regressions** — previously fixed, now back.\n\n"
        f"## What this means\n\n"
        f"{llm_summary}\n\n"
        f"## Recommendation\n\n"
        f"Focus engineering effort on the critical and regression items this "
        f"week; everything else can be sequenced with normal release cadence.\n"
    )


def _render_technical(target: str, findings: list[dict]) -> str:
    lines = [f"# Technical report — {target}\n",
             f"_Generated {_dt.datetime.now().isoformat(timespec='seconds')} by Hunter._\n"]
    SEV_ORDER = ["critical", "high", "medium", "low", "info"]
    buckets = {s: [] for s in SEV_ORDER}
    for f in findings:
        buckets.setdefault(f.get("severity", "info"), []).append(f)
    for sev in SEV_ORDER:
        if not buckets.get(sev):
            continue
        lines.append(f"\n## {sev.upper()} — {len(buckets[sev])} findings\n")
        for f in buckets[sev]:
            state = f.get("state") or "new"
            verdict = f.get("hunting_verdict") or "unverified"
            lines.append(
                f"### {f.get('title','(no title)')}\n"
                f"- **Module:** `{f.get('module','?')}`  ·  "
                f"**State:** {state}  ·  "
                f"**Verifier verdict:** {verdict}  ·  "
                f"**Confidence:** {f.get('confidence_score',0)}%\n"
                f"- **Target:** `{f.get('target','')}`\n"
                f"- **First seen:** {f.get('first_seen_at','')[:10]}  ·  "
                f"**Last seen:** {f.get('last_seen_at','')[:10]}  ·  "
                f"**Times detected:** {f.get('observation_count',0)}\n\n"
                f"**Description:**\n\n```\n{(f.get('description') or '').strip()[:800]}\n```\n\n"
                f"**Verifier evidence:** {f.get('hunting_evidence') or '(not yet verified)'}\n"
            )
    return "\n".join(lines)


def _render_pentester_handoff(target: str, findings: list[dict]) -> str:
    lines = [f"# Pentester handoff — {target}\n",
             f"_Generated {_dt.datetime.now().isoformat(timespec='seconds')} by Hunter._\n\n"
             "Each block below is a ready-to-run test. Replay the tool "
             "command, confirm the expected result, note findings in the "
             "same format.\n"]
    actionable = [f for f in findings
                  if f.get("severity") in ("critical", "high", "medium")
                  and f.get("hunting_verdict") != "false_positive"]
    for i, f in enumerate(actionable, 1):
        url_hint = re.search(r"https?://\S+", f.get("description") or "") \
                   or re.search(r"https?://\S+", f.get("title") or "")
        url = url_hint.group(0) if url_hint else f.get("target", "")
        lines.append(
            f"\n## Finding #{i}: {f.get('title','')}\n\n"
            f"- **Severity:** {f.get('severity')}  ·  **Module:** `{f.get('module','?')}`\n"
            f"- **Target:** `{url}`\n"
            f"- **Tool:** curl / Burp Repeater / module-specific\n"
            f"- **PoC:** `curl -i -k {url}`\n"
            f"- **Confirms exploit when:** response matches: "
            f"`{(f.get('hunting_evidence') or f.get('description') or '').strip()[:120]}`\n"
            f"- **Remediation:** see technical report\n"
        )
    return "\n".join(lines)


def _llm_executive_narrative(target: str, findings: list[dict]) -> str:
    """Ask the LLM to write 2 short plain-English paragraphs about this
    target's security posture based on the actual finding titles."""
    # Keep the input compact — titles + severities only.
    titles = [f"[{f.get('severity','?')}] {f.get('title','?')}"
              for f in findings[:30]]
    prompt = (
        f"Target: {target}\n\n"
        f"Real findings (top 30 by severity):\n" + "\n".join(titles) +
        "\n\nTask: write a 2-paragraph executive summary for a CTO / "
        "security lead. No jargon. First paragraph: what is at risk and why "
        "it matters to the business. Second paragraph: a one-sentence "
        "recommendation. Stay under 140 words total."
    )
    try:
        resp = llm.generate(prompt, system=prompts.SYSTEM_BUG_HUNTER,
                            num_predict=600, temperature=0.3)
        return resp.final.strip()
    except Exception as e:
        return f"(LLM narrative skipped: {e})"


# ── public entrypoint ───────────────────────────────────────────────────

def run_autopentest(
    target: str,
    *,
    extra_headers: Optional[dict] = None,
    progress: Optional[Callable[[str], None]] = None,
) -> AutoPentestReport:
    """Run the full fast-loop audit pipeline on `target`."""
    started = time.time()
    report = AutoPentestReport(
        target=target,
        started_at=_dt.datetime.now().isoformat(timespec="seconds"),
    )
    if progress:
        progress("1/6 probing target…")

    # Step 1 — single-URL probe (headers, TLS, CORS, JWT, body leak, etc.)
    try:
        pr = probes.run_probes(target, extra_headers=extra_headers)
    except Exception as e:
        report.errors.append(f"probe: {e}")
        pr = None

    if progress:
        progress("2/6 discovering endpoints (hunt)…")
    # Step 2 — autonomous hunt (endpoint discovery + per-endpoint probe)
    try:
        hunt_report = hunter.hunt(target, extra_headers=extra_headers)
        report.endpoints_discovered = hunt_report.endpoints_discovered
        report.endpoints_probed = hunt_report.endpoints_probed
    except Exception as e:
        report.errors.append(f"hunt: {e}")

    if progress:
        progress("3/6 ingesting into findings database…")

    # Step 3 — write hunt + probe findings as a synthetic "scan" into the DB
    # so they merge with the Spybees corpus and the state machine sees them.
    try:
        host = urlparse(target).netloc or target
        run_id = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        synth_report_dir = f"hunter_autopentest_{_slug(host)}_{run_id}"
        synth_report = {
            "target": target,
            "profile": "hunter_autopentest",
            "start_time": report.started_at,
            "findings": [],
        }
        for f in (pr.findings if pr and pr.reachable else []):
            synth_report["findings"].append({
                "severity": f.severity, "title": f.title,
                "description": f.evidence, "module": f.module,
                "validation_status": "unverified", "verified": False,
                "confidence_score": 90,
            })
        for h in getattr(hunt_report, "findings", []) or []:
            synth_report["findings"].append({
                "severity": h.severity, "title": h.title,
                "description": f"endpoint: {h.endpoint}\n{h.evidence}",
                "module": h.module,
                "validation_status": "unverified", "verified": False,
                "confidence_score": 90,
            })
        findings_db.init_db()
        findings_db.ingest_report(synth_report_dir, synth_report)
    except Exception as e:
        report.errors.append(f"ingest: {e}")

    if progress:
        progress("4/6 verifying each finding (re-proving)…")
    # Step 4 — verify everything for this target
    try:
        v = verifier.verify_batch(target=urlparse(target).netloc or target,
                                   limit=200, parallel=8)
        report.by_verdict = {k: v.get(k, 0)
                             for k in ("true_positive", "false_positive",
                                       "needs_manual")}
    except Exception as e:
        report.errors.append(f"verify: {e}")

    if progress:
        progress("5/6 computing new/recurring/resolved states…")
    try:
        findings_db.compute_states_for_target(urlparse(target).netloc or target)
    except Exception as e:
        report.errors.append(f"state: {e}")

    # Step 5 — gather everything we now know
    findings = _collect_findings_for_target(target)
    report.findings_total = len(findings)
    by_sev: dict = {}
    for f in findings:
        by_sev[f.get("severity", "info")] = by_sev.get(f.get("severity", "info"), 0) + 1
    report.by_severity = by_sev

    if progress:
        progress("6/6 writing exec / technical / pentester reports…")

    # Step 6 — write the three reports
    out_dir = _ensure_dir() / f"{_slug(host)}_{run_id}"
    out_dir.mkdir(parents=True, exist_ok=True)

    llm_narr = _llm_executive_narrative(target, findings)
    report.executive_summary = llm_narr

    exec_md = _render_executive(target, findings, llm_narr, report.to_dict())
    tech_md = _render_technical(target, findings)
    pen_md  = _render_pentester_handoff(target, findings)

    (out_dir / "executive.md").write_text(exec_md, encoding="utf-8")
    (out_dir / "technical.md").write_text(tech_md, encoding="utf-8")
    (out_dir / "pentester_handoff.md").write_text(pen_md, encoding="utf-8")
    (out_dir / "summary.json").write_text(json.dumps(report.to_dict(), indent=2),
                                            encoding="utf-8")
    report.reports = {
        "executive":  str(out_dir / "executive.md"),
        "technical":  str(out_dir / "technical.md"),
        "pentester":  str(out_dir / "pentester_handoff.md"),
        "summary":    str(out_dir / "summary.json"),
    }
    report.duration_sec = round(time.time() - started, 2)
    return report


def format_autopentest_chat(r: AutoPentestReport) -> str:
    sev = r.by_severity
    chips = "  ".join(
        f"{v} {k}" for k, v in sev.items() if v
    ) or "0 findings"
    v = r.by_verdict
    verdicts = ""
    if v:
        verdicts = (f"  · Verified real: **{v.get('true_positive',0)}** · "
                    f"False positive: **{v.get('false_positive',0)}** · "
                    f"Needs manual: **{v.get('needs_manual',0)}**")
    short_paths = {
        k: p.replace(str(BUGHUNTER_REPORTS_DIR), "bughunter_reports")
        for k, p in r.reports.items()
    }
    return (
        f"## Autonomous audit of {r.target}\n\n"
        f"Finished in **{r.duration_sec}s**. "
        f"Discovered **{r.endpoints_discovered}** endpoints, "
        f"probed **{r.endpoints_probed}**.\n\n"
        f"**Findings:** {r.findings_total} total — {chips}{verdicts}\n\n"
        f"### Reports written\n"
        f"- Executive summary: `{short_paths.get('executive','')}`\n"
        f"- Technical report: `{short_paths.get('technical','')}`\n"
        f"- Pentester handoff: `{short_paths.get('pentester','')}`\n"
        f"- Raw summary JSON: `{short_paths.get('summary','')}`\n\n"
        f"### What the LLM says\n\n{r.executive_summary}\n"
    )
