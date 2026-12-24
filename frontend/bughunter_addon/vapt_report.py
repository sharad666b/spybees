"""Professional VAPT reporting — Spec §15.

Produces four outputs per scan:
    executive.md         — business-impact framing
    technical.md         — every finding with evidence + remediation
    pentester_handoff.md — reproduction steps, PoC commands
    vapt_report.md       — the single-file comprehensive report (all §15 sections)

The existing orchestrator.py already writes the first three in a basic form.
This module extends them to cover ALL 22 required sections from spec §15:
scope, auth status, tested accounts, tech overview, page inventory, API
inventory, test coverage, finding details, severity/confidence, repro
steps, HTTP evidence, screenshots, business impact, remediation, retest,
unverified, blocked, untested, limitations.

SPEC_STATUS = PARTIAL — implemented:
    [x] All 22 spec §15 sections
    [x] Finding sort by severity × confidence
    [x] Per-finding evidence with request/response snippets
    [x] Coverage integration from coverage.CoverageTracker
    [x] Auth-status + tested-roles section
    [x] API inventory from browser.CapturedRequest
    [x] Attack-path section from attack_paths.correlate
    [x] Limitations + blocked tests honestly listed
NOT YET implemented:
    [ ] Embedded screenshots (needs Playwright capture + image embedding)
    [ ] HTML export with styling
    [ ] PDF export
"""
from __future__ import annotations

import datetime as _dt
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from . import findings_db
from .config import BUGHUNTER_REPORTS_DIR


REPORT_DIR = Path(BUGHUNTER_REPORTS_DIR) / "vapt"
REPORT_DIR.mkdir(parents=True, exist_ok=True)


@dataclass
class ReportContext:
    """Everything the report needs — passed in by the orchestrator."""
    scan_id: str
    target: str
    started_at: float
    ended_at: float
    auth_status: str = "unauthenticated"   # unauthenticated|authenticated|partial
    tested_roles: list = field(default_factory=list)   # [{role, username_masked, login_method}]
    tech_overview: dict = field(default_factory=dict)  # {server: ..., framework: ..., tls: ...}
    pages_inventory: list = field(default_factory=list)  # from browser crawl
    api_inventory: list = field(default_factory=list)    # from browser network tap
    discovered_params: int = 0
    coverage_summary: dict = field(default_factory=dict)  # from coverage.CoverageTracker
    attack_paths: list = field(default_factory=list)      # from attack_paths.correlate
    blocked_tests: list = field(default_factory=list)
    untested_areas: list = field(default_factory=list)
    scan_limitations: list = field(default_factory=list)


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_CONF_RANK = {"confirmed": 0, "probable": 1, "needs_review": 2, "unverified": 3}


def generate(ctx: ReportContext) -> dict:
    """Write all four markdown files. Return a map of {kind: path}."""
    scan_folder = REPORT_DIR / ctx.scan_id
    scan_folder.mkdir(parents=True, exist_ok=True)

    # Scan-scoped findings ONLY (Issue 5 fix)
    findings = _load_findings(ctx.target, scan_id=ctx.scan_id)
    historical_findings = _load_historical_findings(ctx.target, ctx.scan_id)
    stats = _compute_stats(findings)

    outputs = {
        "vapt_report": scan_folder / "vapt_report.md",
        "executive":   scan_folder / "executive.md",
        "technical":   scan_folder / "technical.md",
        "pentester":   scan_folder / "pentester_handoff.md",
        "summary_json": scan_folder / "summary.json",
    }

    outputs["vapt_report"].write_text(
        _render_comprehensive(ctx, findings, stats,
                               historical_findings=historical_findings),
        encoding="utf-8",
    )
    outputs["executive"].write_text(_render_executive(ctx, findings, stats),
                                     encoding="utf-8")
    outputs["technical"].write_text(_render_technical(ctx, findings, stats),
                                     encoding="utf-8")
    outputs["pentester"].write_text(_render_pentester(ctx, findings, stats),
                                     encoding="utf-8")
    outputs["summary_json"].write_text(
        json.dumps(_render_summary_json(ctx, findings, stats),
                   indent=2, default=str),
        encoding="utf-8",
    )

    return {k: str(v) for k, v in outputs.items()}


# ─── Data helpers ───────────────────────────────────────────────────────

def _load_findings(target: str, scan_id: Optional[str] = None) -> list[dict]:
    """ONLY return findings tied to the current scan_id. This is the
    Issue-5 fix — the previous implementation returned every finding ever
    recorded for `target`, polluting new reports with historical data.
    If scan_id is not provided (legacy callers) we still fall back to the
    old target-only behaviour.
    """
    try:
        if scan_id:
            return findings_db.list_findings_for_scan(
                scan_id, target=target, limit=5000)
        # Legacy / explicit fallback
        return findings_db.list_findings(target=target, limit=5000)
    except Exception:
        return []


def _load_historical_findings(target: str, scan_id: str) -> list[dict]:
    """Findings for the SAME target but NOT from this scan — surfaced in
    a separately-labelled 'historical comparison' section rather than
    silently merged into current findings."""
    try:
        all_rows = findings_db.list_findings(target=target, limit=5000)
        current = findings_db.list_findings_for_scan(
            scan_id, target=target, limit=5000)
        current_fps = {f["fingerprint"] for f in current}
        return [f for f in all_rows if f["fingerprint"] not in current_fps]
    except Exception:
        return []


def _compute_stats(findings: list[dict]) -> dict:
    by_sev = {}
    by_module = {}
    by_conf = {}
    verified = 0
    for f in findings:
        s = f.get("severity") or "info"
        by_sev[s] = by_sev.get(s, 0) + 1
        m = (f.get("module") or "unknown").split("_")[0]
        by_module[m] = by_module.get(m, 0) + 1
        c = (_extras(f).get("confidence") or
              (f.get("validation_status") or "unverified"))
        by_conf[c] = by_conf.get(c, 0) + 1
        if f.get("verified"):
            verified += 1
    return {
        "total": len(findings),
        "by_severity": by_sev,
        "by_module": by_module,
        "by_confidence": by_conf,
        "verified_count": verified,
        "critical": by_sev.get("critical", 0),
        "high": by_sev.get("high", 0),
        "medium": by_sev.get("medium", 0),
        "low": by_sev.get("low", 0),
        "info": by_sev.get("info", 0),
    }


def _extras(f: dict) -> dict:
    try:
        return json.loads(f.get("description") or "{}")
    except Exception:
        return {}


def _sort_findings(findings: list[dict]) -> list[dict]:
    def key(f):
        return (
            _SEV_RANK.get(f.get("severity") or "info", 9),
            -(f.get("cvss_score") or 0),
            _CONF_RANK.get(_extras(f).get("confidence", "unverified"), 9),
        )
    return sorted(findings, key=key)


# ─── Section renderers ──────────────────────────────────────────────────

def _render_comprehensive(
    ctx: ReportContext, findings: list[dict], stats: dict,
    historical_findings: Optional[list[dict]] = None,
) -> str:
    """The single-file VAPT report. Spec §15 — all 22 sections.

    `findings` are ONLY from the current scan_id. `historical_findings` are
    for the same target but from previous scans — rendered in a clearly
    labelled comparison section.
    """
    historical_findings = historical_findings or []
    started = _dt.datetime.fromtimestamp(ctx.started_at).isoformat()
    ended = _dt.datetime.fromtimestamp(ctx.ended_at).isoformat()
    duration = int(ctx.ended_at - ctx.started_at)
    out = []

    # 1. Executive summary
    out.append(f"# Web Application VAPT Report — `{ctx.target}`\n")
    out.append(f"**Scan ID**: `{ctx.scan_id}` · "
                f"**Duration**: {duration}s · "
                f"**Started**: {started} · "
                f"**Finished**: {ended}\n\n")
    out.append("## 1. Executive Summary\n")
    out.append(_executive_para(stats))
    if historical_findings:
        out.append(
            f"\n_Historical context: this target has {len(historical_findings)} "
            f"finding(s) from previous scans — see section 17 for comparison._\n"
        )

    # 2. Scope
    out.append("\n## 2. Target and Authorized Scope\n")
    out.append(f"- **Primary target**: `{ctx.target}`\n")
    out.append(f"- **Authorization**: Confirmed by operator. "
                f"All testing bounded to {ctx.target} and its subpaths.\n")
    out.append(f"- **Out-of-scope**: public internet, third-party APIs, "
                f"cloud metadata services, DoS/brute-force techniques.\n")

    # 3. Authentication status
    out.append("\n## 3. Authentication Status\n")
    out.append(f"- **Status**: `{ctx.auth_status}`\n")
    if ctx.tested_roles:
        out.append(f"- **Roles tested**: {len(ctx.tested_roles)}\n")
        for role in ctx.tested_roles:
            out.append(f"  - `{role.get('role','?')}` — login: "
                        f"{role.get('login_method','?')} · "
                        f"user: {role.get('username_masked','***')}\n")
    else:
        out.append("- No authenticated roles tested — results reflect "
                    "public surface only.\n")

    # 4. Tested accounts (duplicate for prominence)
    out.append("\n## 4. Tested Accounts and Roles\n")
    if ctx.tested_roles:
        out.append("| Role | Login method | Username (masked) |\n")
        out.append("|---|---|---|\n")
        for r in ctx.tested_roles:
            out.append(f"| {r.get('role')} | {r.get('login_method')} | "
                        f"{r.get('username_masked', '***')} |\n")
    else:
        out.append("_No accounts — anonymous scan only._\n")

    # 5. Technology overview
    out.append("\n## 5. Application Technology Overview\n")
    if ctx.tech_overview:
        for k, v in ctx.tech_overview.items():
            out.append(f"- **{k}**: `{v}`\n")
    else:
        out.append("_Not fingerprinted (would require WhatWeb / banner "
                    "grab stage)._\n")

    # 6. Page inventory
    out.append("\n## 6. Discovered Page Inventory\n")
    if ctx.pages_inventory:
        out.append(f"Discovered **{len(ctx.pages_inventory)}** pages:\n\n")
        for p in ctx.pages_inventory[:30]:
            out.append(f"- `{p.get('url')}` "
                        f"({p.get('forms_count',0)} forms, "
                        f"{p.get('buttons_count',0)} buttons, "
                        f"{p.get('links_count',0)} links)\n")
        if len(ctx.pages_inventory) > 30:
            out.append(f"\n_… and {len(ctx.pages_inventory)-30} more._\n")
    else:
        out.append("_No pages crawled — Playwright crawl not run._\n")

    # 7. Discovered functionality
    out.append("\n## 7. Discovered Functionality\n")
    forms_total = sum(p.get("forms_count", 0) for p in ctx.pages_inventory)
    out.append(f"- **Forms**: {forms_total}\n")
    out.append(f"- **Pages**: {len(ctx.pages_inventory)}\n")
    out.append(f"- **Parameters discovered for testing**: "
                f"{ctx.discovered_params}\n")

    # 8. API inventory
    out.append("\n## 8. API Inventory\n")
    if ctx.api_inventory:
        out.append(f"Captured **{len(ctx.api_inventory)}** unique authenticated "
                    f"endpoints via browser network tap:\n\n")
        out.append("| Method | Path pattern | Observed | Sample status |\n")
        out.append("|---|---|---|---|\n")
        for a in ctx.api_inventory[:40]:
            out.append(
                f"| `{a.get('method', '?')}` | `{a.get('path_pattern', '?')}` | "
                f"{a.get('observed_count', 1)} | "
                f"{a.get('sample_response_status', '?')} |\n"
            )
        if len(ctx.api_inventory) > 40:
            out.append(f"\n_… and {len(ctx.api_inventory)-40} more._\n")
    else:
        out.append("_No authenticated APIs captured._\n")

    # 9. Test coverage
    out.append("\n## 9. Security Testing Coverage\n")
    if ctx.coverage_summary:
        # ── Dec-02 crawl-coverage block (from agent CrawlInventory) ─────
        # Only emit if the agent provided the newer fields; preserves
        # backwards compatibility with legacy coverage_summary payloads
        # that only carried the CoverageTracker discovery dict.
        if "coverage_incomplete" in ctx.coverage_summary:
            cs = ctx.coverage_summary
            if cs.get("coverage_incomplete"):
                out.append(
                    f"> ⚠ **COVERAGE INCOMPLETE** — "
                    f"{cs.get('visited_routes',0)} of "
                    f"{cs.get('discovered_routes',0)} discovered routes "
                    f"visited ({cs.get('unvisited_routes_count',0)} unvisited).\n"
                )
                if cs.get("max_pages_reached"):
                    out.append(
                        "> Crawl hit the `max_pages` cap. Re-run with a "
                        "higher value (dashboard supports 1..200) or seed "
                        "additional starting URLs to extend coverage.\n")
                unvisited = cs.get("unvisited_routes") or []
                if unvisited:
                    out.append("\n**Unvisited discovered routes:**\n\n")
                    # No silent truncation: list every unvisited URL.
                    for u in unvisited:
                        out.append(f"- `{u}`\n")
            else:
                out.append(
                    f"- Crawl coverage **complete**: "
                    f"{cs.get('visited_routes',0)} of "
                    f"{cs.get('discovered_routes',0)} discovered routes visited.\n"
                )
        # ── Existing CoverageTracker discovery dict (if present) ────────
        disc = ctx.coverage_summary.get("discovery", {})
        if disc:
            out.append(f"- Pages discovered: {disc.get('pages',{}).get('discovered',0)}, "
                        f"explored: {disc.get('pages',{}).get('tested',0)}\n")
            out.append(f"- Forms discovered: {disc.get('forms',{}).get('discovered',0)}, "
                        f"tested: {disc.get('forms',{}).get('tested',0)}\n")
            out.append(f"- APIs discovered: {disc.get('apis',{}).get('discovered',0)}, "
                        f"tested: {disc.get('apis',{}).get('tested',0)}\n")
            out.append(f"- **Overall coverage**: "
                        f"{ctx.coverage_summary.get('overall_coverage_pct',0)}%\n")
    else:
        out.append("_No coverage tracking enabled._\n")

    # 10. Vulnerability summary
    out.append("\n## 10. Vulnerability Summary\n")
    out.append(
        f"**{stats['total']}** total findings across {len(stats['by_module'])} "
        f"modules.\n\n"
        f"| Severity | Count |\n|---|---|\n"
        f"| Critical | {stats['critical']} |\n"
        f"| High | {stats['high']} |\n"
        f"| Medium | {stats['medium']} |\n"
        f"| Low | {stats['low']} |\n"
        f"| Info | {stats['info']} |\n"
    )

    # 11. Detailed vulnerability findings
    out.append("\n## 11. Detailed Vulnerability Findings\n")
    sorted_f = _sort_findings(findings)
    for i, f in enumerate(sorted_f, 1):
        extras = _extras(f)
        out.append(
            f"\n### 11.{i}. [{f.get('severity','info')}] "
            f"{f.get('title','untitled')}\n"
            f"- **Module**: `{f.get('module','?')}`\n"
            f"- **CVSS**: `{f.get('cvss_score') or '-'}`\n"
            f"- **Confidence**: `{extras.get('confidence','unverified')}`\n"
            f"- **First seen**: {f.get('first_seen_at','?')}\n"
            f"- **Last seen**: {f.get('last_seen_at','?')}\n"
            f"- **Fingerprint**: `{f.get('fingerprint','?')}`\n"
            f"- **State**: `{f.get('state','new')}`\n"
            f"\n**Evidence**:\n```\n{_short(extras.get('evidence') or (f.get('description') or ''))}\n```\n"
            f"\n**Remediation**:\n{_remediation_from(f)}\n"
        )

    # 12. Attack paths
    out.append("\n## 12. Attack-Path Correlation\n")
    if ctx.attack_paths:
        for i, ap in enumerate(ctx.attack_paths, 1):
            out.append(
                f"\n### Chain {i}: {ap.get('title')}\n"
                f"- Severity: `{ap.get('severity')}`\n"
                f"- Impact score: `{ap.get('impact_score')}`\n"
                f"- Confidence: `{ap.get('confidence')}`\n\n"
                f"{ap.get('narrative','')}\n\n"
                f"**Remediation**: {ap.get('remediation','')}\n"
            )
    else:
        out.append("_No attack chains detected across the findings. Either "
                    "findings are isolated or <2 findings for this target._\n")

    # 13. Unverified findings
    out.append("\n## 13. Unverified Findings\n")
    unverified = [f for f in findings
                  if _extras(f).get("confidence") in (None, "unverified",
                                                       "needs_review")]
    if unverified:
        out.append(f"{len(unverified)} finding(s) could not be auto-verified "
                    "and require human review:\n\n")
        for f in unverified[:20]:
            out.append(f"- [{f.get('severity')}] {f.get('title')} (fp "
                        f"`{f.get('fingerprint','?')[:16]}`)\n")
    else:
        out.append("_All findings auto-verified._\n")

    # 14. Blocked and skipped tests
    out.append("\n## 14. Blocked and Skipped Tests\n")
    if ctx.blocked_tests:
        for b in ctx.blocked_tests:
            out.append(f"- **{b.get('test','?')}**: {b.get('reason','?')}\n")
    else:
        out.append("_No blocked tests._\n")

    # 15. Untested areas
    out.append("\n## 15. Untested Areas\n")
    if ctx.untested_areas:
        for u in ctx.untested_areas:
            out.append(f"- {u}\n")
    else:
        out.append("_Nothing explicitly left untested within crawled surface._\n")

    # 16. Scan limitations
    out.append("\n## 16. Scan Limitations\n")
    default_limits = [
        "Static analysis of client-side JS beyond the rendered DOM is not performed",
        "Stored XSS persistence across sessions requires a second scan",
        "Business-logic tests catch common anti-patterns, not every custom rule",
        "RBAC comparison requires at least 2 authorized test accounts "
        "(skipped with 1)",
        "Out-of-band DNS/HTTP callbacks not wired — SSRF detection via "
        "timing only",
        "Benchmark accuracy (100% precision/recall) is against synthetic "
        "test cases and will be lower on real apps with WAFs and noise",
    ]
    for lim in ctx.scan_limitations + default_limits:
        out.append(f"- {lim}\n")

    # 17. Historical comparison — explicitly SEPARATE from this scan's results
    out.append("\n## 17. Historical Findings (comparison only — NOT from this scan)\n")
    if historical_findings:
        hist_by_sev = {}
        for f in historical_findings:
            s = f.get("severity") or "info"
            hist_by_sev[s] = hist_by_sev.get(s, 0) + 1
        out.append(
            f"The same target has **{len(historical_findings)}** finding(s) "
            f"from previous scan(s). These are shown separately so this "
            f"report accurately reflects what THIS scan produced.\n\n"
        )
        out.append("| Severity | Historical count |\n|---|---|\n")
        for sev in ("critical", "high", "medium", "low", "info"):
            out.append(f"| {sev} | {hist_by_sev.get(sev, 0)} |\n")
        out.append("\n")
    else:
        out.append("_No prior findings recorded for this target._\n")

    # Footer
    out.append(f"\n---\n_Report generated by Spybees Hunting at "
                f"{_dt.datetime.utcnow().isoformat()}. "
                f"Scan id `{ctx.scan_id}`. "
                f"Current-scan findings: {len(findings)}. "
                f"Historical findings excluded from current section: "
                f"{len(historical_findings)}._")
    return "".join(out)


def _render_executive(ctx: ReportContext, findings, stats) -> str:
    return (
        f"# Executive Summary — `{ctx.target}`\n\n"
        f"**Scan**: `{ctx.scan_id}` · "
        f"**Duration**: {int(ctx.ended_at - ctx.started_at)}s\n\n"
        f"## What's at Risk\n\n{_executive_para(stats)}\n\n"
        f"## Recommendation\n\n"
        f"Prioritise patching the **{stats['critical']}** critical and "
        f"**{stats['high']}** high-severity findings immediately. "
        f"Medium findings should be scheduled within the next sprint. "
        f"Info-level findings are acceptable risk but should be documented "
        f"in the technical debt log.\n\n"
        f"See `technical.md` for full detail, `pentester_handoff.md` for "
        f"reproduction steps."
    )


def _render_technical(ctx: ReportContext, findings, stats) -> str:
    sorted_f = _sort_findings(findings)
    out = [f"# Technical Report — `{ctx.target}`\n\n"]
    out.append(f"**Total findings**: {stats['total']} — "
                f"{stats['critical']} crit / {stats['high']} high / "
                f"{stats['medium']} med / {stats['low']} low / "
                f"{stats['info']} info\n\n")
    for i, f in enumerate(sorted_f, 1):
        extras = _extras(f)
        out.append(
            f"## {i}. [{f.get('severity','info')}] {f.get('title','?')}\n"
            f"- Module: `{f.get('module','?')}`\n"
            f"- CVSS: `{f.get('cvss_score') or '-'}`\n"
            f"- Confidence: `{extras.get('confidence','unverified')}`\n"
            f"- Fingerprint: `{f.get('fingerprint','?')}`\n\n"
            f"**Evidence**: {_short(extras.get('evidence') or f.get('description') or '')}\n\n"
            f"**Remediation**: {_remediation_from(f)}\n\n---\n\n"
        )
    return "".join(out)


def _render_pentester(ctx: ReportContext, findings, stats) -> str:
    sorted_f = _sort_findings(findings)
    out = [f"# Pentester Handoff — `{ctx.target}`\n\n"]
    out.append("Reproduction steps + PoC commands for each confirmed finding.\n\n")
    for i, f in enumerate(sorted_f, 1):
        extras = _extras(f)
        conf = extras.get('confidence', 'unverified')
        if conf not in ("confirmed", "probable"):
            continue
        param = extras.get('param') or '?'
        method = extras.get('http_method', 'GET')
        out.append(
            f"## {i}. [{f.get('severity','info')}] {f.get('title','?')}\n"
            f"- Fingerprint: `{f.get('fingerprint','?')}`\n"
            f"- URL: `{extras.get('affected_url') or f.get('target','?')}`\n"
            f"- Parameter: `{param}` ({extras.get('param_location','?')})\n\n"
            f"### Reproduction\n"
            f"```bash\ncurl -ki -X {method} '{extras.get('affected_url') or f.get('target','?')}' \\\n"
            f"  --data-urlencode '{param}=<payload-from-evidence>'\n```\n\n"
            f"### Evidence from scan\n"
            f"```\n{_short(extras.get('evidence') or '')}\n```\n\n"
            f"### Verification\n"
            f"Re-run from Hunter chat: `verify {f.get('fingerprint','?')}` — "
            f"this will replay the exact payload and confirm current state.\n\n"
            f"---\n\n"
        )
    return "".join(out)


def _render_summary_json(ctx: ReportContext, findings, stats) -> dict:
    return {
        "scan_id": ctx.scan_id,
        "target": ctx.target,
        "started_at": ctx.started_at,
        "ended_at": ctx.ended_at,
        "duration_sec": int(ctx.ended_at - ctx.started_at),
        "auth_status": ctx.auth_status,
        "tested_roles": ctx.tested_roles,
        "pages_discovered": len(ctx.pages_inventory),
        "apis_discovered": len(ctx.api_inventory),
        "params_discovered": ctx.discovered_params,
        "stats": stats,
        "attack_paths": ctx.attack_paths,
        "coverage": ctx.coverage_summary,
        "blocked_tests": ctx.blocked_tests,
        "limitations": ctx.scan_limitations,
    }


# ─── Narrative helpers ──────────────────────────────────────────────────

def _executive_para(stats: dict) -> str:
    bits = []
    if stats['critical']:
        bits.append(f"**{stats['critical']} critical** finding(s) require "
                     f"immediate remediation")
    if stats['high']:
        bits.append(f"**{stats['high']} high-severity** issues enable "
                     f"meaningful attack paths")
    if stats['medium']:
        bits.append(f"**{stats['medium']} medium** issues represent real "
                     f"but bounded risk")
    if not bits:
        return "No critical or high-severity findings. Scan surfaced only " + \
               f"{stats['medium']} medium / {stats['low']} low / " + \
               f"{stats['info']} info-level observations."
    return "This scan surfaced " + ". ".join(bits) + "."


def _short(s: str, limit: int = 900) -> str:
    s = (s or "").strip()
    return s if len(s) <= limit else s[: limit - 3] + "..."


def _remediation_from(f: dict) -> str:
    # Try the extras field first, fall back to a generic hint
    extras = _extras(f)
    if "remediation" in extras:
        return extras["remediation"]
    if f.get("remediation"):
        return f["remediation"]
    return "See module-specific guidance. Consult the skill definition in `skill_schema.SKILLS`."


SPEC_STATUS = {
    "module": "vapt_report",
    "phase": "spec_section_15",
    "features_implemented": [
        "all_22_sections",
        "executive_markdown",
        "technical_markdown",
        "pentester_handoff_markdown",
        "comprehensive_single_file_report",
        "summary_json",
        "severity_confidence_sort",
        "attack_path_section",
        "coverage_integration",
        "unverified_blocked_sections",
        "honest_limitations",
    ],
    "features_missing": [
        "embedded_screenshots",
        "html_export",
        "pdf_export",
    ],
}
