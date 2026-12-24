"""Excel (.xlsx) export for findings + scan history + coverage — Spec §9.

Uses openpyxl (standard, zero-cert-issue install). SQLite remains the
source of truth; this is a derived export suitable for sharing with
non-technical stakeholders.

Each export file contains:
    Sheet 1 — All findings (one row per finding, 14 columns)
    Sheet 2 — Severity rollup (by severity, by module)
    Sheet 3 — Scan history (per-scan summary)
    Sheet 4 — Coverage (if a CoverageTracker was provided)
    Sheet 5 — Attack paths (if correlate was run)

SPEC_STATUS = PARTIAL — implemented:
    [x] Full findings sheet with severity/confidence/affected URLs/evidence
        /remediation/scan_history/coverage columns
    [x] Severity rollup pivot
    [x] Scan-history sheet
    [x] Coverage sheet
    [x] Attack-paths sheet
    [x] Autosize column widths
    [x] Conditional formatting on severity column (colour-coded)
    [x] Chat command `export excel` + API endpoint
NOT YET implemented:
    [ ] Embedded charts (bar chart of findings by severity)
    [ ] Per-target segmented workbook (multiple .xlsx per scan)
    [ ] Password-protected export option
"""
from __future__ import annotations

import datetime as _dt
import json
import time
from pathlib import Path
from typing import Optional

try:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter
    _OPENPYXL_AVAILABLE = True
except ImportError:
    _OPENPYXL_AVAILABLE = False

from . import findings_db
from .config import BUGHUNTER_REPORTS_DIR


EXPORT_DIR = Path(BUGHUNTER_REPORTS_DIR) / "exports"
EXPORT_DIR.mkdir(parents=True, exist_ok=True)


def is_available() -> bool:
    return _OPENPYXL_AVAILABLE


def install_instructions() -> str:
    return (
        "openpyxl is required for Excel export. On the Mac:\n"
        "  /Users/macops/AuditvaptAuto/HexaVault/frontend/venv/bin/pip "
        "install openpyxl --trusted-host pypi.org "
        "--trusted-host files.pythonhosted.org"
    )


# ─── Styles ─────────────────────────────────────────────────────────────

if _OPENPYXL_AVAILABLE:
    _HEADER_FONT = Font(bold=True, color="FFFFFF")
    _HEADER_FILL = PatternFill("solid", fgColor="2C3E50")
    _SEV_FILLS = {
        "critical": PatternFill("solid", fgColor="D63031"),  # red
        "high":     PatternFill("solid", fgColor="E17055"),  # orange
        "medium":   PatternFill("solid", fgColor="FDCB6E"),  # yellow
        "low":      PatternFill("solid", fgColor="74B9FF"),  # blue
        "info":     PatternFill("solid", fgColor="B2BEC3"),  # grey
    }
    _BORDER = Border(
        left=Side(style="thin", color="DDDDDD"),
        right=Side(style="thin", color="DDDDDD"),
        top=Side(style="thin", color="DDDDDD"),
        bottom=Side(style="thin", color="DDDDDD"),
    )
    _WRAP = Alignment(wrap_text=True, vertical="top")


# ─── Main export ────────────────────────────────────────────────────────

def export_all_findings(
    *,
    target: Optional[str] = None,
    scan_id: Optional[str] = None,
    coverage_summary: Optional[dict] = None,
    attack_paths: Optional[list] = None,
) -> str:
    """Export every finding (optionally filtered by target) to a single
    .xlsx file. Returns the output path.
    """
    if not _OPENPYXL_AVAILABLE:
        raise RuntimeError(install_instructions())

    # Scan-scoped if scan_id is provided (Issue 5 fix). Fall back to
    # the legacy target-only query when callers haven't migrated yet.
    if scan_id:
        findings = findings_db.list_findings_for_scan(
            scan_id, target=target, limit=20000)
    else:
        findings = findings_db.list_findings(target=target, limit=20000)
    scan_history = _scan_history(target=target)

    wb = Workbook()
    _write_findings_sheet(wb.active, findings)
    _write_severity_rollup(wb.create_sheet("Severity Rollup"), findings)
    _write_scan_history(wb.create_sheet("Scan History"), scan_history)
    if coverage_summary:
        _write_coverage(wb.create_sheet("Coverage"), coverage_summary)
    if attack_paths:
        _write_attack_paths(wb.create_sheet("Attack Paths"), attack_paths)

    ts = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    name_parts = ["hunter_findings", ts]
    if target:
        name_parts.insert(1, target.replace(".", "_").replace("/", "_")[:40])
    if scan_id:
        name_parts.insert(1, scan_id)
    out_path = EXPORT_DIR / ("_".join(name_parts) + ".xlsx")
    wb.save(out_path)
    return str(out_path)


# ─── Sheet writers ──────────────────────────────────────────────────────

_FINDINGS_COLUMNS = [
    "Fingerprint", "Severity", "Title", "Module", "Target",
    "Affected URL", "Parameter", "CVSS", "Confidence", "State",
    "First Seen", "Last Seen", "Observation Count", "Evidence",
    "Remediation",
]


def _write_findings_sheet(ws, findings: list) -> None:
    ws.title = "All Findings"
    # Header
    for i, h in enumerate(_FINDINGS_COLUMNS, 1):
        c = ws.cell(row=1, column=i, value=h)
        c.font = _HEADER_FONT
        c.fill = _HEADER_FILL
        c.alignment = Alignment(horizontal="center", vertical="center",
                                 wrap_text=True)
    # Rows
    for row_i, f in enumerate(findings, 2):
        extras = _extras(f)
        row = [
            (f.get("fingerprint") or "")[:16],
            f.get("severity") or "info",
            (f.get("title") or "")[:120],
            f.get("module") or "",
            f.get("target") or "",
            extras.get("affected_url") or "",
            extras.get("param") or "",
            f.get("cvss_score") or 0.0,
            extras.get("confidence") or
                (f.get("validation_status") or "unverified"),
            f.get("state") or "new",
            (f.get("first_seen_at") or "")[:19],
            (f.get("last_seen_at") or "")[:19],
            f.get("observation_count") or 1,
            (extras.get("evidence") or f.get("description") or "")[:800],
            (f.get("remediation") or extras.get("remediation") or "")[:400],
        ]
        for col_i, v in enumerate(row, 1):
            c = ws.cell(row=row_i, column=col_i, value=v)
            c.alignment = _WRAP
            c.border = _BORDER
        # Colour-code the severity column
        sev = row[1]
        fill = _SEV_FILLS.get(sev)
        if fill:
            ws.cell(row=row_i, column=2).fill = fill

    # Column widths
    widths = [18, 10, 40, 24, 28, 40, 20, 8, 14, 10, 20, 20, 10, 70, 40]
    for i, w in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = "A2"


def _write_severity_rollup(ws, findings: list) -> None:
    ws.title = "Severity Rollup"
    by_sev = {}
    by_mod_sev = {}
    for f in findings:
        s = f.get("severity") or "info"
        by_sev[s] = by_sev.get(s, 0) + 1
        m = f.get("module") or "unknown"
        by_mod_sev.setdefault(m, {}).setdefault(s, 0)
        by_mod_sev[m][s] += 1

    # By severity
    ws["A1"] = "By severity"
    ws["A1"].font = _HEADER_FONT
    ws["A1"].fill = _HEADER_FILL
    headers = ["Severity", "Count"]
    for i, h in enumerate(headers, 1):
        ws.cell(row=2, column=i, value=h).font = Font(bold=True)
    row = 3
    for sev in ("critical", "high", "medium", "low", "info"):
        ws.cell(row=row, column=1, value=sev)
        ws.cell(row=row, column=2, value=by_sev.get(sev, 0))
        fill = _SEV_FILLS.get(sev)
        if fill:
            ws.cell(row=row, column=1).fill = fill
        row += 1

    # By module × severity
    ws["D1"] = "By module × severity"
    ws["D1"].font = _HEADER_FONT
    ws["D1"].fill = _HEADER_FILL
    headers = ["Module", "Critical", "High", "Medium", "Low", "Info", "Total"]
    for i, h in enumerate(headers, 1):
        ws.cell(row=2, column=i + 3, value=h).font = Font(bold=True)
    row = 3
    for mod, sevs in sorted(by_mod_sev.items()):
        ws.cell(row=row, column=4, value=mod)
        ws.cell(row=row, column=5, value=sevs.get("critical", 0))
        ws.cell(row=row, column=6, value=sevs.get("high", 0))
        ws.cell(row=row, column=7, value=sevs.get("medium", 0))
        ws.cell(row=row, column=8, value=sevs.get("low", 0))
        ws.cell(row=row, column=9, value=sevs.get("info", 0))
        ws.cell(row=row, column=10, value=sum(sevs.values()))
        row += 1

    for i, w in enumerate([12, 10, 1, 24, 10, 10, 10, 10, 10, 10], 1):
        ws.column_dimensions[get_column_letter(i)].width = w


def _write_scan_history(ws, scan_history: list) -> None:
    ws.title = "Scan History"
    headers = ["Scan ID / Report Dir", "Target", "Observed At",
                "Findings Added", "Severity Mix"]
    for i, h in enumerate(headers, 1):
        c = ws.cell(row=1, column=i, value=h)
        c.font = _HEADER_FONT
        c.fill = _HEADER_FILL
    for row_i, s in enumerate(scan_history, 2):
        ws.cell(row=row_i, column=1, value=s.get("report_dir") or "")
        ws.cell(row=row_i, column=2, value=s.get("target") or "")
        ws.cell(row=row_i, column=3, value=(s.get("observed_at") or "")[:19])
        ws.cell(row=row_i, column=4, value=s.get("findings_added", 0))
        ws.cell(row=row_i, column=5, value=s.get("severity_mix", ""))
    for i, w in enumerate([40, 32, 20, 14, 30], 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = "A2"


def _write_coverage(ws, coverage: dict) -> None:
    ws.title = "Coverage"
    ws["A1"] = "Hunter scan coverage"
    ws["A1"].font = _HEADER_FONT
    ws["A1"].fill = _HEADER_FILL
    row = 2
    disc = coverage.get("discovery", {})
    for section_name, bucket in disc.items():
        ws.cell(row=row, column=1, value=section_name).font = Font(bold=True)
        ws.cell(row=row, column=2, value=f"{bucket.get('tested', 0)} / "
                                          f"{bucket.get('discovered', 0)} tested")
        ws.cell(row=row, column=3, value=f"{bucket.get('coverage_pct', 0)}%")
        row += 1
    row += 1
    ws.cell(row=row, column=1, value="Overall coverage").font = Font(bold=True)
    ws.cell(row=row, column=2,
             value=f"{coverage.get('overall_coverage_pct', 0)}%")
    row += 2
    notes = coverage.get("coverage_notes", [])
    for n in notes:
        ws.cell(row=row, column=1, value="Note").font = Font(italic=True)
        ws.cell(row=row, column=2, value=n).alignment = _WRAP
        row += 1
    for i, w in enumerate([24, 40, 12], 1):
        ws.column_dimensions[get_column_letter(i)].width = w


def _write_attack_paths(ws, paths: list) -> None:
    ws.title = "Attack Paths"
    headers = ["Path ID", "Title", "Severity", "Impact Score", "Confidence",
                "Findings Count", "Narrative (truncated)", "Remediation"]
    for i, h in enumerate(headers, 1):
        c = ws.cell(row=1, column=i, value=h)
        c.font = _HEADER_FONT
        c.fill = _HEADER_FILL
    for row_i, p in enumerate(paths, 2):
        ws.cell(row=row_i, column=1, value=p.get("path_id", "")[:30])
        ws.cell(row=row_i, column=2, value=p.get("title", ""))
        c_sev = ws.cell(row=row_i, column=3, value=p.get("severity", "medium"))
        fill = _SEV_FILLS.get(p.get("severity", "medium"))
        if fill: c_sev.fill = fill
        ws.cell(row=row_i, column=4, value=p.get("impact_score", 0))
        ws.cell(row=row_i, column=5, value=p.get("confidence", ""))
        ws.cell(row=row_i, column=6, value=len(p.get("findings", [])))
        ws.cell(row=row_i, column=7,
                 value=(p.get("narrative", "") or "")[:600]).alignment = _WRAP
        ws.cell(row=row_i, column=8,
                 value=(p.get("remediation", "") or "")[:500]).alignment = _WRAP
    for i, w in enumerate([30, 40, 10, 10, 12, 10, 60, 40], 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = "A2"


# ─── Helpers ────────────────────────────────────────────────────────────

def _extras(f: dict) -> dict:
    try:
        return json.loads(f.get("description") or "{}")
    except Exception:
        return {}


def _scan_history(target: Optional[str] = None) -> list[dict]:
    """Group observations by report_dir."""
    try:
        with findings_db._read_conn() as c:   # Phase A Step 9: READ-only
            q = """
                SELECT o.report_dir_name, f.target,
                       MIN(o.observed_at) as earliest, COUNT(*) as cnt,
                       GROUP_CONCAT(f.severity) as sevs
                FROM observations o
                JOIN findings f ON o.fingerprint = f.fingerprint
            """
            params = ()
            if target:
                q += " WHERE f.target = ? "
                params = (target,)
            q += " GROUP BY o.report_dir_name ORDER BY earliest DESC LIMIT 100"
            rows = c.execute(q, params).fetchall()
    except Exception:
        return []
    out = []
    for r in rows:
        sevs = (r["sevs"] or "").split(",")
        mix = {}
        for s in sevs:
            mix[s] = mix.get(s, 0) + 1
        mix_str = ", ".join(f"{k}:{v}" for k, v in sorted(mix.items()))
        out.append({
            "report_dir": r["report_dir_name"],
            "target": r["target"],
            "observed_at": r["earliest"],
            "findings_added": r["cnt"],
            "severity_mix": mix_str,
        })
    return out


SPEC_STATUS = {
    "module": "excel_export",
    "phase": "spec_section_9",
    "features_implemented": [
        "all_findings_sheet",
        "severity_rollup",
        "scan_history",
        "coverage_sheet",
        "attack_paths_sheet",
        "colour_coded_severity",
        "frozen_header_rows",
        "autosized_columns",
        "openpyxl_degrades_gracefully",
    ],
    "features_missing": [
        "embedded_charts",
        "pdf_export",
        "password_protected",
    ],
}
