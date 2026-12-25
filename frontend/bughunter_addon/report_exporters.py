"""Additional report exporters — PDF (WeasyPrint) + Jira-ready JSON.

These sit alongside the existing HTML / JSON builders in report_builder.
PDF is what most clients want to attach to audits; Jira JSON is the
format that drops straight into a POST to /rest/api/3/issue/bulk so
findings become tickets without manual data entry.
"""
from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger("report_exporters")


# ── PDF export ────────────────────────────────────────────────────────────────

def build_pdf_report(campaign: Any, out_path: Path) -> Optional[str]:
    """Render the campaign HTML report into a PDF at out_path.

    Returns the path as a string on success, None on failure.
    """
    try:
        from .report_builder import build_html_report
        from weasyprint import HTML
    except ImportError as exc:
        log.warning("[report_exporters] weasyprint unavailable: %s", exc)
        return None

    try:
        html = build_html_report(campaign)
        # WeasyPrint is picky about network — strip <link> + remote <img> to
        # keep rendering offline. The HTML report only pulls one CDN sheet
        # (bootstrap-icons) which isn't essential for the PDF look.
        html = re.sub(r"<link[^>]+>", "", html)
        HTML(string=html).write_pdf(str(out_path))
        return str(out_path)
    except Exception as exc:
        log.error("[report_exporters] PDF render failed: %s", exc)
        return None


# ── Jira-ready JSON export ────────────────────────────────────────────────────

_JIRA_PRIORITY_MAP = {
    "critical": "Highest",
    "high":     "High",
    "medium":   "Medium",
    "low":      "Low",
    "info":     "Lowest",
}


def build_jira_issues(campaign: Any, project_key: str = "SEC",
                      include_suspected: bool = False) -> Dict[str, Any]:
    """Build the body for POST /rest/api/3/issue/bulk.

    Each confirmed finding becomes one issue. project_key is the Jira
    project the tickets land in — override per-client.
    Shape matches Jira Cloud v3 REST API.
    """
    from .report_builder import _enrich_findings, _split_findings

    findings = _enrich_findings(campaign.all_findings)
    confirmed, suspected = _split_findings(findings)
    pool = list(confirmed)
    if include_suspected:
        pool.extend(suspected)

    issues: List[Dict[str, Any]] = []
    for f in pool:
        severity = (f.get("severity") or "medium").lower()
        priority = _JIRA_PRIORITY_MAP.get(severity, "Medium")
        title = f.get("title") or f.get("vuln_type") or "Security Finding"

        # ADF (Atlassian Document Format) body — simplified
        description_blocks = [
            _adf_para(
                _adf_strong("Severity: "), f"{severity.upper()}  ",
                _adf_strong("CVSS: "), f.get("cvss_range", "N/A") + "  ",
                _adf_strong("OWASP: "), f.get("owasp", "N/A") + "  ",
                _adf_strong("CWE: "), f.get("cwe", "N/A"),
            ),
            _adf_para(_adf_strong("URL: "), f.get("url", "")),
        ]
        if f.get("description"):
            description_blocks.append(_adf_para(f["description"][:800]))
        if f.get("evidence"):
            description_blocks.append(_adf_para(_adf_strong("Evidence:")))
            description_blocks.append(_adf_codeblock(str(f["evidence"])[:1200]))
        if f.get("poc_command"):
            description_blocks.append(_adf_para(_adf_strong("Reproducer:")))
            description_blocks.append(_adf_codeblock(f["poc_command"]))
        if f.get("remediation"):
            description_blocks.append(_adf_para(_adf_strong("Remediation: "), f["remediation"]))
        if f.get("fp_reasoning"):
            description_blocks.append(_adf_para(
                _adf_strong("Confidence: "), f.get("fp_confidence", "?"),
                " — ", f.get("fp_reasoning", ""),
            ))

        issues.append({
            "fields": {
                "project":   {"key": project_key},
                "issuetype": {"name": "Bug"},
                "summary":   f"[{severity.upper()}] {title[:200]}",
                "priority":  {"name": priority},
                "labels":    _finding_labels(f),
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": description_blocks,
                },
            },
            # Convenience fields outside Jira's shape — ignored by Jira,
            # useful for the import script to dedupe.
            "_spybees_meta": {
                "vuln_type":   f.get("vuln_type"),
                "exploited":   bool(f.get("exploited")),
                "campaign_id": getattr(campaign, "campaign_id", ""),
                "validation_status": f.get("validation_status"),
            },
        })

    return {"issueUpdates": issues}


def _finding_labels(f: Dict) -> List[str]:
    labels = ["spybees"]
    vt = (f.get("vuln_type") or "").lower().replace(" ", "-")
    if vt:
        labels.append(f"vuln-{vt}")
    sev = (f.get("severity") or "").lower()
    if sev:
        labels.append(f"sev-{sev}")
    if f.get("exploited"):
        labels.append("exploited")
    cwe = f.get("cwe", "")
    if cwe:
        labels.append(cwe.lower())
    return labels


def _adf_para(*nodes) -> Dict:
    """Build an ADF paragraph; args can be plain strings or ADF text nodes."""
    content = []
    for n in nodes:
        if isinstance(n, dict):
            content.append(n)
        else:
            content.append({"type": "text", "text": str(n)})
    return {"type": "paragraph", "content": content}


def _adf_strong(text: str) -> Dict:
    return {
        "type": "text", "text": text,
        "marks": [{"type": "strong"}],
    }


def _adf_codeblock(code: str) -> Dict:
    return {
        "type": "codeBlock",
        "attrs": {"language": "shell"},
        "content": [{"type": "text", "text": code}],
    }


# ── Top-level save helper ─────────────────────────────────────────────────────

def save_extra_formats(campaign: Any, out_dir) -> Dict[str, str]:
    """Write PDF + Jira JSON next to the existing html/json reports.
    Returns {"pdf": path_or_'', "jira": path}.
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d_%H%M%S")
    base = f"vapt_{campaign.campaign_id[:8]}_{ts}"

    pdf_path = out_dir / f"{base}.pdf"
    jira_path = out_dir / f"{base}.jira.json"

    out: Dict[str, str] = {"pdf": "", "jira": ""}

    pdf = build_pdf_report(campaign, pdf_path)
    if pdf:
        out["pdf"] = pdf

    try:
        payload = build_jira_issues(campaign)
        jira_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        out["jira"] = str(jira_path)
    except Exception as exc:
        log.error("[report_exporters] jira export failed: %s", exc)

    return out
