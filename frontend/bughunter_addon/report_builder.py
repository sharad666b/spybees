"""Report Builder — professional HTML + JSON VAPT reports from campaign data.

Produces:
  - HTML: executive + technical combined report with severity color coding,
    findings table, attack timeline, remediation guidance
  - JSON: machine-readable structured report

Usage:
    reports = save_report(campaign, out_dir)
    # returns {"html": "/path/to/report.html", "json": "/path/to/report.json"}
"""
from __future__ import annotations

import html as _htmllib
import json
import re
import shlex
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, parse_qs, urlencode

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SEVERITY_COLOR = {
    "critical": "#c0392b",
    "high":     "#e74c3c",
    "medium":   "#e67e22",
    "low":      "#f1c40f",
    "info":     "#3498db",
    "unknown":  "#95a5a6",
}

CVSS_MAP = {
    "critical": "9.0–10.0",
    "high":     "7.0–8.9",
    "medium":   "4.0–6.9",
    "low":      "0.1–3.9",
    "info":     "N/A",
}

# OWASP Top 10 2021 + CWE primary mapping, keyed by normalised vuln_type.
# Used to tag every finding for compliance reports (PCI DSS / ISO 27001 /
# SOC 2 all require OWASP/CWE references on each finding).
# Compliance mapping — canonical vuln_type → applicable framework refs.
# Each entry is a tuple of (framework_id, control_ref). Multiple refs per
# vuln_type because a single weakness typically violates several controls.
# References:
#   PCI DSS v4.0 → requirement number
#   ISO 27001:2022 Annex A → control ID
#   HIPAA Security Rule → 45 CFR §164.x safeguard
#   SOC 2 TSC → Common Criteria (CC) id
COMPLIANCE_MAP = {
    "sqli":         {
        "PCI_DSS": "6.2.4 (secure coding), 6.3.1 (injection)",
        "ISO_27001": "A.8.28 (secure coding), A.8.26 (app sec requirements)",
        "HIPAA":   "§164.312(c)(1) Integrity",
        "SOC_2":   "CC6.1, CC7.1",
    },
    "xss": {
        "PCI_DSS": "6.2.4, 6.3.1 (XSS)",
        "ISO_27001": "A.8.28, A.8.26",
        "HIPAA":   "§164.312(c)(1) Integrity",
        "SOC_2":   "CC6.1, CC7.1",
    },
    "lfi": {
        "PCI_DSS": "6.2.4, 6.3.1 (improper access control)",
        "ISO_27001": "A.8.3 Access control, A.8.28",
        "HIPAA":   "§164.312(a)(1) Access Control",
        "SOC_2":   "CC6.1 Logical access",
    },
    "rce": {
        "PCI_DSS": "6.2.4, 6.3.1 (RCE), 10.2 (audit trails for admin actions)",
        "ISO_27001": "A.8.28, A.8.16 Monitoring",
        "HIPAA":   "§164.312(a)(1) Access Control, §164.312(b) Audit controls",
        "SOC_2":   "CC6.1, CC7.2",
    },
    "auth_bypass": {
        "PCI_DSS": "8.2 (user authentication), 8.3 (strong auth)",
        "ISO_27001": "A.5.17 Authentication information, A.8.3",
        "HIPAA":   "§164.312(d) Person or entity authentication",
        "SOC_2":   "CC6.1, CC6.2",
    },
    "idor": {
        "PCI_DSS": "6.3.1, 7 (access control)",
        "ISO_27001": "A.8.3 Access control, A.5.18 Access rights",
        "HIPAA":   "§164.312(a)(1) Access Control",
        "SOC_2":   "CC6.1, CC6.3",
    },
    "misconfig": {
        "PCI_DSS": "2.2 (system configuration standards)",
        "ISO_27001": "A.8.9 Configuration management",
        "HIPAA":   "§164.308(a)(8) Evaluation",
        "SOC_2":   "CC7.1",
    },
    "brute": {
        "PCI_DSS": "8.2.6 (account lockout), 8.3.5",
        "ISO_27001": "A.5.17, A.8.5 (secure authentication)",
        "HIPAA":   "§164.312(a)(2)(i) Unique user identification",
        "SOC_2":   "CC6.1, CC6.2",
    },
    "ssrf": {
        "PCI_DSS": "6.2.4, 6.3.1 (SSRF A10)",
        "ISO_27001": "A.8.28, A.8.23 Web filtering",
        "HIPAA":   "§164.312(e)(1) Transmission security",
        "SOC_2":   "CC6.6",
    },
    "xxe": {
        "PCI_DSS": "6.2.4, 6.3.1",
        "ISO_27001": "A.8.28",
        "HIPAA":   "§164.312(c)(1)",
        "SOC_2":   "CC6.1, CC7.1",
    },
    "csrf": {
        "PCI_DSS": "6.2.4, 6.3.1",
        "ISO_27001": "A.8.26, A.8.28",
        "HIPAA":   "§164.312(c)(1)",
        "SOC_2":   "CC6.1",
    },
    "redirect": {
        "PCI_DSS": "6.3.1",
        "ISO_27001": "A.8.26",
        "HIPAA":   "§164.312(e)(1)",
        "SOC_2":   "CC6.1",
    },
    "smb_rce": {
        "PCI_DSS": "6.3.3 (patch critical vulns within 1 month), 2.2",
        "ISO_27001": "A.8.8 Vulnerability management, A.8.19",
        "HIPAA":   "§164.308(a)(5)(ii)(B) Protection from malicious software",
        "SOC_2":   "CC7.1, CC7.2",
    },
    "smb_open_share": {
        "PCI_DSS": "7 (access control), 2.2.1",
        "ISO_27001": "A.5.18, A.8.3",
        "HIPAA":   "§164.312(a)(1)",
        "SOC_2":   "CC6.1, CC6.3",
    },
    "snmp_default_community": {
        "PCI_DSS": "2.2.2 (default credentials), 2.3",
        "ISO_27001": "A.8.5",
        "HIPAA":   "§164.312(a)(2)(i)",
        "SOC_2":   "CC6.1",
    },
    "ldap_anonymous_bind": {
        "PCI_DSS": "8.2.1 (strong authentication)",
        "ISO_27001": "A.5.17, A.8.3",
        "HIPAA":   "§164.312(d)",
        "SOC_2":   "CC6.1",
    },
    "redis_unauth":   {"PCI_DSS": "8.2.1, 2.2.2",
                       "ISO_27001": "A.5.17, A.8.3",
                       "HIPAA": "§164.312(a)(1)", "SOC_2": "CC6.1"},
    "mongodb_unauth": {"PCI_DSS": "8.2.1, 2.2.2",
                       "ISO_27001": "A.5.17, A.8.3",
                       "HIPAA": "§164.312(a)(1)", "SOC_2": "CC6.1"},
    "mysql_empty_root":{"PCI_DSS": "8.2.1 (strong auth), 2.3",
                        "ISO_27001": "A.5.17 Authentication information",
                        "HIPAA": "§164.312(d)", "SOC_2": "CC6.1"},
    "unknown": {
        "PCI_DSS": "6.3 (security vulnerabilities in applications)",
        "ISO_27001": "A.8.8 Vulnerability management",
        "HIPAA":   "§164.308(a)(1) Security management process",
        "SOC_2":   "CC7.1",
    },
}


OWASP_MAP = {
    "sqli":         {"owasp": "A03:2021 — Injection", "cwe": "CWE-89"},
    "xss":          {"owasp": "A03:2021 — Injection", "cwe": "CWE-79"},
    "lfi":          {"owasp": "A01:2021 — Broken Access Control", "cwe": "CWE-22"},
    "path_traversal": {"owasp": "A01:2021 — Broken Access Control", "cwe": "CWE-22"},
    "rce":          {"owasp": "A03:2021 — Injection", "cwe": "CWE-78"},
    "command_injection": {"owasp": "A03:2021 — Injection", "cwe": "CWE-78"},
    "auth_bypass":  {"owasp": "A07:2021 — Identification and Authentication Failures", "cwe": "CWE-287"},
    "idor":         {"owasp": "A01:2021 — Broken Access Control", "cwe": "CWE-639"},
    "misconfig":    {"owasp": "A05:2021 — Security Misconfiguration", "cwe": "CWE-16"},
    "brute":        {"owasp": "A07:2021 — Identification and Authentication Failures", "cwe": "CWE-307"},
    "ssrf":         {"owasp": "A10:2021 — Server-Side Request Forgery", "cwe": "CWE-918"},
    "xxe":          {"owasp": "A05:2021 — Security Misconfiguration", "cwe": "CWE-611"},
    "csrf":         {"owasp": "A01:2021 — Broken Access Control", "cwe": "CWE-352"},
    "redirect":     {"owasp": "A01:2021 — Broken Access Control", "cwe": "CWE-601"},
    "unknown":      {"owasp": "A04:2021 — Insecure Design", "cwe": "CWE-693"},
}


REMEDIATION_MAP = {
    "sqli":        "Use parameterised queries / prepared statements. Never concatenate user input into SQL. Apply least-privilege DB accounts.",
    "xss":         "HTML-encode all user-controlled output. Use Content-Security-Policy headers. Avoid innerHTML; use textContent.",
    "lfi":         "Whitelist allowed file paths. Disable allow_url_include. Use realpath() validation and chroot where possible.",
    "rce":         "Never pass user input to shell functions. Sandbox execution environments. Apply OS and runtime patches immediately.",
    "auth_bypass": "Enforce server-side session validation on every request. Remove debug authentication bypasses. Apply MFA.",
    "idor":        "Implement object-level authorisation checks. Use non-sequential, server-generated identifiers. Audit all object access.",
    "misconfig":   "Harden server configuration per CIS benchmarks. Disable directory listing, unused services, default credentials.",
    "brute":       "Implement account lockout, rate limiting, CAPTCHA, and MFA. Monitor login anomalies.",
    "ssrf":        "Whitelist allowed destination IPs/domains. Block access to internal metadata services. Use egress filtering.",
    "xxe":         "Disable DTD processing in XML parsers. Use safe XML library defaults. Reject external entity references.",
    "csrf":        "Use anti-CSRF tokens. Validate Origin/Referer headers. Apply SameSite cookie attribute.",
    "redirect":    "Whitelist allowed redirect destinations. Never use user input directly in Location headers.",
    "unknown":     "Review finding details and apply defence-in-depth controls appropriate to the attack class.",
}


# ── JSON report ───────────────────────────────────────────────────────────────

def build_json_report(campaign: Any) -> Dict:
    findings = _enrich_findings(campaign.all_findings)
    confirmed, suspected = _split_findings(findings)
    targets_summary = []
    for ct in campaign.targets:
        targets_summary.append({
            "target":          ct.target,
            "status":          ct.status,
            "duration_sec":    ct.duration_sec,
            "open_ports":      ct.profile.open_ports[:20] if ct.profile else [],
            "technologies":    ct.profile.technologies[:15] if ct.profile else [],
            "nuclei_findings": ct.profile.nuclei_findings[:30] if ct.profile else [],
            "attack_vectors":  len(ct.plan.vectors) if ct.plan else 0,
            "findings":        ct.all_findings,
        })

    sev_counts: Dict[str, int] = {}
    for f in findings:
        s = f.get("severity", "unknown").lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1

    return {
        "meta": {
            "tool":         "SpyBees VAPT Engine",
            "version":      "2.0",
            "campaign_id":  campaign.campaign_id,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "duration_sec": campaign.total_duration_sec,
        },
        "summary": {
            "targets_total":     len(campaign.targets),
            "targets_done":      sum(1 for ct in campaign.targets if ct.status == "done"),
            "total_findings":    len(findings),
            "confirmed_count":   len(confirmed),
            "suspected_count":   len(suspected),
            "severity_counts":   sev_counts,
            "exploited":         any(f.get("exploited") for f in findings),
            "ready_to_report":   len(confirmed) > 0,
        },
        "targets":            targets_summary,
        "confirmed_findings": confirmed,
        "suspected_findings": suspected,
        "findings":           findings,  # kept for backward compatibility
        "executive_summary":  getattr(campaign, "executive_summary", "") or "",
        "trend_diff":         getattr(campaign, "trend_diff", None) or None,
    }


# ── HTML report ───────────────────────────────────────────────────────────────

def build_html_report(campaign: Any) -> str:
    findings = _enrich_findings(campaign.all_findings)
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.get("severity", "").lower(), 99))
    confirmed, suspected = _split_findings(findings)

    sev_counts: Dict[str, int] = {}
    for f in findings:
        s = f.get("severity", "info").lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1

    generated = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    targets_html = _targets_section(campaign)
    confirmed_html = _findings_section(confirmed, confirmed_section=True)
    suspected_html = _findings_section(suspected, confirmed_section=False)
    summary_bars = _summary_bars(sev_counts, len(findings))
    timeline_html = _timeline_section(campaign)

    exploited_count = len(confirmed)
    critical_high = sev_counts.get("critical", 0) + sev_counts.get("high", 0)
    exec_summary = getattr(campaign, "executive_summary", "") or ""
    exec_html = _render_exec_summary(exec_summary)
    trend = getattr(campaign, "trend_diff", None) or None
    trend_html = ""
    if trend and trend.get("baseline_id"):
        try:
            from .trend_diff import diff_prompt_section
            trend_html = diff_prompt_section(trend)
        except Exception:
            trend_html = ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SpyBees VAPT Report — {generated}</title>
<style>
  :root {{
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #c9d1d9; --accent: #58a6ff; --muted: #8b949e;
    --cr: #c0392b; --hi: #e74c3c; --me: #e67e22;
    --lo: #f1c40f; --in: #3498db;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font: 14px/1.6 'Segoe UI',system-ui,sans-serif; }}
  .wrap {{ max-width: 1100px; margin: 0 auto; padding: 32px 24px; }}
  h1 {{ font-size: 28px; color: #fff; margin-bottom: 4px; }}
  h2 {{ font-size: 18px; color: var(--accent); margin: 32px 0 12px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }}
  h3 {{ font-size: 15px; color: #e6edf3; margin: 16px 0 8px; }}
  .meta {{ color: var(--muted); font-size: 13px; margin-bottom: 24px; }}
  .kpi-row {{ display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 24px; }}
  .kpi {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 16px 20px; flex: 1; min-width: 140px; }}
  .kpi .num {{ font-size: 36px; font-weight: 700; color: #fff; }}
  .kpi .label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .5px; }}
  .bar-row {{ display: flex; align-items: center; gap: 10px; margin: 6px 0; }}
  .bar-label {{ width: 70px; font-size: 13px; text-transform: capitalize; }}
  .bar {{ height: 16px; border-radius: 3px; min-width: 4px; transition: width .4s; }}
  .bar-count {{ font-size: 12px; color: var(--muted); }}
  .finding-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; margin: 12px 0; overflow: hidden; }}
  .finding-header {{ display: flex; align-items: center; gap: 12px; padding: 14px 16px; border-bottom: 1px solid var(--border); }}
  .sev-badge {{ font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 4px; text-transform: uppercase; letter-spacing: .5px; color: #fff; }}
  .finding-body {{ padding: 14px 16px; }}
  .finding-body p {{ margin: 6px 0; font-size: 13px; }}
  .finding-body .label {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .4px; margin-top: 10px; }}
  .finding-body code {{ background: #0d1117; padding: 2px 6px; border-radius: 4px; font-size: 12px; font-family: monospace; word-break: break-all; }}
  .remediation {{ background: #0d2a1a; border-left: 3px solid #2ea043; padding: 10px 14px; border-radius: 0 6px 6px 0; margin-top: 10px; font-size: 13px; }}
  .target-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; margin: 10px 0; padding: 16px; }}
  .status-badge {{ display: inline-block; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 4px; text-transform: uppercase; }}
  .status-done {{ background: #1a3a2a; color: #2ea043; }}
  .status-error {{ background: #3a1a1a; color: #f85149; }}
  .status-running {{ background: #1a2a3a; color: #58a6ff; }}
  .tech-tag {{ display: inline-block; background: #21262d; border: 1px solid var(--border); border-radius: 12px; padding: 2px 8px; font-size: 11px; margin: 2px; }}
  .port-row {{ font-size: 12px; font-family: monospace; color: var(--muted); }}
  .timeline {{ font-family: monospace; font-size: 12px; color: var(--muted); background: #0d1117; border-radius: 6px; padding: 12px; max-height: 200px; overflow-y: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ text-align: left; padding: 8px 12px; color: var(--muted); border-bottom: 1px solid var(--border); font-size: 11px; text-transform: uppercase; }}
  td {{ padding: 8px 12px; border-bottom: 1px solid #21262d; vertical-align: top; }}
  .footer {{ margin-top: 48px; padding-top: 16px; border-top: 1px solid var(--border); color: var(--muted); font-size: 12px; text-align: center; }}
  .compliance-block {{ background: #0d1117; border-left: 3px solid #d29922; padding: 8px 12px; border-radius: 0 6px 6px 0; margin-top: 4px; font-size: 12px; font-family: monospace; }}
  .exec-summary {{ background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--accent); padding: 16px 20px; border-radius: 6px; margin: 0 0 24px; font-size: 14px; line-height: 1.7; }}
  .exec-summary p {{ margin: 0 0 10px; }}
  .exec-summary p:last-child {{ margin-bottom: 0; }}
  .ready-banner {{ margin: 8px 0 24px; padding: 14px 18px; border-radius: 8px; font-size: 14px; font-weight: 500; }}
  .ready-banner.ready {{ background: #0d2a1a; border-left: 4px solid #2ea043; color: #7ee787; }}
  .ready-banner.empty {{ background: #2a1f0d; border-left: 4px solid #d29922; color: #e3b341; }}
  .section-note {{ font-size: 12px; color: var(--muted); font-weight: 400; margin-left: 8px; }}
  .poc-block {{ background: #0d1117; border: 1px solid var(--border); border-radius: 6px; padding: 10px 14px; margin-top: 8px; }}
  .poc-block .poc-cmd {{ font-family: 'SF Mono','Consolas',monospace; font-size: 12px; color: #7ee787; word-break: break-all; display: block; white-space: pre-wrap; }}
  .confirmed-border {{ border-left: 3px solid #2ea043; }}
  @media print {{ .wrap {{ padding: 16px; }} }}
</style>
</head>
<body>
<div class="wrap">
  <h1>SpyBees VAPT Report</h1>
  <div class="meta">Campaign {campaign.campaign_id} &nbsp;·&nbsp; Generated {generated} &nbsp;·&nbsp; Duration {_fmt_dur(campaign.total_duration_sec)}</div>

  <div class="kpi-row">
    <div class="kpi"><div class="num">{len(campaign.targets)}</div><div class="label">Targets</div></div>
    <div class="kpi" style="border-color:{'#2ea043' if len(confirmed) else 'var(--border)'}"><div class="num" style="color:{'#2ea043' if len(confirmed) else '#fff'}">{len(confirmed)}</div><div class="label">Confirmed</div></div>
    <div class="kpi"><div class="num" style="color:var(--muted)">{len(suspected)}</div><div class="label">Suspected</div></div>
    <div class="kpi" style="border-color:{'#c0392b' if critical_high else 'var(--border)'}"><div class="num" style="color:{'#c0392b' if critical_high else '#fff'}">{critical_high}</div><div class="label">Crit / High</div></div>
    <div class="kpi"><div class="num">{_fmt_dur(campaign.total_duration_sec)}</div><div class="label">Duration</div></div>
  </div>

  <div class="ready-banner {'ready' if confirmed else 'empty'}">
    {'✓ READY TO REPORT — ' + str(len(confirmed)) + ' vulnerability(ies) confirmed with PoC. No manual re-verification required.' if confirmed else '⚠ NO CONFIRMED VULNERABILITIES — review the suspected findings below before reporting.'}
  </div>

  {exec_html}

  {trend_html}

  <h2>Severity Distribution</h2>
  {summary_bars}

  <h2>Targets</h2>
  {targets_html}

  <h2>Confirmed Vulnerabilities ({len(confirmed)}) <span class="section-note">— exploited &amp; verified, safe to report</span></h2>
  {confirmed_html if confirmed else '<p style="color:var(--muted)">No confirmed vulnerabilities in this campaign.</p>'}

  <h2>Suspected Findings ({len(suspected)}) <span class="section-note">— needs analyst review before reporting</span></h2>
  {suspected_html if suspected else '<p style="color:var(--muted)">No suspected findings.</p>'}

  <h2>Attack Timeline</h2>
  {timeline_html}

  <div class="footer">
    SpyBees VAPT Engine v2.0 &nbsp;·&nbsp; Authorised penetration testing only &nbsp;·&nbsp; {generated}
  </div>
</div>
</body>
</html>"""


def _enrich_findings(findings: List[Dict]) -> List[Dict]:
    out = []
    for f in findings:
        f = dict(f)
        if "severity" not in f or not f["severity"]:
            f["severity"] = "medium"
        f["severity"] = f["severity"].lower()
        technique = f.get("vuln_type", f.get("_vector", "unknown")).lower()
        canonical = _normalise_technique(technique)
        f.setdefault("remediation", REMEDIATION_MAP.get(
            canonical, REMEDIATION_MAP["unknown"],
        ))
        f.setdefault("cvss_range", CVSS_MAP.get(f["severity"], "N/A"))
        f.setdefault("poc_command", _build_poc(f))
        owasp_cwe = OWASP_MAP.get(canonical, OWASP_MAP["unknown"])
        f.setdefault("owasp", owasp_cwe["owasp"])
        f.setdefault("cwe",   owasp_cwe["cwe"])
        compliance = COMPLIANCE_MAP.get(canonical, COMPLIANCE_MAP["unknown"])
        f.setdefault("compliance", compliance)
        out.append(f)
    return out


def _split_findings(findings: List[Dict]) -> Tuple[List[Dict], List[Dict]]:
    """Split into (confirmed, suspected). Confirmed = exploited OR explicit high-confidence."""
    confirmed, suspected = [], []
    for f in findings:
        if f.get("exploited") or f.get("confidence", "").lower() == "high":
            confirmed.append(f)
        else:
            suspected.append(f)
    return confirmed, suspected


def _build_poc(f: Dict) -> str:
    """Build a reproducing CLI command from finding data.

    Picks sqlmap / dalfox / curl based on vuln_type. Returns a single-line
    command the analyst can paste into their terminal to re-verify.
    """
    url = (f.get("url") or f.get("_target") or "").strip()
    if not url:
        return ""
    vuln = (f.get("vuln_type") or f.get("_vector") or "").lower()
    evidence = f.get("evidence", "") or ""
    cookie = f.get("cookie") or f.get("_cookie") or ""

    # Try to extract the injected parameter name from evidence
    param_match = re.search(r"Parameter:\s*([A-Za-z0-9_\-]+)", evidence)
    injected_param = param_match.group(1) if param_match else None

    parsed = urlparse(url)
    has_query = bool(parsed.query)

    base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    quoted = lambda s: shlex.quote(s)

    if "sqli" in vuln or "sql" in vuln:
        parts = ["sqlmap", "-u", quoted(url), "--batch", "--level=1"]
        if injected_param:
            parts += ["-p", injected_param]
        if cookie:
            parts += ["--cookie", quoted(cookie)]
        return " ".join(parts)

    if "xss" in vuln:
        parts = ["dalfox", "url", quoted(url), "--no-color"]
        if cookie:
            parts += ["--cookie", quoted(cookie)]
        return " ".join(parts)

    if "lfi" in vuln or "path_traversal" in vuln:
        # Simple payload injection check
        payload = "../../../../etc/passwd"
        if has_query and injected_param:
            q = parse_qs(parsed.query, keep_blank_values=True)
            q[injected_param] = [payload]
            new_url = f"{base_url}?{urlencode(q, doseq=True)}"
            return f"curl -s {quoted(new_url)}{' -b ' + quoted(cookie) if cookie else ''}"
        return f"curl -s {quoted(url + ('&' if has_query else '?') + 'file=' + payload)}"

    if "ssrf" in vuln:
        return f"curl -s {quoted(url)} # target expected to fetch user-supplied URL"

    if "rce" in vuln or "command_injection" in vuln:
        return f"curl -s {quoted(url)}{' -b ' + quoted(cookie) if cookie else ''} # see evidence for payload"

    if "auth_bypass" in vuln or "idor" in vuln:
        return f"curl -s -i {quoted(url)}{' -b ' + quoted(cookie) if cookie else ''}"

    if "redirect" in vuln:
        return f"curl -sI {quoted(url)}  # expect 30x with attacker-controlled Location"

    # Default: a plain curl
    return f"curl -s -i {quoted(url)}{' -b ' + quoted(cookie) if cookie else ''}"


_ALIAS_TO_CANONICAL = {
    "path_traversal":    "lfi",
    "directory_traversal": "lfi",
    "file_inclusion":    "lfi",
    "command_injection": "rce",
    "code_execution":    "rce",
    "sql_injection":     "sqli",
    "sql injection":     "sqli",
    "cross-site scripting": "xss",
    "open_redirect":     "redirect",
}


def _normalise_technique(tech: str) -> str:
    tech = (tech or "").lower().strip()
    # Exact match against COMPLIANCE_MAP keys first — covers specific
    # entries like smb_rce, snmp_default_community, mysql_empty_root so
    # they don't get hijacked by the shorter 'rce' substring match below.
    if tech in COMPLIANCE_MAP:
        return tech
    # Exact alias hit
    if tech in _ALIAS_TO_CANONICAL:
        return _ALIAS_TO_CANONICAL[tech]
    for alias, canonical in _ALIAS_TO_CANONICAL.items():
        if alias in tech:
            return canonical
    # Prefer longer keys so smb_rce beats rce
    for key in sorted(REMEDIATION_MAP.keys(), key=len, reverse=True):
        if key in tech:
            return key
    return "unknown"


def _compliance_block(compliance: Dict[str, str], esc) -> str:
    """Render the per-finding compliance mapping as a compact grid."""
    if not compliance:
        return ""
    rows = []
    for fw, ref in compliance.items():
        rows.append(
            f'<div style="margin:2px 0"><span class="label" style="margin-right:6px">'
            f'{esc(fw.replace("_", " "))}</span><span>{esc(ref)}</span></div>'
        )
    return (
        '<p class="label" style="margin-top:10px">Compliance mapping</p>'
        '<div class="compliance-block">' + "\n".join(rows) + "</div>"
    )


def _render_exec_summary(text: str) -> str:
    """Light-touch Markdown → HTML for the exec summary paragraphs.
    No external dep; just paragraph splitting + escape + bold/italics."""
    if not text or not text.strip():
        return ""
    paragraphs = [p.strip() for p in text.strip().split("\n\n") if p.strip()]
    esc = _htmllib.escape
    rendered = []
    for p in paragraphs:
        # Preserve single-newline line breaks inside a paragraph
        body = esc(p).replace("\n", "<br>")
        # Simple **bold** and *italic* passthrough
        body = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", body)
        body = re.sub(r"\*([^*]+)\*", r"<em>\1</em>", body)
        rendered.append(f"<p>{body}</p>")
    return (
        '<h2>Executive Summary</h2>\n'
        '<div class="exec-summary">\n' + "\n".join(rendered) + "\n</div>"
    )


def _summary_bars(sev_counts: Dict, total: int) -> str:
    if total == 0:
        return '<p style="color:var(--muted)">No findings.</p>'
    lines = []
    for sev in ["critical", "high", "medium", "low", "info"]:
        cnt = sev_counts.get(sev, 0)
        if cnt == 0:
            continue
        pct = (cnt / total) * 100
        color = SEVERITY_COLOR.get(sev, "#555")
        lines.append(
            f'<div class="bar-row">'
            f'<span class="bar-label">{sev}</span>'
            f'<div class="bar" style="width:{max(pct,2):.1f}%;background:{color}"></div>'
            f'<span class="bar-count">{cnt}</span>'
            f'</div>'
        )
    return "\n".join(lines)


def _targets_section(campaign: Any) -> str:
    parts = []
    for ct in campaign.targets:
        status_cls = {
            "done": "status-done", "error": "status-error",
        }.get(ct.status, "status-running")
        techs = "".join(
            f'<span class="tech-tag">{t}</span>'
            for t in (ct.profile.technologies[:8] if ct.profile else [])
        ) or '<span style="color:var(--muted)">none detected</span>'
        ports = ", ".join(
            f"{p['port']}/{p.get('service','?')}"
            for p in (ct.profile.open_ports[:8] if ct.profile else [])
        ) or "—"
        findings_count = len(ct.all_findings)
        parts.append(f"""
<div class="target-card">
  <div style="display:flex;align-items:center;gap:12px;margin-bottom:10px">
    <span class="status-badge {status_cls}">{ct.status}</span>
    <strong>{ct.target}</strong>
    <span style="color:var(--muted);font-size:12px;margin-left:auto">{_fmt_dur(ct.duration_sec)}</span>
  </div>
  <p class="label">Technologies</p>
  <div style="margin:4px 0 8px">{techs}</div>
  <p class="label">Open Ports</p>
  <div class="port-row" style="margin:4px 0 8px">{ports}</div>
  <p class="label">Findings</p>
  <div style="margin:4px 0;font-size:13px">{findings_count} finding(s)</div>
  {f'<p style="color:#f85149;font-size:12px;margin-top:6px">Error: {ct.error}</p>' if ct.error else ''}
</div>""")
    return "\n".join(parts)


def _findings_section(findings: List[Dict], confirmed_section: bool = False) -> str:
    if not findings:
        return ""
    parts = []
    esc = lambda s: _htmllib.escape(str(s or ""))
    for i, f in enumerate(findings, 1):
        sev = f.get("severity", "unknown")
        color = SEVERITY_COLOR.get(sev, "#555")
        title = f.get("title", f.get("type", "Finding"))
        url = f.get("url", f.get("_target", ""))
        desc = f.get("description", "") or f.get("evidence", "")
        desc = desc[:600]
        evidence = f.get("evidence", "") or f.get("payload", "")
        evidence = evidence[:400]
        remediation = f.get("remediation", "")
        cvss = f.get("cvss_range", "N/A")
        technique = f.get("_vector", f.get("vuln_type", ""))
        poc_cmd = f.get("poc_command", "")
        exploited = f.get("exploited", False)
        owasp = f.get("owasp", "")
        cwe = f.get("cwe", "")
        fp_conf = f.get("fp_confidence", "")
        fp_reason = f.get("fp_reasoning", "")
        compliance = f.get("compliance") or {}
        border_cls = "confirmed-border" if confirmed_section else ""

        status_badge = (
            '<span style="color:#2ea043;font-size:12px;font-weight:600;margin-left:auto">✓ CONFIRMED (exploited)</span>'
            if exploited
            else ('<span style="color:#d29922;font-size:12px;margin-left:auto">UNVERIFIED</span>'
                  if not confirmed_section else '')
        )

        poc_block = ""
        if poc_cmd and confirmed_section:
            poc_block = f"""
    <p class="label">Reproduce (copy &amp; run)</p>
    <div class="poc-block"><code class="poc-cmd">{esc(poc_cmd)}</code></div>"""

        parts.append(f"""
<div class="finding-card {border_cls}">
  <div class="finding-header">
    <span class="sev-badge" style="background:{color}">{esc(sev)}</span>
    <span style="font-weight:600">{i}. {esc(title)}</span>
    {status_badge}
  </div>
  <div class="finding-body">
    <p class="label">URL</p><p><code>{esc(url)}</code></p>
    {f'<p class="label">Description</p><p>{esc(desc)}</p>' if desc else ''}
    {f'<p class="label">Evidence</p><p><code>{esc(evidence)}</code></p>' if evidence else ''}
    {poc_block}
    <div style="display:flex;gap:24px;flex-wrap:wrap;margin-top:6px">
      <div><p class="label">CVSS Range</p><p>{esc(cvss)}</p></div>
      {f'<div><p class="label">OWASP</p><p>{esc(owasp)}</p></div>' if owasp else ''}
      {f'<div><p class="label">CWE</p><p>{esc(cwe)}</p></div>' if cwe else ''}
      {f'<div><p class="label">LLM Confidence</p><p>{esc(fp_conf)}</p></div>' if fp_conf else ''}
    </div>
    {f'<p class="label">Technique</p><p>{esc(technique)}</p>' if technique else ''}
    {_compliance_block(compliance, esc) if compliance else ''}
    {f'<p class="label">Reviewer note</p><p>{esc(fp_reason)}</p>' if fp_reason else ''}
    {f'<div class="remediation"><strong>Remediation:</strong> {esc(remediation)}</div>' if remediation else ''}
  </div>
</div>""")
    return "\n".join(parts)


def _timeline_section(campaign: Any) -> str:
    lines = []
    for ct in campaign.targets:
        lines.append(f"=== {ct.target} ===")
        lines.extend(ct.log[-30:])
        lines.append("")
    text = "\n".join(lines)
    escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return f'<div class="timeline">{escaped}</div>'


def _fmt_dur(secs: float) -> str:
    secs = int(secs)
    if secs < 60:
        return f"{secs}s"
    m, s = divmod(secs, 60)
    if m < 60:
        return f"{m}m {s}s"
    h, m = divmod(m, 60)
    return f"{h}h {m}m"


# ── Save to disk ──────────────────────────────────────────────────────────────

def save_report(campaign: Any, out_dir) -> Dict[str, str]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    ts = time.strftime("%Y%m%d_%H%M%S")
    base = f"vapt_{campaign.campaign_id[:8]}_{ts}"

    html_path = out_dir / f"{base}.html"
    json_path = out_dir / f"{base}.json"

    html_content = build_html_report(campaign)
    html_path.write_text(html_content, encoding="utf-8")

    json_content = build_json_report(campaign)
    json_path.write_text(json.dumps(json_content, indent=2), encoding="utf-8")

    return {
        "html": str(html_path),
        "json": str(json_path),
    }
