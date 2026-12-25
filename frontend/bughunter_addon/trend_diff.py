"""Trend / diff — compare current campaign findings against prior runs.

Answers the question clients always ask: *"what's new, what got fixed,
what's still there compared to last quarter?"* Uses campaign_store history.

Entry point:
  compute_diff(current_campaign) → {
      "baseline_id":   "abc1234",         # previous campaign id, or ""
      "new":           [finding, ...],
      "fixed":         [finding, ...],
      "persistent":    [finding, ...],
      "summary":       {"new": N, "fixed": N, "persistent": N},
  }

Matching heuristic: two findings are "the same" when their (target,
normalised vuln_type, URL path minus querystring) tuple matches.
That's lenient enough that payload-only differences (?id=1 OR 1=1 vs
?id=2 UNION SELECT) don't look like separate issues, but strict enough
that different endpoints aren't merged.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

from . import campaign_store

log = logging.getLogger("trend_diff")


def _fingerprint(f: Dict, target: str = "") -> Tuple[str, str, str]:
    vt = (f.get("vuln_type") or "").lower().strip()
    # strip common classifier variants so "SQLi" and "sqli UNION-based" match
    for alias in ("sqli", "xss", "lfi", "rce", "ssrf", "xxe", "csrf",
                  "idor", "auth_bypass", "path_traversal",
                  "smb_rce", "smb_open_share", "snmp_default_community"):
        if alias in vt:
            vt = alias
            break
    url = f.get("url") or ""
    try:
        p = urlparse(url)
        path = p.path or ""
    except Exception:
        path = url
    tgt = target or (f.get("_target") or "")
    return (tgt, vt, path)


def _prior_campaigns_for(target_set: set, exclude_id: str) -> List[str]:
    """Return earliest-prior campaign IDs matching the current target set.
    We walk stored history newest-first and return the first campaign that
    shares at least one target."""
    out: List[str] = []
    for row in campaign_store.list_stored_campaigns(limit=50):
        if row["campaign_id"] == exclude_id:
            continue
        if row["status"] != "done":
            continue
        # Check whether any of its findings have a target in target_set
        findings = campaign_store.load_campaign_findings(row["campaign_id"])
        found_targets = {(f.get("_target") or "") for f in findings}
        if found_targets & target_set:
            out.append(row["campaign_id"])
            if out:
                return out  # stop at the most recent matching one
    return out


def compute_diff(campaign) -> Dict[str, Any]:
    """Compare current campaign's findings to the nearest prior one."""
    current_findings = []
    target_set = set()
    for ct in campaign.targets:
        target_set.add(ct.target)
        for f in ct.all_findings:
            current_findings.append({**f, "_target": ct.target})

    prior_ids = _prior_campaigns_for(target_set, exclude_id=campaign.campaign_id)
    if not prior_ids:
        return {
            "baseline_id": "",
            "new": current_findings,
            "fixed": [],
            "persistent": [],
            "summary": {"new": len(current_findings), "fixed": 0, "persistent": 0},
        }

    baseline_id = prior_ids[0]
    baseline_findings = campaign_store.load_campaign_findings(baseline_id)

    current_fps = {_fingerprint(f): f for f in current_findings}
    baseline_fps = {_fingerprint(f, f.get("_target", "")): f for f in baseline_findings}

    new_fps     = set(current_fps) - set(baseline_fps)
    fixed_fps   = set(baseline_fps) - set(current_fps)
    persist_fps = set(current_fps) & set(baseline_fps)

    return {
        "baseline_id": baseline_id,
        "new":        [current_fps[k]  for k in new_fps],
        "fixed":      [baseline_fps[k] for k in fixed_fps],
        "persistent": [current_fps[k]  for k in persist_fps],
        "summary": {
            "new":        len(new_fps),
            "fixed":      len(fixed_fps),
            "persistent": len(persist_fps),
        },
    }


def diff_prompt_section(diff: Dict) -> str:
    """Render a compact HTML block for the report."""
    if not diff.get("baseline_id"):
        return ""
    s = diff["summary"]
    rows = []
    rows.append(
        f'<div style="display:flex;gap:16px;flex-wrap:wrap;margin-bottom:12px">'
        f'<div><strong>New:</strong> <span style="color:#f85149">{s["new"]}</span></div>'
        f'<div><strong>Fixed:</strong> <span style="color:#2ea043">{s["fixed"]}</span></div>'
        f'<div><strong>Persistent:</strong> <span style="color:#d29922">{s["persistent"]}</span></div>'
        f'<div style="color:var(--muted);font-size:12px">baseline: {diff["baseline_id"][:8]}</div>'
        f'</div>'
    )
    import html as _h
    for label, color, items in (
        ("New",        "#f85149", diff["new"][:10]),
        ("Fixed",      "#2ea043", diff["fixed"][:10]),
        ("Persistent", "#d29922", diff["persistent"][:10]),
    ):
        if not items:
            continue
        rows.append(f'<h3 style="margin-top:14px;color:{color}">{label} ({len(items)})</h3>')
        rows.append('<ul style="margin:0 0 6px 20px;font-size:13px">')
        for f in items:
            rows.append(
                f'<li>[{_h.escape((f.get("severity") or "?").upper())}] '
                f'{_h.escape((f.get("vuln_type") or "?"))} — '
                f'<code>{_h.escape((f.get("url") or "?")[:120])}</code></li>'
            )
        rows.append('</ul>')
    return (
        '<h2>Trend vs Previous Campaign</h2>\n'
        '<div class="trend-block">\n' + "\n".join(rows) + "\n</div>"
    )
