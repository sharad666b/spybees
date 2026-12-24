"""Read Spybees scan reports — strictly read-only.

Walks `<frontend>/reports/*/report.json` and parses each into a normalized
dict. Tolerates missing fields, corrupt JSON, and permission errors so one
broken report never aborts an analysis.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Optional

from .config import SPYBEES_REPORTS_DIR, SEVERITY_ORDER


@dataclass
class Finding:
    severity: str
    title: str
    description: str
    module: str
    cvss_score: float
    cvss_vector: str
    confidence_score: int
    validation_status: str  # true_positive | false_positive | unverified
    verified: bool
    scanner_count: int
    correlated_modules: list[str]
    fingerprint: str
    timestamp: str
    status: str

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        return cls(
            severity=(d.get("severity") or "info").lower(),
            title=d.get("title") or "(no title)",
            description=d.get("description") or "",
            module=d.get("module") or "unknown",
            cvss_score=float(d.get("cvss_score") or 0.0),
            cvss_vector=d.get("cvss_vector") or "",
            confidence_score=int(d.get("confidence_score") or 0),
            validation_status=d.get("validation_status") or "unverified",
            verified=bool(d.get("verified")),
            scanner_count=int(d.get("scanner_count") or 0),
            correlated_modules=list(d.get("correlated_modules") or []),
            fingerprint=d.get("fingerprint") or "",
            timestamp=d.get("timestamp") or "",
            status=d.get("status") or "open",
        )


@dataclass
class Report:
    path: Path
    target: str
    profile: str
    start_time: str
    end_time: str
    duration: float
    findings: list[Finding] = field(default_factory=list)
    audit_profile_id: str = ""
    audit_profile_label: str = ""
    bulk_id: str = ""

    @property
    def report_dir_name(self) -> str:
        return self.path.parent.name

    def findings_by_severity(self) -> dict[str, list[Finding]]:
        out: dict[str, list[Finding]] = {k: [] for k in SEVERITY_ORDER}
        for f in self.findings:
            out.setdefault(f.severity, []).append(f)
        return out


def _parse_report_json(path: Path) -> Optional[Report]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None

    try:
        findings = [Finding.from_dict(f) for f in (data.get("findings") or [])]
        return Report(
            path=path,
            target=data.get("target") or "(unknown)",
            profile=data.get("profile") or "",
            start_time=data.get("start_time") or "",
            end_time=data.get("end_time") or "",
            duration=float(data.get("duration") or 0.0),
            findings=findings,
            audit_profile_id=data.get("audit_profile_id") or "",
            audit_profile_label=data.get("audit_profile_label") or "",
            bulk_id=data.get("bulk_id") or "",
        )
    except Exception:
        return None


_REPORT_DIR_SUFFIX_RE = re.compile(r"_\d{8}_\d{6}(?:_\d+)?$")


def _report_dir_matches_target(dir_name: str, target: str) -> bool:
    """Decide whether `dir_name` refers to a scan of `target`.

    Report dir format is `<hostname_or_ip>_YYYYMMDD_HHMMSS`. We strip the
    timestamp and compare the hostname part. Matching is:

      • Exact hostname match (preferred): `payment.fcappservices.in_...`
        matches `payment.fcappservices.in` but NOT
        `stagepayment.fcappservices.in` or `payment2.fcappservices.in`.
      • Hostname suffix / subdomain match: `api.example.com_...` matches
        a search for `example.com` (treating the search as a parent domain).
      • A naked substring match is only used when the search target has no
        dot (e.g. "firstcrylite") — the "I want anything containing this
        word" case.

    This prevents cross-target collisions like `payment.fcappservices.in`
    matching `stagepayment.fcappservices.in`.
    """
    t = (target or "").strip().lower()
    if not t:
        return True
    # strip scheme if someone passed a URL
    t = re.sub(r"^https?://", "", t).split("/")[0].split(":")[0]
    name = dir_name.lower()

    # Grab the hostname part of the dir name
    host = _REPORT_DIR_SUFFIX_RE.sub("", name)

    if "." in t:
        # Exact hostname match OR t is a domain-suffix of host
        if host == t:
            return True
        if host.endswith("." + t):   # api.example.com matches example.com
            return True
        return False
    else:
        # Keyword-style (no dot) — substring match is OK
        return t in host


def iter_reports(
    *,
    target_filter: Optional[str] = None,
    limit: Optional[int] = None,
    min_severity: Optional[str] = None,
    profile_id: Optional[str] = None,
    profile_label: Optional[str] = None,
) -> Iterator[Report]:
    """Yield parsed Reports, newest first. Only reads `report.json` per dir.

    Filters:
        target_filter   — hostname/substring match on the report dir name
                          (see `_report_dir_matches_target` for rules).
        profile_id      — exact match on `audit_profile_id`.
        profile_label   — substring match (case-insensitive) on `audit_profile_label`.
        min_severity    — drop findings below this level.
        limit           — stop after N matching reports.
    """
    root = Path(SPYBEES_REPORTS_DIR)
    if not root.is_dir():
        return
    min_rank = SEVERITY_ORDER.get((min_severity or "").lower(), -1)
    pid = (profile_id or "").strip() or None
    plabel = (profile_label or "").strip().lower() or None

    # listdir is 100x cheaper than Path.iterdir+stat on 12K dirs.
    try:
        names = os.listdir(root)
    except OSError:
        return
    # Dir names start with `host_YYYYMMDD_HHMMSS`, so lexicographic sort by
    # name is the right chronological ordering.
    names.sort(reverse=True)

    yielded = 0
    for name in names:
        if target_filter and not _report_dir_matches_target(name, target_filter):
            continue
        p = root / name / "report.json"
        if not p.is_file():
            continue
        r = _parse_report_json(p)
        if r is None:
            continue
        if pid and r.audit_profile_id != pid:
            continue
        if plabel and plabel not in r.audit_profile_label.lower():
            continue
        if min_rank > 0:
            r.findings = [
                f for f in r.findings
                if SEVERITY_ORDER.get(f.severity, 0) >= min_rank
            ]
        yield r
        yielded += 1
        if limit and yielded >= limit:
            return


def list_profiles(max_scan: int = 5000) -> list[dict]:
    """Return the distinct profiles seen in up to `max_scan` recent reports.

    Each entry: {id, label, reports, findings, latest_start_time}.
    Sorted by latest activity (most recent first).
    """
    root = Path(SPYBEES_REPORTS_DIR)
    if not root.is_dir():
        return []
    try:
        names = os.listdir(root)
    except OSError:
        return []
    names.sort(reverse=True)

    seen: dict[str, dict] = {}
    for i, name in enumerate(names):
        if i >= max_scan:
            break
        p = root / name / "report.json"
        if not p.is_file():
            continue
        r = _parse_report_json(p)
        if r is None:
            continue
        pid = r.audit_profile_id or "(no-profile)"
        entry = seen.setdefault(pid, {
            "id": pid,
            "label": r.audit_profile_label or "(unlabelled)",
            "reports": 0,
            "findings": 0,
            "latest_start_time": r.start_time,
        })
        entry["reports"] += 1
        entry["findings"] += len(r.findings)
        # keep the latest label we see (labels can be renamed over time)
        if r.audit_profile_label:
            entry["label"] = r.audit_profile_label
        if r.start_time and r.start_time > entry["latest_start_time"]:
            entry["latest_start_time"] = r.start_time

    return sorted(seen.values(), key=lambda e: e["latest_start_time"], reverse=True)


def collect_summary(
    reports: Iterable[Report],
) -> dict:
    """Aggregate counters across many reports."""
    total_reports = 0
    total_findings = 0
    by_sev: dict[str, int] = {}
    by_module: dict[str, int] = {}
    by_target: dict[str, int] = {}
    tp = fp = unv = 0

    for r in reports:
        total_reports += 1
        by_target[r.target] = by_target.get(r.target, 0) + len(r.findings)
        for f in r.findings:
            total_findings += 1
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_module[f.module] = by_module.get(f.module, 0) + 1
            if f.validation_status == "true_positive":
                tp += 1
            elif f.validation_status == "false_positive":
                fp += 1
            else:
                unv += 1

    return {
        "reports": total_reports,
        "findings": total_findings,
        "by_severity": by_sev,
        "by_module": by_module,
        "by_target_top20": sorted(
            by_target.items(), key=lambda kv: kv[1], reverse=True
        )[:20],
        "true_positive": tp,
        "false_positive": fp,
        "unverified": unv,
    }
