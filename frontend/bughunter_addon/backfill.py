"""Walk Spybees' reports directory and ingest every finding into findings_db.

Idempotent — re-running after new scans ingests only the new reports (and
re-ingesting the same report is a no-op thanks to the UNIQUE index on
(fingerprint, report_dir) in the observations table).

Usage from CLI:
    python -m bughunter_addon.backfill [--limit N] [--target SUBSTR]

Usage from code:
    from bughunter_addon.backfill import backfill_all
    backfill_all(progress=print)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Callable, Optional

from . import findings_db
from .config import SPYBEES_REPORTS_DIR


def _iter_report_dirs(root: Path, target_filter: Optional[str] = None):
    """Yield (name, path_to_report.json) for every report directory."""
    try:
        names = os.listdir(root)
    except OSError:
        return
    names.sort(reverse=True)   # newest first
    for name in names:
        if target_filter and target_filter.lower() not in name.lower():
            continue
        p = root / name / "report.json"
        if p.is_file():
            yield name, p


def backfill_all(
    *,
    limit: Optional[int] = None,
    target_filter: Optional[str] = None,
    progress: Optional[Callable[[str], None]] = None,
) -> dict:
    """Walk every report and ingest. Returns summary stats."""
    findings_db.init_db()

    root = Path(SPYBEES_REPORTS_DIR)
    if not root.is_dir():
        return {"error": f"reports dir not found: {root}"}

    t0 = time.time()
    scanned = 0
    ingested_reports = 0
    new_findings = 0
    existing_findings = 0
    new_observations = 0
    errors = 0

    for name, path in _iter_report_dirs(root, target_filter=target_filter):
        if limit and scanned >= limit:
            break
        scanned += 1
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                report = json.load(fh)
        except (OSError, json.JSONDecodeError):
            errors += 1
            continue
        try:
            summary = findings_db.ingest_report(name, report)
        except Exception:
            errors += 1
            continue
        ingested_reports += 1
        new_findings += summary["new"]
        existing_findings += summary["existing"]
        new_observations += summary["observations_new"]

        if progress and scanned % 100 == 0:
            progress(
                f"[backfill] {scanned} reports scanned, "
                f"{new_findings} new findings, {existing_findings} dedup-merged, "
                f"{new_observations} new observations, {errors} errors"
            )

    findings_db.mark_backfill_complete(ingested_reports, new_findings + existing_findings)

    # Epic D: now that the corpus is loaded (or refreshed), recompute states
    # for every target — new/recurring/resolved/regression.
    if progress:
        progress("[backfill] computing finding states per target…")
    try:
        state_result = findings_db.compute_states_all_targets(progress=progress)
    except Exception as e:
        state_result = {"error": str(e)}

    dt = time.time() - t0
    result = {
        "duration_sec": round(dt, 1),
        "reports_scanned": scanned,
        "reports_ingested": ingested_reports,
        "new_findings": new_findings,
        "existing_findings_merged": existing_findings,
        "new_observations": new_observations,
        "errors": errors,
        "states": state_result,
    }
    if progress:
        progress(f"[backfill] done in {dt:.1f}s · {result}")
    return result


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="bughunter_addon.backfill",
                                  description="Ingest Spybees reports into bughunter_findings.db")
    ap.add_argument("--limit", type=int, help="process at most N reports (newest first)")
    ap.add_argument("--target", help="substring filter on report dir name")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    r = backfill_all(
        limit=args.limit,
        target_filter=args.target,
        progress=(None if args.quiet else (lambda s: print(s, file=sys.stderr))),
    )
    print(json.dumps(r, indent=2))
    return 0 if not r.get("error") else 2


if __name__ == "__main__":
    sys.exit(main())
