"""
CSV export utilities.
Exports findings to  ai_copilot/exports/{domain}_results.csv
and exports/all_domains_results.csv
"""
import csv
import io
import re
from pathlib import Path

EXPORTS_DIR = Path(__file__).resolve().parent.parent.parent / "exports"

COLUMNS = [
    "scan_id",
    "target",
    "tool",
    "vulnerability",
    "severity",
    "proof",
    "confidence",
    "affected_asset",
    "recommended_fix",
    "is_true_positive",
]

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _ensure() -> None:
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)


def _safe_name(name: str) -> str:
    return re.sub(r'[^\w.\-]', '_', name)


def _sort(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: _SEV_ORDER.get(f.get("severity", "info"), 5))


def _row(f: dict) -> dict:
    return {col: f.get(col, "") for col in COLUMNS}


# ── file-based export ─────────────────────────────────────────────────────────

def export_domain(domain: str, findings: list[dict]) -> Path:
    """Write {domain}_results.csv; returns path."""
    _ensure()
    path = EXPORTS_DIR / f"{_safe_name(domain)}_results.csv"
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(_row(f) for f in _sort(findings))
    return path


def export_all(findings: list[dict]) -> Path:
    """Write all_domains_results.csv; returns path."""
    _ensure()
    path = EXPORTS_DIR / "all_domains_results.csv"
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(_row(f) for f in _sort(findings))
    return path


# ── in-memory CSV (for StreamingResponse) ─────────────────────────────────────

def findings_to_csv_bytes(findings: list[dict]) -> bytes:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=COLUMNS, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(_row(f) for f in _sort(findings))
    return buf.getvalue().encode("utf-8")
