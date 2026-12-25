"""Mobile VAPT — static APK analysis.

APKs are just ZIP archives. Without a full Android reversing toolchain
(apktool / androguard) we still get real value by unpacking the archive
and grepping every text-shaped resource for the same secret patterns we
scan JS for. That catches the vast majority of mobile secret leaks —
hardcoded API keys, Firebase URLs, Stripe keys, etc. — which is where
most mobile-app pentests find their first real bug.

Future expansion (not in this commit):
  - AndroidManifest.xml (binary XML) decode via pure-Python axml parser
    → permissions audit, exported component list
  - classes.dex disassembly for hardcoded strings not in resources
  - Manifest intent-filter → intent redirection / deeplink hijack checks

Entry point:
  scan_apk(apk_path) → {"findings": [...], "files_scanned": N}
"""
from __future__ import annotations

import logging
import os
import re
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List

from .secrets_scanner import scan_text

log = logging.getLogger("mobile_scanner")

# File extensions that are safe to text-scan (ignores binaries that
# produce useless-grep noise + burn RAM).
_TEXT_EXTS = {
    ".xml", ".json", ".txt", ".properties", ".yaml", ".yml",
    ".js", ".html", ".htm", ".css", ".sql", ".conf", ".ini",
    ".md", ".pem", ".key", ".cert",
}
_SKIP_DIRS = {"META-INF"}  # ignore signing junk
_MAX_FILES = 2000
_MAX_FILE_BYTES = 2_000_000


def scan_apk(apk_path: str) -> Dict[str, Any]:
    """Unzip the APK into a temp dir and run secrets_scanner on each text file.

    Returns {"findings": [...], "files_scanned": N, "manifest_summary": {...},
             "error": str}.
    """
    out: Dict[str, Any] = {
        "findings": [], "files_scanned": 0,
        "manifest_summary": {}, "error": "",
    }
    if not os.path.isfile(apk_path):
        out["error"] = f"APK not found: {apk_path}"
        return out

    try:
        with tempfile.TemporaryDirectory() as tmp:
            try:
                with zipfile.ZipFile(apk_path) as z:
                    members = z.namelist()[:_MAX_FILES]
                    z.extractall(tmp, members=members)
            except zipfile.BadZipFile as exc:
                out["error"] = f"not a valid APK/ZIP: {exc}"
                return out

            tmp_path = Path(tmp)
            for root, dirs, files in os.walk(tmp_path):
                # Skip signing dir
                dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
                for name in files:
                    fp = Path(root) / name
                    ext = fp.suffix.lower()
                    if ext not in _TEXT_EXTS:
                        continue
                    if fp.stat().st_size > _MAX_FILE_BYTES:
                        continue
                    try:
                        text = fp.read_text(encoding="utf-8", errors="replace")
                    except Exception:
                        continue
                    out["files_scanned"] += 1
                    rel = str(fp.relative_to(tmp_path))
                    hits = scan_text(text, source=f"apk:{rel}")
                    out["findings"].extend(hits)

            # Strings pulled from classes.dex (quick & dirty — extract ASCII
            # runs via regex so we at least look at code-level constants).
            dex_path = tmp_path / "classes.dex"
            if dex_path.exists() and dex_path.stat().st_size < 50_000_000:
                try:
                    raw = dex_path.read_bytes()
                    ascii_runs = re.findall(rb"[\x20-\x7E]{8,}", raw)
                    joined = "\n".join(s.decode("ascii", errors="ignore")
                                       for s in ascii_runs[:10000])
                    out["files_scanned"] += 1
                    out["findings"].extend(scan_text(joined, source="apk:classes.dex"))
                except Exception as exc:
                    log.warning("[mobile_scanner] dex strings failed: %s", exc)

            # Permissions from AndroidManifest if present (best-effort —
            # binary XML; ascii probe may catch readable permission names).
            manifest = tmp_path / "AndroidManifest.xml"
            if manifest.exists():
                try:
                    data = manifest.read_bytes()
                    perms = re.findall(
                        rb"android\.permission\.[A-Z_]+", data,
                    )
                    perms = sorted({p.decode("ascii") for p in perms})
                    out["manifest_summary"]["permissions"] = perms[:50]
                except Exception as exc:
                    log.warning("[mobile_scanner] manifest parse failed: %s", exc)

    except Exception as exc:
        out["error"] = f"scan_apk: {exc}"
        log.exception("[mobile_scanner] scan_apk failed on %s", apk_path)

    # Dedupe findings by (label, match)
    seen = set()
    deduped = []
    for f in out["findings"]:
        key = (f.get("label"), f.get("match", "")[:60])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(f)
    out["findings"] = deduped

    return out
