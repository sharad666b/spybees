"""
Local true-positive scoring engine.
Runs BEFORE LLM filtering to remove obvious FPs cheaply.
LLM filter in engine.py runs after for deeper analysis.
"""
import re
import hashlib

# ── known false-positive signatures ─────────────────────────────────────────
FP_PATTERNS: list[re.Pattern] = [
    re.compile(r"\btest\s+page\b", re.I),
    re.compile(r"\bapache\s+default\b", re.I),
    re.compile(r"\bit\s+works\b", re.I),
    re.compile(r"\bunder\s+construction\b", re.I),
    re.compile(r"\bcoming\s+soon\b", re.I),
    re.compile(r"\bwelcome\s+to\s+nginx\b", re.I),
    re.compile(r"\bdefault\s+vhost\b", re.I),
    re.compile(r"\bdemo\s+page\b", re.I),
]

# ── severity vs expected proof keywords ─────────────────────────────────────
_SEV_PROOF: dict[str, list[str]] = {
    "critical": ["rce", "remote code", "exec", "shell", "backdoor", "dump",
                 "bypass auth", "unauthenticated", "arbitrary", "privilege"],
    "high":     ["sqli", "sql inject", "xss", "csrf", "lfi", "rfi", "ssrf",
                 "admin", "exposed credential", "auth bypass", "traverse"],
    "medium":   ["outdated", "header", "missing", "disclosure", "config",
                 "default cred", "open redirect"],
    "low":      ["info", "banner", "version", "server", "fingerprint"],
    "info":     [],
}

_SEV_WEIGHTS = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _hash(f: dict) -> str:
    key = f"{f.get('vulnerability', '')}|{f.get('affected_asset', '')}"
    return hashlib.md5(key.lower().encode()).hexdigest()


def _score(f: dict) -> int:
    score = 50  # baseline

    vuln  = (f.get("vulnerability") or "").lower()
    proof = (f.get("proof") or "").lower()
    sev   = (f.get("severity") or "info").lower()

    # Has meaningful proof text
    if len(proof) > 20:
        score += 20

    # Proof contains HTTP/URL/status evidence
    if re.search(r"(https?://|status\s*[:\-]?\s*\d{3}|response|request|payload|reflected|found at)", proof, re.I):
        score += 15

    # Severity matches proof keywords
    kws = _SEV_PROOF.get(sev, [])
    if kws:
        if any(kw in proof or kw in vuln for kw in kws):
            score += 15
        elif sev in ("critical", "high"):
            score -= 20  # high sev with no matching proof → likely FP

    # FP pattern in combined text
    combined = f"{vuln} {proof}"
    if any(p.search(combined) for p in FP_PATTERNS):
        score -= 40

    # Thin proof for high/critical
    if sev in ("critical", "high") and len(proof) < 30:
        score -= 15

    # Has affected asset
    if f.get("affected_asset"):
        score += 5

    # Extra evidence signals
    if "cve-" in vuln.lower():
        score += 10
    if re.search(r"\d{3}", proof):  # HTTP status code
        score += 5

    return max(0, min(100, score))


# ── public functions ─────────────────────────────────────────────────────────

def deduplicate(findings: list[dict]) -> list[dict]:
    seen: set[str] = set()
    out: list[dict] = []
    for f in findings:
        h = _hash(f)
        if h not in seen:
            seen.add(h)
            out.append(f)
    return out


def score_and_filter(
    findings: list[dict],
    min_confidence: int = 55,
) -> tuple[list[dict], list[dict]]:
    """Return (true_positives, false_positives), sorted by severity."""
    unique = deduplicate(findings)
    true_pos, false_pos = [], []

    for f in unique:
        s = _score(f)
        f["confidence"] = s
        f["is_true_positive"] = s >= min_confidence
        (true_pos if f["is_true_positive"] else false_pos).append(f)

    true_pos.sort(key=lambda x: _SEV_WEIGHTS.get(x.get("severity", "info"), 5))
    return true_pos, false_pos


def quick_stats(findings: list[dict]) -> dict:
    by_sev: dict[str, int] = {}
    for f in findings:
        s = f.get("severity", "info")
        by_sev[s] = by_sev.get(s, 0) + 1
    return {
        "total": len(findings),
        "critical": by_sev.get("critical", 0),
        "high": by_sev.get("high", 0),
        "medium": by_sev.get("medium", 0),
        "low": by_sev.get("low", 0),
        "info": by_sev.get("info", 0),
    }
