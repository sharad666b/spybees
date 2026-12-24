"""Attack-path correlation + chain synthesis — Phase P.

Looks at the findings DB holistically and surfaces combinations where
individually-moderate issues chain into a bigger impact. For example:

    Finding A: Auth-bypass on /login     (confirmed)
    Finding B: BOLA on /users/{id}       (confirmed)
    Finding C: Reflected XSS on /search  (probable)
    →  Attack path: Unauthenticated attacker uses A to bypass login,
        then B to enumerate any user, then C to steal their session.

Design:
    * Load all findings for a target from findings_db
    * Build a graph: nodes = findings, edges = shared target/URL/param/role
    * Detect known chain patterns (rule-based for now; LLM can enrich later)
    * Emit AttackPath objects with ranked impact

SPEC_STATUS = PARTIAL — implemented:
    [x] Rule-based chain pattern detection (10 common patterns)
    [x] Shared-target grouping
    [x] Impact ranking (CVSS sum × confidence floor)
    [x] Evidence trail per path (each finding linked by fingerprint)
    [x] Markdown narrative generation
NOT YET implemented:
    [ ] LLM-driven chain hypothesis generation
    [ ] Workflow-aware chaining (requires business-logic module output)
    [ ] Historical trend correlation across scans
    [ ] Weighted graph edges with ML scoring
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, asdict
from typing import Optional
from urllib.parse import urlparse

from . import findings_db


@dataclass
class AttackPath:
    path_id: str
    title: str
    severity: str                  # critical|high|medium
    impact_score: float            # 0–10 (CVSS-style aggregate)
    confidence: str                # confirmed|probable|hypothetical
    findings: list[dict] = field(default_factory=list)   # finding fingerprints
    narrative: str = ""            # human-readable chain description
    remediation: str = ""


# ─── Chain pattern definitions ──────────────────────────────────────────
# Each pattern is a list of module-prefix predicates. If the DB has findings
# matching every predicate on the same target, we emit a chain.

@dataclass
class ChainPattern:
    pattern_id: str
    title_tpl: str
    required_modules: list        # list of module prefix strings (OR within each tuple)
    severity: str
    base_cvss: float
    narrative_tpl: str
    remediation: str


_PATTERNS: list[ChainPattern] = [
    ChainPattern(
        pattern_id="sqli_to_rce",
        title_tpl="SQLi → RCE chain",
        required_modules=[("injection_sqli_",), ("injection_cmdi_", "injection_ssti")],
        severity="critical",
        base_cvss=9.8,
        narrative_tpl=(
            "The target exhibits both a SQL injection and a code-execution "
            "primitive (command injection OR server-side template injection). "
            "An attacker can read/modify database contents via the SQLi finding, "
            "then escalate to code execution via the CMDi/SSTI finding. Many "
            "stacks allow writing to arbitrary file paths from SQLi (e.g. "
            "MySQL `INTO OUTFILE`), which combined with the RCE primitive "
            "gives full server takeover."
        ),
        remediation=(
            "Fix SQLi first (parameterised queries). Independently fix the "
            "code-execution sink. Even if you only fix one, the chain is "
            "broken — but both must go."
        ),
    ),
    ChainPattern(
        pattern_id="auth_bypass_plus_bola",
        title_tpl="Auth bypass + BOLA → mass user data exfil",
        required_modules=[("rbac_under_protected",), ("rbac_bola",)],
        severity="critical",
        base_cvss=9.4,
        narrative_tpl=(
            "An under-protected endpoint lets anonymous requests through, AND "
            "BOLA is present on an authenticated endpoint. An attacker needs "
            "no valid credentials, lands via the under-protected route, and "
            "walks the ID space via BOLA to exfiltrate every user's data."
        ),
        remediation=(
            "Enforce authentication at the router level (middleware/gateway). "
            "Enforce ownership check on every object fetch. Use UUIDs rather "
            "than sequential IDs."
        ),
    ),
    ChainPattern(
        pattern_id="xss_plus_missing_hsts",
        title_tpl="Reflected XSS + missing HSTS → session theft via MITM",
        required_modules=[("injection_xss_",), ("headers", "security_headers")],
        severity="high",
        base_cvss=7.5,
        narrative_tpl=(
            "The site reflects user input unencoded AND lacks "
            "Strict-Transport-Security. An attacker on the network can MITM "
            "the first HTTP request, downgrade the connection, and inject "
            "a cookie-stealing XSS payload that survives the redirect. Users "
            "on untrusted networks (hotels, conferences) are at risk."
        ),
        remediation=(
            "Add HSTS with preload. Output-encode user input. Set HttpOnly "
            "+ Secure + SameSite=Strict on session cookies."
        ),
    ),
    ChainPattern(
        pattern_id="idor_plus_mass_assignment",
        title_tpl="IDOR + mass assignment → account takeover",
        required_modules=[("rbac_bola", "injection_"), ("rbac_",)],
        severity="critical",
        base_cvss=9.1,
        narrative_tpl=(
            "Both IDOR/BOLA (ownership not checked) and insufficient field-"
            "level authorization are present. An attacker swaps the user ID "
            "in an update request to point at another user's account AND "
            "sets fields they shouldn't be able to set (e.g. role=admin, "
            "email=attacker@evil.com). Result: account takeover."
        ),
        remediation=(
            "Check ownership on every object mutation. Use a strict whitelist "
            "of fields the user can set. Reject requests that attempt to "
            "modify role/permission/email fields outside the owner's own "
            "verified flow."
        ),
    ),
    ChainPattern(
        pattern_id="open_redirect_plus_token_in_url",
        title_tpl="Open redirect + token-in-URL → OAuth token theft",
        required_modules=[("injection_open_redirect",), ("injection_xss_", "jwt")],
        severity="high",
        base_cvss=7.1,
        narrative_tpl=(
            "The target has an open-redirect AND handles tokens/JWTs in URL "
            "fragments. An attacker builds a phishing URL that goes through "
            "the OAuth flow legitimately, then redirects the user to "
            "attacker-controlled site with the token in the URL fragment. "
            "Classic token-steal via covert redirect."
        ),
        remediation=(
            "Validate redirect targets against an allowlist. Move tokens out "
            "of URL fragments. Rotate tokens on IP/UA change."
        ),
    ),
    ChainPattern(
        pattern_id="path_traversal_plus_file_upload",
        title_tpl="Path traversal + unrestricted upload → webshell",
        required_modules=[("injection_path_traversal",), ("upload", "file")],
        severity="critical",
        base_cvss=9.6,
        narrative_tpl=(
            "Path traversal lets the attacker control where files land; "
            "unrestricted file upload lets them choose arbitrary content. "
            "Chaining: upload a `.php`/`.jsp` webshell to `/var/www/html/` "
            "via traversal. Full server takeover."
        ),
        remediation=(
            "Canonicalise all file paths. Store uploads in a non-executable "
            "directory with a allowlist of extensions. Serve uploaded files "
            "via a separate domain or path with strict Content-Type."
        ),
    ),
    ChainPattern(
        pattern_id="info_disclosure_plus_jwt_weakness",
        title_tpl="Information disclosure + weak JWT → session forgery",
        required_modules=[("info_disclosure",), ("jwt",)],
        severity="high",
        base_cvss=7.8,
        narrative_tpl=(
            "The server leaks framework/version info AND uses JWTs with "
            "structural or signing weaknesses. Attacker uses the version "
            "info to pick a known CVE, or uses the JWT weakness directly "
            "(algorithm confusion, weak secret) to forge admin tokens."
        ),
        remediation=(
            "Strip `Server`/`X-Powered-By` headers. Use a strong HS256 secret "
            "(>=32 bytes random) or move to RS256 with proper key rotation."
        ),
    ),
    ChainPattern(
        pattern_id="missing_rate_limit_plus_cmdi",
        title_tpl="Missing rate limit + command injection → mass botnet",
        required_modules=[("rate_limit",), ("injection_cmdi_",)],
        severity="critical",
        base_cvss=9.4,
        narrative_tpl=(
            "Command injection PLUS missing rate limit means a single "
            "compromised endpoint lets attackers hammer the exploit at full "
            "speed to install payloads before anyone can rotate credentials "
            "or patch. Botnet enrollment in minutes."
        ),
        remediation=(
            "Patch cmdi (subprocess arg arrays, no shell=True). Add rate "
            "limits to every unauthenticated endpoint and sensitive auth-"
            "guarded endpoints."
        ),
    ),
    ChainPattern(
        pattern_id="ssrf_plus_cloud_metadata",
        title_tpl="SSRF + cloud metadata exposure → IAM credential theft",
        required_modules=[("injection_ssrf",), ("cloud", "info_disclosure")],
        severity="critical",
        base_cvss=9.1,
        narrative_tpl=(
            "SSRF lets the attacker make the server fetch arbitrary URLs. "
            "Combined with any signal that the host runs in a cloud environment "
            "(AWS/GCP/Azure), the attacker fetches the metadata service to "
            "steal short-lived IAM credentials. Full cloud account takeover."
        ),
        remediation=(
            "Block internal/link-local/metadata-service ranges at the SSRF "
            "sink. IMDSv2 on AWS (session-token required). Use workload "
            "identity on GCP/Azure."
        ),
    ),
    ChainPattern(
        pattern_id="dir_enum_plus_default_creds",
        title_tpl="Directory enum + default creds → admin panel compromise",
        required_modules=[("directory_enum",), ("auth", "default_creds")],
        severity="high",
        base_cvss=8.1,
        narrative_tpl=(
            "Directory enumeration revealed a sensitive admin path (`/admin`, "
            "`/wp-admin`, etc.), AND default credentials are accepted. An "
            "attacker lists the directory tree, finds the admin panel, logs "
            "in with `admin/admin` or `admin/password`."
        ),
        remediation=(
            "Remove default credentials — force password change on first "
            "login. Hide admin panels behind a VPN or an allowlisted IP range."
        ),
    ),
]


# ─── Correlator ─────────────────────────────────────────────────────────

def correlate(target: str, min_findings: int = 2) -> list[AttackPath]:
    """Pull all findings for `target` from the DB and return matching
    attack paths."""
    try:
        findings = findings_db.list_findings(target=target, limit=5000)
    except Exception:
        return []
    if len(findings) < min_findings:
        return []

    paths: list[AttackPath] = []
    for pat in _PATTERNS:
        match_findings = _match_pattern(findings, pat)
        if match_findings:
            path_id = f"{pat.pattern_id}_{int(time.time())}"
            narrative = pat.narrative_tpl + "\n\nFinding fingerprints:\n" + "\n".join(
                f"  * `{f.get('fingerprint', '?')[:16]}` [{f.get('severity', '?')}] "
                f"{(f.get('title') or '')[:80]}"
                for f in match_findings[:6]
            )
            # Impact = base cvss × confidence floor
            confidences = [f.get("confidence_score") or 0 for f in match_findings]
            conf_floor = min(confidences) / 100 if confidences else 0.5
            impact = min(10.0, pat.base_cvss * max(conf_floor, 0.5))
            conf_label = (
                "confirmed" if conf_floor >= 0.8 else
                "probable" if conf_floor >= 0.5 else
                "hypothetical"
            )
            paths.append(AttackPath(
                path_id=path_id,
                title=pat.title_tpl,
                severity=pat.severity,
                impact_score=round(impact, 1),
                confidence=conf_label,
                findings=[{
                    "fingerprint": f.get("fingerprint"),
                    "module": f.get("module"),
                    "severity": f.get("severity"),
                    "title": f.get("title"),
                } for f in match_findings[:6]],
                narrative=narrative,
                remediation=pat.remediation,
            ))

    # Sort by impact
    paths.sort(key=lambda p: p.impact_score, reverse=True)
    return paths


def _match_pattern(findings: list[dict], pat: ChainPattern) -> list[dict]:
    """Return a representative set of findings that satisfy ALL predicates
    in `pat.required_modules` (each predicate is a tuple of prefixes — any
    match)."""
    matched = []
    for pred in pat.required_modules:
        hit = None
        for f in findings:
            module = (f.get("module") or "").lower()
            if any(module.startswith(p.lower()) for p in pred):
                if f not in matched:
                    hit = f
                    break
        if not hit:
            return []
        matched.append(hit)
    return matched


# ─── Markdown export ────────────────────────────────────────────────────

def render_markdown(paths: list[AttackPath], target: str) -> str:
    if not paths:
        return (f"# Attack-path analysis — `{target}`\n\n"
                f"_No chains detected. Either the findings are isolated "
                f"low-impact issues, or the DB has fewer than 2 findings "
                f"for this target._")
    out = [f"# Attack-path analysis — `{target}`\n",
           f"**{len(paths)} chains detected**\n"]
    for i, p in enumerate(paths, 1):
        out.append(
            f"## {i}. {p.title}\n"
            f"- **Severity**: `{p.severity}`\n"
            f"- **Impact score**: `{p.impact_score}/10`\n"
            f"- **Confidence**: `{p.confidence}`\n\n"
            f"### Chain narrative\n{p.narrative}\n\n"
            f"### Remediation\n{p.remediation}\n\n"
            f"---\n"
        )
    return "\n".join(out)


SPEC_STATUS = {
    "module": "attack_paths",
    "phase": "P",
    "features_implemented": [
        "rule_based_chain_patterns",
        "shared_target_grouping",
        "impact_scoring_cvss_weighted_by_confidence",
        "evidence_trail_per_path",
        "markdown_narrative_generation",
        "10_canonical_chain_patterns",
    ],
    "features_missing": [
        "llm_chain_hypothesis",
        "workflow_aware_chaining",
        "historical_trend_correlation",
        "ml_edge_scoring",
    ],
}
