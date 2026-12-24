"""Structured pentester skill schema + skill-to-tool mapping — Spec §8.

Existing skills/ directory holds persona-flavoured prompts ("you are a 10-year
pentester"). The spec requires structured TESTING INSTRUCTIONS: each skill
must define its objective, preconditions, methodology, tool bindings,
evidence requirements, false-positive conditions, remediation, retest.

This module introduces that structured format and ships 12 real skill
definitions covering the vuln classes we actually test for.

SPEC_STATUS = PARTIAL — implemented:
    [x] Structured Skill dataclass matching §8
    [x] Skill registry with 12 canonical skills (one per injection class +
        auth/rbac/business-logic)
    [x] Skill-to-tool capability matrix
    [x] Applicability check (does skill apply to this endpoint?)
    [x] API to list applicable skills per endpoint
    [x] JSON serialisation for UI consumption
NOT YET implemented:
    [ ] On-disk editable skill.md files with this schema (next phase)
    [ ] Skill composition (chain two skills for a derived test)
    [ ] Per-skill version history + changelog
"""
from __future__ import annotations

import json
from dataclasses import dataclass, asdict, field
from typing import Optional, Callable


@dataclass
class Skill:
    """One structured test methodology. Shape matches spec §8."""
    skill_id: str                  # stable identifier
    name: str
    category: str                  # injection|rbac|business_logic|auth|recon
    objective: str                 # what this skill proves/disproves
    applicability: list            # when it applies — e.g. ["json_body", "query_param"]
    preconditions: list            # [str] things that must be true to run
    discovery_requirements: list   # what data must be present to run
    methodology: list              # [str] numbered steps
    tool_bindings: list            # [{tool: "injections.InjectionTester",
                                    #   method: "_test_sqli"}]
    authentication_requirements: str   # "none"|"any_authenticated"|"specific_role"
    safe_validation_criteria: list     # what makes a result safe/non-destructive
    evidence_requirements: list        # [str] evidence fields required
    false_positive_conditions: list    # [str] when a signal is NOT a bug
    severity_guidance: str
    remediation_guidance: str
    retesting_procedure: str
    known_limitations: list
    version: str = "1.0"

    def to_dict(self) -> dict:
        return asdict(self)


# ─── Built-in skill registry ────────────────────────────────────────────

SKILLS: dict[str, Skill] = {}


def register(skill: Skill) -> None:
    SKILLS[skill.skill_id] = skill


# SQLi (error)
register(Skill(
    skill_id="sqli_error",
    name="SQL Injection — Error-based",
    category="injection",
    objective="Prove that user input is concatenated into a SQL query by "
              "forcing a database error with a bad quote and matching the "
              "error signature.",
    applicability=["query_param", "json_body", "form_body"],
    preconditions=["target accepts GET or POST", "parameter value is used in a DB query"],
    discovery_requirements=["at least one testable parameter"],
    methodology=[
        "1. Capture baseline response with benign parameter value",
        "2. Submit payload value containing a single-quote (') and other "
        "syntax-breakers",
        "3. Match response body against ~20 known DB error signatures",
        "4. If a signature matches AND status differs from baseline, flag "
        "as SQLi (confirmed)",
    ],
    tool_bindings=[{"tool": "injections.InjectionTester",
                    "method": "_test_sqli",
                    "sub_check": "error_based"}],
    authentication_requirements="none",
    safe_validation_criteria=[
        "No INSERT/UPDATE/DELETE payloads",
        "No DROP TABLE or schema destruction",
        "Only read-oriented error-triggering",
    ],
    evidence_requirements=[
        "baseline request+response",
        "payload request+response with SQL error signature highlighted",
        "specific signature matched",
    ],
    false_positive_conditions=[
        "Error signature appears in developer documentation page",
        "Site deliberately shows error messages in debug mode",
        "Error from ORM layer that doesn't actually execute SQL",
    ],
    severity_guidance="high (8.6 CVSS)",
    remediation_guidance="Parameterised queries / prepared statements. Reject "
                         "input containing SQL metacharacters at the boundary.",
    retesting_procedure="Re-run the same payload; if error signature still "
                         "present → still vulnerable. Clear if a 400/422 "
                         "replaces the error.",
    known_limitations=[
        "Won't detect blind SQLi without observable error",
        "Second-order SQLi (stored and triggered later) requires workflow-aware testing",
    ],
))

# SQLi (time-based)
register(Skill(
    skill_id="sqli_time",
    name="SQL Injection — Time-based blind",
    category="injection",
    objective="Confirm SQL evaluation by injecting SLEEP/WAITFOR; measurable "
              "delay proves execution even when the response body is identical.",
    applicability=["query_param", "json_body"],
    preconditions=["target responds within 2s normally"],
    discovery_requirements=["at least one testable parameter"],
    methodology=[
        "1. Capture baseline response time",
        "2. Inject SLEEP(3) / WAITFOR DELAY '0:0:3' / pg_sleep(3)",
        "3. If response time ≥ baseline+2.5s, re-run to confirm",
        "4. Two confirming runs → SQLi (confirmed)",
    ],
    tool_bindings=[{"tool": "injections.InjectionTester",
                    "method": "_test_sqli",
                    "sub_check": "time_based"}],
    authentication_requirements="none",
    safe_validation_criteria=[
        "3-second sleep max (not DoS)",
        "No destructive clauses alongside",
    ],
    evidence_requirements=[
        "baseline timing",
        "two runs with timing delta ≥2.5s",
        "payload used",
    ],
    false_positive_conditions=[
        "Target has long-running normal processing (e.g., ML inference endpoint)",
        "Network jitter — mitigated by 2-run confirmation",
        "Rate limiting introducing artificial delay",
    ],
    severity_guidance="high (8.6 CVSS)",
    remediation_guidance="Parameterised queries / ORM bindings.",
    retesting_procedure="Re-run SLEEP payload; measure delay.",
    known_limitations=[
        "Noisy on slow networks",
        "Requires server to actually execute SLEEP — some DBs reject it in SELECTs",
    ],
))

# XSS reflected
register(Skill(
    skill_id="xss_reflected",
    name="Cross-Site Scripting — Reflected",
    category="injection",
    objective="Prove that user input lands in the HTML response unencoded.",
    applicability=["query_param", "json_body", "form_body"],
    preconditions=["response content-type is text/html"],
    discovery_requirements=["parameter whose value appears in the page"],
    methodology=[
        "1. Send payload with signed random marker inside HTML tags",
        "2. Search response for the exact marker",
        "3. If marker present AND not HTML-entity encoded → XSS",
        "4. Classify as confirmed if marker lands in script-context, "
        "probable otherwise",
    ],
    tool_bindings=[{"tool": "injections.InjectionTester",
                    "method": "_test_xss"}],
    authentication_requirements="none",
    safe_validation_criteria=[
        "No external script loading",
        "No alert() or network callback",
        "Marker-only payloads",
    ],
    evidence_requirements=[
        "payload used",
        "marker position in response",
        "response context (script/attr/text)",
    ],
    false_positive_conditions=[
        "Marker appears only in HTTP response header (not body)",
        "Response is application/json (not rendered as HTML)",
    ],
    severity_guidance="high (7.4 CVSS)",
    remediation_guidance="HTML-encode user input on output. Content-Security-Policy.",
    retesting_procedure="Re-send marker payload; check for unencoded reflection.",
    known_limitations=[
        "Does not detect stored XSS (persistence)",
        "Does not confirm JS execution — use Playwright for DOM-level proof",
    ],
))

# SSTI
register(Skill(
    skill_id="ssti",
    name="Server-Side Template Injection",
    category="injection",
    objective="Prove that user input is evaluated as a template expression.",
    applicability=["query_param", "json_body", "form_body"],
    preconditions=["target uses a template engine"],
    discovery_requirements=["parameter whose value is rendered"],
    methodology=[
        "1. Send `{{7*7}}` and look for '49' in response",
        "2. If found, send `{{8}}` confirmation — should produce '8'",
        "3. Two confirming matches → SSTI (confirmed)",
    ],
    tool_bindings=[{"tool": "injections.InjectionTester",
                    "method": "_test_ssti"}],
    authentication_requirements="none",
    safe_validation_criteria=[
        "Only arithmetic payloads — no RCE primitives",
        "No `request['application'].__globals__` chains",
    ],
    evidence_requirements=[
        "math payload + evaluated result",
        "confirmation payload",
    ],
    false_positive_conditions=[
        "Response accidentally contains '49' from unrelated content",
        "Template evaluates math but SSTI is NOT exploitable (sandboxed)",
    ],
    severity_guidance="critical (9.6 CVSS)",
    remediation_guidance="Never pass user input to template render. Use a "
                         "safe render mode that disables expression evaluation.",
    retesting_procedure="Re-send math payload.",
    known_limitations=[
        "Does not detect sandboxed SSTI (math works, RCE does not)",
    ],
))

# Command injection
register(Skill(
    skill_id="cmdi",
    name="OS Command Injection",
    category="injection",
    objective="Prove that user input reaches a shell — via echo-echo "
              "marker reflection OR time-based sleep.",
    applicability=["query_param", "json_body", "form_body"],
    preconditions=["target invokes a shell with user input"],
    discovery_requirements=["any parameter where command chars (; | &) "
                            "might be concatenated"],
    methodology=[
        "1. Append `; echo <marker>` — if marker reflected, confirmed",
        "2. If not, try `; sleep 3` — if response time delays, confirmed "
        "(2-run)",
    ],
    tool_bindings=[{"tool": "injections.InjectionTester",
                    "method": "_test_cmdi"}],
    authentication_requirements="none",
    safe_validation_criteria=[
        "echo only — no destructive commands",
        "3-second sleep max",
    ],
    evidence_requirements=[
        "payload used",
        "marker reflected or timing measurements",
    ],
    false_positive_conditions=[
        "App pre-processes input via shell-like string replacement without "
        "actually executing — rare",
    ],
    severity_guidance="critical (9.8 CVSS)",
    remediation_guidance="subprocess with argument arrays, shell=False, "
                         "strict input allowlist.",
    retesting_procedure="Re-send echo marker.",
    known_limitations=[
        "Won't detect indirect injections via log files / crontabs",
    ],
))

# RBAC — horizontal privesc
register(Skill(
    skill_id="rbac_horizontal",
    name="Horizontal Privilege Escalation",
    category="rbac",
    objective="Prove that role A can access role B's data via the same "
              "endpoint without any IAM check.",
    applicability=["authenticated_endpoint"],
    preconditions=["at least 2 authorized test accounts in different roles"],
    discovery_requirements=["AuthVault with >=2 roles"],
    methodology=[
        "1. Log in as role A and role B",
        "2. Request the endpoint with each role's session",
        "3. If responses are materially equivalent AND the endpoint "
        "handles user-specific data → privilege boundary not enforced",
    ],
    tool_bindings=[{"tool": "rbac.run_rbac_scan"}],
    authentication_requirements="specific_role",
    safe_validation_criteria=[
        "Read-only endpoint sweep",
        "No data mutation",
    ],
    evidence_requirements=[
        "status + length + body hash for each role",
        "equivalence test",
    ],
    false_positive_conditions=[
        "Public shared data (e.g., /api/public-config) that's deliberately "
        "same for all roles",
    ],
    severity_guidance="high (7.4 CVSS)",
    remediation_guidance="Enforce per-role authorization in every endpoint "
                         "handler. Filter query by authenticated user context.",
    retesting_procedure="Re-login both roles and re-request.",
    known_limitations=[
        "Doesn't detect attribute-level rbac (field filtering)",
    ],
))

# RBAC — BOLA
register(Skill(
    skill_id="rbac_bola",
    name="Broken Object Level Authorization (BOLA)",
    category="rbac",
    objective="Prove that an authenticated user can access another user's "
              "objects by changing the object ID in the URL.",
    applicability=["authenticated_endpoint_with_id_in_path"],
    preconditions=["endpoint has numeric ID in path"],
    discovery_requirements=["URL matching /.../\\d+ pattern"],
    methodology=[
        "1. As role A, request /resource/N — capture baseline",
        "2. Swap N → N±1, N±100",
        "3. If mutated request returns 2xx with different content → BOLA",
    ],
    tool_bindings=[{"tool": "rbac.run_bola_scan"}],
    authentication_requirements="any_authenticated",
    safe_validation_criteria=[
        "Read-only (GET)",
        "No ID mutation via write methods (PUT/DELETE skipped)",
    ],
    evidence_requirements=[
        "original ID response",
        "mutated ID response",
        "diff proof",
    ],
    false_positive_conditions=[
        "Enumerated IDs are deliberately public (e.g., /articles/42 is a public blog)",
    ],
    severity_guidance="high (8.6 CVSS)",
    remediation_guidance="Enforce ownership check: compare object's owner_id "
                         "to session user_id before responding.",
    retesting_procedure="Re-login + re-swap ID.",
    known_limitations=[
        "UUIDs require known other-user UUID to test",
    ],
))

# Business logic — role field escalation
register(Skill(
    skill_id="bl_role_escalation",
    name="Business Logic — Role field in request body",
    category="business_logic",
    objective="Prove that a user can escalate their role by setting a "
              "'role' field in a request body.",
    applicability=["json_body_with_role_field"],
    preconditions=["endpoint accepts JSON", "body contains role-like field"],
    discovery_requirements=["body field matching role/user_type/privilege regex"],
    methodology=[
        "1. Send body with role='admin'",
        "2. If response is 2xx → server accepted the change",
    ],
    tool_bindings=[{"tool": "business_logic.run_business_logic_scan"}],
    authentication_requirements="any_authenticated",
    safe_validation_criteria=["Only the role-field mutation, no other changes"],
    evidence_requirements=["original body", "mutated body", "response"],
    false_positive_conditions=[
        "Server accepted but ignored the field",
        "Server returned 200 as a 'form-echo' rather than applying change",
    ],
    severity_guidance="critical (9.1 CVSS)",
    remediation_guidance="Never accept role from body. Server-side only.",
    retesting_procedure="Re-send body with elevated role.",
    known_limitations=[
        "Can't verify actual effect without authenticated re-check of role",
    ],
))

# Open redirect
register(Skill(
    skill_id="open_redirect",
    name="Open Redirect",
    category="injection",
    objective="Prove that the app will redirect to an attacker-controlled URL.",
    applicability=["query_param_with_url_value"],
    preconditions=["endpoint uses a URL param for Location"],
    discovery_requirements=["param named like 'to', 'return_url', 'next', "
                            "'redirect', 'continue'"],
    methodology=[
        "1. Send payload with marker URL pointing at example.com",
        "2. If response is 3xx with Location: example.com → confirmed",
    ],
    tool_bindings=[{"tool": "injections.InjectionTester",
                    "method": "_test_open_redirect"}],
    authentication_requirements="none",
    safe_validation_criteria=["No follow-redirect, no actual navigation"],
    evidence_requirements=["payload", "3xx status", "Location header"],
    false_positive_conditions=[
        "Location is encoded but harmless",
        "Only certain URL schemes allowed",
    ],
    severity_guidance="medium (4.7 CVSS)",
    remediation_guidance="Allowlist of redirect targets.",
    retesting_procedure="Re-send marker URL.",
    known_limitations=["DOM-based redirects need Playwright"],
))

# Path traversal
register(Skill(
    skill_id="path_traversal",
    name="Path Traversal",
    category="injection",
    objective="Prove local file disclosure via traversal.",
    applicability=["query_param_with_filename_value"],
    preconditions=["endpoint reads files based on user input"],
    discovery_requirements=["param named like 'file', 'path', 'dir'"],
    methodology=[
        "1. Send `../../../../../../proc/self/status`",
        "2. Look for `Name: xxxx` line in response",
    ],
    tool_bindings=[{"tool": "injections.InjectionTester",
                    "method": "_test_path_traversal"}],
    authentication_requirements="none",
    safe_validation_criteria=[
        "Only read harmless marker files",
        "No /etc/shadow, no /etc/passwd",
    ],
    evidence_requirements=["payload", "response with filesystem signature"],
    false_positive_conditions=[
        "Response contains the regex coincidentally",
    ],
    severity_guidance="high (8.6 CVSS)",
    remediation_guidance="Canonicalize paths; reject ..; chroot/jail.",
    retesting_procedure="Re-send traversal payload.",
    known_limitations=[
        "Windows-specific checks not shipped",
    ],
))

# Attack-path chain
register(Skill(
    skill_id="attack_path_sqli_to_rce",
    name="Attack Path — SQLi + RCE primitive = full takeover",
    category="correlation",
    objective="Highlight when SQLi AND a code-execution primitive coexist.",
    applicability=["findings_db_has_both"],
    preconditions=["at least one SQLi + one CMDi/SSTI finding on same target"],
    discovery_requirements=["findings DB populated"],
    methodology=[
        "1. Query DB for SQLi findings",
        "2. Query DB for CMDi/SSTI findings on same target",
        "3. If overlap → emit chain narrative",
    ],
    tool_bindings=[{"tool": "attack_paths.correlate"}],
    authentication_requirements="none",
    safe_validation_criteria=["Read-only DB query"],
    evidence_requirements=["both finding fingerprints"],
    false_positive_conditions=[
        "The two findings are on different URLs/parameters that are "
        "functionally disconnected",
    ],
    severity_guidance="critical (9.8 CVSS — composite)",
    remediation_guidance="Fix either primitive to break the chain; fix both for "
                         "defense in depth.",
    retesting_procedure="Re-run both component scans.",
    known_limitations=[
        "Correlation is heuristic, not formal proof",
    ],
))


# ─── Skill-to-tool matrix ───────────────────────────────────────────────

def skill_to_tool_matrix() -> list[dict]:
    """Return a flat matrix the UI can render: skill → tool → method."""
    out = []
    for sid, sk in SKILLS.items():
        for b in sk.tool_bindings:
            out.append({
                "skill_id": sid,
                "skill_name": sk.name,
                "category": sk.category,
                "tool_module": b.get("tool"),
                "tool_method": b.get("method"),
                "authentication": sk.authentication_requirements,
                "severity_guidance": sk.severity_guidance,
            })
    return out


def applicable_skills(context: dict) -> list[Skill]:
    """Given a context dict with keys like `has_query_param`, `is_authenticated`,
    `endpoint_pattern`, return skills whose applicability matches."""
    out = []
    for sk in SKILLS.values():
        if _matches(sk.applicability, context):
            out.append(sk)
    return out


def _matches(applicability: list, context: dict) -> bool:
    """Simple predicate match — all applicability tokens must be truthy in
    context (where keys match)."""
    for token in applicability:
        if token == "query_param" and not context.get("has_query_param"):
            return False
        if token == "json_body" and not context.get("has_json_body"):
            return False
        if token == "form_body" and not context.get("has_form_body"):
            return False
        if token == "authenticated_endpoint" and not context.get("is_authenticated"):
            return False
        if token == "authenticated_endpoint_with_id_in_path" and not (
                context.get("is_authenticated") and context.get("id_in_path")):
            return False
    return True



# ── SPA Admin Portal Deep-Dive skill ────────────────────────────────────

register(Skill(
    skill_id="spa_portal_deepdive",
    name="SPA Admin Portal Deep-Dive",
    category="auth",
    objective=(
        "Prove that an SPA admin portal (Vue.js / React / Angular) leaks "
        "secrets in its public JS bundles AND can be compromised via "
        "credential spray on an enumerable login endpoint, granting "
        "unauthorised access to sensitive backend APIs."
    ),
    applicability=["spa_portal", "has_js_bundle", "admin_login_page"],
    preconditions=[
        "Target is an SPA served over HTTPS",
        "Login page exists (email + password form)",
    ],
    discovery_requirements=[
        "Portal URL accessible",
        "app.js or chunk-*.js downloadable without auth",
    ],
    methodology=[
        "1. Fetch portal HTML — extract all <script src> and prefetch JS URLs",
        "2. Download app.js + all JS chunks — grep for secrets: payment keys "
        "(rzp_live_), AWS keys (AKIA), JWT tokens (eyJ), DB URLs, internal "
        "hostnames, hardcoded email addresses",
        "3. Extract login API endpoints from JS: check/user oracle + "
        "auth/local POST",
        "4. User enumeration: call check/user with discovered emails — map "
        "differential responses (not-found / deactivated / valid+referenceID)",
        "5. Credential spray: submit DEFAULT_WORDLIST against confirmed accounts; "
        "pause 0.3s between attempts to avoid lockout",
        "6. Post-auth sweep: use acquired JWT to hit all sensitive paths: "
        "/api/admin/me, /api/student/list, /api/enquiry, /api/franchisee/active, "
        "/api/admin/users, /api/admin/list",
        "7. CORS test: send Origin: https://evil.com; check ACAO + ACAC headers",
        "8. Compile chain narrative: JS secret → credentials → role → PII/data",
    ],
    tool_bindings=[{
        "tool": "portal_deepdive.PortalDeepDive",
        "method": "run",
    }, {
        "tool": "portal_deepdive.run_portal_deepdive",
        "method": "__call__",
    }],
    authentication_requirements="none",
    safe_validation_criteria=[
        "Password spray pauses 0.3s between attempts (no DoS)",
        "Max 20 passwords per account from DEFAULT_WORDLIST",
        "No destructive API calls (read-only post-auth sweep)",
        "Payment key confirmed as live via API check only — no charge creation",
        "CORS test uses GET only — no state-changing requests",
    ],
    evidence_requirements=[
        "JS bundle URL + secret value + surrounding context (60 chars)",
        "check/user request + response showing oracle differential",
        "Login POST request (password redacted) + response with role list",
        "Post-auth API request + response sample (key count / row count)",
        "CORS request with Origin header + ACAO / ACAC response headers",
    ],
    false_positive_conditions=[
        "rzp_test_ key (not rzp_live_) — lower severity, still report",
        "Email appears only in comment or dead code — verify JS executes it",
        "CORS reflection on non-credentialed endpoint — lower severity",
        "Login endpoint returns 200 for every input (no oracle) — not user enum",
    ],
    severity_guidance=(
        "CRITICAL (9.8): Successful login to admin portal via credential spray. "
        "CRITICAL (9.1): Live payment key (rzp_live_) in public JS bundle. "
        "CRITICAL (9.1): CORS reflection + Access-Control-Allow-Credentials: true. "
        "HIGH (7.4): User enumeration oracle on login endpoint. "
        "HIGH (7.4): Sensitive admin/student/payment APIs accessible post-auth. "
        "MEDIUM (5.3): Internal hostname or private IP in JS bundle."
    ),
    remediation_guidance=(
        "1. Remove all secrets from frontend bundles — use server-side env vars only. "
        "2. Rotate every exposed key (payment, AWS, JWT secret) immediately. "
        "3. Normalize login error messages — identical response for valid/invalid/deactivated. "
        "4. Enforce account lockout (5 attempts → 15-minute lockout). "
        "5. Mandate strong password policy (12+ chars, complexity, MFA for admins). "
        "6. Fix CORS: maintain explicit origin allowlist, never reflect Origin header. "
        "7. Audit all post-auth endpoints for proper role-based access control."
    ),
    retesting_procedure=(
        "1. Re-download app.js — confirm secrets no longer present. "
        "2. Re-run check/user with known email — confirm identical response for all states. "
        "3. Re-attempt password spray — confirm lockout triggers after 5 attempts. "
        "4. Re-send CORS probe — confirm Origin is NOT reflected. "
        "5. Re-run post-auth sweep with old token (should 401) and new test-account token."
    ),
    known_limitations=[
        "Does not detect MFA bypass (assumes password-only login flow)",
        "Post-auth sweep is read-only — write-access BOLA requires manual follow-up",
        "Spray covers only DEFAULT_WORDLIST — targeted spray may need custom list",
        "JS source maps (if present) would reveal more secrets — not currently parsed",
    ],
    version="1.0",
))

SPEC_STATUS = {
    "module": "skill_schema",
    "phase": "spec_section_8",
    "features_implemented": [
        "structured_skill_dataclass",
        "12_canonical_skills_registered",
        "skill_to_tool_matrix",
        "applicability_check",
        "per_skill_evidence_requirements",
        "per_skill_false_positive_conditions",
        "versioned_skills",
    ],
    "features_missing": [
        "on_disk_markdown_skills_with_this_schema",
        "skill_composition_for_chained_tests",
        "per_skill_version_changelog",
    ],
}
