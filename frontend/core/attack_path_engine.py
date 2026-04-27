"""
Attack Path Engine — HexaVault VAPT Platform
=============================================
Detects attack chains (multi-step exploitation sequences) from a set of
scan findings using rule-based graph analysis.

How it works
------------
Each finding is classified into one of several AttackStage roles:
  INITIAL_ACCESS    — exposed files, credentials, subdomains
  ENUMERATION       — port scan results, directory listings, API discovery
  EXPLOITATION      — confirmed SQLi, XSS, SSRF, RCE, IDOR
  LATERAL_MOVEMENT  — open internal ports, cloud bucket access
  EXFILTRATION      — sensitive data exposure, database access

Chain building rules encode domain knowledge about realistic exploitation
sequences (e.g. "exposed .env → DB creds → SQL injection → data exfilt").

A scoring formula produces a chain_score (0-100) based on:
  * severity of findings in the chain
  * how many steps are confirmed (exploited=True)
  * coherence of the chain (start→end makes sense)

Usage::

    from core.attack_path_engine import AttackPathEngine
    result = AttackPathEngine().detect(findings, target)
    # result == {
    #   "attack_paths": [ { "id", "name", "severity", "description",
    #                       "steps", "chain_score", "prerequisites",
    #                       "final_impact" } ],
    #   "risk_summary": str,
    #   "critical_entry_points": [str],
    # }
"""

from typing import Dict, List, Optional, Tuple

# ── Attack stage classification ───────────────────────────────────────────────

class Stage:
    INITIAL_ACCESS   = 'initial_access'
    ENUMERATION      = 'enumeration'
    EXPLOITATION     = 'exploitation'
    LATERAL_MOVEMENT = 'lateral_movement'
    EXFILTRATION     = 'exfiltration'


# (type_keyword, stage, weight)
# weight: how "interesting" is this finding as a chain node (higher = better anchor)
_TYPE_STAGE: List[Tuple[str, str, int]] = [
    # Initial access
    ('exposed_file',          Stage.INITIAL_ACCESS,   9),
    ('exposed_secret',        Stage.INITIAL_ACCESS,   10),
    ('leaked_credentials',    Stage.INITIAL_ACCESS,   10),
    ('default_credentials',   Stage.INITIAL_ACCESS,   9),
    ('takeover',              Stage.INITIAL_ACCESS,   8),
    ('subdomain',             Stage.ENUMERATION,      5),
    ('open_port',             Stage.ENUMERATION,      4),
    ('risky_port',            Stage.ENUMERATION,      7),
    ('open_redirect',         Stage.INITIAL_ACCESS,   6),
    # Enumeration
    ('directory_listing',     Stage.ENUMERATION,      6),
    ('info_disclosure',       Stage.ENUMERATION,      5),
    ('cors',                  Stage.ENUMERATION,      5),
    ('cors_misconfig',        Stage.ENUMERATION,      6),
    ('missing_header',        Stage.ENUMERATION,      3),
    # Exploitation
    ('sql_injection',         Stage.EXPLOITATION,     10),
    ('sqli',                  Stage.EXPLOITATION,     10),
    ('xss',                   Stage.EXPLOITATION,     8),
    ('ssrf',                  Stage.EXPLOITATION,     9),
    ('idor',                  Stage.EXPLOITATION,     8),
    ('rce',                   Stage.EXPLOITATION,     10),
    ('ssti',                  Stage.EXPLOITATION,     9),
    ('lfi',                   Stage.EXPLOITATION,     8),
    ('rfi',                   Stage.EXPLOITATION,     8),
    ('command_injection',     Stage.EXPLOITATION,     10),
    ('xxe',                   Stage.EXPLOITATION,     8),
    ('default_creds',         Stage.EXPLOITATION,     9),
    # Lateral / cloud
    ('cloud_exposure',        Stage.LATERAL_MOVEMENT, 7),
    ('cve_reference',         Stage.EXPLOITATION,     8),
    ('nuclei_finding',        Stage.EXPLOITATION,     7),
    # Exfiltration
    ('aws_key',               Stage.EXFILTRATION,     10),
    ('github_token',          Stage.EXFILTRATION,     9),
    ('database',              Stage.EXFILTRATION,     8),
]

# Valid stage progressions for a chain
_VALID_PROGRESSIONS = [
    (Stage.INITIAL_ACCESS,   Stage.EXPLOITATION),
    (Stage.INITIAL_ACCESS,   Stage.ENUMERATION),
    (Stage.ENUMERATION,      Stage.EXPLOITATION),
    (Stage.EXPLOITATION,     Stage.EXFILTRATION),
    (Stage.EXPLOITATION,     Stage.LATERAL_MOVEMENT),
    (Stage.LATERAL_MOVEMENT, Stage.EXFILTRATION),
    (Stage.INITIAL_ACCESS,   Stage.EXFILTRATION),
]

# Known attack chain templates (entry_type_keyword, next_type_keyword, chain_name, description_template)
_CHAIN_TEMPLATES = [
    {
        'entry':   'exposed_file',
        'chain_keywords': ['sql_injection', 'sqli', 'database'],
        'name':    'Credential Theft → SQL Injection',
        'description': ('Exposed configuration file leaks database credentials. '
                       'Attacker uses credentials to craft authenticated SQL injection, '
                       'achieving full database read/write access.'),
        'final_impact': 'Complete data exfiltration of all database records.',
    },
    {
        'entry':   'exposed_secret',
        'chain_keywords': ['cloud_exposure', 'aws'],
        'name':    'Leaked AWS Key → Cloud Takeover',
        'description': ('Exposed AWS access key allows attacker to authenticate to AWS API. '
                       'Cloud storage buckets and services become accessible, '
                       'enabling data exfiltration and infrastructure compromise.'),
        'final_impact': 'Full AWS account takeover and cloud data exfiltration.',
    },
    {
        'entry':   'subdomain',
        'chain_keywords': ['takeover'],
        'name':    'Subdomain Takeover → Phishing / Session Hijack',
        'description': ('Dangling DNS record allows subdomain takeover. '
                       'Attacker hosts malicious content under the legitimate domain, '
                       'enabling phishing attacks and potential session cookie theft.'),
        'final_impact': 'Phishing attacks and session hijacking under legitimate domain.',
    },
    {
        'entry':   'default_credentials',
        'chain_keywords': ['idor', 'sql_injection', 'rce'],
        'name':    'Default Credentials → Authenticated Exploitation',
        'description': ('Default credentials provide authenticated access to the application. '
                       'Once logged in, attacker exploits post-auth vulnerabilities '
                       'for privilege escalation or remote code execution.'),
        'final_impact': 'Authenticated RCE or full data exfiltration.',
    },
    {
        'entry':   'ssrf',
        'chain_keywords': ['cloud_exposure', 'aws', 'metadata'],
        'name':    'SSRF → Cloud Metadata Exfiltration',
        'description': ('Server-Side Request Forgery allows access to internal services. '
                       'Attacker reaches the cloud metadata endpoint (169.254.169.254) '
                       'to steal IAM credentials and escalate to cloud account compromise.'),
        'final_impact': 'Cloud IAM credential theft and account takeover.',
    },
    {
        'entry':   'cors',
        'chain_keywords': ['xss', 'idor', 'sql_injection'],
        'name':    'CORS Misconfiguration → Cross-Origin Data Theft',
        'description': ('Permissive CORS policy allows any origin to read authenticated '
                       'API responses. Combined with XSS or a malicious site, '
                       'attackers silently exfiltrate session data and API responses.'),
        'final_impact': 'Silent exfiltration of authenticated API data.',
    },
    {
        'entry':   'open_port',
        'chain_keywords': ['default_credentials', 'sql_injection'],
        'name':    'Exposed Service → Credential Brute Force',
        'description': ('Exposed service port (SSH, RDP, database) allows direct '
                       'authentication attempts. Weak or default credentials enable '
                       'attacker to gain authenticated access to the service.'),
        'final_impact': 'Direct system or database access via compromised credentials.',
    },
    {
        'entry':   'xss',
        'chain_keywords': ['idor', 'cors'],
        'name':    'XSS → Session Hijacking',
        'description': ('Reflected or stored XSS allows JavaScript execution in victim '
                       'browser. Attacker steals session cookies, performs CSRF attacks, '
                       'or exfiltrates sensitive page data on behalf of the victim.'),
        'final_impact': 'Full account takeover via session hijacking.',
    },
]

# Severity weights for chain scoring
_SEV_WEIGHT = {'critical': 40, 'high': 20, 'medium': 10, 'low': 3, 'info': 0}


def _classify_stage(finding: Dict) -> Tuple[str, int]:
    """Return (stage, weight) for a finding based on its type/title."""
    ftype = (finding.get('type', '') or '').lower()
    title = (finding.get('title', '') or '').lower()
    combined = ftype + ' ' + title

    for type_kw, stage, weight in _TYPE_STAGE:
        if type_kw in combined:
            return stage, weight
    return Stage.ENUMERATION, 2


def _finding_matches_keywords(finding: Dict, keywords: List[str]) -> bool:
    ftype = (finding.get('type', '') or '').lower()
    title = (finding.get('title', '') or '').lower()
    desc  = (finding.get('description', '') or '').lower()
    combined = ftype + ' ' + title + ' ' + desc
    return any(kw in combined for kw in keywords)


def _chain_score(steps: List[Dict]) -> int:
    """Score a chain 0-100 based on severity and confirmation."""
    if not steps:
        return 0
    sev_total   = sum(_SEV_WEIGHT.get((s.get('finding_severity','info') or 'info').lower(), 0)
                      for s in steps)
    confirmed   = sum(1 for s in steps if s.get('confirmed'))
    n           = len(steps)
    base        = min(sev_total, 80)
    confirm_bonus = min(confirmed * 15, 30)
    length_bonus  = min(n * 5, 15)
    return min(100, int(base * 0.6 + confirm_bonus + length_bonus))


class AttackPathEngine:
    """
    Rule-based attack chain detection.

    Builds chains using two strategies:
      1. Template matching (fast, deterministic, covers common scenarios)
      2. Stage-graph traversal (generic, finds novel chains)
    """

    def detect(self, findings: List[Dict], target: str = '') -> Dict:
        """
        Detect attack chains in *findings*.

        Parameters
        ----------
        findings : list of finding dicts (after validation / confidence scoring)
        target   : target URL (for report context)

        Returns
        -------
        dict with keys: attack_paths, risk_summary, critical_entry_points
        """
        if not findings:
            return self._empty_result()

        # Only use non-false-positive findings for chain building
        relevant = [
            f for f in findings
            if f.get('validation_status', 'unverified') != 'false_positive'
        ]
        if not relevant:
            return self._empty_result()

        chains  = []
        seen_names: set = set()

        # Strategy 1: Template-based chains
        for tpl in _CHAIN_TEMPLATES:
            chain = self._build_template_chain(relevant, tpl)
            if chain and chain['name'] not in seen_names:
                chains.append(chain)
                seen_names.add(chain['name'])

        # Strategy 2: Stage-graph traversal for remaining high-severity findings
        extra = self._stage_graph_chains(relevant, seen_names)
        chains.extend(extra)

        # Sort by chain_score descending
        chains.sort(key=lambda c: c.get('chain_score', 0), reverse=True)

        # Assign IDs
        for i, c in enumerate(chains, 1):
            c['id'] = i

        # Entry points = high-weight initial_access findings
        entry_points = [
            f.get('title', '')
            for f in relevant
            if _classify_stage(f)[0] == Stage.INITIAL_ACCESS
            and (f.get('severity', 'info') or 'info') in ('critical', 'high', 'medium')
        ][:5]

        risk_summary = self._risk_summary(chains, relevant)

        return {
            'attack_paths':          chains[:5],
            'risk_summary':          risk_summary,
            'critical_entry_points': entry_points,
        }

    # ── Template chain builder ──────────────────────────────────────────────

    def _build_template_chain(self, findings: List[Dict], tpl: Dict) -> Optional[Dict]:
        """Build a chain using a known template if both entry and continuation are present."""
        entry_kw   = tpl['entry']
        chain_kws  = tpl['chain_keywords']

        # Find an entry finding
        entry_finding = next(
            (f for f in findings if _finding_matches_keywords(f, [entry_kw])), None
        )
        if not entry_finding:
            return None

        # Find at least one continuation finding
        continuation_findings = [
            f for f in findings
            if _finding_matches_keywords(f, chain_kws) and f is not entry_finding
        ]
        if not continuation_findings:
            return None

        # Build steps
        steps = [self._make_step(1, entry_finding, 'Initial foothold obtained')]
        for i, cf in enumerate(continuation_findings[:3], 2):
            action = f"Exploit {cf.get('type', 'vulnerability')} using access from step {i-1}"
            impact = f"{cf.get('severity', 'high').title()} impact: {cf.get('title', '')}"
            steps.append(self._make_step(i, cf, action, impact))

        severity = self._worst_severity([entry_finding] + continuation_findings[:3])

        return {
            'id':            0,  # assigned later
            'name':          tpl['name'],
            'severity':      severity,
            'description':   tpl['description'],
            'steps':         steps,
            'chain_score':   _chain_score(steps),
            'prerequisites': 'Network access to target; no authentication required for initial step.',
            'final_impact':  tpl['final_impact'],
        }

    # ── Stage-graph chain builder ───────────────────────────────────────────

    def _stage_graph_chains(
        self,
        findings: List[Dict],
        skip_names: set,
    ) -> List[Dict]:
        """Generic stage-progression chain builder for findings not covered by templates."""
        chains = []
        # Group findings by stage
        by_stage: Dict[str, List[Dict]] = {}
        for f in findings:
            stage, _ = _classify_stage(f)
            by_stage.setdefault(stage, []).append(f)

        for (from_stage, to_stage) in _VALID_PROGRESSIONS:
            froms = by_stage.get(from_stage, [])
            tos   = by_stage.get(to_stage, [])
            if not froms or not tos:
                continue
            # Pick highest-severity pair
            best_from = max(froms, key=lambda f: _SEV_WEIGHT.get(
                (f.get('severity','info') or 'info').lower(), 0))
            best_to   = max(tos,   key=lambda f: _SEV_WEIGHT.get(
                (f.get('severity','info') or 'info').lower(), 0))

            name = f"{best_from.get('title','?')} → {best_to.get('title','?')}"
            if name in skip_names:
                continue

            steps = [
                self._make_step(1, best_from, 'Attacker gains initial position'),
                self._make_step(2, best_to,   'Attacker escalates using discovered weakness'),
            ]
            severity = self._worst_severity([best_from, best_to])
            chains.append({
                'id':            0,
                'name':          name,
                'severity':      severity,
                'description':   (f"Attacker exploits {best_from.get('title','')} "
                                 f"to reach {best_to.get('title','')}. "
                                 f"This {to_stage.replace('_',' ')} phase enables further "
                                 "lateral movement or data exfiltration."),
                'steps':         steps,
                'chain_score':   _chain_score(steps),
                'prerequisites': 'Network access to target.',
                'final_impact':  f"{severity.title()} impact: {best_to.get('title','')}",
            })
            skip_names.add(name)

        return chains

    # ── Helpers ─────────────────────────────────────────────────────────────

    @staticmethod
    def _make_step(
        step: int,
        finding: Dict,
        action: str,
        impact: Optional[str] = None,
    ) -> Dict:
        return {
            'step':             step,
            'title':            finding.get('title', ''),
            'finding_title':    finding.get('title', ''),
            'finding_module':   finding.get('module', ''),
            'finding_severity': finding.get('severity', 'info'),
            'action':           action,
            'impact':           impact or f"Attacker achieves {finding.get('type', 'access')} on target.",
            'confirmed':        bool(finding.get('exploited') or
                                     (finding.get('exploit_evidence') or {}).get('status') == 'confirmed'),
        }

    @staticmethod
    def _worst_severity(findings: List[Dict]) -> str:
        order = ['critical', 'high', 'medium', 'low', 'info']
        for sev in order:
            if any((f.get('severity') or 'info').lower() == sev for f in findings):
                return sev
        return 'medium'

    @staticmethod
    def _risk_summary(chains: List[Dict], findings: List[Dict]) -> str:
        if not chains:
            n_high = sum(1 for f in findings
                        if (f.get('severity') or 'info') in ('critical', 'high'))
            return (f"No complete attack chains detected. {n_high} high/critical findings "
                   "require remediation to prevent individual exploitation.")
        top = chains[0]
        return (
            f"{len(chains)} attack chain(s) detected. "
            f"The highest-severity chain '{top['name']}' (score {top['chain_score']}/100) "
            f"represents a {top['severity']} risk. "
            f"Immediate remediation of entry-point vulnerabilities is required to "
            "break the chain before an attacker can escalate."
        )

    @staticmethod
    def _empty_result() -> Dict:
        return {
            'attack_paths':          [],
            'risk_summary':          'No findings available for attack path analysis.',
            'critical_entry_points': [],
        }
