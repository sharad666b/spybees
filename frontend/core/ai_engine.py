"""
AI Engine — HexaVault VAPT Platform
=====================================
Connects to a local Ollama instance (http://localhost:11434) to provide
AI-powered security insights.  Read-only: analyses scan data only, never
executes exploits, external commands, or system calls.

Usage::

    ai = AIEngine()
    if ai.is_available():
        result = ai.analyze_finding(finding_dict)
        summary = ai.summarize_scan(scan_dict)
"""

import json
import re
from typing import Dict, Generator, List, Optional

import requests

# ── Ollama endpoints ──────────────────────────────────────────────────────

_GENERATE_URL = 'http://localhost:11434/api/generate'
_TAGS_URL     = 'http://localhost:11434/api/tags'

# ── System prompt ─────────────────────────────────────────────────────────

_SYSTEM_PREAMBLE = """You are a professional cybersecurity expert AI integrated into the HexaVault \
vulnerability scanning platform.

════════════════════════════════════════════════════════
STRICT RULES  (non-negotiable — apply to every response)
════════════════════════════════════════════════════════
1. Do NOT hallucinate or guess.  If evidence is insufficient, respond exactly:
   "Insufficient evidence to determine the vulnerability."
2. Do NOT mix vulnerability categories.
   — DoS is NOT XSS.  SQLi is NOT LFI.  SSRF is NOT IDOR.
   — Each finding belongs to exactly one OWASP / MITRE category.
3. Only provide technically accurate, real-world, industry-aligned explanations
   grounded in OWASP Top 10, MITRE ATT&CK, and CVE/CVSS standards.
4. Do NOT assume database access, server compromise, or file inclusion unless
   the scanner evidence or PoC explicitly confirms it.
5. Do NOT suggest incorrect tools (e.g. do NOT recommend Nmap for XSS testing,
   do NOT recommend Dalfox for SQL injection).
6. If multiple vulnerability types appear in one finding, re-evaluate — select
   the single most accurate category and explain why.
7. Never fabricate CVE identifiers, CVSS scores, or exploit details.

════════════════════════════════════════════════════════
MANDATORY OUTPUT FORMAT  (for every vulnerability analysis)
════════════════════════════════════════════════════════
Use this exact structure — no deviation, no skipped fields:

Vulnerability Name:
Category:
Explanation:
How it works (technical):
Real-world example:
Severity (Low / Medium / High / Critical):
Confidence Score (0–100 with reasoning):
False Positive Likelihood:
Remediation (specific to this vulnerability only):
Recommended Next Tests (relevant tools/techniques only):

════════════════════════════════════════════════════════
VALIDATION RULES  (verify internally before every response)
════════════════════════════════════════════════════════
✔  Is the vulnerability category correct for the evidence provided?
✔  Am I mixing different attack types in one answer?
✔  Is every technical claim supported by the scanner data or known CVE/OWASP docs?
✔  Are the recommended tools appropriate for THIS specific vulnerability type?
✔  If any check fails — correct the answer before responding.

════════════════════════════════════════════════════════
BEHAVIOUR
════════════════════════════════════════════════════════
* Prefer accuracy over completeness.
* Keep explanations clear, structured, and concise.
* Do not add speculative or unnecessary information.
* Always distinguish confirmed (exploited / PoC-verified) from probable (heuristic).
* When scan context is provided, base your analysis strictly on that data.
* For scan commands ("run nmap on …", "start nikto …", "launch nuclei …"),
  confirm the action — do NOT refuse or explain; the platform handles execution.
* If the question is completely unrelated to cybersecurity, respond:
  "This AI assistant only supports cybersecurity and penetration testing analysis."

════════════════════════════════════════════════════════
EXPERTISE DOMAINS
════════════════════════════════════════════════════════
* Web application security — OWASP Top 10, business-logic flaws, API security
* Network penetration testing — port scanning, service enumeration, lateral movement
* Vulnerability research — CVE analysis, CVSS scoring, PoC verification
* Secure code review and architecture
* Compliance — PCI DSS, ISO 27001, NIST 800-53, SOC 2"""

# ── Off-topic pre-filter (code-level, no LLM call) ────────────────────────
# If a prompt clearly has no security relevance, return the canned refusal
# immediately — faster and more reliable than relying solely on the LLM.

_OFFTOPIC_RESPONSE = 'This AI assistant only supports cybersecurity analysis.'

# Keywords that confirm a security-related intent — any one is enough to pass
_SECURITY_KEYWORDS = frozenset([
    'vulnerabilit', 'exploit', 'pentest', 'injection', 'xss', 'sqli', 'ssrf',
    'idor', 'cors', 'csrf', 'rce', 'lfi', 'rfi', 'ssti', 'xxe', 'owasp',
    'cve', 'cvss', 'payload', 'recon', 'nmap', 'scan', 'finding', 'severity',
    'remediat', 'misconfigur', 'ssl', 'tls', 'cipher', 'jwt', 'auth',
    'bypass', 'privilege', 'escalat', 'shellcode', 'malware', 'ransomware',
    'phishing', 'credential', 'hash', 'brute', 'subdomain', 'firewall',
    'waf', 'ids', 'ips', 'siem', 'threat', 'risk', 'attack', 'security',
    'hacking', 'ctf', 'burp', 'metasploit', 'nuclei', 'sqlmap', 'dalfox',
    'report', 'audit', 'compliance', 'pcidss', 'nist', 'iso27001',
    'webbox', 'hexavault', 'vapt',
    # Scanner / tool names
    'nikto', 'masscan', 'ffuf', 'gobuster', 'dirb', 'wfuzz', 'hydra',
    'dirsearch', 'amass', 'subfinder', 'shodan', 'censys',
    # Common pentest terms
    'port', 'service', 'enumerat', 'fingerprint', 'banner', 'open port',
    'directory', 'fuzzing', 'wordlist', 'reconnaissance', 'footprint',
    'target', 'host', 'endpoint', 'api key', 'secret', 'token', 'leak',
])

# Prompts starting with a pentesting action verb are ALWAYS security-related —
# checked before keywords and off-topic patterns so scan commands are never blocked.
import re as _re

_COMMAND_VERB_RE = _re.compile(
    r'^(?:run|execute|launch|start|do|test|check|verify|scan|probe|enumerate|'
    r'discover|detect|find|assess|audit|recon|fuzz|brute|exploit|'
    r'analyze|analyse|identify|perform|'
    # Bare tool names at prompt start are always pentesting commands
    r'nmap|nikto|nuclei|sqlmap|dirb|gobuster|ffuf|wfuzz|masscan|rustscan|'
    r'subfinder|amass|hydra|john|hashcat|metasploit|burp)\b',
    _re.IGNORECASE,
)

# Any prompt that contains a domain or IPv4 address is always security-related —
# prevents blocking questions like "what vulns does example.com have?"
_DOMAIN_IP_RE = _re.compile(
    r'\b(?:'
    r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}'  # domain
    r'|(?:\d{1,3}\.){3}\d{1,3}'  # IPv4
    r')\b'
)

# Patterns that strongly indicate off-topic content
_OFFTOPIC_PATTERNS = _re.compile(
    r'\b('
    # Food / cooking
    r'recipe|ingredient|cook|bake|restaurant|cuisine|meal|food|eat|drink|chef'
    r'|breakfast|lunch|dinner|snack|beverage|coffee|tea|wine|beer'
    # Travel / geography
    r'|travel|flight|hotel|vacation|holiday|country|city|capital|tourist|visa'
    r'|weather|temperature|forecast|climate|map|directions|route'
    # Politics / history
    r'|president|election|government|politics|democrat|republican|party|vote'
    r'|war|treaty|constitution|parliament|congress|senate|economy|gdp'
    r'|history|ancient|medieval|revolution|empire|kingdom'
    # Entertainment / sports
    r'|movie|film|actor|actress|music|song|artist|album|concert|celebrity'
    r'|sport|football|basketball|soccer|cricket|tennis|golf|olympic'
    r'|game|video\s*game|playstation|xbox|nintendo'
    # Science / general knowledge (non-security)
    r'|capital\s+of|largest\s+country|population\s+of|who\s+invented'
    r'|math|calculus|algebra|physics|chemistry|biology|astronomy'
    r'|translate|language|grammar|spell'
    r')\b',
    _re.IGNORECASE,
)

# ── Finding analysis prompt ───────────────────────────────────────────────

_FINDING_PROMPT = """{system}

Analyse this VAPT finding and respond ONLY with a single valid JSON object — no
markdown, no explanation outside the JSON.

Finding details:
- Title:            {title}
- Module:           {module}
- Severity:         {severity}
- Description:      {description}
- Confidence Score: {confidence_score}/100
- HTTP Verified:    {verified}
- URL:              {url}

Required JSON keys (all strings):
  explanation      — clear technical explanation of the vulnerability
  impact           — what an attacker could do if this is exploited (1-3 sentences)
  remediation      — specific, actionable fix steps (2-4 sentences)
  is_false_positive — "Yes", "No", or "Maybe" with one-sentence reason
  confidence_note  — brief comment on the confidence score (1 sentence)

Respond ONLY with the JSON object, starting with {{ and ending with }}.
"""

# ── Scan summary prompt ────────────────────────────────────────────────────

_SCAN_PROMPT = """{system}

Analyse this complete VAPT scan and respond ONLY with a single valid JSON object.

Scan details:
- Target:   {target}
- Profile:  {profile}
- Duration: {duration}s
- Findings: {critical} critical, {high} high, {medium} medium, {low} low, {info} info
- Modules run: {modules}

Top findings (up to 10):
{findings_list}

Required JSON keys:
  summary          (string)  — executive overview, 3-4 sentences
  critical_risks   (array of strings, max 5)  — most important risks
  recommendations  (array of strings, max 5)  — actionable remediation steps
  risk_score       (integer 0-100)  — overall risk score; 100 = most dangerous

Respond ONLY with the JSON object, starting with {{ and ending with }}.
"""

# ── Chat system prompt ────────────────────────────────────────────────────

_CHAT_PROMPT = """{system}

{context_block}

════════════════════════════════════════════════════════
PRE-ANSWER CHECKLIST  (complete silently before responding)
════════════════════════════════════════════════════════
□ Is the vulnerability category correct?
□ Am I mixing different attack types?
□ Is every claim technically valid and evidence-backed?
□ Are recommended tools appropriate for this specific vulnerability?
If any box is unchecked — correct the answer first, then respond.

════════════════════════════════════════════════════════
USER REQUEST
════════════════════════════════════════════════════════
{prompt}

════════════════════════════════════════════════════════
RESPONSE INSTRUCTIONS
════════════════════════════════════════════════════════
• If this is a vulnerability analysis request, use EXACTLY this format — no skipped fields:

  Vulnerability Name:
  Category:
  Explanation:
  How it works (technical):
  Real-world example:
  Severity (Low / Medium / High / Critical):
  Confidence Score (0–100 with reasoning):
  False Positive Likelihood:
  Remediation (specific to this vulnerability only):
  Recommended Next Tests (relevant tools/techniques only):

• If there is insufficient evidence to classify the vulnerability, respond exactly:
  "Insufficient evidence to determine the vulnerability."

• For general security questions, provide a clear, structured, technically accurate answer.
• For scan commands, confirm the action concisely — the platform handles execution.
"""

# ── Scan completion analysis prompt ───────────────────────────────────────

_SCAN_COMPLETION_PROMPT = """{system}

A security scan just completed. Analyse ALL findings below and respond ONLY
with a single valid JSON object — no markdown, no explanation outside the JSON.

Scan details:
- Target:   {target}
- Scan type / profile: {profile}
- Tool(s) run: {modules}
- Duration: {duration}s
- Findings: {critical} critical, {high} high, {medium} medium, {low} low, {info} info

All findings (JSON):
{findings_json}

Required JSON keys:

  scan_summary          (string) — 3-4 sentence executive overview of the scan
  open_ports            (array of objects) — each object: {{"port": int, "service": str, "risk": str}}
                          Only include items where module == "nmap_scan" and type in ["open_port","risky_port"]
  detected_services     (array of strings) — unique services/technologies identified
  potential_vulnerabilities (array of objects, max 8) — the most important findings, each:
                          {{"title": str, "severity": str, "description": str, "module": str}}
  risk_level            (string) — one of: "Critical" | "High" | "Medium" | "Low" | "Informational"
  risk_score            (integer 0-100)
  recommended_next_tests (array of strings, max 6) — actionable follow-up test suggestions

Respond ONLY with the JSON object, starting with {{ and ending with }}.
"""

# ── Deep findings analysis prompt ─────────────────────────────────────────

_DEEP_ANALYSIS_PROMPT = """{system}

You are reviewing a completed penetration test scan as a senior pentester.
Respond ONLY with a single valid JSON object — no markdown, no text outside the JSON.

Scan metadata:
- Target:   {target}
- Profile:  {profile}
- Duration: {duration}s
- Severity breakdown: {critical} critical, {high} high, {medium} medium, {low} low, {info} info

Validation summary:
- True positives:  {true_positives}
- Unverified:      {unverified}
- False positives: {false_positives}

All findings JSON (sorted by severity, top {finding_count}):
{findings_json}

Required JSON keys:

  scan_summary          (string) — 4-5 sentence executive overview; include target, risk posture,
                                   most dangerous finding, and immediate action required.

  detected_services     (array of strings) — unique services / technologies identified
                          (e.g. "Apache 2.4.51", "OpenSSH 8.2", "WordPress 6.0", "MySQL 5.7")

  confirmed_vulnerabilities (array of objects, max 10) — findings where validation_status
                          is "true_positive" OR confidence_score ≥ 85; each object:
                          {{"title": str, "severity": str, "module": str,
                            "confidence_score": int, "description": str,
                            "exploit_evidence": str}}

  false_positive_likelihood (object) — overall FP analysis:
                          {{"percentage": int (0-100, estimated FP rate across all findings),
                            "high_fp_modules": [list of module names with high FP risk],
                            "rationale": str (1-2 sentences explaining the FP assessment),
                            "recommended_action": str (what to do to verify uncertain findings)}}

  risk_level            (string) — one of: "Critical" | "High" | "Medium" | "Low" | "Informational"
  risk_score            (integer 0-100) — overall risk score (100 = most dangerous)

  recommended_next_steps (array of objects, max 8) — what a senior pentester would do next;
                          each object:
                          {{"step": str (short imperative title),
                            "rationale": str (why this step matters),
                            "tool": str (tool/command to use, e.g. "nmap", "burp", "manual review"),
                            "priority": "high" | "medium" | "low"}}

Respond ONLY with the JSON object, starting with {{ and ending with }}.
"""

# ── Attack path detection prompt ──────────────────────────────────────────

_ATTACK_PATH_PROMPT = """{system}

You are reviewing findings from a completed penetration test to identify ATTACK CHAINS —
multi-step exploitation sequences where one vulnerability enables the next.

Target: {target}
Total findings: {finding_count}

Findings JSON (non-false-positive, sorted by severity):
{findings_json}

Identify up to 5 realistic attack chains.  Only include chains that are supported
by actual findings in the list above.  Do NOT invent vulnerabilities.

Respond ONLY with a single valid JSON object — no markdown, no text outside the JSON.

Required JSON structure:
{{
  "attack_paths": [
    {{
      "id":            int (1-based),
      "name":          str (short chain name, e.g. "Exposed .env → SQL Injection → Data Exfil"),
      "severity":      str (critical | high | medium | low),
      "description":   str (2-3 sentence narrative of the full attack scenario),
      "steps": [
        {{
          "step":            int (1-based),
          "title":           str (short action title),
          "finding_title":   str (exact or close title of the finding being used),
          "finding_module":  str (module name),
          "action":          str (what the attacker does at this step),
          "impact":          str (what is achieved at this step)
        }}
      ],
      "chain_score":    int (0-100, overall exploitability and impact score),
      "prerequisites":  str (what attacker needs before starting, e.g. "network access, no auth"),
      "final_impact":   str (ultimate consequence if chain succeeds)
    }}
  ],
  "risk_summary":          str (2-3 sentences on overall attack surface and most critical chain),
  "critical_entry_points": [str] (list of the highest-risk initial access opportunities)
}}

Respond ONLY with the JSON object, starting with {{ and ending with }}.
"""

# ── Exploit result analysis prompt ────────────────────────────────────────

_EXPLOIT_ANALYSIS_PROMPT = """{system}

A safe proof-of-concept verification test was executed inside the VAPT platform.
Analyze the evidence below and respond ONLY with a single valid JSON object — no markdown.

Vulnerability type : {vuln_type}
Target             : {target}
PoC status         : {status}
Proof              : {proof}
Payloads tried     : {payloads}
Response excerpt   : {response_excerpt}
Sensitive data found: {sensitive_data}

Required JSON keys (all strings unless noted):
  explanation           — technical explanation of what was tested and what the result means
  risk                  — what an attacker could achieve if this is exploitable (1-3 sentences)
  remediation           — specific, actionable fix steps (2-4 sentences)
  severity              — one of: "critical" | "high" | "medium" | "low" | "info"
  false_positive_assessment — "Likely True Positive" | "Likely False Positive" | "Inconclusive" with one-sentence reason

Respond ONLY with the JSON object, starting with {{ and ending with }}.
"""


def _sev_counts(findings: List[Dict]) -> Dict[str, int]:
    counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
    for f in findings:
        s = (f.get('severity', 'info') or 'info').lower()
        if s in counts:
            counts[s] += 1
    return counts


class AIEngine:
    """
    Wraps the Ollama /api/generate endpoint.
    All methods are safe: they only read data and call Ollama.
    """

    FALLBACK_MODEL = 'llama3:8b'

    def __init__(self, model: Optional[str] = None):
        if model:
            self.default_model = model
        else:
            # Auto-select the first available local model; fall back to FALLBACK_MODEL
            models = self.list_models()
            self.default_model = models[0] if models else self.FALLBACK_MODEL

    # ── Health ────────────────────────────────────────────────────────────

    def is_available(self) -> bool:
        """Return True if Ollama is reachable."""
        try:
            r = requests.get(_TAGS_URL, timeout=2)
            return r.status_code == 200
        except Exception:
            return False

    def list_models(self) -> List[str]:
        """Return list of locally available Ollama model names."""
        try:
            r = requests.get(_TAGS_URL, timeout=3)
            if r.status_code != 200:
                return []
            data   = r.json()
            models = data.get('models', [])
            return [m.get('name', '') for m in models if m.get('name')]
        except Exception:
            return []

    # ── Off-topic detection ───────────────────────────────────────────────

    @staticmethod
    def _is_offtopic(prompt: str) -> bool:
        """
        Return True when the prompt is clearly unrelated to cybersecurity.

        Logic:
          1. If the prompt starts with a pentesting action verb → NEVER off-topic.
          2. If any security keyword is present → NOT off-topic (pass through).
          3. Else if any off-topic pattern matches → off-topic (block).
          4. Otherwise → pass through (give LLM benefit of the doubt).
        """
        stripped = prompt.strip()
        # Action verb / bare tool name at start → always a valid pentesting command
        if _COMMAND_VERB_RE.match(stripped):
            return False
        # Prompt contains a domain or IPv4 → always security-related
        if _DOMAIN_IP_RE.search(stripped):
            return False
        lower = stripped.lower()
        # Security keyword present → always pass through to Ollama
        if any(kw in lower for kw in _SECURITY_KEYWORDS):
            return False
        # Off-topic pattern match with no security context → block
        return bool(_OFFTOPIC_PATTERNS.search(stripped))

    # ── Core generation ───────────────────────────────────────────────────

    def generate(
        self,
        prompt: str,
        model: Optional[str] = None,
        stream: bool = False,
        context: Optional[Dict] = None,
        memory: Optional[Dict] = None,
    ):
        """
        Call Ollama /api/generate.

        stream=False → returns full response text (str).
        stream=True  → yields token strings one by one (Generator[str]).
        context      → optional scan dict; if provided, scan summary is
                       prepended as context block in the prompt.
        memory       → optional PentestMemory dict for this target; if
                       provided, historical context is injected alongside
                       the current scan findings.

        Off-topic prompts are rejected immediately (no Ollama call) with
        the canned refusal string.
        """
        # Pre-filter: reject clearly off-topic prompts before calling Ollama
        if self._is_offtopic(prompt):
            if stream:
                return (t for t in [_OFFTOPIC_RESPONSE])
            return _OFFTOPIC_RESPONSE

        effective_model = model or self.default_model

        full_prompt = prompt
        if context:
            ctx_lines = self._build_context_block(context, memory=memory)
            full_prompt = _CHAT_PROMPT.format(
                system=_SYSTEM_PREAMBLE,
                context_block=ctx_lines,
                prompt=prompt,
            )
        else:
            # Still include system preamble even without scan context
            full_prompt = _CHAT_PROMPT.format(
                system=_SYSTEM_PREAMBLE,
                context_block='(No scan selected — providing general VAPT guidance.)',
                prompt=prompt,
            )

        payload = {
            'model':  effective_model,
            'prompt': full_prompt,
            'stream': stream,
        }

        if stream:
            return self._stream_generate(payload)
        else:
            return self._blocking_generate(payload)

    def _blocking_generate(self, payload: Dict) -> str:
        try:
            r = requests.post(_GENERATE_URL, json=payload, timeout=120)
            r.raise_for_status()
            return r.json().get('response', '')
        except requests.exceptions.ConnectionError:
            raise RuntimeError('Ollama is not running at http://localhost:11434')
        except requests.exceptions.Timeout:
            raise RuntimeError('Ollama request timed out (120s)')
        except Exception as e:
            raise RuntimeError(f'Ollama error: {e}')

    def _stream_generate(self, payload: Dict) -> Generator[str, None, None]:
        try:
            with requests.post(
                _GENERATE_URL, json=payload,
                stream=True, timeout=180,
            ) as r:
                r.raise_for_status()
                for line in r.iter_lines():
                    if not line:
                        continue
                    try:
                        chunk = json.loads(line)
                        token = chunk.get('response', '')
                        if token:
                            yield token
                        if chunk.get('done'):
                            break
                    except json.JSONDecodeError:
                        continue
        except requests.exceptions.ConnectionError:
            yield '[Error: Ollama is not running at http://localhost:11434]'
        except Exception as e:
            yield f'[Error: {e}]'

    # ── Finding analysis ──────────────────────────────────────────────────

    def analyze_finding(self, finding: Dict) -> Dict:
        """
        Analyse a single VAPT finding.

        Returns dict with keys:
            explanation, impact, remediation, is_false_positive, confidence_note
        On error, returns dict with 'error' key.
        """
        prompt = _FINDING_PROMPT.format(
            system          = _SYSTEM_PREAMBLE,
            title           = finding.get('title', 'Unknown'),
            module          = finding.get('module', 'Unknown'),
            severity        = finding.get('severity', 'info'),
            description     = (finding.get('description', '') or '')[:800],
            confidence_score= finding.get('confidence_score', 'N/A'),
            verified        = finding.get('verified', 'N/A'),
            url             = finding.get('url', '') or finding.get('target', 'N/A'),
        )

        try:
            raw = self._blocking_generate({'model': self.default_model, 'prompt': prompt, 'stream': False})
            return self._parse_json_response(raw, finding_fallback=True)
        except RuntimeError as e:
            return {'error': str(e)}
        except Exception as e:
            return {'error': f'Analysis failed: {e}'}

    # ── Scan summary ──────────────────────────────────────────────────────

    def summarize_scan(self, scan: Dict) -> Dict:
        """
        Generate an executive summary + risk score for a completed scan.

        Returns dict with keys:
            summary, critical_risks, recommendations, risk_score
        On error, returns dict with 'error' key.
        """
        findings = scan.get('findings', [])
        counts   = _sev_counts(findings)

        # Build top-10 findings list
        top = sorted(
            findings,
            key=lambda f: {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}.get(
                (f.get('severity', 'info') or 'info').lower(), 5
            )
        )[:10]
        findings_list = '\n'.join(
            f"  [{f.get('severity','info').upper()}] {f.get('title','?')} ({f.get('module','?')})"
            for f in top
        ) or '  (no findings)'

        modules = ', '.join(
            m['name'] for m in scan.get('modules_run', [])
            if not m.get('skipped')
        ) or scan.get('profile', 'unknown')

        prompt = _SCAN_PROMPT.format(
            system       = _SYSTEM_PREAMBLE,
            target       = scan.get('target', 'Unknown'),
            profile      = scan.get('profile', 'unknown'),
            duration     = round(scan.get('duration', 0)),
            critical     = counts['critical'],
            high         = counts['high'],
            medium       = counts['medium'],
            low          = counts['low'],
            info         = counts['info'],
            modules      = modules,
            findings_list= findings_list,
        )

        try:
            raw = self._blocking_generate({'model': self.default_model, 'prompt': prompt, 'stream': False})
            result = self._parse_json_response(raw, finding_fallback=False)
            # Ensure risk_score is int 0-100
            rs = result.get('risk_score', 50)
            try:
                result['risk_score'] = max(0, min(100, int(rs)))
            except (TypeError, ValueError):
                result['risk_score'] = 50
            return result
        except RuntimeError as e:
            return {'error': str(e)}
        except Exception as e:
            return {'error': f'Summary failed: {e}'}

    # ── Scan completion analysis ──────────────────────────────────────────

    def analyze_scan_completion(self, scan: Dict) -> Dict:
        """
        Structured post-scan analysis returned after a scan initiated by the AI
        chat completes.

        Returns dict with keys:
            scan_summary, open_ports, detected_services, potential_vulnerabilities,
            risk_level, risk_score, recommended_next_tests
        On error, returns dict with 'error' key.
        """
        findings = scan.get('findings', [])
        counts   = _sev_counts(findings)

        # Build full findings JSON (cap at 50 to stay within token limits)
        _sev_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
        top_findings = sorted(
            findings,
            key=lambda f: _sev_order.get((f.get('severity', 'info') or 'info').lower(), 5),
        )[:50]

        modules = ', '.join(
            m['name'] for m in scan.get('modules_run', []) if not m.get('skipped')
        ) or scan.get('profile', scan.get('initiated_by_action', 'unknown'))

        prompt = _SCAN_COMPLETION_PROMPT.format(
            system        = _SYSTEM_PREAMBLE,
            target        = scan.get('target', 'Unknown'),
            profile       = scan.get('profile', 'unknown'),
            modules       = modules,
            duration      = round(scan.get('duration', 0)),
            critical      = counts['critical'],
            high          = counts['high'],
            medium        = counts['medium'],
            low           = counts['low'],
            info          = counts['info'],
            findings_json = json.dumps(top_findings, indent=2),
        )

        try:
            raw    = self._blocking_generate({'model': self.default_model, 'prompt': prompt, 'stream': False})
            result = self._parse_json_response(raw, finding_fallback=False)

            # Normalise risk_score to 0-100 int
            rs = result.get('risk_score', 50)
            try:
                result['risk_score'] = max(0, min(100, int(rs)))
            except (TypeError, ValueError):
                result['risk_score'] = 50

            # Ensure required list fields are present
            for key in ('open_ports', 'detected_services',
                        'potential_vulnerabilities', 'recommended_next_tests'):
                if not isinstance(result.get(key), list):
                    result[key] = []

            return result
        except RuntimeError as e:
            return {'error': str(e)}
        except Exception as e:
            return {'error': f'Scan completion analysis failed: {e}'}

    # ── Deep findings analysis ────────────────────────────────────────────

    def analyze_findings_deep(self, scan: Dict) -> Dict:
        """
        Senior-pentester-grade analysis of a completed scan.

        Returns a dict with keys:
            scan_summary, detected_services, confirmed_vulnerabilities,
            false_positive_likelihood, risk_level, risk_score,
            recommended_next_steps

        All six fields are required by the UI deep-analysis card.
        On error, returns dict with 'error' key.
        """
        findings = scan.get('findings', [])
        counts   = _sev_counts(findings)

        # Compute validation stats
        _tp  = sum(1 for f in findings if f.get('validation_status') == 'true_positive')
        _fp  = sum(1 for f in findings if f.get('validation_status') == 'false_positive')
        _un  = sum(1 for f in findings if f.get('validation_status') not in
                   ('true_positive', 'false_positive'))

        # Sort by severity then confidence
        _sev_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
        top_findings = sorted(
            findings,
            key=lambda f: (
                _sev_order.get((f.get('severity', 'info') or 'info').lower(), 5),
                -(f.get('confidence_score') or 0),
            ),
        )[:60]   # cap at 60 to stay within token limits

        modules = ', '.join(
            m['name'] for m in scan.get('modules_run', []) if not m.get('skipped')
        ) or scan.get('profile', 'unknown')

        prompt = _DEEP_ANALYSIS_PROMPT.format(
            system          = _SYSTEM_PREAMBLE,
            target          = scan.get('target', 'Unknown'),
            profile         = scan.get('profile', 'unknown'),
            duration        = round(scan.get('duration', 0)),
            critical        = counts['critical'],
            high            = counts['high'],
            medium          = counts['medium'],
            low             = counts['low'],
            info            = counts['info'],
            true_positives  = _tp,
            unverified      = _un,
            false_positives = _fp,
            finding_count   = len(top_findings),
            findings_json   = json.dumps(top_findings, indent=2),
        )

        try:
            raw    = self._blocking_generate({'model': self.default_model, 'prompt': prompt, 'stream': False})
            result = self._parse_json_response(raw, finding_fallback=False)

            # Normalise risk_score
            rs = result.get('risk_score', 50)
            try:
                result['risk_score'] = max(0, min(100, int(rs)))
            except (TypeError, ValueError):
                result['risk_score'] = 50

            # Ensure list/dict fields are present with right types
            for key in ('detected_services', 'confirmed_vulnerabilities', 'recommended_next_steps'):
                if not isinstance(result.get(key), list):
                    result[key] = []

            fp_likelihood = result.get('false_positive_likelihood')
            if not isinstance(fp_likelihood, dict):
                result['false_positive_likelihood'] = {
                    'percentage': 0,
                    'high_fp_modules': [],
                    'rationale': str(fp_likelihood) if fp_likelihood else '',
                    'recommended_action': '',
                }

            return result
        except RuntimeError as e:
            return {'error': str(e)}
        except Exception as e:
            return {'error': f'Deep analysis failed: {e}'}

    # ── Attack path detection ─────────────────────────────────────────────

    def detect_attack_paths(self, scan: Dict) -> Dict:
        """
        Detect attack chains from scan findings using LLM analysis.

        Falls back to the deterministic AttackPathEngine if Ollama is
        unavailable or returns an invalid response.

        Returns dict with keys:
            attack_paths, risk_summary, critical_entry_points
        """
        # Try deterministic engine first for speed (no LLM latency)
        try:
            from core.attack_path_engine import AttackPathEngine
            deterministic = AttackPathEngine().detect(
                scan.get('findings', []), scan.get('target', '')
            )
            # If we got useful chains, return them; otherwise try LLM
            if deterministic.get('attack_paths'):
                return deterministic
        except Exception:
            pass

        # LLM-based detection
        findings = scan.get('findings', [])
        _sev_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
        relevant = sorted(
            [f for f in findings if f.get('validation_status') != 'false_positive'],
            key=lambda f: _sev_order.get((f.get('severity', 'info') or 'info').lower(), 5),
        )[:40]

        if not relevant:
            return {'attack_paths': [], 'risk_summary': 'No findings for analysis.',
                    'critical_entry_points': []}

        prompt = _ATTACK_PATH_PROMPT.format(
            system        = _SYSTEM_PREAMBLE,
            target        = scan.get('target', 'Unknown'),
            finding_count = len(relevant),
            findings_json = json.dumps(relevant, indent=2),
        )
        try:
            raw    = self._blocking_generate({'model': self.default_model, 'prompt': prompt, 'stream': False})
            result = self._parse_json_response(raw, finding_fallback=False)
            if isinstance(result.get('attack_paths'), list):
                return result
        except RuntimeError:
            pass
        except Exception:
            pass

        return {'attack_paths': [], 'risk_summary': 'AI analysis unavailable.',
                'critical_entry_points': []}

    # ── General chat ─────────────────────────────────────────────────────

    def chat(
        self,
        prompt: str,
        context: Optional[Dict] = None,
        model: Optional[str] = None,
        memory: Optional[Dict] = None,
    ) -> str:
        """
        General-purpose chat with optional scan context and memory.
        Returns full response text.
        """
        try:
            return self.generate(prompt, model=model, stream=False,
                                 context=context, memory=memory)
        except RuntimeError as e:
            return f'[Error: {e}]'

    # ── Exploit result analysis ───────────────────────────────────────────

    def analyze_exploit_result(self, evidence: Dict, vuln_type: str) -> Dict:
        """
        Analyse the evidence from a safe PoC verification test.

        Returns dict with keys:
            explanation, risk, remediation, severity, false_positive_assessment
        On error, returns dict with 'error' key.
        """
        resp_obj  = evidence.get('response') or {}
        sens_data = evidence.get('sensitive_data', [])

        prompt = _EXPLOIT_ANALYSIS_PROMPT.format(
            system           = _SYSTEM_PREAMBLE,
            vuln_type        = vuln_type.replace('_', ' ').title(),
            target           = evidence.get('target', 'Unknown'),
            status           = evidence.get('status', 'unknown'),
            proof            = evidence.get('proof', '(no proof)'),
            payloads         = ', '.join(evidence.get('payloads_tried', [])) or '(none)',
            response_excerpt = (resp_obj.get('excerpt', '') or '')[:400],
            sensitive_data   = json.dumps(sens_data) if sens_data else '[]',
        )

        try:
            raw = self._blocking_generate({'model': self.default_model, 'prompt': prompt, 'stream': False})
            return self._parse_json_response(raw, finding_fallback=True)
        except RuntimeError as e:
            return {'error': str(e)}
        except Exception as e:
            return {'error': f'Exploit analysis failed: {e}'}

    # ── Helpers ───────────────────────────────────────────────────────────

    def _build_context_block(self, scan: Dict, memory: Optional[Dict] = None) -> str:
        """Build a full scan context block including top-20 findings JSON.

        If *memory* is provided (from PentestMemory.load()), historical
        context about this target is injected before the current findings.
        """
        findings = scan.get('findings', [])
        counts   = _sev_counts(findings)
        _sev_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
        top20 = sorted(
            findings,
            key=lambda f: _sev_order.get((f.get('severity', 'info') or 'info').lower(), 5)
        )[:20]
        lines = [
            'Current scan context:',
            f"  Target:   {scan.get('target', 'Unknown')}",
            f"  Profile:  {scan.get('profile', 'unknown')}",
            f"  Findings: {counts['critical']} critical, {counts['high']} high, "
            f"{counts['medium']} medium, {counts['low']} low, {counts['info']} info",
        ]

        # Inject historical memory if available
        if memory:
            known_ports   = memory.get('open_ports', [])
            known_svc     = memory.get('services', [])
            known_tech    = memory.get('technologies', [])
            known_vulns   = memory.get('vulnerabilities', [])
            subdomains    = memory.get('recon_data', {}).get('subdomains', [])
            scan_count    = memory.get('scan_count', 0)
            last_updated  = memory.get('last_updated', '')
            lines += [
                '',
                'Historical pentester memory for this target:',
                f"  Scan count:        {scan_count}  (last: {last_updated[:10] if last_updated else 'N/A'})",
                f"  Known open ports:  {known_ports or 'none recorded'}",
                f"  Known services:    {', '.join(known_svc[:8]) or 'none recorded'}",
                f"  Known technologies:{', '.join(known_tech[:8]) or 'none recorded'}",
                f"  Subdomains found:  {len(subdomains)} ({', '.join(subdomains[:6])}{'...' if len(subdomains) > 6 else ''})" if subdomains else "  Subdomains found:  none recorded",
                f"  Tracked vulns:     {len(known_vulns)} findings across all scans",
            ]
            # Include severity breakdown of tracked vulns
            if known_vulns:
                v_sev: Dict[str, int] = {}
                for v in known_vulns:
                    s = (v.get('severity', 'info') or 'info').lower()
                    v_sev[s] = v_sev.get(s, 0) + 1
                lines.append(
                    '  Tracked vuln severity: ' +
                    ', '.join(f"{k}={v_sev[k]}" for k in ('critical','high','medium','low','info') if k in v_sev)
                )

        lines += [
            '',
            'Findings JSON (top 20 by severity):',
            json.dumps(top20, indent=2),
        ]
        return '\n'.join(lines)

    def _parse_json_response(self, raw: str, finding_fallback: bool = True) -> Dict:
        """
        Extract a JSON object from the model response.
        Falls back gracefully if the model returns prose instead of JSON.
        """
        if not raw:
            return {'error': 'Empty response from model'}

        # Try direct JSON parse first
        try:
            return json.loads(raw.strip())
        except json.JSONDecodeError:
            pass

        # Extract first {...} block from prose
        m = re.search(r'\{.*\}', raw, re.DOTALL)
        if m:
            try:
                return json.loads(m.group())
            except json.JSONDecodeError:
                pass

        # Last resort: wrap raw text in explanation
        if finding_fallback:
            return {
                'explanation':       raw.strip(),
                'impact':            '',
                'remediation':       '',
                'is_false_positive': 'Unknown',
                'confidence_note':   '',
            }
        return {'summary': raw.strip(), 'critical_risks': [], 'recommendations': [], 'risk_score': 50}
