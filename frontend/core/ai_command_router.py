"""
AI Command Router — HexaVault VAPT Platform
============================================
Maps natural-language prompts to structured action commands.

Two command categories:

  • Action commands  — scan, network_scan, vuln_scan, report
    Returned by:  _detect_action()
    Example:      "scan example.com"  →  action: "scan"

  • Exploit commands — sql_injection, ssrf, idor, xss, cors, exposed_files,
                       open_redirect
    Returned by:  _detect_exploit()
    Example:      "verify sql injection on http://t.com/search?q=1"
                  →  action: "exploit", vuln_type: "sql_injection"

All detection is pure regex + keyword lookup — no LLM call, no network I/O.

Output structure (unified)::

    {
        "action":          str,        # "scan"|"network_scan"|"vuln_scan"|"report"|"exploit"
        "target":          str|None,   # URL, bare domain, or IP address
        "engine":          str,        # "recon_engine"|"network_scan"|"vuln_scan"
                                       # "report_engine"|"exploit_engine"
        "modules":         list[str],  # modules to run sequentially (empty for exploit)
        "vuln_type":       str|None,   # exploit commands only
        "type":            str|None,   # alias of vuln_type, kept for backward compat
        "finding":         dict|None,  # best context-matched finding (exploit only)
        "original_prompt": str,
    }
"""

import re
from typing import Dict, List, Optional, Tuple

# ── Action command registry ──────────────────────────────────────────────────
#
# ORDER MATTERS: more-specific actions (network_scan, vuln_scan, report) are
# checked before the broad 'scan' action to avoid false matches.
#
# Each entry defines:
#   keywords    — any of these substrings (lowercase) triggers this action
#   engine      — logical engine name the orchestrator should invoke
#   modules     — ordered module list passed to the orchestrator
#   description — human-readable label shown in the UI command card

ACTION_COMMANDS: Dict[str, Dict] = {
    # ── Most specific first ───────────────────────────────────────────────
    'network_scan': {
        'keywords': [
            'nmap',
            'port scan',
            'network scan',
            'open port',
            'port check',
            'port sweep',
            'host scan',
            'service scan',
            'service detect',
        ],
        'engine':      'network_scan',
        'modules':     ['nmap_scan'],
        'description': 'Network and port scan via nmap',
    },
    'vuln_scan': {
        'keywords': [
            'find vulnerabilit',    # prefix covers "find vulnerabilities"
            'check vulnerabilit',
            'vulnerabilit scan',
            'security scan',
            'full scan',
            'run scan',
            'security audit',
            'pentest scan',
            'full vulnerability',
            'complete scan',
            'run vulnerability',
            'assess',
            'audit',
        ],
        'engine':      'vuln_scan',
        'modules':     [
            'vulnerability_scan', 'owasp_scan', 'injection_tests',
            'cors_check', 'security_headers', 'ssl_tls', 'exposure_scan',
        ],
        'description': 'Full vulnerability scan across all detection modules',
    },
    'report': {
        'keywords': [
            'generate report',
            'create report',
            'pentest report',
            'export report',
            'make report',
            'write report',
            'pdf report',
            'generate pdf',
            'build report',
            'produce report',
            'download report',
        ],
        'engine':      'report_engine',
        'modules':     [],
        'description': 'Generate pentest report for the current scan',
    },
    'nikto_scan': {
        'keywords': [
            'nikto',
            'run nikto',
            'nikto scan',
            'web server scan',
            'web server vuln',
        ],
        'engine':      'nikto_scan',
        'modules':     ['nikto_scan'],
        'description': 'Web server vulnerability scan via nikto',
    },
    'nuclei_scan': {
        'keywords': [
            'nuclei',
            'run nuclei',
            'nuclei scan',
            'template scan',
            'template-based',
            'cve scan',
            'cve check',
            'template vuln',
        ],
        'engine':      'nuclei_scan',
        'modules':     ['nuclei_scan'],
        'description': 'Template-based CVE/vulnerability scan via nuclei',
    },
    'sqlmap_scan': {
        'keywords': [
            'sqlmap',
            'run sqlmap',
            'sqlmap scan',
            'automated sql',
            'sql injection scan',
            'sqli scan',
        ],
        'engine':      'vuln_scan',
        'modules':     ['injection_tests', 'owasp_scan'],
        'description': 'SQL injection detection scan (injection_tests + owasp_scan)',
    },
    # ── Broadest last: plain "scan <target>" / "recon <target>" ──────────
    'scan': {
        'keywords': [
            'scan ',            # trailing space prevents matching "scanner" / "scan for"
            'recon ',           # "recon example.com"
            'reconnaissance',
            'enumerate',
            'discover',
            'start scan',
            'do a scan',
            'run recon',
            'footprint',
        ],
        'engine':      'recon_engine',
        'modules':     ['subdomain_discovery', 'nmap_scan', 'security_headers', 'ssl_tls'],
        'description': 'Full reconnaissance scan (subdomains, ports, headers, SSL)',
    },
    # ── AI analysis commands (no network scan — calls AI engine only) ─────
    'ai_analysis': {
        'keywords': [
            'analyze finding',
            'analyse finding',
            'analyze result',
            'analyse result',
            'show true positive',
            'list true positive',
            'confirmed vulnerabilit',
            'reduce false positive',
            'remove false positive',
            'filter false positive',
            'false positive review',
            'summarize vulnerabilit',
            'summarise vulnerabilit',
            'vulnerability summary',
            'show risk',
            'risk assessment',
            'risk level',
            'risk score',
            'next steps',
            'recommended steps',
            'recommended tests',
            'what should i test',
            'what to test next',
            'detected service',
            'scan summary',
        ],
        'engine':      'ai_analysis',
        'modules':     [],
        'description': 'AI-powered deep analysis of scan findings',
    },
}

# ── Regex fast-path: catches "run|start TOOL [scan] [on TARGET]" ─────────────
#
# These patterns are checked BEFORE the keyword loop in _detect_action() so that
# phrasing like "run nmap on example.com" or "start a nikto scan" is always
# caught, even if the keyword substring match would miss it.
#
# Each tuple is (compiled_regex, action_name).  action_name must be a key in
# ACTION_COMMANDS.

_VERB_GROUP = r'(?:run|execute|launch|start|do|perform|try)'
_OPT_ART    = r'(?:a\s+|an\s+)?'
_OPT_MOD    = r'(?:full\s+|quick\s+|fast\s+|deep\s+|complete\s+)?'
_OPT_SCAN   = r'(?:\s+scan|\s+check|\s+test|\s+audit)?'

_RUN_TOOL_PATTERNS: List[Tuple[re.Pattern, str]] = [
    # ── Required explicit patterns (user-specified) ───────────────────────────

    # 1. run nmap [scan] [on|against|for] …
    (re.compile(
        r'\brun\s+' + _OPT_ART + r'nmap' + _OPT_SCAN,
        re.IGNORECASE), 'network_scan'),

    # 2. run nikto [scan] …
    (re.compile(
        r'\brun\s+' + _OPT_ART + r'nikto' + _OPT_SCAN,
        re.IGNORECASE), 'nikto_scan'),

    # 3. run nuclei [scan] …
    (re.compile(
        r'\brun\s+' + _OPT_ART + r'nuclei' + _OPT_SCAN,
        re.IGNORECASE), 'nuclei_scan'),

    # 4. run sqlmap [scan] …
    (re.compile(
        r'\brun\s+' + _OPT_ART + r'sqlmap' + _OPT_SCAN,
        re.IGNORECASE), 'sqlmap_scan'),

    # 5. port scan / port-scan / port scanning (with or without leading verb)
    (re.compile(
        r'(?:\b' + _VERB_GROUP + r'\s+' + _OPT_ART + r')?'
        r'\bport[\s-]?scan(?:ning)?\b',
        re.IGNORECASE), 'network_scan'),

    # 6. scan target|host|url|domain|ip <X>
    (re.compile(
        r'\bscan\s+(?:target|host|url|domain|ip|the\s+target|my\s+(?:site|server))\b',
        re.IGNORECASE), 'scan'),

    # 7. start scan [on <X>] / start a scan / start scanning
    (re.compile(
        r'\bstart\s+' + _OPT_ART + r'scan(?:ning)?\b',
        re.IGNORECASE), 'vuln_scan'),

    # 8. run vulnerability scan / run full scan / run security scan
    (re.compile(
        r'\brun\s+' + _OPT_ART + _OPT_MOD +
        r'(?:vulnerability|full|security|complete|comprehensive|pentest)\s+scan\b',
        re.IGNORECASE), 'vuln_scan'),

    # ── General verb-prefixed patterns ───────────────────────────────────────

    # nmap / port scan / network scan (with any verb prefix)
    (re.compile(
        _VERB_GROUP + r'\s+' + _OPT_ART + _OPT_MOD +
        r'(?:nmap|port\s+scan|network\s+scan|host\s+scan|service\s+scan)' + _OPT_SCAN,
        re.IGNORECASE), 'network_scan'),
    # nikto / web server scan
    (re.compile(
        _VERB_GROUP + r'\s+' + _OPT_ART + _OPT_MOD +
        r'(?:nikto|web\s+server\s+scan|web\s+server\s+vuln)' + _OPT_SCAN,
        re.IGNORECASE), 'nikto_scan'),
    # nuclei / template scan / CVE scan
    (re.compile(
        _VERB_GROUP + r'\s+' + _OPT_ART + _OPT_MOD +
        r'(?:nuclei|template[- ]based|template\s+scan|cve\s+scan|cve\s+check)' + _OPT_SCAN,
        re.IGNORECASE), 'nuclei_scan'),
    # sqlmap / SQL injection scan
    (re.compile(
        _VERB_GROUP + r'\s+' + _OPT_ART + _OPT_MOD +
        r'(?:sqlmap|sql\s+injection\s+scan|sqli\s+scan|automated\s+sql)' + _OPT_SCAN,
        re.IGNORECASE), 'sqlmap_scan'),
    # full vulnerability scan (any verb)
    (re.compile(
        _VERB_GROUP + r'\s+' + _OPT_ART + _OPT_MOD +
        r'(?:full\s+(?:vulnerability\s+)?scan|vulnerability\s+scan|vuln\s+scan|'
        r'security\s+(?:scan|audit)|pentest\s+scan|complete\s+scan)' + _OPT_SCAN,
        re.IGNORECASE), 'vuln_scan'),
    # generic recon scan
    (re.compile(
        _VERB_GROUP + r'\s+' + _OPT_ART + _OPT_MOD +
        r'(?:recon|reconnaissance|a\s+scan)' + _OPT_SCAN,
        re.IGNORECASE), 'scan'),
    # "start vulnerability scan" / "start a scan" / "begin scanning"
    (re.compile(
        r'\b(?:start|begin|initiate|trigger)\s+' + _OPT_ART + _OPT_MOD +
        r'(?:vulnerability\s+|security\s+|full\s+)?scan\b',
        re.IGNORECASE), 'vuln_scan'),
]

# ── Exploit command patterns ──────────────────────────────────────────────────

COMMAND_PATTERNS: Dict[str, List[str]] = {
    'sql_injection': [
        'sql inject', 'sqli', 'sql injection', 'verify sql', 'test sql',
        'sqlmap', 'check sql', 'sql vuln', 'sql flaw', 'sql error',
        'database injection', 'db injection',
    ],
    'ssrf': [
        'ssrf', 'server side request', 'server-side request',
        'request forgery', 'verify ssrf', 'test ssrf', 'internal request',
        'ssrf vuln', 'ssrf flaw',
    ],
    'idor': [
        'idor', 'insecure direct object', 'object reference',
        'test idor', 'verify idor', 'idor vuln', 'horizontal privilege',
        'broken object', 'access other user', 'id manipulation',
    ],
    'xss': [
        'xss', 'cross site script', 'cross-site script',
        'verify xss', 'test xss', 'reflected xss', 'stored xss',
        'xss vuln', 'script injection', 'html injection',
    ],
    'exposed_files': [
        'exposed file', 'sensitive file', 'exposed credential',
        'git exposure', 'backup file', 'config file', 'env file',
        '.env', '.git', 'wp-config', 'hidden file', 'leaked file',
        'file disclosure', 'directory listing', 'exposed config',
    ],
    'cors': [
        'cors', 'cross origin', 'cross-origin', 'cors misconfig',
        'cors policy', 'cors vuln', 'acao', 'origin header',
    ],
    'open_redirect': [
        'open redirect', 'redirect vuln', 'redirect flaw',
        'verify redirect', 'test redirect', 'unvalidated redirect',
        'url redirect',
    ],
}

# Verbs that signal active exploit/verify intent
TRIGGER_VERBS: List[str] = [
    'exploit', 'verify', 'test', 'check', 'confirm', 'probe',
    'scan for', 'detect', 'extract', 'run', 'execute', 'perform',
    'try', 'launch', 'trigger', 'demonstrate', 'poc', 'validate',
]

# Phrases that indicate a question / explanation (suppress command matching)
QUESTION_INDICATORS: List[str] = [
    'what is', 'what are', 'explain', 'describe', 'tell me', 'how does',
    'how do', 'can you explain', 'define', 'meaning of', 'definition',
    'give me an example', 'example of',
]

# Finding → keyword mapping for context-based finding lookup
_FINDING_TYPE_KEYWORDS: Dict[str, List[str]] = {
    'sql_injection': ['injection', 'sqli', 'sql', 'database'],
    'ssrf':          ['ssrf', 'request forgery', 'server-side'],
    'idor':          ['idor', 'object reference', 'access control', 'horizontal'],
    'xss':           ['xss', 'cross-site', 'script injection'],
    'exposed_files': ['exposure', 'disclosure', 'config', 'env', 'backup', 'git'],
    'cors':          ['cors', 'cross-origin', 'origin'],
    'open_redirect': ['redirect', 'open redirect'],
}

# ── Target extraction regexes ─────────────────────────────────────────────────

_URL_RE = re.compile(r'https?://[^\s"\'<>]+', re.IGNORECASE)

# Bare domain: captures full subdomain chains e.g. "testphp.vulnweb.com"
_DOMAIN_RE = re.compile(
    r'\b((?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*'   # zero-or-more sub-labels
    r'[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?'             # second-level label
    r'\.(?:com|net|org|io|co|gov|edu|dev|app|site|tech|info|biz|'
    r'uk|in|de|fr|au|ca|jp|ru|br|cn|[a-z]{2,3}))'
    r'(?=[/\s,;]|$)',
    re.IGNORECASE,
)

# IPv4 address, optionally with CIDR suffix
_IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b')


# ═════════════════════════════════════════════════════════════════════════════
class AICommandRouter:
    """
    Maps natural-language prompts to structured action commands.

    Usage::

        router = AICommandRouter()

        # Action command
        cmd = router.detect("scan example.com")
        # {
        #   "action": "scan", "target": "example.com",
        #   "engine": "recon_engine",
        #   "modules": ["subdomain_discovery", "nmap_scan", ...],
        #   ...
        # }

        # Exploit command
        cmd = router.detect("exploit sql injection on http://t.com/search?q=1")
        # {
        #   "action": "exploit", "vuln_type": "sql_injection",
        #   "type": "sql_injection",          ← backward-compat alias
        #   "target": "http://t.com/search?q=1",
        #   "engine": "exploit_engine", "modules": [], ...
        # }

        # Not a command
        cmd = router.detect("what is sql injection?")
        # None
    """

    def detect(
        self,
        prompt: str,
        context: Optional[Dict] = None,
    ) -> Optional[Dict]:
        """
        Parse *prompt* and return a command dict, or None.

        Order of precedence:
          1. Suppress if looks like a question / explanation
          2. Action commands  (scan / nmap / vuln_scan / report)
          3. Exploit commands (sql_injection / ssrf / idor / …)
        """
        lower = prompt.lower().strip()

        # Suppress questions
        if self._is_question(lower):
            return None

        # Action commands first (they are broader / less ambiguous)
        cmd = self._detect_action(prompt, lower, context)
        if cmd:
            return cmd

        # Exploit / verify commands
        return self._detect_exploit(prompt, lower, context)

    # ── Public convenience: structured command dict ───────────────────────

    def format_command(self, cmd: Dict) -> Optional[Dict]:
        """
        Convert the internal command dict into the user-facing format::

            {"command": "scan",    "tool": "nmap",   "target": "example.com"}
            {"command": "exploit", "tool": "sqlmap", "target": "https://t.com/search?q=1"}
            {"command": "analyze", "tool": "ai",     "target": None}

        Returns None if *cmd* is None.
        """
        if not cmd:
            return None

        from core.scan_runners import ACTION_TO_TOOL   # local import avoids circular dep

        action = cmd.get('action', '')
        target = cmd.get('target') or None

        if action == 'exploit':
            vuln = cmd.get('vuln_type', 'unknown').replace('_', '-')
            return {'command': 'exploit', 'tool': vuln, 'target': target}

        if action == 'report':
            return {'command': 'report', 'tool': 'pentest_report', 'target': target}

        if action == 'ai_analysis':
            return {'command': 'analyze', 'tool': 'ai', 'target': target}

        # Scan actions — look up the real tool name from scan_runners
        tool = ACTION_TO_TOOL.get(action, action)
        return {'command': 'scan', 'tool': tool, 'target': target}

    # ── Action detection ──────────────────────────────────────────────────

    def _detect_action(
        self,
        prompt: str,
        lower: str,
        context: Optional[Dict],
    ) -> Optional[Dict]:
        """
        Check for scan / nmap / vuln_scan / report intent.
        Returns a command dict or None.

        Order:
          1. Regex fast-path — catches "run nmap on X", "start vulnerability scan", etc.
          2. Keyword substring loop — handles remaining action patterns.
        """
        # ── 1. Regex fast-path ────────────────────────────────────────────
        for pat, action in _RUN_TOOL_PATTERNS:
            if pat.search(prompt):
                cfg    = ACTION_COMMANDS[action]
                target = self._resolve_target(prompt, context)
                return {
                    'action':          action,
                    'target':          target,
                    'engine':          cfg['engine'],
                    'modules':         list(cfg['modules']),
                    'description':     cfg['description'],
                    'vuln_type':       None,
                    'type':            None,
                    'finding':         None,
                    'original_prompt': prompt,
                }

        # ── 2. Keyword substring loop ─────────────────────────────────────
        for action, cfg in ACTION_COMMANDS.items():
            for kw in cfg['keywords']:
                if kw not in lower:
                    continue
                # "scan for <vuln>" is an exploit trigger verb, not a recon command
                if action == 'scan' and kw == 'scan ' and 'scan for ' in lower:
                    continue
                target = self._resolve_target(prompt, context)
                return {
                    'action':          action,
                    'target':          target,
                    'engine':          cfg['engine'],
                    'modules':         list(cfg['modules']),
                    'description':     cfg['description'],
                    'vuln_type':       None,
                    'type':            None,   # not an exploit command
                    'finding':         None,
                    'original_prompt': prompt,
                }
        return None

    # ── Exploit detection ─────────────────────────────────────────────────

    def _detect_exploit(
        self,
        prompt: str,
        lower: str,
        context: Optional[Dict],
    ) -> Optional[Dict]:
        """
        Check for exploit / verify / PoC intent.
        Returns a command dict or None.
        """
        vuln_type = self._detect_vuln_type(lower)
        if not vuln_type:
            return None
        if not self._has_exploit_intent(lower, vuln_type):
            return None

        target  = self._resolve_target(prompt, context)
        finding = self._find_matching_finding(vuln_type, context)

        return {
            'action':          'exploit',
            'target':          target,
            'engine':          'exploit_engine',
            'modules':         [],
            'vuln_type':       vuln_type,
            'type':            vuln_type,   # backward-compat: app.py uses cmd['type']
            'finding':         finding,
            'original_prompt': prompt,
        }

    # ── Core helpers ──────────────────────────────────────────────────────

    def _is_question(self, lower: str) -> bool:
        """Return True if the prompt is a question / explanation request."""
        if lower.endswith('?'):
            return True
        return any(phrase in lower for phrase in QUESTION_INDICATORS)

    def _detect_vuln_type(self, lower: str) -> Optional[str]:
        """Return the first matching exploit type keyword, or None."""
        for vuln_type, keywords in COMMAND_PATTERNS.items():
            for kw in keywords:
                if kw in lower:
                    return vuln_type
        return None

    def _has_exploit_intent(self, lower: str, vuln_type: str) -> bool:
        """
        Return True if there is an active exploit/verify intent.
        A trigger verb anywhere is sufficient; or a bare vuln keyword
        not preceded by a question phrase also counts.
        """
        if any(verb in lower for verb in TRIGGER_VERBS):
            return True
        for kw in COMMAND_PATTERNS.get(vuln_type, []):
            if kw in lower:
                idx = lower.find(kw)
                pre = lower[max(0, idx - 30):idx]
                if not any(q in pre for q in QUESTION_INDICATORS):
                    return True
        return False

    def _resolve_target(
        self,
        prompt: str,
        context: Optional[Dict],
    ) -> Optional[str]:
        """
        Extract a target from the prompt or fall back to the scan context.

        Priority order:
          1. Full URL in prompt      (https://example.com/path)
          2. Bare domain in prompt   (example.com)
          3. IP address/CIDR         (192.168.1.1/24)
          4. context['target']       (from selected scan)
        """
        # 1. Full URL
        m = _URL_RE.search(prompt)
        if m:
            return m.group(0).rstrip('.,;)')

        # 2. Bare domain
        m = _DOMAIN_RE.search(prompt)
        if m:
            return m.group(1)

        # 3. IP / CIDR
        m = _IP_RE.search(prompt)
        if m:
            return m.group(0)

        # 4. Context fallback
        if context and context.get('target'):
            return context['target']

        return None

    def _find_matching_finding(
        self,
        vuln_type: str,
        context: Optional[Dict],
    ) -> Optional[Dict]:
        """
        Return the highest-severity finding from context that matches
        the given vuln_type, or None.
        """
        if not context:
            return None
        findings = context.get('findings', [])
        if not findings:
            return None

        keywords   = _FINDING_TYPE_KEYWORDS.get(vuln_type, [])
        _sev_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}

        candidates = [
            f for f in findings
            if any(
                kw in ' '.join([
                    f.get('title', '') or '',
                    f.get('description', '') or '',
                    f.get('module', '') or '',
                    f.get('type', '') or '',
                ]).lower()
                for kw in keywords
            )
        ]

        if not candidates:
            return None

        return min(
            candidates,
            key=lambda f: _sev_order.get(
                (f.get('severity', 'info') or 'info').lower(), 5
            ),
        )
