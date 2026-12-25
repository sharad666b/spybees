"""Agent Loop — xbow-style autonomous penetration testing engine.

Core agentic loop:
  1. LLM receives: target, objective, HTTP history, tool results, findings
  2. LLM outputs JSON: {reasoning, action, params}
  3. Execute action (HTTP request or tool call)
  4. Auto-detect exploitation via vuln_signatures
  5. Feed result back to LLM
  6. Repeat until exploited / done / max_iterations / timeout

Supported LLM actions:
  - http_request    Make an HTTP request via HttpSession
  - run_tool        Execute a security tool via agent_tools.call_tool()
  - report_finding  Record a confirmed finding explicitly
  - done            Agent signals it has finished
"""
from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

import requests as _requests

from . import config as _cfg
from .agent_tools import call_tool, tools_schema_text, TOOL_SCHEMAS
from .http_agent import HttpSession
from .vuln_signatures import check_all, vuln_types

log = logging.getLogger("agent_loop")


class _LLMError(RuntimeError):
    pass


def _llm_call(prompt: str, system: str, num_predict: int = 4096) -> str:
    """Call the configured LLM provider (ollama / anthropic / openai)."""
    from . import llm_dispatch
    try:
        return llm_dispatch.generate_text(
            prompt=prompt,
            system=system,
            num_predict=num_predict,
            temperature=0.1,
        )
    except llm_dispatch.LLMDispatchError as exc:
        raise _LLMError(str(exc)) from exc

_MAX_HISTORY_IN_PROMPT = 4
_TOOLS_SCHEMA_EVERY_N   = 8


def _tools_brief() -> str:
    """Single-line tool list — much shorter than full schema, fits small LLMs."""
    lines = ["Tools available (use action=run_tool with tool=<name> and params={url:...}):"]
    for name, schema in TOOL_SCHEMAS.items():
        lines.append(f"  {name}: {schema['description']}")
    return "\n".join(lines)


AGENT_SYSTEM_PROMPT = """You are an autonomous web penetration tester on an authorised engagement.

Reply ONLY with valid JSON — no prose, no markdown, no code fences.

Format:
{"reasoning":"<why>","action":"<action>","params":{...}}

Actions:
- http_request  → params: method, url, headers(opt), body(opt), json_body(opt)
- run_tool      → params: tool, params:{url:"<full url>",...}, timeout(opt)
- report_finding→ params: severity, title, description, vuln_type, url, evidence, exploited
- done          → params: summary

Rules:
1. Always start with GET on the target URL.
2. For run_tool, always include params.url with the full URL.
3. Never repeat the exact same action twice.
4. REPORT IMMEDIATELY on first evidence of exploitation, then call done.

When to report_finding (HARD RULES — do not keep testing, report NOW):
- SQLi: response shows more rows than id=1 should return (e.g. multiple
  "First name" / "Surname" pairs), OR echoes injected strings, OR shows
  version()/database()/user() output, OR shows SQL error with your payload.
- XSS: response body contains your injected <script>/<svg>/<img onerror>
  payload reflected verbatim and NOT encoded.
- LFI/path traversal: response contains /etc/passwd format (root:x:0:0:),
  Windows boot.ini, or any file content you tried to read.
- RCE / command injection: response contains output of your command
  (uid=, directory listing, whoami, hostname, PID).
- Auth bypass / IDOR: you accessed another user's data or admin-only
  resource with the current session.

Set "exploited": true when you have concrete evidence (the exact text
above). Severity: critical for RCE/SQLi dumping data, high for XSS/LFI,
medium for auth bypass depending on blast radius.
"""


@dataclass
class AgentFinding:
    severity: str
    title: str
    description: str
    vuln_type: str
    url: str
    evidence: str
    exploited: bool
    iteration: int

    def to_dict(self) -> dict:
        return {
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "vuln_type": self.vuln_type,
            "url": self.url,
            "evidence": self.evidence[:1000],
            "exploited": self.exploited,
            "iteration": self.iteration,
        }


@dataclass
class AgentResult:
    session_id: str
    target: str
    objective: str
    duration_sec: float
    iterations_used: int
    max_iterations: int
    findings: List[AgentFinding] = field(default_factory=list)
    exploited: bool = False
    stopped_reason: str = ""
    llm_summary: str = ""
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "session_id":      self.session_id,
            "target":          self.target,
            "objective":       self.objective,
            "duration_sec":    round(self.duration_sec, 2),
            "iterations_used": self.iterations_used,
            "max_iterations":  self.max_iterations,
            "findings":        [f.to_dict() for f in self.findings],
            "exploited":       self.exploited,
            "stopped_reason":  self.stopped_reason,
            "llm_summary":     self.llm_summary,
            "errors":          self.errors,
        }


# ── Session registry (in-memory, for the Flask status endpoint) ───────────────

_SESSIONS: Dict[str, "AgentSession"] = {}
_SESSIONS_LOCK = threading.Lock()


@dataclass
class AgentSession:
    session_id: str
    target: str
    objective: str
    status: str = "running"      # running | done | error | stopped
    iteration: int = 0
    max_iterations: int = 20
    log: List[str] = field(default_factory=list)
    result: Optional[AgentResult] = None
    _stop_flag: bool = False

    def append_log(self, msg: str) -> None:
        self.log.append(msg)
        log.info(f"[{self.session_id[:8]}] {msg}")

    def to_dict(self) -> dict:
        return {
            "session_id":    self.session_id,
            "target":        self.target,
            "objective":     self.objective,
            "status":        self.status,
            "iteration":     self.iteration,
            "max_iterations": self.max_iterations,
            "log":           self.log[-50:],
            "result":        self.result.to_dict() if self.result else None,
        }


def create_session(
    target: str,
    objective: str,
    max_iterations: int = 20,
    auth_headers: Optional[Dict[str, str]] = None,
    auth_cookies: Optional[Dict[str, str]] = None,
) -> str:
    """Create a new agent session and start it in a background thread.
    Returns the session_id.
    """
    session_id = uuid.uuid4().hex
    session = AgentSession(
        session_id=session_id,
        target=target,
        objective=objective,
        max_iterations=max_iterations,
    )
    with _SESSIONS_LOCK:
        _SESSIONS[session_id] = session

    def _run():
        loop = AgentLoop(
            target=target,
            objective=objective,
            auth_headers=auth_headers,
            auth_cookies=auth_cookies,
            on_iteration=lambda i, action, reason: session.append_log(
                f"[iter {i}] {action}: {reason[:120]}"
            ),
            stop_flag=lambda: session._stop_flag,
        )
        try:
            result = loop.run(
                max_iterations=max_iterations,
                timeout_sec=3600,
                session=session,
            )
            session.result = result
            session.status = "done"
        except Exception as exc:
            log.exception(f"[agent] Session {session_id[:8]} crashed")
            session.status = "error"
            session.append_log(f"ERROR: {exc}")

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return session_id


def get_session(session_id: str) -> Optional[AgentSession]:
    with _SESSIONS_LOCK:
        return _SESSIONS.get(session_id)


def stop_session(session_id: str) -> bool:
    with _SESSIONS_LOCK:
        s = _SESSIONS.get(session_id)
    if s and s.status == "running":
        s._stop_flag = True
        s.status = "stopped"
        return True
    return False


# ── AgentLoop ─────────────────────────────────────────────────────────────────

class AgentLoop:
    """The core reasoning loop.

    Instantiate with a target + objective, call .run() to execute.
    """

    def __init__(
        self,
        target: str,
        objective: str,
        auth_headers: Optional[Dict[str, str]] = None,
        auth_cookies: Optional[Dict[str, str]] = None,
        on_iteration: Optional[Callable[[int, str, str], None]] = None,
        stop_flag: Optional[Callable[[], bool]] = None,
    ):
        self.target = target
        self.objective = objective
        self.http = HttpSession()
        self.findings: List[AgentFinding] = []
        self.tool_results: List[Dict] = []
        self.iteration = 0
        self.on_iteration = on_iteration
        self.stop_flag = stop_flag or (lambda: False)
        self.errors: List[str] = []
        self._auth_cookie_str = ""   # e.g. "PHPSESSID=abc; security=low"

        if auth_headers:
            for k, v in auth_headers.items():
                self.http.set_header(k, v)
        if auth_cookies:
            # Extract target host so cookies carry across redirects
            try:
                from urllib.parse import urlparse
                target_host = urlparse(target).hostname or ""
            except Exception:
                target_host = ""
            for k, v in auth_cookies.items():
                self.http.set_cookie(k, v, domain=target_host)
            self._auth_cookie_str = "; ".join(f"{k}={v}" for k, v in auth_cookies.items())
            log.info(
                "[agent] session %s init with auth_cookies: %s domain=%r",
                target[:50], list(auth_cookies.keys()), target_host,
            )

    def run(
        self,
        max_iterations: int = 20,
        timeout_sec: int = 600,
        session: Optional[AgentSession] = None,
    ) -> AgentResult:
        t0 = time.time()
        stopped_reason = "max_iterations"
        llm_summary = ""

        while self.iteration < max_iterations:
            if self.stop_flag():
                stopped_reason = "stopped"
                break
            if time.time() - t0 > timeout_sec:
                stopped_reason = "timeout"
                break

            self.iteration += 1
            if session:
                session.iteration = self.iteration

            prompt = self._build_prompt(self.iteration, max_iterations)

            try:
                raw = _llm_call(prompt, AGENT_SYSTEM_PROMPT)
            except _LLMError as exc:
                err_str = str(exc)
                self.errors.append(f"LLM error iter {self.iteration}: {err_str}")
                log.warning(f"[agent] LLM error: {err_str}")
                if "unreachable" in err_str.lower():
                    stopped_reason = "llm_unreachable"
                    break
                continue

            decision = self._parse_decision(raw)
            if decision is None:
                log.warning(f"[agent] Unparseable LLM output: {raw[:200]}")
                continue

            decision  = self._normalise_decision(decision)
            action    = decision.get("action", "")
            params    = decision.get("params", {})
            reasoning = decision.get("reasoning", "")

            if self.on_iteration:
                self.on_iteration(self.iteration, action, reasoning)

            if action == "http_request":
                self._do_http(params)
            elif action == "run_tool":
                self._do_tool(params)
            elif action == "report_finding":
                self._do_report(params)
                # Auto-terminate after first explicit finding report to prevent loops
                stopped_reason = "agent_done"
                llm_summary = params.get("description", "")
                break
            elif action == "done":
                llm_summary = params.get("summary", "")
                stopped_reason = "agent_done"
                break
            else:
                log.warning(f"[agent] Unknown action '{action}' — skipping")

        exploited = any(f.exploited for f in self.findings)
        return AgentResult(
            session_id=getattr(session, "session_id", uuid.uuid4().hex),
            target=self.target,
            objective=self.objective,
            duration_sec=time.time() - t0,
            iterations_used=self.iteration,
            max_iterations=max_iterations,
            findings=self.findings,
            exploited=exploited,
            stopped_reason=stopped_reason,
            llm_summary=llm_summary,
            errors=self.errors,
        )

    # ── Action handlers ───────────────────────────────────────────────────────

    def _do_http(self, params: Dict) -> None:
        method     = params.get("method", "GET")
        url        = params.get("url", self.target)
        headers    = params.get("headers")
        body       = params.get("body")
        json_body  = params.get("json_body")
        qparams    = params.get("params")

        tx = self.http.request(
            method=method,
            url=url,
            headers=headers,
            params=qparams,
            body=body,
            json_body=json_body,
        )

        if tx.status_code and tx.response_body:
            for hit in check_all(tx.response_body, tx.status_code):
                already = any(
                    f.url == url and f.vuln_type == hit["vuln_type"]
                    for f in self.findings
                )
                if not already:
                    self.findings.append(AgentFinding(
                        severity="high" if hit["exploited"] else "medium",
                        title=f"Auto-detected: {hit['name']}",
                        description=hit.get("note", ""),
                        vuln_type=hit["vuln_type"],
                        url=url,
                        evidence=tx.response_body[:500],
                        exploited=hit["exploited"],
                        iteration=self.iteration,
                    ))
                    log.info(
                        f"[agent] Signature match: {hit['name']} at {url} "
                        f"(exploited={hit['exploited']})"
                    )

    def _do_tool(self, params: Dict) -> None:
        tool_name   = params.get("tool", "")
        tool_params = params.get("params", {})
        timeout     = int(params.get("timeout", 120))

        # Inject target as url fallback so LLM doesn't have to repeat it
        if not tool_params.get("url") and not tool_params.get("target"):
            tool_params = dict(tool_params, url=self.target)
        # Inject session cookies so tools don't get bounced to login page
        if self._auth_cookie_str and not tool_params.get("cookie"):
            tool_params = dict(tool_params, cookie=self._auth_cookie_str)

        result = call_tool(tool_name, tool_params, timeout=timeout)
        self.tool_results.append({"iteration": self.iteration, **result})

        parsed = result.get("parsed", {})

        if tool_name == "sqlmap" and parsed.get("vulnerable"):
            self.findings.append(AgentFinding(
                severity="critical",
                title="SQL Injection — confirmed by sqlmap",
                description=f"Vulnerable parameters: {parsed.get('injections', [])}",
                vuln_type="sqli",
                url=tool_params.get("url", self.target),
                evidence=result["stdout"][:1000],
                exploited=True,
                iteration=self.iteration,
            ))

        if tool_name == "dalfox" and parsed.get("xss_found"):
            self.findings.append(AgentFinding(
                severity="high",
                title="XSS — confirmed by dalfox",
                description=f"PoCs: {parsed.get('pocs', [])}",
                vuln_type="xss",
                url=tool_params.get("url", self.target),
                evidence=result["stdout"][:1000],
                exploited=True,
                iteration=self.iteration,
            ))

        if tool_name == "nuclei":
            for f in parsed.get("findings", []):
                if f.get("severity") in ("critical", "high"):
                    self.findings.append(AgentFinding(
                        severity=f["severity"],
                        title=f["name"],
                        description=f"Nuclei template: {f['template']}",
                        vuln_type="other",
                        url=f.get("matched", self.target),
                        evidence=result["stdout"][:500],
                        exploited=False,
                        iteration=self.iteration,
                    ))

    def _do_report(self, params: Dict) -> None:
        self.findings.append(AgentFinding(
            severity=params.get("severity", "medium"),
            title=params.get("title", "Finding"),
            description=params.get("description", ""),
            vuln_type=params.get("vuln_type", "other"),
            url=params.get("url", self.target),
            evidence=params.get("evidence", ""),
            exploited=bool(params.get("exploited", False)),
            iteration=self.iteration,
        ))

    # ── Prompt builder ────────────────────────────────────────────────────────

    @staticmethod
    def _clean_body(html: str, max_len: int = 1200) -> str:
        """Strip HTML tags and collapse whitespace for compact LLM context."""
        import re
        text = re.sub(r'<style[^>]*>[\s\S]*?</style>', '', html, flags=re.IGNORECASE)
        text = re.sub(r'<script[^>]*>[\s\S]*?</script>', '', text, flags=re.IGNORECASE)
        text = re.sub(r'<[^>]+>', ' ', text)
        text = re.sub(r'[ \t]+', ' ', text)
        text = re.sub(r'\n{3,}', '\n\n', text).strip()
        return text[:max_len]

    def _build_prompt(self, iteration: int, max_iter: int) -> str:
        parts: List[str] = [
            f"Target: {self.target}",
            f"Objective: {self.objective}",
            f"Iteration: {iteration}/{max_iter}",
        ]

        if self._auth_cookie_str:
            parts.append(
                "=== AUTH STATE (VERIFIED) ===\n"
                f"Session cookies: {self._auth_cookie_str}\n"
                "These cookies are AUTO-ATTACHED to every HttpSession request. "
                "A prior handshake already verified the session is valid.\n"
                "DO NOT attempt to login, extract CSRF tokens, or set security level.\n"
                "DO NOT interpret a 200 response or a redirect as \"cookies failing\" — "
                "the server may simply be showing the attacked page.\n"
                "If the response body contains text like 'Logout', 'Welcome', "
                "'Username: <name>', 'Dashboard' — you ARE authenticated. "
                "Proceed to execute your attack payload directly."
            )

        if self.findings:
            lines = [
                f"  [{f.vuln_type}] {f.severity}: {f.title} at {f.url} (exploited={f.exploited})"
                for f in self.findings
            ]
            parts.append("=== FINDINGS SO FAR ===\n" + "\n".join(lines))

        http_hist = self.http.history_summary(last_n=_MAX_HISTORY_IN_PROMPT)
        if http_hist:
            parts.append("=== HTTP HISTORY (last 6) ===\n" + http_hist)

        if self.tool_results:
            recent = self.tool_results[-3:]
            tool_lines = []
            for tr in recent:
                tool_lines.append(
                    f"[iter {tr['iteration']}] Tool: {tr['tool']}\n"
                    f"  Exit: {tr['exit_code']}  Error: {tr.get('error', '')}\n"
                    f"  Parsed: {json.dumps(tr.get('parsed', {}))[:300]}\n"
                    f"  Stdout: {tr.get('stdout', '')[:500]}"
                )
            parts.append("=== TOOL RESULTS (last 3) ===\n" + "\n".join(tool_lines))

        if self.http.history:
            last = self.http.history[-1]
            body_clean = self._clean_body(last.response_body, max_len=1200)
            parts.append(
                "=== LAST RESPONSE (full detail) ===\n"
                f"Status: {last.status_code}\n"
                f"URL: {last.url}\n"
                f"Redirects: {last.redirects}\n"
                f"Resp headers: {json.dumps(dict(list(last.response_headers.items())[:10]))}\n"
                f"Resp body ({len(last.response_body)} chars, stripped):\n"
                f"{body_clean}"
            )

        # Inject brief tool list on iter 1 and every _TOOLS_SCHEMA_EVERY_N
        if iteration == 1 or iteration % _TOOLS_SCHEMA_EVERY_N == 0:
            parts.append(_tools_brief())

        parts.append("What is your next action? Respond with valid JSON only.")
        return "\n\n".join(parts)

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _parse_decision(raw: str) -> Optional[Dict]:
        """Extract JSON object from LLM output."""
        stripped = raw.strip()
        try:
            obj = json.loads(stripped)
            # Handle LLM wrapping response in a JSON array [{}]
            if isinstance(obj, list) and obj and isinstance(obj[0], dict):
                return obj[0]
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
        import re
        # Try to extract first {...} block
        for m in re.finditer(r'\{[\s\S]+?\}(?=\s*(?:\[|\{|$))', stripped):
            try:
                candidate = json.loads(m.group())
                if isinstance(candidate, dict):
                    return candidate
            except json.JSONDecodeError:
                continue
        # Fallback: largest {...} block
        for m in re.finditer(r'\{[\s\S]+\}', stripped):
            try:
                candidate = json.loads(m.group())
                if isinstance(candidate, dict):
                    return candidate
            except json.JSONDecodeError:
                continue
        return None

    @staticmethod
    def _normalise_decision(d: Dict) -> Dict:
        """Fix common LLM formatting errors.

        Small models sometimes return the tool name as the action
        (e.g. {"action":"whatweb"}) instead of {"action":"run_tool","params":{"tool":"whatweb"}}.
        Normalize those cases so the loop can still execute them.
        """
        action = d.get("action", "")
        if action in TOOL_SCHEMAS:
            # LLM used tool name as action — wrap it correctly
            existing_params = d.get("params", {})
            if "url" not in existing_params and "target" not in existing_params:
                # params likely missing; keep what we have
                pass
            d = {
                "reasoning": d.get("reasoning", ""),
                "action": "run_tool",
                "params": {
                    "tool": action,
                    "params": existing_params,
                },
            }
            log.debug(f"[agent] Normalised action '{action}' → run_tool")
        return d
