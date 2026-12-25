"""Tool call bridge for the agentic loop.

The LLM picks a tool by name and provides parameters as a JSON dict.
This module validates, builds the command, executes it inside the
spybees-tools container via Docker exec, and returns a structured result.

All tools run inside the tools container so they have access to the full
Kali Linux security toolchain (sqlmap, dalfox, nuclei, nmap, ffuf, etc.).
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, List, Tuple

log = logging.getLogger("agent_tools")

# ── Wordlist paths (inside spybees-tools container) ───────────────────────────

_WORDLISTS: Dict[str, str] = {
    "common":    "/scans/wordlists/common.txt",
    "big":       "/scans/wordlists/common.txt",
    "api":       "/scans/wordlists/common.txt",
    "params":    "/root/nuclei-templates/helpers/wordlists/params.txt",
    "subdomains": "/scans/wordlists/common.txt",
}
_WORDLIST_FALLBACK = "/scans/wordlists/common.txt"


def _get_wordlist(name: str) -> str:
    return _WORDLISTS.get(name, _WORDLIST_FALLBACK)


# ── Tool schema — injected into LLM prompt so it knows what tools exist ───────

TOOL_SCHEMAS: Dict[str, Dict] = {
    "sqlmap": {
        "description": "SQL injection testing and exploitation",
        "params": {
            "url": "Target URL (required)",
            "data": "POST data e.g. 'user=FUZZ&pass=x'",
            "cookie": "Session cookie string",
            "headers": "Additional headers as JSON object",
            "level": "Test intensity 1-5 (default 1)",
            "risk": "Risk level 1-3 (default 1)",
            "dbs": "Enumerate databases (bool)",
            "dump": "Dump table data (bool)",
            "technique": "SQLi techniques: B,E,U,S,T,Q",
            "dbms": "DBMS hint: mysql, postgresql, mssql, oracle",
            "timeout": "Per-request timeout seconds (default 10)",
        },
    },
    "dalfox": {
        "description": "XSS scanner and PoC generator",
        "params": {
            "url": "Target URL (required)",
            "cookie": "Session cookie",
            "headers": "Additional request headers as JSON object",
            "data": "POST data for POST-based XSS testing",
            "timeout": "Timeout in seconds (default 10)",
        },
    },
    "nuclei": {
        "description": "Template-based vulnerability scanner (CVE, misconfig, exposure)",
        "params": {
            "url": "Target URL (required)",
            "tags": "Comma-separated tags: cve,xss,sqli,lfi,rce,misconfig,exposure,takeover",
            "severity": "Comma-separated: critical,high,medium,low,info",
            "timeout": "Timeout seconds (default 10)",
            "rate_limit": "Max requests/sec (default 50)",
        },
    },
    "nmap": {
        "description": "Port scanner and service/version detection",
        "params": {
            "target": "Host or IP (required)",
            "ports": "Port range e.g. '80,443,8080' or '1-1000'",
            "scan_type": "'version' (default), 'scripts', 'quick'",
            "scripts": "NSE scripts e.g. 'http-enum,http-title'",
            "timeout": "Total timeout seconds (default 120)",
        },
    },
    "ffuf": {
        "description": "Fast web fuzzer for directory/endpoint discovery",
        "params": {
            "url": "URL with FUZZ keyword e.g. https://example.com/FUZZ (required)",
            "wordlist": "'common' (default), 'big', 'api', 'params'",
            "method": "HTTP method (default GET)",
            "data": "POST data with FUZZ keyword",
            "headers": "Additional headers as JSON object",
            "filter_status": "Filter out these status codes e.g. '404,403'",
            "match_status": "Only show these status codes e.g. '200,301'",
            "timeout": "Total timeout seconds (default 60)",
        },
    },
    "whatweb": {
        "description": "Web technology fingerprinting (framework, CMS, server version)",
        "params": {
            "url": "Target URL (required)",
            "timeout": "Timeout seconds (default 30)",
        },
    },
    "curl": {
        "description": "Raw HTTP request with custom options (use for edge cases or manual probing)",
        "params": {
            "url": "Target URL (required)",
            "method": "HTTP method (default GET)",
            "headers": "Headers as JSON object",
            "data": "Request body",
            "follow_redirects": "Follow redirects (bool, default true)",
            "timeout": "Timeout seconds (default 15)",
        },
    },
    "browser": {
        "description": "Headless Chromium render — use for SPAs, DOM-XSS, "
                       "JS-rendered content, OAuth/login flows where curl "
                       "can't see the final DOM",
        "params": {
            "url": "Target URL (required)",
            "cookies": "Cookie dict (optional)",
            "headers": "Headers as JSON object",
            "script": "JS to run via page.evaluate() after load",
            "wait_ms": "Extra wait after load (default 2000)",
            "screenshot": "Include PNG screenshot b64 (bool)",
        },
    },
}


def tools_schema_text() -> str:
    """Return LLM-readable tool descriptions."""
    lines = ["Available tools:\n"]
    for name, schema in TOOL_SCHEMAS.items():
        lines.append(f"  Tool: {name}")
        lines.append(f"  Description: {schema['description']}")
        lines.append("  Parameters:")
        for param, desc in schema["params"].items():
            lines.append(f"    - {param}: {desc}")
        lines.append("")
    return "\n".join(lines)


# ── Docker exec runner ────────────────────────────────────────────────────────

def _run_in_tools_container(
    cmd: List[str], timeout: int = 120
) -> Tuple[str, str, int]:
    """Run a command inside spybees-tools via Docker exec.
    Returns (stdout, stderr, exit_code).
    """
    tools_ctr = os.environ.get("TOOLS_CONTAINER", "spybees-tools")
    try:
        import docker
        client = docker.from_env()
        container = client.containers.get(tools_ctr)
        exit_code, (stdout_bytes, stderr_bytes) = container.exec_run(
            cmd,
            demux=True,
            tty=False,
        )
        stdout = stdout_bytes.decode("utf-8", errors="replace") if stdout_bytes else ""
        stderr = stderr_bytes.decode("utf-8", errors="replace") if stderr_bytes else ""
        return stdout, stderr, exit_code or 0
    except Exception as exc:
        log.error(f"[agent_tools] Docker exec error: {exc}")
        return "", str(exc), 1


# ── Public API ────────────────────────────────────────────────────────────────

def call_tool(
    tool_name: str, params: Dict[str, Any], timeout: int = 120
) -> Dict[str, Any]:
    """Execute a named tool and return a structured result dict.

    Returns:
        {
            "tool": str,
            "command": list,
            "stdout": str,
            "stderr": str,
            "exit_code": int,
            "parsed": dict,   # tool-specific structured output
            "error": str,
        }
    """
    if tool_name not in TOOL_SCHEMAS:
        return {
            "tool": tool_name,
            "error": f"Unknown tool '{tool_name}'. Available: {', '.join(TOOL_SCHEMAS)}",
            "stdout": "", "stderr": "", "exit_code": -1, "parsed": {},
        }

    # Browser runs in-process via Playwright (not shell, not tools container)
    if tool_name == "browser":
        try:
            from .browser_tool import fetch_rendered
            r = fetch_rendered(
                url=params.get("url", ""),
                cookies=params.get("cookies") or None,
                headers=params.get("headers") or None,
                script=params.get("script") or None,
                wait_ms=int(params.get("wait_ms", 2000)),
                screenshot=bool(params.get("screenshot", False)),
            )
            return {
                "tool": tool_name,
                "command": ["playwright", "chromium", r.get("final_url", "")],
                "stdout": r.get("html", "")[:8192],
                "stderr": "\n".join(r.get("console", []))[:2048],
                "exit_code": 0 if r.get("status") else 1,
                "parsed": {
                    "status": r.get("status"),
                    "final_url": r.get("final_url"),
                    "duration_ms": r.get("duration_ms"),
                    "screenshot_b64": r.get("screenshot_b64", ""),
                },
                "error": r.get("error", ""),
            }
        except Exception as exc:
            return {
                "tool": tool_name, "error": f"browser error: {exc}",
                "stdout": "", "stderr": "", "exit_code": -1, "parsed": {},
            }

    builder = _TOOL_BUILDERS.get(tool_name)
    if builder is None:
        return {
            "tool": tool_name, "error": f"No builder for '{tool_name}'",
            "stdout": "", "stderr": "", "exit_code": -1, "parsed": {},
        }

    try:
        cmd = builder(params)
        log.info(f"[agent_tools] Running: {' '.join(cmd[:6])} ...")
        stdout, stderr, rc = _run_in_tools_container(cmd, timeout=timeout)
        parsed = _TOOL_PARSERS.get(tool_name, lambda s, e: {})(stdout, stderr)
        return {
            "tool": tool_name,
            "command": cmd,
            "stdout": stdout[:8192],
            "stderr": stderr[:2048],
            "exit_code": rc,
            "parsed": parsed,
            "error": "",
        }
    except Exception as exc:
        log.exception(f"[agent_tools] Error running {tool_name}")
        return {
            "tool": tool_name, "error": str(exc),
            "stdout": "", "stderr": "", "exit_code": -1, "parsed": {},
        }


# ── Command builders ──────────────────────────────────────────────────────────

def _resolve_url(p: Dict) -> str:
    url = p.get("url") or p.get("target") or p.get("host") or ""
    if not url:
        raise ValueError("tool requires a url param")
    return url


def _build_sqlmap(p: Dict) -> List[str]:
    cmd = ["sqlmap", "-u", _resolve_url(p), "--batch", "--output-dir=/tmp/sqlmap_agent"]
    if p.get("data"):
        cmd += ["--data", p["data"]]
    if p.get("cookie"):
        cmd += ["--cookie", p["cookie"]]
    if p.get("level"):
        cmd += ["--level", str(p["level"])]
    if p.get("risk"):
        cmd += ["--risk", str(p["risk"])]
    if p.get("dbs"):
        cmd.append("--dbs")
    if p.get("dump"):
        cmd.append("--dump")
    if p.get("technique"):
        cmd += ["--technique", p["technique"]]
    if p.get("dbms"):
        cmd += ["--dbms", p["dbms"]]
    if p.get("timeout"):
        cmd += ["--timeout", str(p["timeout"])]
    if p.get("headers"):
        for k, v in p["headers"].items():
            cmd += ["--headers", f"{k}: {v}"]
    return cmd


def _build_dalfox(p: Dict) -> List[str]:
    cmd = ["dalfox", "url", _resolve_url(p), "--format", "json", "--no-color"]
    if p.get("cookie"):
        cmd += ["--cookie", p["cookie"]]
    if p.get("data"):
        cmd += ["--data", p["data"]]
    if p.get("headers"):
        for k, v in p["headers"].items():
            cmd += ["--header", f"{k}: {v}"]
    return cmd


def _build_nuclei(p: Dict) -> List[str]:
    cmd = ["nuclei", "-u", _resolve_url(p), "-silent", "-json", "-nc"]
    if p.get("tags"):
        cmd += ["-tags", p["tags"]]
    if p.get("severity"):
        cmd += ["-severity", p["severity"]]
    if p.get("rate_limit"):
        cmd += ["-rate-limit", str(p["rate_limit"])]
    if p.get("timeout"):
        cmd += ["-timeout", str(p["timeout"])]
    return cmd


def _build_nmap(p: Dict) -> List[str]:
    scan_type = p.get("scan_type", "version")
    cmd = ["nmap", "-oN", "-"]
    if scan_type == "version":
        cmd += ["-sV", "--version-intensity", "5"]
    elif scan_type == "scripts":
        scripts = p.get("scripts", "http-enum,http-title,http-methods")
        cmd += ["-sV", f"--script={scripts}"]
    elif scan_type == "quick":
        cmd += ["-F"]
    if p.get("ports"):
        cmd += ["-p", str(p["ports"])]
    if p.get("timeout"):
        cmd += ["--host-timeout", f"{p['timeout']}s"]
    cmd.append(p.get("target") or p.get("url") or p.get("host") or "")
    return cmd


def _build_ffuf(p: Dict) -> List[str]:
    wordlist = _get_wordlist(p.get("wordlist", "common"))
    # No -o/-of: output goes to stdout so _run_in_tools_container can capture it.
    cmd = ["ffuf", "-u", _resolve_url(p), "-w", wordlist, "-v"]
    if p.get("method"):
        cmd += ["-X", p["method"]]
    if p.get("data"):
        cmd += ["-d", p["data"]]
    if p.get("headers"):
        for k, v in p["headers"].items():
            cmd += ["-H", f"{k}: {v}"]
    if p.get("filter_status"):
        cmd += ["-fc", p["filter_status"]]
    if p.get("match_status"):
        cmd += ["-mc", p["match_status"]]
    return cmd


def _build_whatweb(p: Dict) -> List[str]:
    return ["whatweb", "--color=never", "--log-json", "/dev/stdout", _resolve_url(p)]


def _build_curl(p: Dict) -> List[str]:
    method = p.get("method", "GET").upper()
    cmd = ["curl", "-s", "-i", "-X", method]
    if p.get("headers"):
        for k, v in p["headers"].items():
            cmd += ["-H", f"{k}: {v}"]
    if p.get("data"):
        cmd += ["-d", p["data"]]
    if p.get("follow_redirects", True):
        cmd.append("-L")
    if p.get("timeout"):
        cmd += ["--max-time", str(p["timeout"])]
    cmd.append(_resolve_url(p))
    return cmd


_TOOL_BUILDERS = {
    "sqlmap":  _build_sqlmap,
    "dalfox":  _build_dalfox,
    "nuclei":  _build_nuclei,
    "nmap":    _build_nmap,
    "ffuf":    _build_ffuf,
    "whatweb": _build_whatweb,
    "curl":    _build_curl,
}


# ── Output parsers ────────────────────────────────────────────────────────────

def _parse_sqlmap(stdout: str, stderr: str) -> Dict:
    import re
    result: Dict[str, Any] = {
        "vulnerable": False, "injections": [], "dbs": [],
    }
    out_lower = stdout.lower()
    if "is vulnerable" in out_lower or "identified the following injection point" in out_lower:
        result["vulnerable"] = True
    for m in re.finditer(r"Parameter: (\S+) \(", stdout):
        result["injections"].append(m.group(1))
    for m in re.finditer(r"\[\*\] (\w+)", stdout):
        result["dbs"].append(m.group(1))
    return result


def _parse_nuclei(stdout: str, stderr: str) -> Dict:
    findings = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            findings.append({
                "template": obj.get("template-id", ""),
                "severity": obj.get("info", {}).get("severity", ""),
                "name":     obj.get("info", {}).get("name", ""),
                "matched":  obj.get("matched-at", ""),
            })
        except (json.JSONDecodeError, AttributeError):
            pass
    return {"findings": findings, "count": len(findings)}


def _parse_dalfox(stdout: str, stderr: str) -> Dict:
    import re
    xss_found = "poc" in stdout.lower() or "reflected" in stdout.lower()
    pocs = []
    for m in re.finditer(r'(https?://\S+)', stdout):
        if any(kw in m.group(1).lower() for kw in ("poc", "script", "alert")):
            pocs.append(m.group(1))
    return {"xss_found": xss_found, "pocs": pocs[:10]}


def _parse_nmap(stdout: str, stderr: str) -> Dict:
    import re
    ports = []
    for m in re.finditer(r'(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.+))?', stdout):
        ports.append({
            "port":     int(m.group(1)),
            "protocol": m.group(2),
            "service":  m.group(3),
            "version":  (m.group(4) or "").strip(),
        })
    return {"open_ports": ports}


def _parse_whatweb(stdout: str, stderr: str) -> Dict:
    import re
    techs: List[str] = []
    # whatweb --log-json emits a pretty-printed JSON array followed by
    # console output. Extract the first [...] block greedily.
    m = re.search(r"\[\s*\{[\s\S]*?\}\s*\]", stdout)
    if m:
        try:
            entries = json.loads(m.group(0))
            if isinstance(entries, list):
                for entry in entries:
                    techs.extend(entry.get("plugins", {}).keys())
        except (json.JSONDecodeError, AttributeError):
            pass
    # Fallback: parse console format "URL [status] Plugin[...], Plugin2, ..."
    if not techs:
        for line in stdout.splitlines():
            if "[" not in line or "]" not in line:
                continue
            for part in re.findall(r"(?:^|,\s*)([A-Za-z][\w\-]+)(?:\[|,|$)", line):
                if part not in ("GET", "POST", "OK", "Found", "Moved", "HTTP"):
                    techs.append(part)
    return {"technologies": list(dict.fromkeys(techs))}


_TOOL_PARSERS = {
    "sqlmap":  _parse_sqlmap,
    "nuclei":  _parse_nuclei,
    "dalfox":  _parse_dalfox,
    "nmap":    _parse_nmap,
    "whatweb": _parse_whatweb,
    "ffuf":    lambda s, e: {},
    "curl":    lambda s, e: {},
}
