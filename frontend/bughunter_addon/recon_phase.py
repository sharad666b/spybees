"""Recon Phase — structured reconnaissance producing a TargetProfile.

Runs nmap + whatweb + nuclei (info/misconfig) + ffuf in the tools container
and assembles results into a compact, LLM-readable TargetProfile.

Usage:
    profile = run_recon("http://target.com", on_progress=callback)
    print(profile.to_llm_summary())
"""
from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from .agent_tools import call_tool

log = logging.getLogger("recon_phase")


@dataclass
class TargetProfile:
    target: str
    open_ports: List[Dict] = field(default_factory=list)
    technologies: List[str] = field(default_factory=list)
    nuclei_findings: List[Dict] = field(default_factory=list)
    ffuf_paths: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    duration_sec: float = 0.0
    known_cves: List[Dict] = field(default_factory=list)
    api_endpoints: List[Dict] = field(default_factory=list)

    def to_llm_summary(self, max_len: int = 3000) -> str:
        lines = [f"TARGET: {self.target}", ""]

        if self.open_ports:
            lines.append("OPEN PORTS / SERVICES:")
            for p in self.open_ports[:20]:
                ver = f" ({p.get('version', '')})" if p.get("version") else ""
                lines.append(f"  {p['port']}/tcp  {p.get('service','?')}{ver}")
            lines.append("")

        if self.technologies:
            lines.append(f"TECHNOLOGIES: {', '.join(self.technologies[:15])}")
            lines.append("")

        if self.known_cves:
            lines.append("KNOWN CVEs FOR DETECTED TECH (prioritise these):")
            for c in self.known_cves[:10]:
                lines.append(
                    f"  [{c.get('severity','?').upper()}] {c.get('cve','')} "
                    f"on '{c.get('matched','')}' — {c.get('summary','')}"
                )
                if c.get("exploit_hint"):
                    lines.append(f"    hint: {c['exploit_hint'][:200]}")
            lines.append("")

        if self.nuclei_findings:
            lines.append("NUCLEI FINDINGS:")
            for f in self.nuclei_findings[:15]:
                sev = f.get("severity", "?").upper()
                lines.append(f"  [{sev}] {f.get('name','')} — {f.get('matched','')}")
            lines.append("")

        if self.ffuf_paths:
            lines.append(f"DISCOVERED PATHS ({len(self.ffuf_paths)} total):")
            for path in self.ffuf_paths[:30]:
                lines.append(f"  {path}")
            lines.append("")

        if self.api_endpoints:
            lines.append("API ENDPOINTS (test these for OWASP API Top 10):")
            for h in self.api_endpoints[:10]:
                extra = ""
                if h.get("endpoint_count"):
                    extra = f" ({h['endpoint_count']} paths)"
                if h.get("introspection", {}).get("exposed"):
                    extra = " (GraphQL introspection ENABLED)"
                lines.append(f"  [{h.get('kind','?')}] {h.get('url','')} "
                             f"status={h.get('status','?')}{extra}")
            lines.append("")

        if self.errors:
            lines.append(f"RECON ERRORS: {'; '.join(self.errors[:5])}")

        summary = "\n".join(lines)
        return summary[:max_len]

    def severity_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for f in self.nuclei_findings:
            sev = f.get("severity", "info").lower()
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def has_critical_recon(self) -> bool:
        for f in self.nuclei_findings:
            if f.get("severity", "").lower() in ("critical", "high"):
                return True
        return False

    def inferred_stack(self) -> str:
        techs = [t.lower() for t in self.technologies]
        stack_hints = []
        if any("php" in t for t in techs):
            stack_hints.append("PHP")
        if any("wordpress" in t for t in techs):
            stack_hints.append("WordPress")
        if any("drupal" in t for t in techs):
            stack_hints.append("Drupal")
        if any("joomla" in t for t in techs):
            stack_hints.append("Joomla")
        if any("nginx" in t for t in techs):
            stack_hints.append("Nginx")
        if any("apache" in t for t in techs):
            stack_hints.append("Apache")
        if any("iis" in t for t in techs):
            stack_hints.append("IIS")
        if any("node" in t or "express" in t for t in techs):
            stack_hints.append("Node.js")
        if any("django" in t or "python" in t for t in techs):
            stack_hints.append("Django/Python")
        if any("rails" in t or "ruby" in t for t in techs):
            stack_hints.append("Rails/Ruby")
        if any("spring" in t or "java" in t for t in techs):
            stack_hints.append("Java/Spring")
        if any("tomcat" in t for t in techs):
            stack_hints.append("Tomcat")
        return ", ".join(stack_hints) if stack_hints else "Unknown"


def _extract_host(target: str) -> str:
    target = target.strip()
    # Strip protocol
    target = re.sub(r"^https?://", "", target)
    # Strip path and port
    target = target.split("/")[0].split(":")[0]
    return target


def _emit(on_progress: Optional[Callable], msg: str) -> None:
    if on_progress:
        try:
            on_progress(msg)
        except Exception:
            pass
    log.info("[recon] %s", msg)


def run_recon(
    target: str,
    on_progress: Optional[Callable[[str], None]] = None,
    auth_cookies: Optional[Dict[str, str]] = None,
    ffuf_wordlist: str = "common",
    nuclei_timeout: int = 120,
    nmap_timeout: int = 60,
) -> TargetProfile:
    """Run full recon against target, return TargetProfile.

    Phases:
      1. nmap — open ports + service versions (quick scan)
      2. whatweb — technology fingerprinting
      3. nuclei — info + misconfig + exposure templates
      4. ffuf — directory/endpoint discovery
    """
    t0 = time.time()
    profile = TargetProfile(target=target)
    host = _extract_host(target)
    cookie_str = "; ".join(f"{k}={v}" for k, v in (auth_cookies or {}).items())

    # ── Phase 1: nmap ────────────────────────────────────────────────────
    _emit(on_progress, f"nmap: scanning {host} ...")
    try:
        nmap_params: Dict[str, Any] = {
            "target": host,
            "scan_type": "version",
            "ports": "21,22,23,25,53,80,110,143,443,445,465,587,993,995,"
                     "1433,1521,3306,3389,5432,5900,6379,8080,8443,8888,"
                     "9200,27017",
            "timeout": nmap_timeout,
        }
        result = call_tool("nmap", nmap_params, timeout=nmap_timeout + 10)
        profile.raw["nmap"] = result.get("stdout", "")[:8000]
        profile.open_ports = result.get("parsed", {}).get("open_ports", [])
        _emit(on_progress, f"nmap: {len(profile.open_ports)} open port(s) found")
        if result.get("error"):
            profile.errors.append(f"nmap: {result['error']}")
    except Exception as exc:
        profile.errors.append(f"nmap: {exc}")
        _emit(on_progress, f"nmap error: {exc}")

    # ── Phase 2: whatweb ─────────────────────────────────────────────────
    _emit(on_progress, f"whatweb: fingerprinting {target} ...")
    try:
        ww_params: Dict[str, Any] = {"url": target, "timeout": 30}
        result = call_tool("whatweb", ww_params, timeout=40)
        profile.raw["whatweb"] = result.get("stdout", "")[:4000]
        profile.technologies = result.get("parsed", {}).get("technologies", [])
        _emit(on_progress, f"whatweb: {len(profile.technologies)} tech(s) detected")
        if result.get("error"):
            profile.errors.append(f"whatweb: {result['error']}")
    except Exception as exc:
        profile.errors.append(f"whatweb: {exc}")
        _emit(on_progress, f"whatweb error: {exc}")

    # ── Phase 3: nuclei ──────────────────────────────────────────────────
    _emit(on_progress, f"nuclei: template scanning {target} ...")
    try:
        nuclei_params: Dict[str, Any] = {
            "url": target,
            "tags": "cve,misconfig,exposure,takeover,default-login,sqli,xss,lfi,ssrf,rce",
            "severity": "critical,high,medium,low,info",
            "timeout": 10,
            "rate_limit": 30,
        }
        if cookie_str:
            nuclei_params["headers"] = {"Cookie": cookie_str}
        result = call_tool("nuclei", nuclei_params, timeout=nuclei_timeout + 10)
        profile.raw["nuclei"] = result.get("stdout", "")[:8000]
        profile.nuclei_findings = result.get("parsed", {}).get("findings", [])
        _emit(on_progress, f"nuclei: {len(profile.nuclei_findings)} finding(s)")
        if result.get("error") and "nuclei" not in result.get("error", "").lower():
            profile.errors.append(f"nuclei: {result['error']}")
    except Exception as exc:
        profile.errors.append(f"nuclei: {exc}")
        _emit(on_progress, f"nuclei error: {exc}")

    # ── Phase 4: ffuf ────────────────────────────────────────────────────
    # Normalise target URL for FUZZ placement
    base = target.rstrip("/")
    fuzz_url = f"{base}/FUZZ"
    _emit(on_progress, f"ffuf: directory discovery {fuzz_url} ...")
    try:
        ffuf_params: Dict[str, Any] = {
            "url": fuzz_url,
            "wordlist": ffuf_wordlist,
            "filter_status": "404",
            "timeout": 60,
        }
        if cookie_str:
            ffuf_params["headers"] = {"Cookie": cookie_str}
        result = call_tool("ffuf", ffuf_params, timeout=90)
        profile.raw["ffuf"] = result.get("stdout", "")[:6000]
        profile.ffuf_paths = _parse_ffuf_paths(result.get("stdout", ""))
        _emit(on_progress, f"ffuf: {len(profile.ffuf_paths)} path(s) discovered")
        if result.get("error"):
            profile.errors.append(f"ffuf: {result['error']}")
    except Exception as exc:
        profile.errors.append(f"ffuf: {exc}")
        _emit(on_progress, f"ffuf error: {exc}")

    # ── Phase 5: fingerprint → known CVEs ────────────────────────────────
    try:
        from .cve_lookup import lookup_cves
        profile.known_cves = lookup_cves(profile.technologies, profile.open_ports)
        if profile.known_cves:
            _emit(on_progress,
                  f"cve-lookup: {len(profile.known_cves)} known CVE(s) match "
                  f"— {', '.join(c['cve'] for c in profile.known_cves[:5])}")
    except Exception as exc:
        _emit(on_progress, f"cve-lookup error: {exc}")

    # ── Phase 6: API surface discovery ───────────────────────────────────
    try:
        from .api_scanner import discover_api
        from .http_agent import HttpSession
        api_sess = HttpSession(timeout=10.0)
        if auth_cookies:
            for k, v in auth_cookies.items():
                api_sess.set_cookie(k, v)
        api_disc = discover_api(target, api_sess)
        profile.api_endpoints = api_disc.get("hits", [])
        if profile.api_endpoints:
            _emit(on_progress,
                  f"api-discovery: {len(profile.api_endpoints)} endpoint(s) — "
                  f"{', '.join(h.get('kind','?') for h in profile.api_endpoints[:5])}")
    except Exception as exc:
        _emit(on_progress, f"api-discovery error: {exc}")

    profile.duration_sec = round(time.time() - t0, 1)
    _emit(on_progress, f"recon complete in {profile.duration_sec}s — "
                       f"{len(profile.open_ports)} ports, "
                       f"{len(profile.technologies)} techs, "
                       f"{len(profile.nuclei_findings)} nuclei findings, "
                       f"{len(profile.ffuf_paths)} paths, "
                       f"{len(profile.known_cves)} known CVEs")
    return profile


def _parse_ffuf_paths(stdout: str) -> List[str]:
    """Extract discovered paths from ffuf stdout (verbose -v format)."""
    paths: List[str] = []
    for line in stdout.splitlines():
        # -v format: | URL | http://host/path
        m = re.search(r'\|\s*URL\s*\|\s*\S+://[^/]+(/\S*)', line)
        if m:
            paths.append(m.group(1))
            continue
        # Fallback non-verbose: word [Status: 200, ...]
        m = re.match(r"^\s*(\S+)\s+\[Status:\s*(\d+)", line)
        if m:
            status = int(m.group(2))
            if status not in (404, 400):
                paths.append(m.group(1))
    return list(dict.fromkeys(paths))[:100]
