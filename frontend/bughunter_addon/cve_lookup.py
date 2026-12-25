"""Fingerprint → CVE lookup.

Matches technology + version strings from recon (whatweb, nmap -sV) against
a small curated CVE database of high-impact, publicly-exploitable issues.
Fed into the planner so vectors can target known-exploitable versions
(e.g. "Apache 2.4.49 → CVE-2021-41773 path traversal").

This is NOT a full NVD mirror — those are big. Instead we bundle the ~100
highest-impact CVEs across the web stack most engagements care about
(Apache, Nginx, PHP, WordPress, Drupal, Spring, Struts, Jenkins, Tomcat,
JBoss, Confluence, Exchange). Expand `_CVE_DB` over time.

API:
    from .cve_lookup import lookup_cves
    cves = lookup_cves(technologies_list, open_ports_list)
    # → [{"cve":"CVE-...", "product":"...", "versions":"...",
    #      "severity":"critical", "summary":"...", "exploit_hint":"..."}]
"""
from __future__ import annotations

import re
from typing import Dict, List, Any

# (product_regex, version_predicate, cve_entry)
# version_predicate: callable(version_str) -> bool, OR None for "any version"

def _lte(ver: str):
    """Returns a predicate: matches versions <= `ver`."""
    target = _parse_ver(ver)
    def pred(v: str) -> bool:
        try:
            return _parse_ver(v) <= target
        except Exception:
            return False
    return pred


def _between(lo: str, hi: str):
    lo_t, hi_t = _parse_ver(lo), _parse_ver(hi)
    def pred(v: str) -> bool:
        try:
            pv = _parse_ver(v)
            return lo_t <= pv <= hi_t
        except Exception:
            return False
    return pred


def _parse_ver(v: str) -> tuple:
    """Lossy semver-ish parse. '2.4.49' → (2,4,49); '5.8.1' → (5,8,1)."""
    parts = re.findall(r"\d+", v)
    return tuple(int(p) for p in parts[:4]) or (0,)


# High-impact CVEs, ordered by (product keyword, version predicate)
_CVE_DB: List[Dict[str, Any]] = [
    # ── Apache httpd ─────────────────────────────────────────────────────
    {"product_pat": r"apache[\s/]*2\.4\.(49|50)",
     "cve": "CVE-2021-41773", "severity": "critical",
     "summary": "Apache 2.4.49/50 path traversal + RCE via encoded ../",
     "exploit_hint": "curl 'http://TARGET/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd'",
     "owasp": "A01:2021 — Broken Access Control"},
    {"product_pat": r"apache[\s/]*2\.4\.49",
     "cve": "CVE-2021-42013", "severity": "critical",
     "summary": "Apache 2.4.49/50 RCE via mod_cgi",
     "exploit_hint": "POST /cgi-bin/.%2e/%2e%2e/bin/sh with command body"},

    # ── Nginx ────────────────────────────────────────────────────────────
    {"product_pat": r"nginx[\s/]*0\.6\.", "cve": "CVE-2013-2028",
     "severity": "high", "summary": "Nginx stack buffer overflow",
     "exploit_hint": "chunked transfer encoding overflow"},

    # ── PHP ──────────────────────────────────────────────────────────────
    {"product_pat": r"php[\s/]*8\.1\.(0|1)", "cve": "CVE-2022-31625",
     "severity": "high", "summary": "PHP 8.1 use-after-free in phpdbg",
     "exploit_hint": "requires phpdbg SAPI access"},
    {"product_pat": r"php[\s/]*7\.", "cve": "CVE-2019-11043",
     "severity": "critical",
     "summary": "PHP-FPM + nginx underflow → RCE (if fpm.conf default)",
     "exploit_hint": "https://github.com/neex/phuip-fpizdam"},

    # ── WordPress core ───────────────────────────────────────────────────
    {"product_pat": r"wordpress[\s/]*(4\.|5\.[0-4])",
     "cve": "CVE-2019-17671", "severity": "medium",
     "summary": "WordPress unauth viewing of unpublished posts",
     "exploit_hint": "?p=POST_ID&static=1 bypass"},
    {"product_pat": r"wordpress[\s/]*5\.1\.0",
     "cve": "CVE-2019-9787", "severity": "critical",
     "summary": "WordPress 5.1 CSRF → stored XSS → RCE",
     "exploit_hint": "requires comment approval; chain to privilege escalation"},

    # ── Drupal ───────────────────────────────────────────────────────────
    {"product_pat": r"drupal[\s/]*(7\.|8\.[0-5]\.)",
     "cve": "CVE-2018-7600", "severity": "critical",
     "summary": "Drupalgeddon2 — unauth RCE via form API",
     "exploit_hint": "POST /user/register?element_parents=account/mail/%23value&ajax_form=1"},
    {"product_pat": r"drupal[\s/]*7\.", "cve": "CVE-2014-3704",
     "severity": "critical", "summary": "Drupalgeddon1 — pre-auth SQLi",
     "exploit_hint": "login form password_hash manipulation"},

    # ── Spring ───────────────────────────────────────────────────────────
    {"product_pat": r"spring[\s/]*(5\.[0-2]|4\.)",
     "cve": "CVE-2022-22965", "severity": "critical",
     "summary": "Spring4Shell — Spring MVC RCE via class loader",
     "exploit_hint": "?class.module.classLoader.resources.context.parent.pipeline.first.pattern="},
    {"product_pat": r"spring.*actuator",
     "cve": "actuator-exposure", "severity": "high",
     "summary": "Spring Actuator endpoints exposed — /env, /heapdump leak",
     "exploit_hint": "GET /actuator/env, /actuator/heapdump, /actuator/jolokia"},

    # ── Struts ───────────────────────────────────────────────────────────
    {"product_pat": r"struts[\s/]*2\.", "cve": "CVE-2017-5638",
     "severity": "critical", "summary": "Struts2 Content-Type OGNL RCE",
     "exploit_hint": "Content-Type: %{(#_='multipart/form-data')...}"},

    # ── Tomcat / JBoss ───────────────────────────────────────────────────
    {"product_pat": r"tomcat[\s/]*(7\.|8\.[0-4])",
     "cve": "CVE-2017-12617", "severity": "critical",
     "summary": "Tomcat PUT-method RCE via JSP upload",
     "exploit_hint": "PUT /shell.jsp/ with JSP payload"},
    {"product_pat": r"tomcat",
     "cve": "manager-default-creds", "severity": "high",
     "summary": "Tomcat Manager with default creds admin/admin or tomcat/tomcat",
     "exploit_hint": "curl -u tomcat:tomcat http://TARGET/manager/html"},

    # ── Jenkins ──────────────────────────────────────────────────────────
    {"product_pat": r"jenkins",
     "cve": "CVE-2024-23897", "severity": "critical",
     "summary": "Jenkins CLI file-read / RCE (2.441 and older)",
     "exploit_hint": "https://github.com/h4x0r-dz/CVE-2024-23897"},

    # ── Confluence ───────────────────────────────────────────────────────
    {"product_pat": r"confluence",
     "cve": "CVE-2022-26134", "severity": "critical",
     "summary": "Confluence OGNL injection → RCE",
     "exploit_hint": "GET /%24%7Bnew%20javax.script.ScriptEngineManager()...}"},

    # ── Exchange ─────────────────────────────────────────────────────────
    {"product_pat": r"(outlook|owa|exchange).*web",
     "cve": "CVE-2021-26855", "severity": "critical",
     "summary": "Exchange ProxyLogon SSRF → RCE chain",
     "exploit_hint": "Cookie: X-AnonResource-Backend=TARGET..."},

    # ── DVWA (for self-tests) ─────────────────────────────────────────────
    {"product_pat": r"dvwa",
     "cve": "DVWA-default-weak", "severity": "info",
     "summary": "DVWA detected — intentionally vulnerable training app",
     "exploit_hint": "login with admin/password and test /vulnerabilities/*"},

    # ── OpenSSH ──────────────────────────────────────────────────────────
    {"product_pat": r"openssh[\s/]*(7\.|8\.[0-4])",
     "cve": "CVE-2020-15778", "severity": "medium",
     "summary": "OpenSSH scp command injection",
     "exploit_hint": "scp with backtick filename"},

    # ── Jolokia / Actuator ───────────────────────────────────────────────
    {"product_pat": r"jolokia",
     "cve": "jolokia-mbean", "severity": "high",
     "summary": "Jolokia JMX bridge allows MBean execution → RCE",
     "exploit_hint": "POST /jolokia/exec/java.lang:type=Memory/gc"},
]


def lookup_cves(technologies: List[str], open_ports: List[Dict] = None) -> List[Dict]:
    """Return CVE entries matching the given technology/version strings.

    Dedupes by CVE id. Pattern is matched case-insensitively against
    'TECH VERSION' strings from whatweb (['Apache', '2.4.25']) and nmap
    service banners ('Apache httpd 2.4.49 ((Ubuntu))').
    """
    open_ports = open_ports or []
    # Build a corpus of searchable strings
    corpus: List[str] = []
    for tech in technologies or []:
        corpus.append(str(tech).lower())
    for p in open_ports:
        v = p.get("version", "") or ""
        s = p.get("service", "") or ""
        if v or s:
            corpus.append(f"{s} {v}".lower())
    blob = "\n".join(corpus)

    out: List[Dict] = []
    seen = set()
    for entry in _CVE_DB:
        pat = entry["product_pat"]
        m = re.search(pat, blob, re.IGNORECASE)
        if not m:
            continue
        key = entry["cve"]
        if key in seen:
            continue
        seen.add(key)
        hit = {
            "cve":          entry["cve"],
            "severity":     entry["severity"],
            "summary":      entry["summary"],
            "exploit_hint": entry["exploit_hint"],
            "matched":      m.group(0),
            "owasp":        entry.get("owasp", ""),
        }
        out.append(hit)
    return out
