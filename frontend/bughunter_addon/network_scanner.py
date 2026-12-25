"""Network VAPT — SMB / LDAP / SNMP / SSH enumeration via nmap NSE.

Instead of wrapping half a dozen separate CLIs (enum4linux, smbclient,
snmpwalk…) we lean on the nmap NSE library which already ships with the
spybees-tools container. Each probe fires a specific scripts bundle and
parses the output for high-value signals.

Entry points:
  scan_network(target, open_ports) → {"findings": [...], "info": {...}}

The returned findings use the same shape as the rest of the engine
({vuln_type, severity, title, url, evidence, exploited, poc_command})
so they drop straight into VectorResult.findings and flow through the
PoC validator + FP filter + report like any web finding.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional

log = logging.getLogger("network_scanner")


# Port → (service, NSE scripts, timeout)
_NSE_BUNDLES = {
    139: ("smb",   "smb-os-discovery,smb-enum-shares,smb-security-mode,"
                   "smb-vuln-ms17-010,smb-vuln-cve-2017-7494,"
                   "smb-enum-users,smb-protocols", 60),
    445: ("smb",   "smb-os-discovery,smb-enum-shares,smb-security-mode,"
                   "smb-vuln-ms17-010,smb-vuln-cve-2017-7494,"
                   "smb-enum-users,smb-protocols", 60),
    389: ("ldap",  "ldap-rootdse,ldap-search", 30),
    636: ("ldap",  "ldap-rootdse,ldap-search", 30),
    161: ("snmp",  "snmp-info,snmp-brute,snmp-interfaces,snmp-processes",
                   40),
    22:  ("ssh",   "ssh-auth-methods,ssh-hostkey,ssh2-enum-algos", 30),
    3306: ("mysql","mysql-info,mysql-empty-password,mysql-enum", 30),
    5432: ("postgres","pgsql-brute", 20),
    6379: ("redis","redis-info,redis-brute", 20),
    27017: ("mongodb","mongodb-info,mongodb-databases", 20),
}


def scan_network(target: str, open_ports: List[Dict]) -> Dict[str, Any]:
    """Run NSE bundles for each open port that we have scripts for.

    `target` is a host or IP (no URL scheme); `open_ports` is the list
    produced by nmap during recon.
    """
    from .agent_tools import call_tool

    # Strip scheme/path if caller passed a URL
    host = re.sub(r"^https?://", "", target).split("/")[0].split(":")[0]

    findings: List[Dict[str, Any]] = []
    info: Dict[str, Any] = {}

    for port_entry in open_ports or []:
        try:
            port = int(port_entry.get("port", 0))
        except (TypeError, ValueError):
            continue
        if port not in _NSE_BUNDLES:
            continue
        service, scripts, timeout = _NSE_BUNDLES[port]
        try:
            res = call_tool("nmap", {
                "target": host,
                "ports": str(port),
                "scan_type": "scripts",
                "scripts": scripts,
                "timeout": timeout,
            }, timeout=timeout + 15)
        except Exception as exc:
            log.error("[network_scanner] nmap NSE %s:%d failed: %s", service, port, exc)
            continue
        stdout = res.get("stdout", "") or ""
        info.setdefault(service, []).append({
            "port": port, "stdout_len": len(stdout),
        })
        findings.extend(_parse_nse(stdout, host, port, service))

    return {"findings": findings, "info": info}


def _parse_nse(stdout: str, host: str, port: int, service: str) -> List[Dict]:
    """Extract high-signal findings from nmap NSE script output."""
    out: List[Dict] = []
    low = stdout.lower()

    # ── SMB vulnerabilities ──────────────────────────────────────────────
    if service == "smb":
        if "ms17-010" in low and "vulnerable" in low:
            out.append({
                "vuln_type": "smb_rce",
                "severity":  "critical",
                "title":     "EternalBlue (MS17-010) exposure",
                "url":       f"smb://{host}:{port}",
                "evidence":  _snippet(stdout, "ms17-010", 600),
                "exploited": True,
                "poc_command": f"msfconsole -q -x 'use exploit/windows/smb/ms17_010_eternalblue; set RHOSTS {host}; run'",
                "vuln_type_canonical": "smb_rce",
            })
        if "cve-2017-7494" in low and "vulnerable" in low:
            out.append({
                "vuln_type": "smb_rce",
                "severity":  "critical",
                "title":     "SambaCry (CVE-2017-7494) exposure",
                "url":       f"smb://{host}:{port}",
                "evidence":  _snippet(stdout, "cve-2017-7494", 600),
                "exploited": True,
                "poc_command": f"msfconsole -q -x 'use exploit/linux/samba/is_known_pipename; set RHOSTS {host}; run'",
            })
        for m in re.finditer(r"account_used:\s*(\S+)", stdout, re.IGNORECASE):
            out.append({
                "vuln_type": "smb_null_session",
                "severity":  "medium",
                "title":     "SMB null/guest session accepted",
                "url":       f"smb://{host}:{port}",
                "evidence":  f"account_used={m.group(1)}",
                "exploited": True,
                "poc_command": f"smbclient -L //{host} -U '' -N",
            })
        if re.search(r"SMBv1\s*:\s*enabled|dialects.*NT LM 0\.12", stdout, re.IGNORECASE):
            out.append({
                "vuln_type": "smb_v1_enabled",
                "severity":  "high",
                "title":     "SMBv1 enabled (deprecated and insecure)",
                "url":       f"smb://{host}:{port}",
                "evidence":  _snippet(stdout, "SMBv1", 400),
                "exploited": False,
                "poc_command": f"nmap -p{port} --script smb-protocols {host}",
            })
        # Readable shares
        for m in re.finditer(r"Shares:[\s\S]+?(?=\n\S|\Z)", stdout):
            share_block = m.group(0)
            if "Anonymous access" in share_block or "READ" in share_block:
                out.append({
                    "vuln_type": "smb_open_share",
                    "severity":  "high",
                    "title":     "Readable SMB share without auth",
                    "url":       f"smb://{host}:{port}",
                    "evidence":  share_block[:600],
                    "exploited": True,
                    "poc_command": f"smbclient -L //{host} -U '' -N",
                })

    # ── SNMP ─────────────────────────────────────────────────────────────
    if service == "snmp":
        if "public" in low and "snmp-brute" in low:
            out.append({
                "vuln_type": "snmp_default_community",
                "severity":  "high",
                "title":     "SNMP default 'public' community string accepted",
                "url":       f"snmp://{host}:{port}",
                "evidence":  _snippet(stdout, "public", 400),
                "exploited": True,
                "poc_command": f"snmpwalk -v2c -c public {host}",
            })
        if "snmp-info" in low and "sysName" in stdout:
            # Not a vuln, but useful context — don't emit as finding
            pass

    # ── LDAP ─────────────────────────────────────────────────────────────
    if service == "ldap":
        if "rootDSE" in stdout and "namingContexts" in stdout:
            out.append({
                "vuln_type": "ldap_anonymous_bind",
                "severity":  "medium",
                "title":     "LDAP anonymous bind returns rootDSE",
                "url":       f"ldap://{host}:{port}",
                "evidence":  _snippet(stdout, "namingContexts", 500),
                "exploited": True,
                "poc_command": f"ldapsearch -x -h {host} -p {port} -s base '(objectclass=*)'",
            })

    # ── SSH ──────────────────────────────────────────────────────────────
    if service == "ssh":
        if re.search(r"publickey.*password", stdout, re.IGNORECASE):
            # Password auth enabled — note but not a vuln by itself
            pass
        for m in re.finditer(r"ssh-rsa.*(\d{3,})", stdout):
            keylen = int(m.group(1))
            if keylen < 2048:
                out.append({
                    "vuln_type": "ssh_weak_key",
                    "severity":  "medium",
                    "title":     f"SSH host key under 2048 bits ({keylen})",
                    "url":       f"ssh://{host}:{port}",
                    "evidence":  m.group(0),
                    "exploited": False,
                    "poc_command": f"ssh-keyscan -p {port} {host}",
                })

    # ── MySQL ────────────────────────────────────────────────────────────
    if service == "mysql":
        if "mysql-empty-password" in low and "root" in low:
            out.append({
                "vuln_type": "mysql_empty_root",
                "severity":  "critical",
                "title":     "MySQL root account with empty password",
                "url":       f"mysql://{host}:{port}",
                "evidence":  _snippet(stdout, "mysql-empty-password", 400),
                "exploited": True,
                "poc_command": f"mysql -h {host} -P {port} -u root --password=''",
            })

    # ── Redis ────────────────────────────────────────────────────────────
    if service == "redis":
        if "redis" in low and (
            "not requiring" in low or "no authentication" in low
            or "requires authentication: no" in low
        ):
            out.append({
                "vuln_type": "redis_unauth",
                "severity":  "critical",
                "title":     "Redis server exposed without authentication",
                "url":       f"redis://{host}:{port}",
                "evidence":  _snippet(stdout, "redis", 400),
                "exploited": True,
                "poc_command": f"redis-cli -h {host} -p {port} INFO",
            })

    # ── MongoDB ──────────────────────────────────────────────────────────
    if service == "mongodb":
        if "mongodb-databases" in low and "ok" in low:
            out.append({
                "vuln_type": "mongodb_unauth",
                "severity":  "critical",
                "title":     "MongoDB accessible without authentication",
                "url":       f"mongodb://{host}:{port}",
                "evidence":  _snippet(stdout, "mongodb-databases", 400),
                "exploited": True,
                "poc_command": f"mongo {host}:{port} --eval 'db.adminCommand(\"listDatabases\")'",
            })

    return out


def _snippet(text: str, needle: str, length: int = 400) -> str:
    """Return a short excerpt of `text` around the first case-insensitive match
    of `needle`. Falls back to the first `length` chars if nothing matches."""
    idx = text.lower().find(needle.lower())
    if idx < 0:
        return text[:length]
    start = max(0, idx - 50)
    return text[start:start + length]
