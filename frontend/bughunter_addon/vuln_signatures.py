"""Vulnerability exploitation signatures.

For each vulnerability class, defines regex patterns that confirm:
  (a) the injection point exists (error response)
  (b) full exploitation succeeded (success response)

Used by the agentic loop to auto-detect when an attack has worked without
waiting for the LLM to interpret the response — faster feedback loop.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional


SIGNATURES: Dict[str, Dict] = {
    "sqli": {
        "name": "SQL Injection",
        "error_patterns": [
            r"you have an error in your sql syntax",
            r"warning: mysql_",
            r"unclosed quotation mark after",
            r"quoted string not properly terminated",
            r"pg_query\(\):",
            r"psql:.*error",
            r"unterminated quoted string",
            r"microsoft.*ole db provider for sql",
            r"odbc.*driver.*sql server",
            r"ora-\d{5}",
            r"sql syntax.*near",
            r"syntax error.*sql",
            r"unexpected end of sql command",
            r"sqlite_exception",
            r"sqlite3\.operationalerror",
        ],
        "success_patterns": [
            r"root@",
            r"information_schema",
            r"pg_catalog",
            r"sysobjects",
            r"@@version",
            r"mysql.*version",
            # DVWA / generic "multiple rows extracted" pattern — two or more
            # First name / Surname pairs in the response body confirms UNION-
            # style data extraction. Uses [\s\S]{,N} (not \s+) between fields
            # because DVWA interleaves <br /> tags which are not whitespace.
            r"First name:[\s\S]{1,50}Surname:[\s\S]{1,500}First name:[\s\S]{1,50}Surname:",
        ],
    },
    "xss": {
        "name": "Cross-Site Scripting",
        "error_patterns": [],
        "success_patterns": [
            r"<script[^>]*>alert\s*\(",
            r"<img[^>]+onerror\s*=",
            r"javascript:alert\s*\(",
            r"<svg[^>]*onload\s*=",
            r"<iframe[^>]*src\s*=\s*[\"']javascript",
        ],
    },
    "lfi": {
        "name": "Local File Inclusion",
        "error_patterns": [],
        "success_patterns": [
            r"root:x:0:0:",
            r"daemon:x:\d+:",
            r"\[boot loader\]",
            r"for 16-bit app support",
            r"\[extensions\]",
        ],
    },
    "rce": {
        "name": "Remote Code Execution",
        "error_patterns": [],
        "success_patterns": [
            r"uid=\d+\([\w\-]+\)",       # uid=33(www-data) — \w excludes dash, need \-
            r"gid=\d+\([\w\-]+\)",       # gid=33(www-data)
            r"root@[\w\-]+",
            r"www-data@",
            r"Linux [\w.\-]+ \d+\.\d+",
            r"Microsoft Windows \[Version",
        ],
    },
    "ssrf": {
        "name": "Server-Side Request Forgery",
        "error_patterns": [],
        "success_patterns": [
            r'"computeMetadata"',
            r'"instanceId"',
            r"ami-id",
            r"169\.254\.169\.254",
            r'"access_key_id"',
            r'"secret_access_key"',
        ],
    },
    "auth_bypass": {
        "name": "Authentication Bypass",
        "error_patterns": [],
        "success_patterns": [
            r'"role"\s*:\s*"admin"',
            r'"isAdmin"\s*:\s*true',
            r'"admin"\s*:\s*true',
            r'admin.dashboard',
            r'welcome.*admin',
            r'"is_superuser"\s*:\s*true',
        ],
    },
    "open_redirect": {
        "name": "Open Redirect",
        "error_patterns": [],
        "success_patterns": [],
    },
    "path_traversal": {
        "name": "Path Traversal",
        "error_patterns": [],
        "success_patterns": [
            r"root:x:0:0:",
            r"\[global\]",
            r"smb.*workgroup",
        ],
    },
    "portswigger_lab": {
        "name": "PortSwigger Lab",
        "error_patterns": [],
        "success_patterns": [
            r"congratulations",
            r"you solved the lab",
            r"lab solved",
            r"well done.*solved",
        ],
    },
}


def check_response(
    vuln_type: str,
    response_body: str,
    status_code: int = 200,
) -> Dict:
    """Check whether a response confirms injection point or successful exploitation.

    Returns:
        {
            "exploited": bool,
            "injection_confirmed": bool,
            "matched_pattern": str | None,
            "confidence": "high" | "medium" | "low",
            "note": str,
        }
    """
    sig = SIGNATURES.get(vuln_type)
    if not sig:
        return {
            "exploited": False, "injection_confirmed": False,
            "matched_pattern": None, "confidence": "low", "note": "",
        }

    for pattern in sig.get("error_patterns", []):
        if re.search(pattern, response_body, re.IGNORECASE):
            return {
                "exploited": False,
                "injection_confirmed": True,
                "matched_pattern": pattern,
                "confidence": "high",
                "note": f"Injection point confirmed by error pattern. Full exploitation pending.",
            }

    for pattern in sig.get("success_patterns", []):
        if re.search(pattern, response_body, re.IGNORECASE):
            return {
                "exploited": True,
                "injection_confirmed": True,
                "matched_pattern": pattern,
                "confidence": "high",
                "note": f"Exploitation confirmed by pattern match.",
            }

    return {
        "exploited": False, "injection_confirmed": False,
        "matched_pattern": None, "confidence": "low", "note": "",
    }


def check_all(response_body: str, status_code: int = 200) -> List[Dict]:
    """Run all signatures against a response body.
    Returns only entries where something matched.
    """
    hits = []
    for vuln_type, sig in SIGNATURES.items():
        result = check_response(vuln_type, response_body, status_code)
        if result["exploited"] or result["injection_confirmed"]:
            hits.append({
                "vuln_type": vuln_type,
                "name": sig["name"],
                **result,
            })
    return hits


def vuln_types() -> List[str]:
    return list(SIGNATURES.keys())
