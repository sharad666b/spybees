"""Thin HTTP wrapper around Spybees' own /api/scan/* endpoints.

BugHunter is part of the same Flask app as Spybees, so hitting the scan
endpoints over localhost keeps us inside Spybees' auth model: we forward
the user's session cookie, and Spybees treats the request as if the user
had hit the "New Scan" button directly.

We never touch active_scans or the orchestrator directly — that would
duplicate Spybees internals. This file only knows HTTP.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

import requests


# Spybees Flask app listens on :5000 on the Mac. We go through 127.0.0.1
# so the TCP stack short-circuits to the same process.
SPYBEES_BASE = "http://127.0.0.1:5000"


class SpybeesScanError(RuntimeError):
    pass


@dataclass
class ScanStart:
    scan_id: str
    target: str
    profile: str
    message: str


def start_scan(
    target: str,
    *,
    profile: str = "standard",
    modules: Optional[list[str]] = None,
    audit_profile_id: Optional[str] = None,
    cookie: Optional[str] = None,
    timeout: int = 20,
) -> ScanStart:
    """Call Spybees /api/scan/start.

    `cookie` must be the browser's Cookie header as received by BugHunter.
    Without it, Spybees' auth will redirect to /login (HTML, not JSON).
    """
    payload: dict = {"target": target, "profile": profile}
    if modules:
        payload["modules"] = modules
    if audit_profile_id:
        payload["audit_profile_id"] = audit_profile_id

    headers = {"Content-Type": "application/json"}
    if cookie:
        headers["Cookie"] = cookie

    try:
        r = requests.post(
            SPYBEES_BASE + "/api/scan/start",
            json=payload,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,  # don't follow a 302→/login — we want to detect it
        )
    except requests.exceptions.ConnectionError as e:
        raise SpybeesScanError(f"Spybees not reachable on localhost:5000: {e}") from e

    if r.status_code in (301, 302, 303, 307, 308):
        raise SpybeesScanError(
            "Spybees redirected us (likely to /login). "
            "Session cookie missing or expired."
        )
    if r.status_code >= 400:
        raise SpybeesScanError(
            f"Spybees /api/scan/start returned HTTP {r.status_code}: {r.text[:200]}"
        )
    try:
        data = r.json()
    except Exception:
        raise SpybeesScanError(f"Spybees returned non-JSON: {r.text[:200]}")
    if not data.get("success"):
        raise SpybeesScanError(
            f"Spybees refused the scan: {data.get('error', 'unknown error')}"
        )
    return ScanStart(
        scan_id=data["scan_id"],
        target=target,
        profile=profile,
        message=data.get("message", ""),
    )


def get_scan_status(scan_id: str, *, cookie: Optional[str] = None, timeout: int = 10) -> dict:
    """Return the live scan-info dict. Keys include status, findings_count,
    report_dir (once done), modules, start_time, etc."""
    headers = {}
    if cookie:
        headers["Cookie"] = cookie
    try:
        r = requests.get(
            SPYBEES_BASE + f"/api/scan/{scan_id}",
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
        )
    except requests.exceptions.ConnectionError as e:
        raise SpybeesScanError(f"Spybees not reachable: {e}") from e
    if r.status_code in (301, 302, 303, 307, 308):
        raise SpybeesScanError("Spybees redirected (auth?)")
    if r.status_code >= 400:
        raise SpybeesScanError(f"HTTP {r.status_code}: {r.text[:200]}")
    try:
        data = r.json()
    except Exception:
        raise SpybeesScanError(f"non-JSON: {r.text[:200]}")
    # Spybees wraps the scan dict under {"success": true, "scan": {...}}.
    # Unwrap so callers see the scan dict directly.
    if isinstance(data, dict) and data.get("success") and isinstance(data.get("scan"), dict):
        return data["scan"]
    return data


def stop_scan(scan_id: str, *, cookie: Optional[str] = None, timeout: int = 10) -> bool:
    headers = {}
    if cookie:
        headers["Cookie"] = cookie
    try:
        r = requests.post(
            SPYBEES_BASE + f"/api/scan/{scan_id}/stop",
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
        )
        return r.status_code == 200
    except Exception:
        return False
