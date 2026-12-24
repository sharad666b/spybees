"""Spybees Hunter Agent — main entry point.

Usage:
    python3 -m hunter_agent pair --code XXXXXXXX --backend https://10.0.8.96:5000
    python3 -m hunter_agent run
    python3 -m hunter_agent status
    python3 -m hunter_agent unpair
    python3 -m hunter_agent doctor

The `run` command is the long-running service — polls the backend for
jobs, executes them locally, uploads results. Usually run by the installer
as a systemd / launchd / Task Scheduler service.
"""
import argparse
import json
import os
import platform
import signal
import sys
import time
import uuid
from pathlib import Path

import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from . import __version__
from . import config as _cfg
from . import runner as _runner


# Backend poll cadence (seconds between no-work polls)
IDLE_POLL_SEC = 10

# Backend timeouts (connect, read)
HTTP_TIMEOUT = (10, 30)


# ─── CLI ────────────────────────────────────────────────────────────────

def _cli() -> int:
    ap = argparse.ArgumentParser(prog="hunter-agent",
                                   description="Spybees Hunter local agent")
    sub = ap.add_subparsers(dest="cmd")

    sp_pair = sub.add_parser("pair", help="Pair with a Spybees backend")
    sp_pair.add_argument("--code", required=True, help="8-digit pairing code")
    sp_pair.add_argument("--backend", required=True,
                          help="Backend URL (e.g. https://10.0.8.96:5000)")
    sp_pair.add_argument("--display-name", default=None)
    sp_pair.add_argument("--no-verify-tls", action="store_true",
                          help="Skip TLS verification (corporate cert workaround)")

    sub.add_parser("status", help="Show current agent status")
    sub.add_parser("unpair", help="Delete local config + revoke")
    sub.add_parser("doctor", help="Diagnose dependencies (Playwright etc.)")
    sub.add_parser("run", help="Start the long-running poll service")

    args = ap.parse_args()
    if args.cmd == "pair":
        return _cmd_pair(args)
    if args.cmd == "status":
        return _cmd_status()
    if args.cmd == "unpair":
        return _cmd_unpair()
    if args.cmd == "doctor":
        return _cmd_doctor()
    if args.cmd == "run":
        return _cmd_run()
    ap.print_help()
    return 1


def _cmd_pair(args) -> int:
    url = args.backend.rstrip("/") + "/hunter/api/agent/claim"
    pinfo = _cfg.platform_info()
    body = {
        "code": args.code,
        "display_name": args.display_name or f"{pinfo['platform']} agent",
        "platform": pinfo["platform"],
        "platform_version": pinfo["platform_version"],
        "agent_version": __version__,
    }
    try:
        r = requests.post(url, json=body, timeout=HTTP_TIMEOUT,
                           verify=not args.no_verify_tls)
    except Exception as e:
        print(f"ERROR: cannot reach backend {args.backend}: {e}", file=sys.stderr)
        return 2
    if r.status_code != 200:
        print(f"ERROR: pair rejected (HTTP {r.status_code}): "
              f"{r.text[:300]}", file=sys.stderr)
        return 3
    data = r.json() or {}
    if not data.get("ok"):
        print(f"ERROR: {data.get('error','unknown')}", file=sys.stderr)
        return 3
    cfg = {
        "backend_url": args.backend.rstrip("/"),
        "agent_id": data["agent_id"],
        "agent_token": data["agent_token"],
        "enc_key": data["enc_key"],
        "user_id": data["user_id"],
        "display_name": body["display_name"],
        "paired_at": data["paired_at"],
        "max_concurrent_scans": 1,
        "verify_tls": not args.no_verify_tls,
    }
    _cfg.save(cfg)
    print(f"✓ Paired as user={data['user_id']} agent_id={data['agent_id']}")
    print(f"  Config at: {_cfg.config_path()}")
    print(f"  Start the service: hunter-agent run")
    return 0


def _cmd_status() -> int:
    cfg = _cfg.load()
    if not cfg:
        print("Not paired. Run `hunter-agent pair --code ... --backend ...`")
        return 1
    print(f"Backend:     {cfg['backend_url']}")
    print(f"User:        {cfg.get('user_id')}")
    print(f"Agent ID:    {cfg.get('agent_id')}")
    print(f"Paired at:   {cfg.get('paired_at')}")
    print(f"Verify TLS:  {cfg.get('verify_tls', True)}")
    # Ping the backend
    try:
        r = _authed_request("GET", cfg, "/hunter/api/agent/poll")
        print(f"Backend ping: HTTP {r.status_code}")
    except Exception as e:
        print(f"Backend unreachable: {e}")
    return 0


def _cmd_unpair() -> int:
    p = _cfg.config_path()
    if p.exists():
        p.unlink()
        print(f"Removed {p}")
    return 0


def _cmd_doctor() -> int:
    print(f"Hunter agent v{__version__}")
    pi = _cfg.platform_info()
    for k, v in pi.items():
        print(f"  {k}: {v}")
    pw = _runner.check_playwright()
    print(f"Playwright available: {pw['available']}")
    if pw["available"]:
        print(f"  Chromium: {pw.get('chromium', '')}")
    else:
        print(f"  Install hint: {pw['install_hint']}")
    # Config
    cfg = _cfg.load()
    print(f"Config file: {_cfg.config_path()} "
          f"({'present' if cfg else 'MISSING'})")
    return 0


def _cmd_run() -> int:
    cfg = _cfg.load()
    if not cfg:
        print("Not paired. Run `pair` first.", file=sys.stderr)
        return 1
    pw = _runner.check_playwright()
    if not pw["available"]:
        print(f"ERROR: Playwright not ready — {pw['install_hint']}",
              file=sys.stderr)
        return 2

    print(f"Hunter agent v{__version__} starting")
    print(f"  Backend: {cfg['backend_url']}")
    print(f"  Agent:   {cfg['agent_id']}")

    # Graceful shutdown
    stopping = [False]
    def _stop(signum, frame):
        print("\nshutting down…")
        stopping[0] = True
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    while not stopping[0]:
        try:
            r = _authed_request("GET", cfg, "/hunter/api/agent/poll")
            if r.status_code != 200:
                print(f"poll HTTP {r.status_code}: {r.text[:200]}",
                      file=sys.stderr)
                time.sleep(IDLE_POLL_SEC)
                continue
            data = r.json()
            if not data.get("ok"):
                print(f"poll err: {data.get('error')}", file=sys.stderr)
                time.sleep(IDLE_POLL_SEC)
                continue
            job = data.get("job")
            if not job:
                time.sleep(data.get("sleep_sec", IDLE_POLL_SEC))
                continue
            _execute(job, cfg)
        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"loop error: {type(e).__name__}: {e}", file=sys.stderr)
            time.sleep(IDLE_POLL_SEC)
    return 0


# ─── Job execution ──────────────────────────────────────────────────────

def _execute(job: dict, cfg: dict) -> None:
    job_id = job["job_id"]
    print(f"\n→ Received job {job_id} ({job.get('job_type')}) target={job.get('target')}")

    def progress_cb(pct: float, note: str = ""):
        try:
            _authed_request("POST", cfg, "/hunter/api/agent/progress",
                             json={"job_id": job_id, "pct": pct, "note": note})
        except Exception as e:
            print(f"  progress push failed: {e}")

    pending_findings: list = []

    def flush_findings():
        if not pending_findings:
            return
        try:
            _authed_request("POST", cfg, "/hunter/api/agent/findings",
                             json={"job_id": job_id,
                                    "findings": pending_findings[:50]})
            del pending_findings[:]
        except Exception as e:
            print(f"  finding push failed: {e}")

    def finding_cb(f: dict):
        pending_findings.append(f)
        if len(pending_findings) >= 10:
            flush_findings()

    out = _runner.run_job(job, cfg, progress_cb, finding_cb)
    flush_findings()

    try:
        _authed_request("POST", cfg, "/hunter/api/agent/complete",
                         json={"job_id": job_id,
                                "summary": out.get("summary") or {},
                                "error": out.get("error") or ""})
    except Exception as e:
        print(f"  complete push failed: {e}")

    print(f"← Completed job {job_id}: "
          f"{out.get('error') or out.get('summary')}")


def _authed_request(method: str, cfg: dict, path: str,
                     json=None, timeout=HTTP_TIMEOUT):
    headers = {"Authorization": f"Bearer {cfg['agent_token']}"}
    return requests.request(
        method, cfg["backend_url"] + path,
        json=json, headers=headers,
        timeout=timeout, verify=cfg.get("verify_tls", True),
    )


if __name__ == "__main__":
    sys.exit(_cli())
