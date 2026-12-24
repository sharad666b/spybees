"""Agent config — persisted to a user-writable path per platform.

Linux:   ~/.config/spybees-agent/config.json
macOS:   ~/Library/Application Support/spybees-agent/config.json
Windows: %APPDATA%\\spybees-agent\\config.json

Config schema:
    {
      "backend_url": "https://10.0.8.96:5000",
      "agent_id":    "agt_...",
      "agent_token": "...",         # bearer token (rotatable)
      "enc_key":     "base64...",   # AES-256 for creds envelope
      "user_id":     "sharad.bade",
      "display_name":"MacBook-Sharad",
      "paired_at":   "2026-12-02T01:30:00",
      "max_concurrent_scans": 1,
      "verify_tls":  true
    }
"""
import json
import os
import platform
import sys
from pathlib import Path


def default_config_dir() -> Path:
    """Platform-appropriate location for persistent state."""
    home = Path.home()
    sysname = platform.system().lower()
    if sysname == "windows":
        appdata = os.environ.get("APPDATA") or str(home / "AppData" / "Roaming")
        return Path(appdata) / "spybees-agent"
    elif sysname == "darwin":
        return home / "Library" / "Application Support" / "spybees-agent"
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME") or str(home / ".config")
        return Path(xdg) / "spybees-agent"


def config_path() -> Path:
    return default_config_dir() / "config.json"


def load() -> dict:
    p = config_path()
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save(data: dict) -> None:
    p = config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, p)
    # Lock down file perms on POSIX
    if platform.system().lower() != "windows":
        try:
            os.chmod(p, 0o600)
        except Exception:
            pass


def platform_info() -> dict:
    return {
        "platform": platform.system(),
        "platform_version": platform.release(),
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "arch": platform.machine(),
    }
