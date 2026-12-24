#!/bin/bash
# Spybees Hunter Agent — one-shot installer for Linux + macOS.
#
# Usage (internal LAN testing — HTTP, NOT HTTPS):
#   curl -sSL http://10.0.8.96:5000/hunter/public/install-agent.sh | bash
#   OR
#   bash install.sh
#
# This script:
#   1. Verifies Python 3.10+ is available
#   2. Creates a venv at ~/.spybees-agent/venv
#   3. Installs: hunter_agent package + playwright + cryptography + requests
#   4. Downloads Chromium via Playwright (respects NODE_EXTRA_CA_CERTS)
#   5. Creates a user systemd service (Linux) or launchd plist (macOS)
#   6. Prompts for pairing code to finish the registration
set -euo pipefail

AGENT_HOME="$HOME/.spybees-agent"
VENV="$AGENT_HOME/venv"
PY_MIN_MAJOR=3
PY_MIN_MINOR=10
VERSION=1.0.0

OS=$(uname -s)
echo "=== Spybees Hunter Agent installer v$VERSION ==="
echo "Platform: $OS  User: $USER  Home: $AGENT_HOME"
echo

# ─── 1. Python ─────────────────────────────────────────────────────────
for py in python3.12 python3.11 python3.10 python3; do
    if command -v "$py" >/dev/null 2>&1; then
        V=$("$py" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
        MAJ=$(echo "$V" | cut -d. -f1)
        MIN=$(echo "$V" | cut -d. -f2)
        if [ "$MAJ" -gt "$PY_MIN_MAJOR" ] ||
             [ "$MAJ" = "$PY_MIN_MAJOR" ] && [ "$MIN" -ge "$PY_MIN_MINOR" ]; then
            PYTHON="$py"
            echo "✓ Found $PYTHON ($V)"
            break
        fi
    fi
done
if [ -z "${PYTHON:-}" ]; then
    echo "ERROR: need Python ${PY_MIN_MAJOR}.${PY_MIN_MINOR}+. Install first." >&2
    exit 1
fi

# ─── 2. venv ───────────────────────────────────────────────────────────
mkdir -p "$AGENT_HOME"
if [ ! -d "$VENV" ]; then
    echo "Creating venv at $VENV"
    "$PYTHON" -m venv "$VENV"
fi
source "$VENV/bin/activate"

# ─── 3. Dependencies ───────────────────────────────────────────────────
echo "Installing agent + dependencies…"
PIP_FLAGS="--trusted-host pypi.org --trusted-host files.pythonhosted.org"
"$VENV/bin/pip" install --quiet --upgrade pip $PIP_FLAGS
"$VENV/bin/pip" install --quiet $PIP_FLAGS requests playwright cryptography

# ─── 4. Install hunter_agent package ──────────────────────────────────
# If this script was run via `curl | bash`, we need to fetch the agent
# code from the backend. If it was run locally, we use the file-based copy.
#
# SAFETY (hardening after the Dec-02 regression): the local path must be
# COMPLETE — events.py + screenshots.py are required for Live Pentester
# View. A stale cached tarball on /tmp missing those files would silently
# overwrite a correctly-installed agent (exactly what we saw). We refuse
# to proceed if any Phase A/B/C file is missing, OR if the local tree is
# >24 h old (likely a stale cache).
if [ -f "$(dirname "$0")/__init__.py" ]; then
    SRC_DIR=$(dirname "$0")
    REQUIRED_FILES="events.py screenshots.py runner.py spa_login.py spa_crawl.py"
    MISSING=""
    for f in $REQUIRED_FILES; do
        if [ ! -f "$SRC_DIR/$f" ]; then MISSING="$MISSING $f"; fi
    done
    if [ -n "$MISSING" ]; then
        echo "ABORT: local agent source at $SRC_DIR is INCOMPLETE — missing:$MISSING" >&2
        echo "       This usually means you are running an old cached copy" >&2
        echo "       (e.g. /tmp/hunter_agent from a long-ago extract)." >&2
        echo "       Fetch a fresh copy via:" >&2
        echo "         curl -sSL http://10.0.8.96:5000/hunter/public/install-agent.sh | bash" >&2
        exit 1
    fi
    if [ "$(find "$SRC_DIR" -maxdepth 1 -name 'events.py' -mtime +1 | wc -l)" -gt 0 ]; then
        echo "ABORT: local agent source at $SRC_DIR is older than 24 hours — possibly stale cache" >&2
        echo "       Refusing to overwrite installed agent. Set SPYBEES_FORCE_STALE=1 to override." >&2
        [ "${SPYBEES_FORCE_STALE:-}" != "1" ] && exit 1
        echo "       SPYBEES_FORCE_STALE=1 set — proceeding anyway" >&2
    fi
    echo "Using local agent source from $SRC_DIR (completeness + freshness OK)"
    cp -R "$SRC_DIR" "$AGENT_HOME/hunter_agent"
else
    BACKEND="${SPYBEES_BACKEND:-http://10.0.8.96:5000}"
    echo "Fetching agent source from $BACKEND"
    "$VENV/bin/python" -c "
import os, requests, tarfile, io
# NOTE: HTTP transport is permitted only for internal LAN/VPN testing.
# For production, switch BACKEND to https:// and remove verify=False.
r = requests.get('${BACKEND}/hunter/public/hunter_agent.tar.gz',
                 verify=False, timeout=30)
r.raise_for_status()
with tarfile.open(fileobj=io.BytesIO(r.content)) as t:
    t.extractall('${AGENT_HOME}')
"
fi

# ─── 5. Chromium ───────────────────────────────────────────────────────
echo "Downloading Chromium (if not already installed)…"
if ! "$VENV/bin/playwright" install chromium 2>&1 | grep -qE "is already|downloaded"; then
    echo "WARNING: Chromium download may have failed. If corporate TLS is the issue, set:"
    echo "  export NODE_EXTRA_CA_CERTS=/path/to/corporate-ca.pem"
    echo "and re-run: $VENV/bin/playwright install chromium"
fi

# ─── 6. Wrapper script ────────────────────────────────────────────────
cat > "$AGENT_HOME/hunter-agent" <<EOF
#!/bin/bash
cd "$AGENT_HOME"
exec "$VENV/bin/python" -m hunter_agent "\$@"
EOF
chmod +x "$AGENT_HOME/hunter-agent"

# Try to make it available on PATH
LINK_TARGETS=("/usr/local/bin" "$HOME/.local/bin")
INSTALLED_LINK=""
for d in "${LINK_TARGETS[@]}"; do
    if [ -d "$d" ] && [ -w "$d" ]; then
        ln -sf "$AGENT_HOME/hunter-agent" "$d/hunter-agent" && INSTALLED_LINK="$d/hunter-agent" && break
    fi
done
if [ -z "$INSTALLED_LINK" ]; then
    echo "Note: could not symlink to a PATH dir. Call with:"
    echo "  $AGENT_HOME/hunter-agent"
else
    echo "✓ Command installed at: $INSTALLED_LINK"
fi

# ─── 7. Service autostart ──────────────────────────────────────────────
if [ "$OS" = "Linux" ]; then
    SYSTEMD_USER="$HOME/.config/systemd/user"
    mkdir -p "$SYSTEMD_USER"
    cat > "$SYSTEMD_USER/spybees-agent.service" <<EOF
[Unit]
Description=Spybees Hunter Agent
After=network-online.target

[Service]
Type=simple
ExecStart=$AGENT_HOME/hunter-agent run
Restart=on-failure
RestartSec=10

[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload || true
    echo "✓ systemd user service installed at $SYSTEMD_USER/spybees-agent.service"
    echo "  Enable after pairing: systemctl --user enable --now spybees-agent"
elif [ "$OS" = "Darwin" ]; then
    LAUNCH_DIR="$HOME/Library/LaunchAgents"
    mkdir -p "$LAUNCH_DIR"
    cat > "$LAUNCH_DIR/com.spybees.hunter-agent.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>com.spybees.hunter-agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>$AGENT_HOME/hunter-agent</string>
        <string>run</string>
    </array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>StandardOutPath</key><string>$AGENT_HOME/agent.log</string>
    <key>StandardErrorPath</key><string>$AGENT_HOME/agent.err</string>
</dict>
</plist>
EOF
    echo "✓ launchd plist installed at $LAUNCH_DIR/com.spybees.hunter-agent.plist"
    echo "  Enable after pairing: launchctl load -w $LAUNCH_DIR/com.spybees.hunter-agent.plist"
fi

# ─── 8. Pairing ────────────────────────────────────────────────────────
echo
echo "─────────────────────────────────────────────────────────────"
echo "INSTALLATION COMPLETE. Next step: pair with the Spybees backend."
echo "─────────────────────────────────────────────────────────────"
echo "In the Spybees dashboard → Hunting → Agents → Generate pairing code."
echo "Then run (replace XXXXXXXX):"
echo
echo "  $AGENT_HOME/hunter-agent pair --backend https://10.0.8.96:5000 --code XXXXXXXX"
echo
echo "After that: $AGENT_HOME/hunter-agent run  (or enable the service)."
