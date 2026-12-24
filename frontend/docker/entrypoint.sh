#!/bin/bash
# Spybees WebBox — Docker entrypoint
# Sets up GVM Unix socket bridge (socat) when OPENVAS_HOST is configured,
# then starts the Flask dashboard.
set -e

echo "[spybees] Starting WebBox..."

# ── GVM bridge: Unix socket → TLS TCP ────────────────────────────────────────
# openvas_scan.py connects via OPENVAS_SOCK (Unix socket).
# In Docker, OpenVAS listens on OPENVAS_HOST:OPENVAS_GVM_PORT (TCP/TLS).
# socat bridges the two without changing any Python code.
if [ -n "${OPENVAS_HOST}" ]; then
    GVM_PORT="${OPENVAS_GVM_PORT:-9390}"
    GVM_SOCK="/run/gvm/gvmd.sock"
    mkdir -p /run/gvm
    echo "[spybees] GVM bridge: ${GVM_SOCK} → ${OPENVAS_HOST}:${GVM_PORT}"
    socat UNIX-LISTEN:${GVM_SOCK},fork,mode=666,unlink-early           OPENSSL-CONNECT:${OPENVAS_HOST}:${GVM_PORT},verify=0 &
    sleep 2
    export OPENVAS_SOCK="${GVM_SOCK}"
    echo "[spybees] GVM bridge ready"
fi

echo "[spybees] Dashboard → http://0.0.0.0:5000"
exec python3 web/app.py
