#!/bin/bash
# HexaVault Web Dashboard Launcher

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

echo "[*] Starting HexaVault Web Dashboard..."
echo ""

# Ensure Go tool binaries are in PATH
export PATH="/root/go/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/snap/bin:$PATH"

# Ensure gvmd (OpenVAS) is running
gvmd_state=$(systemctl is-active gvmd 2>/dev/null)
if [ "$gvmd_state" != "active" ]; then
    echo "[!] Starting gvmd (OpenVAS)..."
    systemctl start gvmd 2>/dev/null || true
else
    echo "[+] gvmd (OpenVAS): active"
fi

# Check if venv exists
if [ ! -d "venv" ]; then
    echo "[!] Virtual environment not found — run: sudo bash ../setup.sh"
    exit 1
fi

# Activate venv
source venv/bin/activate

echo "[+] Tool PATH: $PATH" | head -c 120
echo ""
echo "[+] Starting web server..."
echo "[+] Dashboard: http://localhost:5000"
echo "[+] Network:   http://$(hostname -I | awk '{print $1}'):5000"
echo ""
echo "Press Ctrl+C to stop"
echo ""

# Run the web app using venv Python directly (avoids system Flask conflict)
venv/bin/python3 web/app.py
