#!/usr/bin/env bash
# =============================================================================
# HexaVault — Full Auto Setup Script
# Run as root or with sudo on a fresh Ubuntu/Debian system
# Usage: sudo bash setup.sh
# =============================================================================

set -e

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; BLUE='\033[0;34m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[✓]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
err()  { echo -e "${RED}[✗]${NC} $1"; }
info() { echo -e "${BLUE}[→]${NC} $1"; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
FRONTEND_DIR="$SCRIPT_DIR/frontend"
GO_VERSION="1.22.3"
GO_INSTALL_DIR="/usr/local/go"
GO_BIN="$GO_INSTALL_DIR/bin/go"
GOPATH_DIR="/root/go"
GO_TOOLS_BIN="$GOPATH_DIR/bin"

echo ""
echo "=============================================="
echo "   HexaVault — Auto Setup"
echo "   github.com/SharadSAT/HexaVault"
echo "=============================================="
echo ""

# ── Must run as root ──────────────────────────────────────────
if [ "$EUID" -ne 0 ]; then
    err "Please run as root: sudo bash setup.sh"
    exit 1
fi

# ── Step 1: System dependencies ──────────────────────────────
info "Installing system packages..."
apt-get update -qq
apt-get install -y -qq \
    python3 python3-pip python3-venv python3-dev \
    git curl wget unzip tar \
    nmap nikto \
    ruby ruby-dev build-essential \
    libssl-dev libffi-dev libxml2-dev libxslt1-dev \
    snapd net-tools 2>/dev/null
ok "System packages installed"

# ── Step 2: Install Go ────────────────────────────────────────
info "Checking Go..."
if [ -f "$GO_BIN" ]; then
    ok "Go already installed: $($GO_BIN version)"
else
    info "Installing Go $GO_VERSION..."
    wget -q "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -O /tmp/go.tar.gz
    rm -rf "$GO_INSTALL_DIR"
    tar -C /usr/local -xzf /tmp/go.tar.gz
    rm /tmp/go.tar.gz
    ok "Go $GO_VERSION installed"
fi

export PATH="$PATH:$GO_INSTALL_DIR/bin:$GO_TOOLS_BIN"
export GOPATH="$GOPATH_DIR"

# Add Go to PATH permanently for all users
if ! grep -q "$GO_INSTALL_DIR/bin" /etc/profile.d/go.sh 2>/dev/null; then
    echo "export PATH=\$PATH:$GO_INSTALL_DIR/bin:$GO_TOOLS_BIN" > /etc/profile.d/go.sh
    echo "export GOPATH=$GOPATH_DIR" >> /etc/profile.d/go.sh
    ok "Go PATH set permanently in /etc/profile.d/go.sh"
fi

# ── Step 3: Python venv + pip packages ────────────────────────
info "Setting up Python virtual environment..."
cd "$FRONTEND_DIR"

if [ ! -d "venv" ]; then
    python3 -m venv venv
    ok "Virtual environment created"
else
    ok "Virtual environment already exists"
fi

source venv/bin/activate

info "Installing Python packages..."
pip install -q --upgrade pip

# Install from requirements.txt first
if [ -f "requirements.txt" ]; then
    pip install -q -r requirements.txt 2>/dev/null || true
fi

# Install extra packages referenced in modules
pip install -q \
    "python-gvm==21.10.0" \
    dirsearch \
    googlesearch-python \
    loguru \
    aiohttp \
    apscheduler \
    2>/dev/null || true

ok "Python packages installed"

# ── Step 4: Go-based tools ────────────────────────────────────
info "Installing Go-based tools..."
mkdir -p "$GO_TOOLS_BIN"

go_tools=(
    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    "github.com/projectdiscovery/httpx/cmd/httpx@latest"
    "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
    "github.com/projectdiscovery/katana/cmd/katana@latest"
    "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    "github.com/lc/gau/v2/cmd/gau@latest"
    "github.com/tomnomnom/waybackurls@latest"
)

for tool in "${go_tools[@]}"; do
    tool_name=$(basename "${tool%@*}")
    if $GO_BIN install "$tool" 2>/dev/null; then
        ok "Installed: $tool_name"
    else
        warn "Failed: $tool_name"
    fi
done

# ── Step 5: Trufflehog (binary install — go install doesn't work) ──
info "Installing trufflehog..."
if command -v trufflehog &>/dev/null; then
    ok "trufflehog already installed"
else
    curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin 2>/dev/null \
        && ok "trufflehog installed" \
        || warn "trufflehog install failed — skipping"
fi

# ── Step 6: Update nuclei templates ───────────────────────────
info "Updating nuclei templates..."
if [ -f "$GO_TOOLS_BIN/nuclei" ]; then
    "$GO_TOOLS_BIN/nuclei" -update-templates -silent 2>/dev/null && ok "Nuclei templates updated" || warn "Nuclei template update failed"
fi

# ── Step 7: wpscan ────────────────────────────────────────────
info "Installing wpscan..."
if command -v wpscan &>/dev/null; then
    ok "wpscan already installed"
else
    gem install wpscan --quiet 2>/dev/null && ok "wpscan installed" || warn "wpscan install failed"
fi

# ── Step 8: amass ─────────────────────────────────────────────
info "Installing amass..."
if command -v amass &>/dev/null; then
    ok "amass already installed"
else
    snap install amass 2>/dev/null && ok "amass installed via snap" || warn "amass install failed"
fi

# ── Step 9: SecretFinder ──────────────────────────────────────
info "Installing SecretFinder..."
SF_DIR="/opt/SecretFinder"
if [ -f "$SF_DIR/SecretFinder.py" ]; then
    ok "SecretFinder already installed"
else
    git clone -q https://github.com/m4ll0k/SecretFinder.git "$SF_DIR" 2>/dev/null \
        && pip install -q -r "$SF_DIR/requirements.txt" 2>/dev/null \
        && ok "SecretFinder installed" \
        || warn "SecretFinder install failed"
fi

# ── Step 10: OpenVAS / GVM ────────────────────────────────────
info "Installing OpenVAS/GVM..."
if command -v gvm-start &>/dev/null || command -v openvas &>/dev/null; then
    ok "OpenVAS/GVM already installed"
    info "Starting GVM services..."
    gvm-start 2>/dev/null || true
else
    info "Installing GVM packages (this may take a few minutes)..."
    apt-get install -y -qq gvm openvas 2>/dev/null || \
    apt-get install -y -qq openvas 2>/dev/null || \
    warn "OpenVAS not available via apt — install manually: sudo apt install gvm"

    if command -v gvm-setup &>/dev/null; then
        info "Running gvm-setup (downloads NVT database — takes 10-20 min)..."
        gvm-setup 2>/dev/null && ok "GVM setup complete" || warn "GVM setup failed — run manually: sudo gvm-setup"
    fi
fi

# ── Step 11: Auto-create .env if missing ──────────────────────
info "Checking .env configuration..."
ROOT_ENV="$SCRIPT_DIR/.env"
FRONTEND_ENV="$FRONTEND_DIR/.env"

if [ ! -f "$ROOT_ENV" ]; then
    cp "$SCRIPT_DIR/.env.example" "$ROOT_ENV" 2>/dev/null || true
    warn ".env not found — created from .env.example. Review it before running."
else
    ok ".env already exists"
fi

if [ ! -f "$FRONTEND_ENV" ]; then
    # Create minimal frontend .env
    cat > "$FRONTEND_ENV" << 'EOF'
PATH=/root/go/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/snap/bin
OPENVAS_SOCK=/run/gvm/gvmd.sock
OPENVAS_USER=admin
OPENVAS_PASS=admin123
FLASK_ENV=production
FLASK_DEBUG=0
EOF
    ok "frontend/.env created"
fi

# ── Step 12: Firewall ─────────────────────────────────────────
info "Opening port 5000 in firewall..."
ufw allow 5000 2>/dev/null && ok "Port 5000 opened" || true

# ── Step 13: Verify all tools ─────────────────────────────────
echo ""
echo "=============================================="
echo "   Tool Verification"
echo "=============================================="
export PATH="$PATH:$GO_INSTALL_DIR/bin:$GO_TOOLS_BIN"

tools=(
    "python3:python3 --version"
    "nmap:nmap --version"
    "nikto:nikto -Version"
    "subfinder:$GO_TOOLS_BIN/subfinder -version"
    "httpx:$GO_TOOLS_BIN/httpx -version"
    "nuclei:$GO_TOOLS_BIN/nuclei -version"
    "naabu:$GO_TOOLS_BIN/naabu -version"
    "katana:$GO_TOOLS_BIN/katana -version"
    "dnsx:$GO_TOOLS_BIN/dnsx -version"
    "gau:$GO_TOOLS_BIN/gau --version"
    "waybackurls:$GO_TOOLS_BIN/waybackurls"
    "trufflehog:trufflehog --version"
    "amass:amass -version"
    "wpscan:wpscan --version"
    "dirsearch:python3 -m dirsearch --version"
    "SecretFinder:/opt/SecretFinder/SecretFinder.py"
    "openvas:openvas --version"
)

installed=0
total=${#tools[@]}

for entry in "${tools[@]}"; do
    name="${entry%%:*}"
    cmd="${entry#*:}"
    if eval "$cmd" &>/dev/null 2>&1; then
        ok "$name"
        ((installed++))
    else
        warn "$name — not found (will be skipped gracefully)"
    fi
done

echo ""
echo "=============================================="
echo "   $installed / $total tools ready"
echo "=============================================="
echo ""
echo "  Start HexaVault:"
echo "  cd $FRONTEND_DIR"
echo "  source venv/bin/activate"
echo "  python3 web/app.py"
echo ""
echo "  Access at: http://localhost:5000"
echo "  On network: http://$(hostname -I | awk '{print $1}'):5000"
echo ""
echo "  NOTE: Run 'source /etc/profile.d/go.sh' to reload PATH"
echo "=============================================="
