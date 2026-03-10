#!/usr/bin/env bash
# =============================================================================
# WebBox — Tool Installation Script
# Installs all free/open-source security tools required by WebBox modules.
# Run as root or with sudo.
# =============================================================================

set -e
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[✓]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
err()  { echo -e "${RED}[✗]${NC} $1"; }
info() { echo -e "    $1"; }

WEBBOX_DIR="$(cd "$(dirname "$0")" && pwd)"
GO_TOOLS_DIR="$HOME/go/bin"

echo ""
echo "=============================================="
echo "  WebBox Tool Installer"
echo "=============================================="
echo ""

# ── Check prerequisites ───────────────────────────────────────
check_prereqs() {
    echo "--- Checking prerequisites ---"
    command -v python3 &>/dev/null && ok "python3" || { err "python3 not found"; exit 1; }
    command -v pip3   &>/dev/null && ok "pip3"     || { err "pip3 not found"; exit 1; }
    command -v git    &>/dev/null && ok "git"      || { warn "git not found — some installs may fail"; }
    command -v go     &>/dev/null && ok "Go $(go version | awk '{print $3}')" || \
        warn "Go not installed — Go-based tools will be skipped. Install: https://go.dev/dl/"
    command -v ruby   &>/dev/null && ok "ruby"     || \
        warn "Ruby not installed — wpscan will be skipped"
    command -v apt-get &>/dev/null && PKG_MGR="apt-get" && ok "apt package manager"
    echo ""
}

# ── System packages ───────────────────────────────────────────
install_system_packages() {
    echo "--- System packages (apt) ---"
    if [ -z "$PKG_MGR" ]; then
        warn "No apt — skipping system packages"
        return
    fi
    apt-get update -qq 2>/dev/null || true
    pkgs="nmap curl wget git python3-pip python3-bs4 libssl-dev libffi-dev"
    # shellcheck disable=SC2086
    apt-get install -y -qq $pkgs 2>/dev/null && ok "System packages installed" || warn "Some system packages failed"
    echo ""
}

# ── Python packages ───────────────────────────────────────────
install_python_packages() {
    echo "--- Python packages (pip3) ---"
    py_packages=(
        "flask"
        "flask-socketio"
        "python-socketio"
        "eventlet"
        "requests"
        "beautifulsoup4"
        "lxml"
        "python-dotenv"
        "validators"
        "rich"
        "click"
        "pyyaml"
        "dirsearch"
        "googlesearch-python"
        "python-gvm"
        "cloud-enum"
        "docker"
    )
    for pkg in "${py_packages[@]}"; do
        pip3 install -q "$pkg" 2>/dev/null && ok "pip: $pkg" || warn "pip: $pkg (failed — may already be installed or unavailable)"
    done
    echo ""
}

# ── Go-based tools ─────────────────────────────────────────────
install_go_tools() {
    echo "--- Go tools ---"
    if ! command -v go &>/dev/null; then
        warn "Go not installed — skipping Go tools (subfinder, amass, httpx, nuclei, naabu, katana, dnsx, trufflehog, gau, waybackurls)"
        echo ""
        return
    fi

    export GOPATH="$HOME/go"
    export PATH="$PATH:$GO_TOOLS_DIR"

    go_tools=(
        "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
        "github.com/projectdiscovery/httpx/cmd/httpx@latest"
        "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
        "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
        "github.com/projectdiscovery/katana/cmd/katana@latest"
        "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
        "github.com/trufflesecurity/trufflehog/v3@latest"
        "github.com/lc/gau/v2/cmd/gau@latest"
        "github.com/tomnomnom/waybackurls@latest"
    )

    for tool in "${go_tools[@]}"; do
        tool_name=$(basename "${tool%@*}")
        go install "$tool" 2>/dev/null && ok "go install: $tool_name" || warn "go install: $tool_name (failed)"
    done

    # Ensure Go bin is in PATH permanently
    if ! grep -q "$GO_TOOLS_DIR" "$HOME/.bashrc" 2>/dev/null; then
        echo "export PATH=\"\$PATH:$GO_TOOLS_DIR\"" >> "$HOME/.bashrc"
        info "Added $GO_TOOLS_DIR to .bashrc"
    fi

    # Update nuclei templates
    if command -v nuclei &>/dev/null || [ -f "$GO_TOOLS_DIR/nuclei" ]; then
        info "Updating nuclei templates..."
        "$GO_TOOLS_DIR/nuclei" -update-templates -silent 2>/dev/null && ok "nuclei templates updated" || warn "nuclei template update failed"
    fi
    echo ""
}

# ── amass (separate — large binary) ───────────────────────────
install_amass() {
    echo "--- amass ---"
    if command -v amass &>/dev/null; then
        ok "amass already installed: $(amass version 2>/dev/null | head -1)"
        echo ""
        return
    fi

    # Try snap first
    if command -v snap &>/dev/null; then
        snap install amass 2>/dev/null && ok "amass installed via snap" && echo "" && return
    fi

    # Try apt
    apt-get install -y -qq amass 2>/dev/null && ok "amass installed via apt" && echo "" && return

    # Manual download from GitHub releases
    AMASS_VER="v4.2.0"
    AMASS_URL="https://github.com/owasp-amass/amass/releases/download/${AMASS_VER}/amass_Linux_amd64.zip"
    warn "Attempting manual amass download ($AMASS_VER)"
    TMP=$(mktemp -d)
    if wget -q "$AMASS_URL" -O "$TMP/amass.zip" && unzip -q "$TMP/amass.zip" -d "$TMP"; then
        cp "$TMP"/amass_Linux_amd64/amass /usr/local/bin/amass
        chmod +x /usr/local/bin/amass
        ok "amass installed to /usr/local/bin/"
    else
        warn "amass download failed — install manually from https://github.com/owasp-amass/amass/releases"
    fi
    rm -rf "$TMP"
    echo ""
}

# ── nmap ──────────────────────────────────────────────────────
install_nmap() {
    echo "--- nmap ---"
    if command -v nmap &>/dev/null; then
        ok "nmap already installed: $(nmap --version | head -1)"
    else
        apt-get install -y -qq nmap 2>/dev/null && ok "nmap installed" || warn "nmap install failed"
    fi
    echo ""
}

# ── wpscan ────────────────────────────────────────────────────
install_wpscan() {
    echo "--- wpscan ---"
    if command -v wpscan &>/dev/null; then
        ok "wpscan already installed"
        echo ""
        return
    fi
    if command -v gem &>/dev/null; then
        gem install wpscan --quiet && ok "wpscan installed via gem" || warn "wpscan gem install failed"
    else
        warn "Ruby/gem not found — wpscan not installed. Install ruby first: apt install ruby"
    fi
    echo ""
}

# ── SecretFinder ──────────────────────────────────────────────
install_secretfinder() {
    echo "--- SecretFinder ---"
    SF_DIR="/opt/SecretFinder"
    if [ -f "$SF_DIR/SecretFinder.py" ]; then
        ok "SecretFinder already at $SF_DIR"
        echo ""
        return
    fi
    if command -v git &>/dev/null; then
        git clone -q https://github.com/m4ll0k/SecretFinder.git "$SF_DIR" 2>/dev/null && \
            pip3 install -q -r "$SF_DIR/requirements.txt" 2>/dev/null && \
            ok "SecretFinder installed at $SF_DIR" || \
            warn "SecretFinder install failed"
    else
        warn "git not available — SecretFinder not installed"
    fi
    echo ""
}

# ── Verify all tools ──────────────────────────────────────────
verify_tools() {
    echo "=============================================="
    echo "  Tool Verification"
    echo "=============================================="
    export PATH="$PATH:$GO_TOOLS_DIR"
    tools=(
        "nmap:nmap --version"
        "subfinder:subfinder -version"
        "httpx:httpx -version"
        "nuclei:nuclei -version"
        "naabu:naabu -version"
        "katana:katana -version"
        "dnsx:dnsx -version"
        "trufflehog:trufflehog --version"
        "amass:amass version"
        "wpscan:wpscan --version"
        "dirsearch:python3 -m dirsearch --version"
        "gau:gau --version"
        "waybackurls:waybackurls --version"
    )
    for entry in "${tools[@]}"; do
        name="${entry%%:*}"
        cmd="${entry#*:}"
        if eval "$cmd" &>/dev/null 2>&1; then
            ok "$name"
        else
            warn "$name — NOT found (optional tools will be skipped gracefully)"
        fi
    done
    echo ""
}

# ── Main ──────────────────────────────────────────────────────
main() {
    check_prereqs
    install_system_packages
    install_python_packages
    install_nmap
    install_go_tools
    install_amass
    install_wpscan
    install_secretfinder
    verify_tools

    echo "=============================================="
    echo "  Installation complete!"
    echo "=============================================="
    echo ""
    echo "Start WebBox dashboard:"
    echo "  cd $WEBBOX_DIR && python3 start_dashboard.py"
    echo ""
    echo "NOTE: Reload your shell (or run: source ~/.bashrc)"
    echo "  to ensure Go tools are in your PATH."
    echo ""
}

main "$@"
