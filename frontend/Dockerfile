# ============================================================================
# Spybees WebBox — Production Dockerfile
# Base: Ubuntu 22.04 LTS  |  arch-aware (amd64 + arm64)
# Includes: Flask dashboard + 33+ security tools baked in
# ============================================================================

FROM ubuntu:22.04

LABEL maintainer="Sharad Bade"
LABEL description="Spybees WebBox — unified security audit platform"
LABEL version="2.0"

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV GO_VERSION=1.22.3
ENV GOPATH=/root/go
ENV GOROOT=/usr/local/go
ENV PATH="/root/go/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH}"
ENV FLASK_ENV=production
ENV FLASK_DEBUG=0

# ── Step 1: System packages ───────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends     python3 python3-pip python3-dev python3-venv     git curl wget unzip tar build-essential     ca-certificates gnupg2     nmap nikto sqlmap     dnsutils net-tools iputils-ping socat     ruby ruby-dev     libssl-dev libffi-dev libxml2-dev libxslt1-dev zlib1g-dev     libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf2.0-0     libcairo2 libpangoft2-1.0-0 gir1.2-pango-1.0     shared-mime-info     jq vim less procps     && apt-get clean && rm -rf /var/lib/apt/lists/*

# ── Step 2: Go (arch-aware: amd64 or arm64) ──────────────────────────────────
RUN ARCH=$(case "$(uname -m)" in aarch64|arm64) echo arm64 ;; *) echo amd64 ;; esac) &&     wget -q "https://go.dev/dl/go${GO_VERSION}.linux-${ARCH}.tar.gz" -O /tmp/go.tar.gz &&     rm -rf /usr/local/go &&     tar -C /usr/local -xzf /tmp/go.tar.gz &&     rm /tmp/go.tar.gz &&     echo "Go $(go version) installed"

# ── Step 3: Go-based security tools ──────────────────────────────────────────
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest 2>&1 | tail -1
RUN go install github.com/projectdiscovery/httpx/cmd/httpx@latest 2>&1 | tail -1
RUN go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest 2>&1 | tail -1
RUN go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest 2>&1 | tail -1
RUN go install github.com/projectdiscovery/katana/cmd/katana@latest 2>&1 | tail -1
RUN go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest 2>&1 | tail -1
RUN go install github.com/lc/gau/v2/cmd/gau@latest 2>&1 | tail -1
RUN go install github.com/tomnomnom/waybackurls@latest 2>&1 | tail -1
RUN go install github.com/hahwul/dalfox/v2@latest 2>&1 | tail -1
RUN go install github.com/ffuf/ffuf/v2@latest 2>&1 | tail -1
RUN go install github.com/OJ/gobuster/v3@latest 2>&1 | tail -1
RUN /root/go/bin/nuclei -update-templates -silent 2>/dev/null || true

# ── Step 4: Python packages ───────────────────────────────────────────────────
WORKDIR /app
COPY requirements.txt .
RUN pip3 install --no-cache-dir --upgrade pip &&     pip3 install --no-cache-dir -r requirements.txt &&     pip3 install --no-cache-dir         "python-gvm==21.10.0"         googlesearch-python         loguru         aiohttp         apscheduler         playwright

# ── Step 5: Playwright / Chromium (for hunter_agent browser tasks) ────────────
RUN python3 -m playwright install chromium --with-deps 2>/dev/null     || echo "[!] Playwright Chromium install failed — browser tasks will be skipped"

# ── Step 6: wpscan ───────────────────────────────────────────────────────────
RUN gem install wpscan --no-document 2>/dev/null     && echo "wpscan installed"     || echo "[!] wpscan install failed — skipped"

# ── Step 7: SecretFinder ─────────────────────────────────────────────────────
RUN git clone --depth 1 https://github.com/m4ll0k/SecretFinder.git /opt/SecretFinder 2>/dev/null     && pip3 install --no-cache-dir -r /opt/SecretFinder/requirements.txt 2>/dev/null     && chmod +x /opt/SecretFinder/SecretFinder.py     || echo "[!] SecretFinder install failed — skipped"

# ── Step 8: TruffleHog ───────────────────────────────────────────────────────
RUN curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh     | sh -s -- -b /usr/local/bin 2>/dev/null     || echo "[!] trufflehog install failed — skipped"

# ── Step 9: Application code ──────────────────────────────────────────────────
COPY . /app/

# Create runtime directories
RUN mkdir -p /app/reports /app/scan_logs /app/uploads /app/logs /run/gvm     && chmod -R 755 /app/reports /app/scan_logs /app/uploads /app/logs     && chmod 777 /run/gvm

# Install entrypoint
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# ── Tool verification ─────────────────────────────────────────────────────────
RUN echo "=== Spybees Tool Verification ===" &&     (nmap --version 2>&1 | head -1) || echo "nmap: missing" &&     (nikto -Version 2>&1 | head -1) || echo "nikto: missing" &&     (/root/go/bin/nuclei -version 2>&1 | head -1) || echo "nuclei: missing" &&     (/root/go/bin/subfinder -version 2>&1 | head -1) || echo "subfinder: missing" &&     (/root/go/bin/httpx -version 2>&1 | head -1) || echo "httpx: missing" &&     (/root/go/bin/dalfox version 2>&1 | head -1) || echo "dalfox: missing" &&     (/root/go/bin/ffuf -V 2>&1 | head -1) || echo "ffuf: missing" &&     echo "================================="

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3     CMD curl -sf http://localhost:5000/ > /dev/null || exit 1

EXPOSE 5000
ENTRYPOINT ["/entrypoint.sh"]
