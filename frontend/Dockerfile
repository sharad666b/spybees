# ============================================================================
# HexaVault WebBox — Production Dockerfile
# Base: Ubuntu 22.04 LTS
# Includes: Flask web app + all 18 security tools baked in
# ============================================================================

FROM ubuntu:22.04

LABEL maintainer="Sharad Bade"
LABEL description="HexaVault WebBox — unified security audit platform"
LABEL version="1.0"

# ── Environment ──────────────────────────────────────────────────────────────
ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV GO_VERSION=1.22.3
ENV GOPATH=/root/go
ENV GOROOT=/usr/local/go
ENV PATH="/root/go/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH}"
ENV FLASK_ENV=production
ENV FLASK_DEBUG=0

# ── Step 1: System packages ──────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    # Python
    python3 python3-pip python3-dev python3-venv \
    # Build essentials
    git curl wget unzip tar build-essential \
    ca-certificates gnupg2 \
    # Security tools (apt)
    nmap nikto sqlmap \
    # Network utilities
    dnsutils net-tools iputils-ping \
    # Ruby (for wpscan)
    ruby ruby-dev \
    # Python build dependencies
    libssl-dev libffi-dev libxml2-dev libxslt1-dev zlib1g-dev \
    # WeasyPrint system dependencies (PDF generation)
    libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf2.0-0 \
    libcairo2 libpangoft2-1.0-0 gir1.2-pango-1.0 \
    shared-mime-info \
    # Misc
    jq vim less procps \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# ── Step 2: Install Go ───────────────────────────────────────────────────────
RUN wget -q "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -O /tmp/go.tar.gz \
    && rm -rf /usr/local/go \
    && tar -C /usr/local -xzf /tmp/go.tar.gz \
    && rm /tmp/go.tar.gz \
    && echo "Go $(go version) installed"

# ── Step 3: Go-based security tools ──────────────────────────────────────────
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest 2>&1 | tail -1 && \
    go install github.com/projectdiscovery/httpx/cmd/httpx@latest 2>&1 | tail -1 && \
    go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest 2>&1 | tail -1 && \
    go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest 2>&1 | tail -1 && \
    go install github.com/projectdiscovery/katana/cmd/katana@latest 2>&1 | tail -1 && \
    go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest 2>&1 | tail -1 && \
    go install github.com/lc/gau/v2/cmd/gau@latest 2>&1 | tail -1 && \
    go install github.com/tomnomnom/waybackurls@latest 2>&1 | tail -1 && \
    go install github.com/hahwul/dalfox/v2@latest 2>&1 | tail -1

# Update nuclei templates (failure is non-fatal)
RUN /root/go/bin/nuclei -update-templates -silent 2>/dev/null || true

# ── Step 4: Python packages ───────────────────────────────────────────────────
WORKDIR /app

COPY requirements.txt .

RUN pip3 install --no-cache-dir --upgrade pip && \
    pip3 install --no-cache-dir -r requirements.txt

# Extra packages referenced in modules but not in requirements.txt
RUN pip3 install --no-cache-dir \
    "python-gvm==21.10.0" \
    googlesearch-python \
    loguru \
    aiohttp \
    apscheduler

# ── Step 5: wpscan ───────────────────────────────────────────────────────────
RUN gem install wpscan --no-document 2>/dev/null \
    && echo "wpscan installed" \
    || echo "[!] wpscan install failed — WordPress scanning will be skipped"

# ── Step 6: SecretFinder ─────────────────────────────────────────────────────
RUN git clone --depth 1 https://github.com/m4ll0k/SecretFinder.git /opt/SecretFinder 2>/dev/null \
    && pip3 install --no-cache-dir -r /opt/SecretFinder/requirements.txt 2>/dev/null \
    && chmod +x /opt/SecretFinder/SecretFinder.py \
    || echo "[!] SecretFinder install failed — JS secret scanning will be skipped"

# ── Step 7: trufflehog ───────────────────────────────────────────────────────
RUN curl -sSfL \
    https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
    | sh -s -- -b /usr/local/bin 2>/dev/null \
    || echo "[!] trufflehog install failed — skipping"

# ── Step 8: dirsearch wordlists ───────────────────────────────────────────────
# Ensure dirsearch has its default wordlists in place
RUN python3 -c "import dirsearch; print('dirsearch ready')" 2>/dev/null || true

# ── Step 9: Application code ─────────────────────────────────────────────────
COPY . /app/

# Create runtime directories
RUN mkdir -p /app/reports /app/scan_logs /app/uploads /app/logs \
    && chmod -R 755 /app/reports /app/scan_logs /app/uploads /app/logs

# ── Verify critical tools ────────────────────────────────────────────────────
RUN echo "=== Tool Verification ===" && \
    (nmap --version 2>&1 | head -1) || echo "nmap: missing" && \
    (nikto -Version 2>&1 | head -1) || echo "nikto: missing" && \
    (/root/go/bin/nuclei -version 2>&1 | head -1) || echo "nuclei: missing" && \
    (/root/go/bin/subfinder -version 2>&1 | head -1) || echo "subfinder: missing" && \
    (/root/go/bin/httpx -version 2>&1 | head -1) || echo "httpx: missing" && \
    echo "==========================="

# ── Healthcheck ───────────────────────────────────────────────────────────────
HEALTHCHECK --interval=30s --timeout=10s --start-period=45s --retries=3 \
    CMD curl -sf http://localhost:5000/ > /dev/null || exit 1

# ── Expose & Launch ───────────────────────────────────────────────────────────
EXPOSE 5000

CMD ["python3", "web/app.py"]
