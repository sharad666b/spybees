# HexaVault

> **Author:** Sharad Bade

A production-ready penetration testing automation platform with 22 integrated scanning modules. Point it at a target, choose your modules, and get a unified findings dashboard, AI-assisted analysis, professional pentest reports, and automated exploitation — all from a single web interface.

```
 ┌─────────────────────────────────────────────────────────────────────┐
 │                    HexaVault WebBox  (port 5000)                    │
 │              Flask dashboard · Real-time logs · WebSocket           │
 └────────────────────────┬────────────────────────────────────────────┘
                          │  orchestrates
   ┌───────────────────────┴─────────────────────────────────────────┐
   │  22 Security Modules                                            │
   │  nmap · nuclei · nikto · subfinder · httpx · katana · dnsx     │
   │  sqlmap · dalfox · wpscan · dirsearch · amass · trufflehog     │
   │  openvas · naabu · gau · waybackurls · SecretFinder · commix   │
   └─────────────────────────────────────────────────────────────────┘
```

---

## Table of Contents

1. [Features](#features)
2. [Scanning Modules](#scanning-modules)
3. [Architecture](#architecture)
4. [System Requirements](#system-requirements)
5. [Installation — Docker (Recommended)](#installation--docker-recommended)
6. [Installation — Native (Ubuntu/Debian)](#installation--native-ubuntudebian)
7. [Configuration](#configuration)
8. [Starting the Platform](#starting-the-platform)
9. [Usage Guide](#usage-guide)
   - [Running a Scan](#running-a-scan)
   - [Bulk Scanning](#bulk-scanning)
   - [Reading Findings](#reading-findings)
   - [Reports & Exports](#reports--exports)
   - [AI Co-pilot](#ai-co-pilot)
   - [Asset Inventory](#asset-inventory)
   - [Subdomain Takeover](#subdomain-takeover)
   - [Quarterly Audit](#quarterly-audit)
   - [Webhooks & Alerts](#webhooks--alerts)
   - [Scheduled Scans](#scheduled-scans)
   - [Sanity Check](#sanity-check)
10. [Scan Profiles](#scan-profiles)
11. [Project Structure](#project-structure)
12. [Troubleshooting](#troubleshooting)
13. [License](#license)

---

## Features

| Category | Capability |
|---|---|
| **Network Scanning** | Port/service/OS detection (nmap), fast port scan (naabu) |
| **Web Scanning** | nikto, nuclei CVE templates, vulnerability scan |
| **Subdomain Recon** | subfinder, amass, dnsx, httpx, crt.sh passive enum |
| **Content Discovery** | dirsearch, JS-aware crawler (katana), gau, waybackurls |
| **Injection Testing** | SQL injection (sqlmap), XSS (dalfox), command injection (commix) |
| **OWASP Top 10** | A01–A10 full coverage: SSTI, XXE, LDAP, NoSQL, path traversal, IDOR, JWT, SSRF |
| **IDOR Detection** | Authenticated, session comparison, dual-user mode |
| **WordPress** | wpscan (plugins, themes, users, backup files, debug logs) |
| **API Discovery** | REST endpoint discovery, GraphQL introspection, Swagger/OpenAPI |
| **JS Secret Detection** | trufflehog + SecretFinder — API keys, tokens, PII in JavaScript files |
| **Cloud Exposure** | S3, GCS, Azure Blob misconfiguration with bucket name mutations |
| **Security Headers** | CSP, HSTS, X-Frame-Options, CORS misconfiguration |
| **Subdomain Takeover** | GitHub Pages, Heroku, AWS S3, Azure, Netlify, Fastly, Cloudflare |
| **Default Credentials** | nuclei default-login templates across 30+ services |
| **Info Disclosure** | .git, .env, .DS_Store, robots.txt, directory listing |
| **Google Dorking** | 20+ automated dorks (no API key required) |
| **OpenVAS** | Full Greenbone/GVM NVT database vulnerability scan |
| **Automated Exploitation** | SQLi, XSS, path traversal, SSTI, SSRF, JWT, git-dumper, .env extraction |
| **AI Co-pilot** | LLM-based finding analysis, attack paths, remediation advice, chat |
| **Bulk Scanning** | CSV/TXT file upload, multi-target queue, pause/resume |
| **Reporting** | HTML · JSON · professional pentest PDF · CSV · Burp Suite XML |
| **Webhooks** | Slack, Discord, Email alerts for critical findings |
| **Scheduled Scans** | Cron-based recurring scan scheduling |
| **Quarterly Audit** | Trend analysis and compliance-ready Excel reports |
| **Real-time Logs** | WebSocket log streaming per scan |
| **Asset Inventory** | Targets, subdomains, IPs, open ports, services in one view |

---

## Scanning Modules

| Module | Tool(s) Used | What It Finds |
|---|---|---|
| `nmap_scan` | nmap | Open ports, services, OS, banners, risky ports (RDP/SMB/DB) |
| `nikto_scan` | nikto | Web server misconfigs, admin panels, insecure files, outdated software |
| `nuclei_scan` | nuclei | CVEs, misconfigurations, exposures via 9000+ templates |
| `subdomain_discovery` | subfinder, amass, dnsx, httpx, crt.sh | Live subdomains, interesting prefixes (admin/api/staging) |
| `vulnerability_scan` | nuclei | Comprehensive CVE coverage with severity filtering |
| `security_headers` | requests | Missing/misconfigured HTTP security headers |
| `wordpress_scan` | wpscan | WP plugins, themes, users, backup files, debug logs, version disclosure |
| `owasp_scan` | custom payloads | SSTI, XXE, command injection, LDAP/NoSQL injection, IDOR, JWT, SSRF |
| `idor_scan` | katana, gau, waybackurls | IDOR in parameterized endpoints (3 detection modes) |
| `js_analysis` | SecretFinder | API keys, tokens, credentials, PII in JavaScript files |
| `api_discovery` | katana + probing | REST, GraphQL, Swagger, OpenAPI endpoints |
| `cloud_exposure` | HTTP probing | Open S3/GCS/Azure buckets with domain-based mutations |
| `takeover_detection` | nuclei + CNAME | Subdomain takeover via dangling DNS records |
| `github_secrets` | trufflehog | AWS keys, GitHub tokens, private keys, Google API keys |
| `directory_enum` | dirsearch | Admin panels, .git repos, .env files, API endpoints, debug interfaces |
| `exposure_scan` | naabu, httpx | Exposed databases, caches, web servers on all ports |
| `exploit_engine` | sqlmap, dalfox, commix | Automated exploitation of discovered vulnerabilities |
| `default_creds` | nuclei | Default login testing across Tomcat, Jenkins, Grafana, Kibana, etc. |
| `info_disclosure` | requests | .git, .env, .DS_Store, robots.txt, soft-404 baseline |
| `google_dork` | urllib | SQL dumps, .env files, admin panels, credentials via dorks |
| `injection_tests` | sqlmap, dalfox | SQL injection and XSS on parameterized URLs |
| `openvas_scan` | gvmd (GVM) | Full NVT database scan via Unix socket or Docker TCP |

---

## Architecture

```
HexaVault/
├── frontend/               ← WebBox (Flask) — the main interface you use
│   ├── web/app.py          ← Flask app (60+ routes, WebSocket)
│   ├── modules/            ← 22 scanning modules
│   ├── core/               ← Orchestrator, AI engine, reporter
│   └── config/             ← Scan profiles (YAML)
│
├── api/                    ← FastAPI backend (enterprise stack only)
├── worker/                 ← Background job processor (enterprise stack only)
├── nginx/                  ← Reverse proxy (enterprise stack only)
├── postgres/               ← DB init scripts (enterprise stack only)
│
├── docker-compose.yml      ← Docker orchestration
├── setup.sh                ← Automated native installer
└── .env.example            ← All configuration options
```

**WebBox** (the `frontend/` directory) is self-contained and runs all 22 scanning modules directly. It is the only component you need for most use cases.

The **enterprise stack** (api + worker + postgres + redis + minio) provides distributed scanning at scale with persistent storage, but is optional.

---

## System Requirements

| Mode | CPU | RAM | Disk | OS |
|---|---|---|---|---|
| Docker — WebBox only | 2+ cores | 4 GB | 20 GB | Any with Docker |
| Native — WebBox only | 2+ cores | 2 GB | 15 GB | Ubuntu 20.04/22.04, Debian 11/12 |
| Docker — Full Stack | 4+ cores | 16 GB | 50 GB | Any with Docker |

> OpenVAS requires 4–8 GB RAM for the NVT vulnerability database. If your system has less than 8 GB RAM total, skip OpenVAS during setup.

---

## Installation — Docker (Recommended)

Docker is the fastest way to get started. All tools are pre-installed in the container image.

### 1. Install Docker

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER   # Optional: run docker without sudo
```

### 2. Clone the repository

```bash
git clone https://github.com/SharadSAT/HexaVault.git
cd HexaVault
```

### 3. Configure environment

```bash
cp .env.example .env
```

At minimum, set a strong secret key:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Paste the output into `.env` as `FLASK_SECRET_KEY=<your-key>`.

### 4. Start HexaVault

```bash
# WebBox only (recommended for most users)
docker compose --profile webbox up --build
```

> First build takes **10–20 minutes** — it downloads Go, compiles all tools, and updates nuclei templates. Subsequent starts are under 10 seconds.

Open **http://localhost:5000**

### 5. Optional: Full enterprise stack

```bash
# Full stack: API + worker + Postgres + Redis + MinIO + OpenVAS
docker compose --profile full up --build

# Everything together
docker compose --profile webbox --profile full up --build
```

The full stack dashboard is available at **http://localhost:8080** (via Nginx gateway).

---

## Installation — Native (Ubuntu/Debian)

The automated `setup.sh` installs all security tools and configures the Python environment in one command.

### 1. Clone the repository

```bash
git clone https://github.com/SharadSAT/HexaVault.git
cd HexaVault
```

### 2. Run the setup script

```bash
sudo bash setup.sh
```

**What setup.sh installs:**

| Tool | Method |
|---|---|
| Python 3, pip, venv, git, curl, wget, nmap, nikto | apt |
| Go 1.22.3 | Direct download to /usr/local/go |
| subfinder, httpx, nuclei, naabu, katana, dnsx, gau, waybackurls, dalfox | go install |
| trufflehog | Official install script |
| nuclei templates | nuclei -update-templates |
| wpscan | gem install |
| amass | snap install |
| sqlmap, commix, dirsearch | apt / pip |
| SecretFinder | git clone /opt/SecretFinder |
| OpenVAS / GVM | apt + gvm-setup (10–20 min NVT sync) |
| Python venv + requirements.txt | pip |

Setup takes **15–25 minutes** on a fresh system (most time is OpenVAS NVT database sync).

At the end, setup prints: `X / 26 tools ready`. A score of 22+ means all core modules will work.

### 3. Configure environment

```bash
cp .env.example frontend/.env
```

Edit `frontend/.env` with your settings (see [Configuration](#configuration) below).

### 4. Start HexaVault

```bash
cd frontend
bash run_web.sh
```

Open **http://localhost:5000**

---

## Configuration

All settings live in `.env` (Docker) or `frontend/.env` (native). Copy from `.env.example` as your starting point.

### Essential Settings

```env
# Flask session security
# Generate with: python3 -c "import secrets; print(secrets.token_hex(32))"
FLASK_SECRET_KEY=your-random-hex-secret

# Web server port (default 5000)
WEBBOX_PORT=5000
```

### OpenVAS Settings

**Native install (Unix socket):**
```env
OPENVAS_SOCK=/run/gvm/gvmd.sock
OPENVAS_USER=admin
OPENVAS_PASS=admin123
OPENVAS_HOST=          # Leave empty for native
```

**Docker full stack:**
```env
OPENVAS_HOST=openvas
OPENVAS_PORT=9392
OPENVAS_PASSWORD=admin
OPENVAS_SKIPSYNC=false   # Set true to skip NVT sync on startup
```

### Optional API Keys (enhance passive recon)

```env
SHODAN_API_KEY=          # shodan.io
CENSYS_API_ID=           # censys.io
CENSYS_API_SECRET=
VIRUSTOTAL_API_KEY=      # URL/domain reputation
```

### Webhook Alerts

```env
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
EMAIL_ALERTS_TO=security@yourdomain.com
```

### Scan Behaviour

```env
SCAN_TIMEOUT=1800        # Max scan duration in seconds (default 30 min)
SCAN_THREADS=10          # Concurrent threads per scan
RATE_LIMIT=10            # Requests per second per module
```

### Scope Enforcement

```env
# Comma-separated list of allowed domains — leave empty to allow all
ALLOWED_DOMAINS=example.com,test.example.com

# Block scanning of private IP ranges (RFC1918)
BLOCK_PRIVATE_IPS=true
```

### Authentication for Authenticated Scans (IDOR / session-based tests)

```env
AUTH_USERNAME=testuser
AUTH_PASSWORD=testpass
AUTH_COOKIE=session=abc123
AUTH_HEADER=Authorization: Bearer eyJ...
```

### Custom Wordlists

```env
DIRSEARCH_WORDLIST=/path/to/custom-dirs.txt
SUBDOMAIN_WORDLIST=/path/to/custom-subdomains.txt
PASSWORD_WORDLIST=/path/to/passwords.txt
```

---

## Starting the Platform

### Docker

```bash
# Start in background
docker compose --profile webbox up -d --build

# View live logs
docker compose --profile webbox logs -f

# Stop
docker compose --profile webbox down
```

### Native

```bash
cd /path/to/HexaVault/frontend
bash run_web.sh
```

`run_web.sh` automatically:
- Adds Go tool binaries to PATH
- Checks if OpenVAS (gvmd) is running and starts it if not
- Activates the Python venv
- Launches Flask on port 5000

**Manual start (without run_web.sh):**
```bash
cd frontend
source venv/bin/activate
export PATH="/root/go/bin:/usr/local/go/bin:$PATH"
python3 web/app.py
```

---

## Usage Guide

### Running a Scan

1. Open **http://localhost:5000**
2. Click **New Scan** in the left sidebar
3. Enter your target — supported formats:
   - Domain: `example.com`
   - Full URL: `https://example.com`
   - IP address: `192.168.1.100`
   - CIDR range: `192.168.1.0/24`
4. Select a **Scan Profile** (Quick, Standard, Deep, Web App, or Custom)
5. Optionally toggle individual modules on/off
6. Click **Start Scan**

Real-time logs stream to the page via WebSocket. Findings appear as each module completes.

> **Important:** Only scan systems you own or have explicit written authorization to test. Unauthorized scanning is illegal.

---

### Bulk Scanning

Scan multiple targets from a file:

1. Go to **New Scan → Bulk Scan** tab
2. Upload a `.txt` or `.csv` file:
   - **TXT:** one target per line
   - **CSV:** must include a `url` column header
3. Select modules and profile
4. Click **Start Bulk Scan**

The queue processes targets sequentially. Controls available during a running bulk scan:

| Action | Description |
|---|---|
| **Pause** | Stop the queue after the current target finishes |
| **Resume** | Continue from where it paused |
| **Add Targets** | Append more targets to the running queue |
| **Stop** | Immediately stop all scanning |

---

### Reading Findings

Navigate to **Findings** in the sidebar to see all findings across every scan.

**Filters:**

| Filter | Options |
|---|---|
| Severity | Critical · High · Medium · Low · Info |
| Module | Filter by scanner (nmap, nuclei, wpscan, etc.) |
| Status | Open · Verified · False Positive · Fixed |
| Target | Filter by domain or IP |
| Search | Keyword search across titles and descriptions |

**Per-finding actions:**
- Read full description, evidence, and request/response details
- View CVSS severity and CWE reference
- Read step-by-step remediation advice
- Mark as Verified / False Positive / Fixed
- Click **AI Analysis** to get an LLM-based breakdown of the finding

---

### Reports & Exports

Go to **Reports** in the sidebar to list all completed scan reports.

**Per scan — available formats:**

| Format | Description |
|---|---|
| **HTML Report** | Interactive findings report with charts and severity breakdown |
| **Pentest PDF** | Professional penetration test report suitable for clients |
| **JSON** | Raw findings data for programmatic processing |
| **CSV** | Spreadsheet-compatible export |
| **Burp XML** | Import directly into Burp Suite Pro |

**Tool-specific exports** — go to **Tool Export** in the sidebar:

- Export results per individual tool (nmap, nuclei, dirsearch, nikto, etc.)
- Filter by specific target(s)
- Cross-tool correlation export — all tools, all targets in a single CSV

---

### AI Co-pilot

Navigate to **AI Assistant** in the sidebar.

| Feature | How to Use |
|---|---|
| **Analyze Finding** | Click "AI Analysis" on any finding card |
| **Scan Summary** | Open a completed scan and click "AI Summary" |
| **Attack Paths** | Ask "show me attack paths for [target]" in the chat |
| **Remediation** | Ask "how do I fix [vulnerability name]?" |
| **Start a Scan** | Type `scan example.com` — the AI will initiate the scan |
| **Chat** | Free-form questions about findings, methodology, or specific targets |
| **Memory** | The AI retains context per target across conversations |

---

### Asset Inventory

Navigate to **Assets** in the sidebar.

Automatically populated from all scan results. Shows:

- All scanned targets and their discovered subdomains
- IP addresses, hostnames, and ASN info
- Open ports and running services per host
- JavaScript analysis results (API keys, tokens, secrets found in JS files)

Use the search bar to filter by target, IP, port number, or service name.

---

### Subdomain Takeover

Navigate to **Takeover** in the sidebar.

Shows all subdomain takeover candidates discovered across scans. Each result includes:

- Affected subdomain and its CNAME record
- Platform the CNAME points to (GitHub Pages, Heroku, AWS S3, Azure, Netlify, Fastly, Cloudflare)
- Confidence level (confirmed CNAME vs. heuristic match)
- Instructions for verifying the takeover
- Nuclei template ID used for detection

---

### Quarterly Audit

Navigate to **Quarterly Audit** in the sidebar.

Generates a trend analysis and compliance report across all scans in a selected time period:

- Finding counts by severity over time (chart)
- Module coverage across all targets
- Top 10 most frequently found vulnerability classes
- Remediation rate tracking (open vs. fixed findings)
- Export to **Excel (.xlsx)** for compliance reporting and management presentations

---

### Webhooks & Alerts

Navigate to **Settings → Webhooks**.

Set up instant alerts when findings above a certain severity are discovered:

1. Click **Add Webhook**
2. Select type: **Slack** / **Discord** / **Email**
3. Paste your webhook URL or destination email
4. Set minimum severity threshold (Critical / High / Medium)
5. Save

Alerts fire immediately when a matching finding is discovered during any scan, including bulk scans.

---

### Scheduled Scans

Navigate to **Settings → Scheduled Scans**.

Automate recurring security checks:

1. Click **Add Schedule**
2. Enter target and select modules
3. Set a cron expression — for example:
   - `0 2 * * 1` — every Monday at 2:00 AM
   - `0 8 * * *` — every day at 8:00 AM
   - `0 0 1 * *` — first day of every month
4. Save

Scheduled scans run automatically in the background and generate full reports, which then appear in the **Reports** page and trigger webhooks if configured.

---

### Sanity Check

Navigate to **Sanity Check** in the sidebar (direct URL: `/sanity-check`).

Runs a full health check of your HexaVault installation:

- Checks all 22 tools are present and callable with correct flags
- Verifies available disk space for reports and scan logs
- Tests port 5000 availability
- Checks OpenVAS (gvmd) socket connection status
- Shows Python package versions
- Reports any missing, broken, or misconfigured tools

Run this after installation or whenever a module shows "Tool not available" errors.

---

## Scan Profiles

| Profile | Modules Enabled | Typical Duration |
|---|---|---|
| **Quick** | nmap, security_headers, nuclei, info_disclosure | 5–10 min |
| **Standard** | + nikto, subdomain_discovery, directory_enum, vulnerability_scan, wordpress_scan | 20–40 min |
| **Deep** | All 22 modules including injection tests, exploit_engine, openvas | 2–4 hours |
| **Recon Only** | subdomain_discovery, exposure_scan, cloud_exposure, github_secrets, google_dork | 15–30 min |
| **Web App** | nikto, nuclei, owasp_scan, injection_tests, security_headers, idor_scan, api_discovery | 30–60 min |
| **Custom** | Any combination of modules selected manually | Varies |

---

## Project Structure

```
HexaVault/
├── .env.example                    # All configuration options — copy to .env
├── docker-compose.yml              # Docker orchestration (webbox + full profiles)
├── setup.sh                        # Automated native installer for Ubuntu/Debian
├── README.md
│
├── frontend/                       # WebBox — the main web interface
│   ├── run_web.sh                  # Native start script
│   ├── requirements.txt            # Python dependencies
│   ├── Dockerfile                  # Self-contained image with all 22 tools built in
│   │
│   ├── web/
│   │   └── app.py                  # Flask application — 60+ routes, WebSocket
│   │
│   ├── modules/                    # 22 scanner modules
│   │   ├── nmap_scan.py
│   │   ├── nikto_scan.py
│   │   ├── nuclei_scan.py
│   │   ├── subdomain_discovery.py
│   │   ├── vulnerability_scan.py
│   │   ├── security_headers.py
│   │   ├── wordpress_scan.py
│   │   ├── owasp_scan.py
│   │   ├── idor_scan.py
│   │   ├── js_analysis.py
│   │   ├── api_discovery.py
│   │   ├── cloud_exposure.py
│   │   ├── takeover_detection.py
│   │   ├── github_secrets.py
│   │   ├── directory_enum.py
│   │   ├── exposure_scan.py
│   │   ├── exploit_engine.py
│   │   ├── default_creds.py
│   │   ├── info_disclosure.py
│   │   ├── google_dork.py
│   │   ├── injection_tests.py
│   │   └── openvas_scan.py
│   │
│   ├── core/                       # Internal orchestration
│   │   ├── orchestrator.py         # Module runner and pipeline manager
│   │   ├── ai_engine.py            # AI co-pilot integration
│   │   └── reporter.py             # HTML / PDF / JSON report generator
│   │
│   ├── config/                     # Scan profiles (YAML)
│   │
│   └── web/templates/              # HTML templates
│       ├── base.html
│       ├── dashboard.html
│       ├── new_scan.html
│       ├── findings.html
│       ├── reports.html
│       ├── assets.html
│       ├── visualizations.html
│       ├── ai_assistant.html
│       ├── tool_export.html
│       ├── quarterly_audit.html
│       ├── takeover.html
│       ├── sanity_check.html
│       ├── settings.html
│       └── app_logs.html
│
├── api/                            # FastAPI backend (enterprise stack)
├── worker/                         # Background job processor (enterprise stack)
├── nginx/                          # Reverse proxy config (enterprise stack)
└── postgres/                       # DB init scripts (enterprise stack)
```

---

## Troubleshooting

### Port 5000 already in use

```bash
lsof -ti:5000 | xargs kill
```

Or change the port in `.env`:
```env
WEBBOX_PORT=5001
```

### Docker build fails on Go tools

Go tools require outbound internet access during the image build. If behind a corporate proxy:

```bash
docker build \
  --build-arg HTTP_PROXY=$HTTP_PROXY \
  --build-arg HTTPS_PROXY=$HTTPS_PROXY \
  ./frontend
```

### nmap "Operation not permitted" for OS detection

OS detection requires raw sockets. The Docker image already has `cap_add: [NET_RAW]`. If it still fails, run with full privileges:

```bash
docker run --privileged hexavault-webbox
```

### Nuclei templates missing or outdated

```bash
# Native
nuclei -update-templates

# Docker
docker exec hexavault-webbox nuclei -update-templates
```

### OpenVAS not connecting — native install

```bash
# Check gvmd status
systemctl status gvmd

# Start if stopped
systemctl start gvmd ospd-openvas

# Verify socket
ls -la /run/gvm/gvmd.sock

# Test connection
gvm-cli socket --socketpath /run/gvm/gvmd.sock --xml "<get_version/>"
```

If the socket exists but connection still fails, check that `/etc/postgresql/14/main/pg_hba.conf` has a `local all _gvm peer` line placed **before** the default `local all all md5` line, and that the file is owned by `postgres:postgres`.

### OpenVAS not connecting — Docker

1. Start the full stack: `docker compose --profile full --profile webbox up --build`
2. Wait 5–10 minutes for NVT sync on first run
3. Verify `.env` has `OPENVAS_HOST=openvas` and `OPENVAS_SOCK=` (empty)

To skip the NVT sync (use existing database):
```env
OPENVAS_SKIPSYNC=true
```

### wpscan not found

```bash
gem install wpscan
which wpscan
wpscan --version
```

### Go tools not found after native install

```bash
echo 'export PATH="/root/go/bin:/usr/local/go/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
```

Or re-run `sudo bash setup.sh` — it will skip already-installed tools and only install missing ones.

### amass fails with "unknown command"

```bash
amass -version    # correct flag
amass version     # wrong — fails silently
```

### Module shows "Tool not available"

1. Go to **Sanity Check** (`/sanity-check`) — it lists exactly which tools are missing
2. Re-run `sudo bash setup.sh` to install missing tools
3. Restart HexaVault

### Full stack services unhealthy

```bash
# Check all service statuses
docker compose --profile full ps

# Read logs for a specific service
docker compose --profile full logs postgres
docker compose --profile full logs api

# Restart a service
docker compose --profile full restart api
```

### Database connection errors (full stack)

```bash
docker compose --profile full restart postgres
sleep 10
docker compose --profile full restart api worker
```

---

## License

MIT

---

**Author:** Sharad Bade
