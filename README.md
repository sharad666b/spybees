# HexaVault

> **Author:** Sharad Bade

A production-ready security audit platform with 22 integrated scanning modules. Point it at a target and get a unified findings dashboard, AI-assisted analysis, and professional pentest reports — all from a single web interface.

```
 ┌──────────────────────────────────────────────────────────────────┐
 │                  HexaVault WebBox  (port 5000)                   │
 │                  Flask dashboard · Real-time logs                 │
 └──────────────┬───────────────────────────────────────────────────┘
                │  orchestrates
   ┌────────────┴──────────────────────────────────────────────────┐
   │  22 Security Modules                                          │
   │  nmap · nuclei · nikto · subfinder · httpx · katana · dnsx   │
   │  sqlmap · dalfox · wpscan · dirsearch · amass · trufflehog   │
   │  openvas · naabu · gau · waybackurls · SecretFinder · ...    │
   └───────────────────────────────────────────────────────────────┘
```

---

## Quick Start — Choose Your Method

### Option 1: Docker (Recommended — zero setup)

```bash
git clone https://github.com/SharadSAT/HexaVault.git
cd HexaVault
docker compose --profile webbox up --build
```

Open **http://localhost:5000**

> First build takes 10-20 minutes (downloads & compiles all tools). Subsequent starts are instant.

---

### Option 2: Native Install (Full tool support)

```bash
git clone https://github.com/SharadSAT/HexaVault.git
cd HexaVault
sudo bash setup.sh
```

Then start:

```bash
cd frontend
bash run_web.sh
```

Open **http://localhost:5000**

---

## Features

| Category | Modules |
|---|---|
| **Network Scanning** | nmap (port/service/OS), naabu (fast port scan) |
| **Web Scanning** | nikto, nuclei (CVE templates), vulnerability scan |
| **Subdomain Recon** | subfinder, amass, dnsx, httpx, crt.sh |
| **Content Discovery** | dirsearch, katana (crawler), gau, waybackurls |
| **Injection Testing** | sqlmap (SQLi), dalfox (XSS), commix (CMDi) |
| **OWASP Top 10** | A01-A10 full coverage, custom payloads |
| **IDOR Detection** | Authenticated mode, session comparison, ID fuzzing |
| **WordPress** | wpscan (plugins, themes, users, vulns) |
| **API Discovery** | REST endpoint discovery, GraphQL introspection |
| **Secret Detection** | trufflehog, SecretFinder (JS analysis) |
| **Cloud Exposure** | S3, GCS, Azure Blob misconfiguration checks |
| **Security Headers** | CSP, HSTS, X-Frame-Options, CORS |
| **Subdomain Takeover** | GitHub, Heroku, AWS S3, Azure, Netlify |
| **OpenVAS** | Full Greenbone/GVM vulnerability scan (NVT database) |
| **AI Co-pilot** | LLM-based finding analysis and remediation advice |
| **Reporting** | HTML + JSON + professional pentest PDF reports |

---

## Scan Profiles

| Profile | Modules | Use Case |
|---|---|---|
| **Quick** | nmap, security_headers, subdomain_discovery | Fast recon, < 5 min |
| **Standard** | + nikto, dirsearch, nuclei, js_analysis | Typical web audit, 15-20 min |
| **Deep** | All 22 modules | Full pentest engagement, 30-60 min |
| **Custom** | User-selected | Targeted testing |

---

## Docker Reference

### WebBox only (most users)

```bash
docker compose --profile webbox up --build
```

- Dashboard: **http://localhost:5000**
- Tools included: nmap, nuclei, nikto, subfinder, httpx, katana, dnsx, naabu, sqlmap, dalfox, wpscan, dirsearch, trufflehog, SecretFinder, gau, waybackurls

### Full Enterprise Stack (API + DB + Queue + Storage + OpenVAS)

```bash
cp .env.example .env
# Edit .env — generate strong passwords and the Fernet key (see .env.example)
docker compose --profile full up --build
```

- API Gateway: **http://localhost:8080**
- WebBox: **http://localhost:5000** (add `--profile webbox` too)
- MinIO Console: **http://localhost:9001**

### Stop everything

```bash
docker compose --profile webbox --profile full down
```

### View logs

```bash
docker compose logs -f webbox          # WebBox scanner logs
docker compose logs -f openvas         # OpenVAS initialization
```

---

## Native Setup Details

The `setup.sh` script installs everything on Ubuntu 20.04/22.04/Debian:

| What | How |
|---|---|
| Python 3 + venv | apt |
| Go 1.22.3 | direct download from go.dev |
| nmap, nikto, sqlmap | apt |
| nuclei, subfinder, httpx, naabu, katana, dnsx, gau, waybackurls, dalfox | `go install` |
| wpscan | `gem install` |
| amass | `snap install` |
| trufflehog | official install script |
| SecretFinder | git clone + pip |
| OpenVAS / GVM | apt (gvm package) |
| Python packages | pip from requirements.txt |

Run as root (`sudo bash setup.sh`). Takes 10-20 minutes on a fresh system.

### Start / Stop

```bash
# Start
cd frontend && bash run_web.sh

# Or manually:
cd frontend
source venv/bin/activate
export PATH="/root/go/bin:/usr/local/go/bin:$PATH"
python3 web/app.py
```

---

## Environment Configuration

Copy `.env.example` to `.env` before running:

```bash
cp .env.example .env
```

Key variables:

| Variable | Default | Description |
|---|---|---|
| `FLASK_SECRET_KEY` | *(change me)* | Flask session secret — generate a random string |
| `WEBBOX_PORT` | `5000` | Port for WebBox dashboard |
| `OPENVAS_SOCK` | `/run/gvm/gvmd.sock` | OpenVAS Unix socket (native install) |
| `OPENVAS_HOST` | *(empty)* | OpenVAS host for Docker TCP mode |
| `SHODAN_API_KEY` | *(empty)* | Optional — enhances passive recon |
| `SCAN_TIMEOUT` | `1800` | Max scan duration in seconds |
| `SCAN_THREADS` | `10` | Concurrent threads per scan |

---

## Project Structure

```
HexaVault/
├── docker-compose.yml       # All services (use --profile webbox or --profile full)
├── .env.example             # Environment template — copy to .env
├── setup.sh                 # Native auto-install script (Ubuntu/Debian)
├── README.md
│
├── frontend/                # WebBox — main Flask security dashboard
│   ├── Dockerfile           # Self-contained image with all tools
│   ├── requirements.txt     # Python dependencies
│   ├── run_web.sh           # Native start script
│   ├── web/
│   │   └── app.py           # Flask app (port 5000)
│   ├── modules/             # 22 scanner modules
│   ├── core/                # Orchestrator, AI engine, reporter
│   └── config/              # Scan profiles (YAML)
│
├── api/                     # FastAPI REST backend (enterprise stack)
├── worker/                  # Background job processor (enterprise stack)
├── nginx/                   # Reverse proxy config
└── postgres/                # DB init scripts
```

---

## Troubleshooting

**Docker build fails on Go tools**

Go tool installation requires network access during build. If behind a proxy:
```bash
docker build --build-arg HTTP_PROXY=$HTTP_PROXY --build-arg HTTPS_PROXY=$HTTPS_PROXY ./frontend
```

**Port 5000 already in use**

Change the port in `.env`:
```
WEBBOX_PORT=5001
```
Or kill the conflicting process: `lsof -ti:5000 | xargs kill`

**OpenVAS not working in Docker**

OpenVAS in Docker connects via TCP (`OPENVAS_HOST=openvas`). The native install uses a Unix socket. To use OpenVAS with Docker:
1. Start the full stack: `docker compose --profile full --profile webbox up --build`
2. Wait 5-10 minutes for OpenVAS NVT sync to complete
3. Ensure `OPENVAS_HOST=openvas` and `OPENVAS_SOCK=` (empty) in `.env`

Or use the native install (`sudo bash setup.sh`) for full OpenVAS Unix socket support.

**OpenVAS NVT sync takes too long**

Set in `.env`:
```
OPENVAS_SKIPSYNC=true
```

**nmap OS detection fails in Docker**

OS detection requires raw sockets. The Docker container has `cap_add: [NET_RAW]` configured. If still failing, run with `--privileged`:
```bash
docker run --privileged hexavault-webbox
```

**Nuclei templates missing**

```bash
docker exec hexavault-webbox nuclei -update-templates
```

**Services not starting (full stack)**

```bash
docker compose --profile full ps              # Check health status
docker compose --profile full logs postgres  # Check DB logs
docker compose --profile full logs api       # Check API logs
```

**Database connection errors**

```bash
docker compose --profile full restart postgres
sleep 10
docker compose --profile full restart api
```

---

## System Requirements

| Mode | CPU | RAM | Disk |
|---|---|---|---|
| WebBox (Docker) | 2+ cores | 4 GB | 20 GB |
| WebBox (native) | 2+ cores | 2 GB | 15 GB |
| Full Stack (Docker) | 4+ cores | 16 GB | 50 GB |

> OpenVAS alone requires 4-8 GB RAM for the NVT database.

---

## Author

**Sharad Bade**

## License

MIT
