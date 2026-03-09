# HexaVault

> **Author:** Sharad Bade

A Docker-based security audit platform that orchestrates multiple scanning tools through a unified API. Queue scans against targets, track progress in real-time, and review consolidated findings through a web dashboard.

```
                          +-------------------+
                          |   Nginx Gateway   |
                          |    (port 8080)    |
                          +---------+---------+
                                    |
                     +--------------+--------------+
                     |                             |
              +------+------+             +--------+--------+
              |  FastAPI    |             |   Web Dashboard  |
              |  REST API   |             |   (frontend/)    |
              +------+------+             +-----------------+
                     |
          +----------+----------+
          |          |          |
    +-----+--+ +----+---+ +----+----+
    |Postgres| | Redis  | | MinIO   |
    |  (DB)  | |(Queue) | |(Storage)|
    +--------+ +----+---+ +---------+
                    |
              +-----+-----+
              |   Worker   |
              +-----+------+
                    |
     +--------------+--------------+
     |       |       |      |      |
   Nmap   Nuclei  OpenVAS  ...  JSScan
```

## Features

- **Multi-tool scanning** - Nmap, Nuclei, OpenVAS, Dirsearch, WhatWeb, Nikto, Wayback, Subfinder, JSScan
- **Scan presets** - Quick, Standard, Full, or Custom tool selection
- **Job queue** - Redis-backed persistent queue with per-tool queues
- **Credential management** - Encrypted credential storage (Fernet) with scope-based auto-injection
- **Real-time progress** - Poll-based progress tracking with per-job status
- **Findings aggregation** - Normalized findings with severity classification across all tools
- **Web dashboard** - Built-in HTML dashboard for scan management
- **Network isolation** - Three Docker networks (DMZ, internal, scanners) for defense in depth
- **Standalone web scanner** - Separate Flask-based web app scanner (frontend/) for web-specific testing

## Prerequisites

- Docker & Docker Compose v2+
- 8 GB+ RAM (OpenVAS alone reserves 4 GB)
- Python 3.10+ (only for the standalone frontend scanner)

## Quick Start

```bash
# 1. Clone
git clone https://github.com/SharadSAT/HexaVault.git
cd HexaVault

# 2. Configure environment
cp .env.example .env
# Edit .env - generate a Fernet key and set strong passwords:
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# 3. Launch all services
docker compose up -d --build

# 4. Verify
docker compose ps          # all services should be healthy
curl http://localhost:8080/health
```

The API is available at `http://localhost:8080` and the built-in dashboard at `http://localhost:8080/dashboard`.

> **Note:** OpenVAS takes 3-5 minutes to initialize on first launch (NVT database sync). Set `OPENVAS_SKIPSYNC=true` in `.env` to skip this during development.

## Frontend Web Scanner (Optional)

The `frontend/` directory contains WebBox, a standalone Flask-based web application scanner with its own set of security modules.

```bash
cd frontend
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Run the web dashboard
python start_dashboard.py
# or
bash run_web.sh
```

The WebBox dashboard runs on `http://localhost:5000` and provides:
- Web application reconnaissance
- Security header analysis
- SSL/TLS inspection
- CORS misconfiguration checks
- Information disclosure detection
- Directory enumeration
- JavaScript analysis

## Services

| Service  | Port  | Description                        |
|----------|-------|------------------------------------|
| Gateway  | 8080  | Nginx reverse proxy                |
| API      | -     | FastAPI backend (internal)         |
| Worker   | -     | Redis job consumer (internal)      |
| Postgres | -     | PostgreSQL 16 database (internal)  |
| Redis    | -     | Redis 7 job queue (internal)       |
| MinIO    | -     | Object storage for reports (internal) |
| OpenVAS  | -     | Greenbone vulnerability scanner (internal) |

## API Reference

Base URL: `http://localhost:8080`

### Scans

| Method   | Endpoint                              | Description                    |
|----------|---------------------------------------|--------------------------------|
| `POST`   | `/api/v1/scans`                       | Create a new scan              |
| `GET`    | `/api/v1/scans/{scan_id}`             | Get scan status                |
| `DELETE` | `/api/v1/scans/{scan_id}`             | Delete a scan                  |
| `POST`   | `/api/v1/scans/{scan_id}/cancel`      | Cancel a running scan          |
| `GET`    | `/api/v1/scans/{scan_id}/jobs`        | List jobs for a scan           |
| `GET`    | `/api/v1/scans/{scan_id}/progress`    | Real-time scan progress        |
| `GET`    | `/api/v1/scans/{scan_id}/findings`    | List all findings              |
| `GET`    | `/api/v1/scans/{scan_id}/findings/summary` | Findings count by severity |

### Credentials

| Method   | Endpoint                              | Description                    |
|----------|---------------------------------------|--------------------------------|
| `POST`   | `/api/v1/credentials`                 | Store encrypted credential     |
| `GET`    | `/api/v1/credentials`                 | List all credentials           |
| `DELETE` | `/api/v1/credentials/{credential_id}` | Delete a credential            |

### Dashboard

| Method | Endpoint                                   | Description              |
|--------|--------------------------------------------|--------------------------|
| `GET`  | `/dashboard`                               | Main dashboard           |
| `GET`  | `/dashboard/scans/new`                     | Create scan form         |
| `POST` | `/dashboard/scans`                         | Submit scan form         |
| `GET`  | `/dashboard/scans/{scan_id}`               | Scan detail page         |
| `GET`  | `/dashboard/scans/{scan_id}/findings`      | Scan findings page       |

### Example: Create a Scan

```bash
curl -X POST http://localhost:8080/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Example Scan",
    "scan_type": "standard",
    "targets": [
      {"value": "example.com"}
    ]
  }'
```

## Scan Types

| Type       | Tools                                                    |
|------------|----------------------------------------------------------|
| `quick`    | Nmap, WhatWeb                                            |
| `standard` | Nmap, Dirsearch, WhatWeb, Nikto, Subfinder               |
| `full`     | All 9 tools (Nmap, Dirsearch, WhatWeb, Nikto, Nuclei, OpenVAS, Wayback, Subfinder, JSScan) |
| `custom`   | User-selected subset of tools                             |

## Project Structure

```
HexaVault/
├── docker-compose.yml      # Service orchestration
├── .env.example            # Environment template
├── api/                    # FastAPI backend
│   ├── Dockerfile
│   ├── requirements.txt
│   └── src/
│       ├── main.py         # App entrypoint
│       ├── models.py       # SQLAlchemy models
│       ├── schemas.py      # Pydantic schemas
│       ├── database.py     # DB connection
│       ├── crypto.py       # Fernet encryption
│       ├── routes/
│       │   ├── scans.py        # Scan CRUD + findings
│       │   ├── credentials.py  # Credential management
│       │   └── dashboard.py    # HTML dashboard routes
│       └── templates/      # Jinja2 dashboard templates
├── worker/                 # Job consumer
│   ├── Dockerfile
│   ├── requirements.txt
│   └── src/
│       ├── worker.py       # Main loop (BRPOP)
│       ├── executor.py     # Job dispatcher
│       ├── scanners/       # Tool-specific scanners
│       │   ├── nmap_scanner.py
│       │   ├── nuclei_scanner.py
│       │   └── openvas_scanner.py
│       └── ...
├── nginx/                  # Reverse proxy config
│   ├── nginx.conf
│   └── conf.d/default.conf
├── postgres/               # DB init scripts
└── frontend/               # WebBox standalone web scanner
    ├── webbox.py           # CLI entry point
    ├── requirements.txt
    ├── web/app.py          # Flask dashboard
    ├── core/               # Scan orchestration engine
    ├── modules/            # Security scan modules
    ├── config/             # Scan profiles & wordlists
    └── docker/             # Standalone Docker setup
```

## Troubleshooting

**Services not starting?**
```bash
docker compose logs -f          # Check all logs
docker compose logs api         # Check specific service
docker compose ps               # Verify health status
```

**OpenVAS taking too long?**
Set `OPENVAS_SKIPSYNC=true` in `.env` to skip NVT sync during development. Enable it in production for full vulnerability coverage.

**Database connection errors?**
Ensure PostgreSQL is healthy before the API starts. The compose file has `depends_on` with health checks, but if issues persist:
```bash
docker compose restart postgres
docker compose restart api
```

**Redis connection errors?**
The worker automatically reconnects with exponential backoff. Check:
```bash
docker compose logs worker
docker compose exec redis redis-cli ping
```

**Port conflicts?**
The gateway binds to port 8080. If that's in use, change the port mapping in `docker-compose.yml`:
```yaml
ports:
  - "9090:80"  # Change 8080 to any free port
```

## Author

**Sharad Bade**

## License

MIT
