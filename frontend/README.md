# WebBox - Web Application Blackbox Testing Toolkit

Professional-grade blackbox testing toolkit for web application security assessments.

## Features

- ✅ Docker-based isolated environment
- ✅ Python orchestration layer
- ✅ 40+ integrated security tools
- ✅ Multiple scan profiles (Quick/Standard/Deep)
- ✅ Professional HTML + Terminal reporting
- ✅ Modular architecture
- ✅ Support for authenticated scans
- ✅ Proxy integration (Burp Suite compatible)

## Quick Start

### Prerequisites

- Docker Engine 20.10+
- Docker Compose 2.0+
- Python 3.11+
- 4GB RAM (8GB recommended)
- 10GB disk space

### Installation

1. **Clone the repository** (or you're already in it)
   ```bash
   cd webbox
   ```

2. **Build Docker containers**
   ```bash
   cd docker
   docker-compose build
   ```
   This will take 10-15 minutes as it installs all security tools.

3. **Start containers**
   ```bash
   docker-compose up -d
   ```

4. **Verify containers are running**
   ```bash
   docker ps | grep webbox
   ```

### Usage

#### Quick Scan
```bash
./webbox.py scan -t https://example.com -p quick
```

#### Standard Scan (Recommended)
```bash
./webbox.py scan -t https://example.com -p standard -o html,terminal
```

#### Deep Scan
```bash
./webbox.py scan -t https://example.com -p deep -o html
```

#### Authenticated Scan
```bash
./webbox.py scan -t https://example.com -p standard \
  --cookie "session=abc123" \
  --header "Authorization: Bearer token"
```

#### Scan with Proxy (Burp Suite)
```bash
./webbox.py scan -t https://example.com -p standard \
  --proxy http://127.0.0.1:8080
```

#### Batch Scanning
```bash
./webbox.py batch -l targets.txt -p standard
```

### Scan Profiles

- **quick**: Fast scan (5 min) - Low-hanging fruit
  - Security headers
  - Information disclosure

- **standard**: Balanced scan (30 min) - Common vulnerabilities
  - Security headers
  - Information disclosure
  - SSL/TLS testing
  - Directory enumeration
  - Vulnerability scanning

- **deep**: Comprehensive scan (60 min) - Professional pentesting
  - All modules enabled
  - Aggressive testing
  - Extended wordlists

### Available Modules

```bash
./webbox.py modules
```

1. **recon** - Reconnaissance and information gathering
2. **security_headers** - Security headers analysis ✅
3. **info_disclosure** - Information disclosure checks ✅
4. **ssl_tls** - SSL/TLS security testing
5. **directory_enum** - Directory and file enumeration
6. **vulnerability_scan** - Nuclei, Nikto scanning
7. **injection_tests** - SQL, XSS, Command injection
8. **api_security** - API security testing
9. **js_analysis** - JavaScript file analysis
10. **cors_check** - CORS misconfiguration testing

✅ = Fully implemented | 🚧 = Coming soon

## Integrated Tools

### Scanning
- Nuclei - Fast template-based scanner
- Nikto - Classic web server scanner
- WPScan - WordPress vulnerability scanner

### Fuzzing & Enumeration
- ffuf - Fast web fuzzer
- Gobuster - Directory brute-forcer
- Feroxbuster - Rust-based content discovery
- wfuzz - Web application fuzzer

### Injection Testing
- SQLMap - SQL injection exploitation
- Dalfox - XSS scanner
- XSStrike - Advanced XSS detection
- Commix - Command injection

### Reconnaissance
- Subfinder - Subdomain enumeration
- httpx - HTTP probe
- Katana - Web crawler
- waybackurls - Wayback Machine URLs

### SSL/TLS
- testssl.sh - SSL/TLS testing
- SSLyze - SSL configuration analyzer

### JavaScript Analysis
- LinkFinder - Find endpoints in JS
- SecretFinder - Find secrets in JS
- retire.js - Vulnerable library detection

### Miscellaneous
- git-dumper - Dump .git repositories
- Arjun - HTTP parameter discovery
- CORScanner - CORS misconfiguration scanner

## Report Formats

### HTML Report
Professional report with:
- Executive summary
- Findings by severity
- Detailed vulnerability descriptions
- Remediation recommendations
- Statistics and charts

Reports saved in `reports/` directory.

### Terminal Output
Real-time colored output with:
- Progress indicators
- Live findings
- Severity-based color coding
- Summary statistics

## Configuration

### Environment Variables

Copy `.env.example` to `.env` and configure:

```bash
cp .env.example .env
```

Key settings:
- `RATE_LIMIT` - Requests per second
- `DEFAULT_THREADS` - Concurrent threads
- `PROXY` - Proxy server
- API keys for enhanced scanning

### Scan Profiles

Edit `config/scan_profiles.yaml` to customize:
- Modules to run
- Timeouts
- Thread counts
- Wordlists
- Tool-specific options

## Docker Management

```bash
# Check containers
./webbox.py docker --check

# Build containers
./webbox.py docker --build

# Start containers
./webbox.py docker --up

# Stop containers
./webbox.py docker --down
```

## Testing

Test against intentionally vulnerable applications:

```bash
# DVWA (Damn Vulnerable Web Application)
./webbox.py scan -t http://localhost/dvwa -p standard

# Test PHP site with known vulnerabilities
./webbox.py scan -t http://testphp.vulnweb.com -p quick
```

### Legal Test Targets
- http://testphp.vulnweb.com
- http://testhtml5.vulnweb.com
- http://demo.testfire.net
- http://zero.webappsecurity.com

## Development

### Project Structure
```
webbox/
├── core/               # Core framework
├── modules/            # Scanning modules
├── docker/             # Docker configuration
├── config/             # Configuration files
├── templates/          # Report templates
├── reports/            # Generated reports
└── webbox.py          # Main CLI
```

### Adding New Modules

1. Create module in `modules/your_module.py`
2. Implement `run(target, engine, logger, config)` function
3. Add module to `core/orchestrator.py`
4. Update `config/scan_profiles.yaml`

## Legal & Ethical Use

⚠️ **WARNING**: This tool is for authorized security testing only!

- Only test systems you have explicit permission to test
- Respect rate limits and terms of service
- Be aware of legal implications in your jurisdiction
- Unauthorized testing may be illegal

## Troubleshooting

### Containers not starting
```bash
docker-compose down
docker-compose build --no-cache
docker-compose up -d
```

### Permission errors
```bash
chmod +x webbox.py
```

### Missing dependencies
```bash
pip3 install -r requirements.txt
```

## Roadmap

- [x] Core framework
- [x] Docker infrastructure
- [x] Security headers module
- [x] Information disclosure module
- [ ] Complete all scanning modules
- [ ] Advanced authentication support
- [ ] Resume capability
- [ ] CI/CD integration
- [ ] Slack/Discord notifications

## Contributing

Contributions welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Add tests for new features
4. Submit a pull request

## License

MIT License - See LICENSE file

## Credits

Built with ❤️ for security professionals and bug bounty hunters.

Powered by:
- Python 3
- Docker
- Rich (terminal UI)
- Jinja2 (reporting)
- And 40+ security tools from the community

## Support

For issues and questions:
- GitHub Issues: [Report here]
- Documentation: See `/docs`

---

**Remember**: With great power comes great responsibility. Use ethically!
