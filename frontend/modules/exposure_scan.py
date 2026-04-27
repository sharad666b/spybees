"""
exposure_scan.py — Internet exposure & service detection (Shodan-free)
Tools: naabu (port scan) + httpx (HTTP probe) + nuclei (service/tech detection)
100% free — no paid APIs required.
"""
import json
import os
import re
import socket
import subprocess
import tempfile
from typing import Dict, List, Set
from urllib.parse import urlparse

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'exposure_scan'

# Ports worth probing — common internet-exposed services
PROBE_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 143, 443, 445, 465, 587,
    993, 995, 1433, 1521, 1723, 2049, 2181, 3000, 3306, 3389, 4444,
    5432, 5900, 5984, 6379, 6443, 7001, 7077, 8000, 8080, 8081, 8443,
    8888, 9000, 9042, 9092, 9200, 9300, 11211, 27017, 27018, 28017,
    50000, 50070, 50075,
]

# Services that are high-risk when internet-exposed
HIGH_RISK_SERVICES = {
    21:    ('FTP',          'critical', 'FTP exposed — often allows anonymous auth or unencrypted transfer'),
    22:    ('SSH',          'medium',   'SSH exposed — ensure key-based auth and no weak passwords'),
    23:    ('Telnet',       'critical', 'Telnet exposed — unencrypted remote access'),
    25:    ('SMTP',         'high',     'SMTP exposed — check for open relay'),
    445:   ('SMB',          'critical', 'SMB exposed — vulnerable to EternalBlue and ransomware'),
    1433:  ('MSSQL',        'critical', 'MSSQL exposed to internet'),
    1521:  ('Oracle DB',    'critical', 'Oracle DB exposed to internet'),
    2049:  ('NFS',          'critical', 'NFS exposed — may allow unauthenticated file access'),
    2181:  ('ZooKeeper',    'critical', 'ZooKeeper exposed — no auth by default'),
    3306:  ('MySQL',        'critical', 'MySQL exposed to internet'),
    3389:  ('RDP',          'critical', 'RDP exposed — brute-force and BlueKeep risk'),
    4444:  ('Metasploit',   'critical', 'Port 4444 open — possible backdoor/Metasploit listener'),
    5432:  ('PostgreSQL',   'critical', 'PostgreSQL exposed to internet'),
    5900:  ('VNC',          'critical', 'VNC exposed — often no or weak auth'),
    5984:  ('CouchDB',      'critical', 'CouchDB exposed — may have no auth'),
    6379:  ('Redis',        'critical', 'Redis exposed — no auth by default, RCE risk'),
    7001:  ('WebLogic',     'critical', 'WebLogic exposed — numerous CVEs including RCE'),
    9042:  ('Cassandra',    'high',     'Cassandra DB exposed to internet'),
    9092:  ('Kafka',        'high',     'Kafka exposed — no auth by default in older versions'),
    9200:  ('Elasticsearch','critical', 'Elasticsearch exposed — no auth by default, data exposure risk'),
    9300:  ('Elasticsearch','high',     'Elasticsearch transport layer exposed'),
    11211: ('Memcached',    'critical', 'Memcached exposed — no auth, DDoS amplification risk'),
    27017: ('MongoDB',      'critical', 'MongoDB exposed — no auth by default'),
    27018: ('MongoDB',      'critical', 'MongoDB shard exposed'),
    28017: ('MongoDB HTTP', 'critical', 'MongoDB HTTP interface exposed'),
    50070: ('Hadoop NameNode','critical','Hadoop NameNode exposed — access to HDFS filesystem'),
    50075: ('Hadoop DataNode','high',   'Hadoop DataNode exposed'),
}

# nuclei template tags for service/tech detection
NUCLEI_TAGS = 'exposure,config,default-login,misconfig,exposure,network'


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Scan for internet-exposed services using naabu + httpx + nuclei.
    Replaces Shodan/Censys with free tooling.
    """
    findings: List[Dict] = []
    parsed = urlparse(target if '://' in target else 'https://' + target)
    hostname = parsed.hostname or target
    domain = re.sub(r'^www\.', '', hostname)

    # Resolve IP(s)
    ips = _resolve_ips(domain, logger)
    if not ips:
        logger.warning(f'[exposure_scan] Could not resolve {domain} — skipping')
        return findings

    logger.info(f'[exposure_scan] Target: {domain} → {", ".join(ips)}')

    aggressive = config.get('aggressive', False)

    for ip in list(ips)[:3]:  # cap at 3 IPs
        # 1. Port scanning with naabu
        open_ports = _run_naabu(ip, domain, aggressive, logger)
        if not open_ports:
            # Fallback: basic TCP connect scan
            open_ports = _tcp_connect_scan(ip, logger)

        logger.info(f'[exposure_scan] {ip} — {len(open_ports)} open port(s): {sorted(open_ports)}')

        # 2. Evaluate each open port
        for port in sorted(open_ports):
            if port in HIGH_RISK_SERVICES:
                svc_name, severity, description = HIGH_RISK_SERVICES[port]
                logger.finding(severity,
                               f'{svc_name} exposed on {ip}:{port}',
                               f'Host: {ip} | Port: {port} | Service: {svc_name}\n{description}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'exposed_service',
                    'target': f'{ip}:{port}', 'host': ip, 'port': port,
                    'service': svc_name, 'severity': severity,
                    'description': description,
                })
            elif port not in (80, 443):
                logger.finding('low',
                               f'Unexpected port open: {ip}:{port}',
                               f'Host: {ip} | Port: {port} | Investigate service running here')
                findings.append({
                    'module': MODULE_NAME, 'type': 'open_port',
                    'target': f'{ip}:{port}', 'host': ip, 'port': port,
                    'severity': 'low',
                })

        # 3. HTTP service probing with httpx on web ports
        web_ports = [p for p in open_ports if p in (
            80, 443, 8000, 8080, 8081, 8443, 8888, 3000, 9000, 5000, 4443,
        )]
        if web_ports:
            findings.extend(_run_httpx(ip, domain, web_ports, logger))

    # 4. nuclei — service exposure / misconfig templates
    findings.extend(_run_nuclei_exposure(target, logger))

    logger.info(f'[exposure_scan] Complete — {len(findings)} finding(s)')
    return findings


# ── IP resolution ──────────────────────────────────────────────

def _resolve_ips(domain: str, logger: WebBoxLogger) -> Set[str]:
    ips: Set[str] = set()
    try:
        infos = socket.getaddrinfo(domain, None)
        for info in infos:
            addr = info[4][0]
            if ':' not in addr:  # skip IPv6 for now
                ips.add(addr)
    except socket.gaierror:
        pass
    return ips


# ── naabu port scan ────────────────────────────────────────────

def _run_naabu(ip: str, domain: str, aggressive: bool,
               logger: WebBoxLogger) -> Set[int]:
    open_ports: Set[int] = set()
    ports_arg = '-p -' if aggressive else f'-p {",".join(str(p) for p in PROBE_PORTS)}'
    out_file = None
    try:
        out_file = tempfile.mktemp(suffix='.txt')
        cmd = ['naabu', '-host', ip] + ports_arg.split() + [
            '-silent', '-o', out_file, '-timeout', '3',
        ]
        if aggressive:
            cmd += ['-rate', '1000']
        else:
            cmd += ['-rate', '300']

        subprocess.run(cmd, capture_output=True, timeout=300)

        if os.path.exists(out_file):
            with open(out_file) as f:
                for line in f:
                    line = line.strip()
                    # naabu output: ip:port
                    if ':' in line:
                        try:
                            open_ports.add(int(line.split(':')[-1]))
                        except ValueError:
                            pass
    except FileNotFoundError:
        logger.warning('[exposure_scan] naabu not found — falling back to TCP connect scan')
    except subprocess.TimeoutExpired:
        logger.warning('[exposure_scan] naabu timed out')
    except Exception as e:
        logger.warning(f'[exposure_scan] naabu error: {e}')
    finally:
        if out_file and os.path.exists(out_file):
            os.unlink(out_file)
    return open_ports


# ── TCP connect fallback ───────────────────────────────────────

def _tcp_connect_scan(ip: str, logger: WebBoxLogger) -> Set[int]:
    """Basic TCP connect scan for PROBE_PORTS when naabu not available."""
    open_ports: Set[int] = set()
    logger.info(f'[exposure_scan] TCP connect scan on {ip} ({len(PROBE_PORTS)} ports)')
    for port in PROBE_PORTS:
        try:
            with socket.create_connection((ip, port), timeout=1.5):
                open_ports.add(port)
        except (socket.timeout, ConnectionRefusedError, OSError):
            pass
    return open_ports


# ── httpx HTTP probe ───────────────────────────────────────────

def _run_httpx(ip: str, domain: str, ports: List[int],
               logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    out_file = None
    try:
        # Build target list file
        targets = []
        for port in ports:
            scheme = 'https' if port in (443, 8443, 4443) else 'http'
            targets.append(f'{scheme}://{ip}:{port}')
            if domain != ip:
                targets.append(f'{scheme}://{domain}:{port}')

        target_file = tempfile.mktemp(suffix='.txt')
        with open(target_file, 'w') as f:
            f.write('\n'.join(targets))

        out_file = tempfile.mktemp(suffix='.json')
        subprocess.run(
            ['httpx', '-l', target_file,
             '-silent', '-j', '-o', out_file,
             '-title', '-status-code', '-tech-detect', '-server',
             '-timeout', '5'],
            capture_output=True, timeout=120
        )
        os.unlink(target_file)

        if os.path.exists(out_file):
            with open(out_file) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                        url    = data.get('url', '')
                        status = data.get('status-code', 0)
                        title  = data.get('title', '')
                        server = data.get('server', '')
                        techs  = data.get('tech', [])

                        if status and status not in (0, 404):
                            # Flag admin/management panels
                            low_title = title.lower()
                            is_admin = any(x in low_title for x in
                                           ('admin', 'dashboard', 'management', 'login',
                                            'console', 'monitor', 'grafana', 'kibana',
                                            'jenkins', 'portainer', 'weblogic'))
                            severity = 'high' if is_admin else 'info'
                            desc = (f'Status: {status} | Title: {title or "N/A"} | '
                                    f'Server: {server or "N/A"} | '
                                    f'Tech: {", ".join(techs) if techs else "N/A"}')
                            if is_admin:
                                logger.finding(severity,
                                               f'Admin/management panel accessible: {url}',
                                               desc)
                            findings.append({
                                'module': MODULE_NAME, 'type': 'http_service',
                                'target': url, 'status': status,
                                'title': title, 'server': server,
                                'technologies': techs, 'severity': severity,
                            })
                            # Flag technology disclosures
                            for tech in techs:
                                logger.finding('info',
                                               f'Technology detected: {tech} on {url}',
                                               desc)
                                findings.append({
                                    'module': MODULE_NAME, 'type': 'tech_detection',
                                    'target': url, 'technology': tech,
                                    'severity': 'info',
                                })
                    except json.JSONDecodeError:
                        pass

    except FileNotFoundError:
        logger.warning('[exposure_scan] httpx not found — skipping HTTP probing')
    except subprocess.TimeoutExpired:
        logger.warning('[exposure_scan] httpx timed out')
    except Exception as e:
        logger.warning(f'[exposure_scan] httpx error: {e}')
    finally:
        if out_file and os.path.exists(out_file):
            os.unlink(out_file)
    return findings


# ── nuclei exposure/misconfig ──────────────────────────────────

def _run_nuclei_exposure(target: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    out_file = None
    logger.info('[exposure_scan] Running nuclei exposure/misconfig templates')
    try:
        out_file = tempfile.mktemp(suffix='.json')
        _TEMPLATE_DIRS = ['/root/nuclei-templates', os.path.expanduser('~/nuclei-templates'),
                          '/opt/nuclei-templates']
        tmpl = next((d for d in _TEMPLATE_DIRS if os.path.isdir(d) and
                     any(os.scandir(d))), None)
        nuclei_cmd = ['nuclei', '-u', target,
                      '-silent', '-j', '-o', out_file,
                      '-timeout', '10', '-rate-limit', '30',
                      '-severity', 'medium,high,critical',
                      '-duc', '-no-interactsh']
        if tmpl:
            nuclei_cmd += ['-t', tmpl, '-tags', NUCLEI_TAGS]
        else:
            nuclei_cmd += ['-automatic-scan']
        subprocess.run(nuclei_cmd, capture_output=True, timeout=300)
        if os.path.exists(out_file):
            with open(out_file) as f:
                for line in f:
                    try:
                        hit = json.loads(line.strip())
                        name      = hit.get('info', {}).get('name', 'Exposure')
                        severity  = hit.get('info', {}).get('severity', 'medium')
                        matched   = hit.get('matched-at', target)
                        template  = hit.get('template-id', '')
                        desc      = hit.get('info', {}).get('description', '')
                        logger.finding(severity,
                                       f'[nuclei] {name}',
                                       f'URL: {matched} | Template: {template}\n{desc}')
                        findings.append({
                            'module': MODULE_NAME, 'type': 'nuclei_exposure',
                            'target': matched, 'template': template,
                            'name': name, 'severity': severity,
                        })
                    except json.JSONDecodeError:
                        pass
    except FileNotFoundError:
        logger.warning('[exposure_scan] nuclei not found — skipping exposure templates')
    except subprocess.TimeoutExpired:
        logger.warning('[exposure_scan] nuclei timed out')
    except Exception as e:
        logger.warning(f'[exposure_scan] nuclei error: {e}')
    finally:
        if out_file and os.path.exists(out_file):
            os.unlink(out_file)
    return findings
