"""
nmap_scan.py — Network port and service scanner
Tool: nmap (pre-installed at /usr/bin/nmap)
"""
import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from typing import Dict, List
from urllib.parse import urlparse

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'nmap_scan'

# Ports that warrant findings above INFO
HIGH_RISK_PORTS = {
    21:   ('FTP',          'high',   'Unencrypted file transfer — credentials sent in clear text'),
    23:   ('Telnet',       'high',   'Unencrypted remote shell — credentials sent in clear text'),
    69:   ('TFTP',         'high',   'Trivial FTP — no authentication'),
    111:  ('RPCBind',      'medium', 'RPC portmapper exposed — can enumerate RPC services'),
    135:  ('MSRPC',        'medium', 'Microsoft RPC endpoint exposed'),
    139:  ('NetBIOS',      'high',   'NetBIOS session service exposed'),
    445:  ('SMB',          'high',   'SMB exposed — potential EternalBlue / ransomware attack surface'),
    512:  ('rexec',        'high',   'Remote execution service — no encryption'),
    513:  ('rlogin',       'high',   'Remote login — no encryption'),
    514:  ('rsh',          'high',   'Remote shell — no encryption'),
    1433: ('MSSQL',        'high',   'Microsoft SQL Server exposed to internet'),
    1521: ('Oracle DB',    'high',   'Oracle database exposed to internet'),
    2049: ('NFS',          'high',   'Network File System exposed — check share permissions'),
    3306: ('MySQL',        'high',   'MySQL database exposed to internet'),
    3389: ('RDP',          'critical','Remote Desktop exposed — brute-force / BlueKeep risk'),
    4444: ('Metasploit',   'critical','Metasploit listener port — likely compromised host'),
    5432: ('PostgreSQL',   'high',   'PostgreSQL database exposed to internet'),
    5900: ('VNC',          'high',   'VNC remote desktop exposed — brute-force risk'),
    6379: ('Redis',        'critical','Redis exposed without auth — full data access'),
    7001: ('WebLogic',     'high',   'Oracle WebLogic — historically vulnerable'),
    8080: ('HTTP-Alt',     'info',   'HTTP alternate port open'),
    8443: ('HTTPS-Alt',    'info',   'HTTPS alternate port open'),
    9200: ('Elasticsearch','critical','Elasticsearch exposed without auth — full data access'),
    27017:('MongoDB',      'critical','MongoDB exposed — likely no authentication'),
}


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Run nmap port scan, service detection, and basic script scan.

    Returns:
        List of finding dicts
    """
    findings: List[Dict] = []
    parsed = urlparse(target if '://' in target else 'https://' + target)
    host = parsed.hostname or target

    aggressive = config.get('aggressive', False)
    threads    = str(config.get('threads', 10))

    logger.info(f'[nmap] Scanning {host} (aggressive={aggressive})')

    xml_file = None
    try:
        with tempfile.NamedTemporaryFile(suffix='.xml', delete=False) as f:
            xml_file = f.name

        # Build nmap command
        # -sV  service/version detection
        # -sC  default scripts
        # -O   OS detection (needs root)
        # -T4  timing template
        # --open  only show open ports
        cmd = [
            'nmap',
            '-sV', '--version-intensity', '5',
            '-sC',
            '-T4',
            '--open',
            '-oX', xml_file,
            '--max-retries', '2',
        ]

        if aggressive:
            cmd += ['-p-', '--min-rate', '1000']   # all ports
        else:
            cmd += ['-p', '21,22,23,25,53,69,80,111,135,139,143,389,443,445,'
                    '512,513,514,1433,1521,2049,3306,3389,4444,5432,5900,'
                    '6379,7001,8080,8443,9200,9300,27017']

        # Try OS detection (requires root)
        if os.geteuid() == 0:
            cmd += ['-O']

        cmd.append(host)

        logger.info(f'[nmap] Running: {" ".join(cmd[:6])} ... {host}')
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

        if result.returncode not in (0, 1):
            logger.warning(f'[nmap] Exited with code {result.returncode}: {result.stderr[:200]}')

        # Parse XML
        if not os.path.exists(xml_file) or os.path.getsize(xml_file) < 10:
            logger.warning('[nmap] No XML output produced')
            return findings

        findings = _parse_nmap_xml(xml_file, host, logger)

    except subprocess.TimeoutExpired:
        logger.warning('[nmap] Scan timed out after 300 seconds')
    except FileNotFoundError:
        logger.error('[nmap] nmap not found. Install with: apt install nmap')
    except Exception as e:
        logger.error(f'[nmap] Unexpected error: {e}')
    finally:
        if xml_file and os.path.exists(xml_file):
            os.unlink(xml_file)

    logger.info(f'[nmap] Complete — {len(findings)} finding(s)')
    return findings


def _parse_nmap_xml(xml_file: str, host: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []

    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
    except ET.ParseError as e:
        logger.error(f'[nmap] XML parse error: {e}')
        return findings

    for host_el in root.findall('host'):
        # Collect addresses
        addresses = {}
        for addr in host_el.findall('address'):
            addresses[addr.get('addrtype', 'ipv4')] = addr.get('addr', '')

        ip = addresses.get('ipv4') or addresses.get('ipv6') or host

        # OS detection
        os_el = host_el.find('os')
        if os_el is not None:
            match = os_el.find('.//osmatch')
            if match is not None:
                os_name    = match.get('name', 'Unknown')
                os_accuracy = match.get('accuracy', '0')
                logger.finding('info', f'OS detected: {os_name}',
                               f'Host: {ip} | OS: {os_name} | Accuracy: {os_accuracy}%')
                findings.append({
                    'module': MODULE_NAME, 'type': 'os_detection',
                    'target': ip, 'os': os_name, 'accuracy': os_accuracy, 'severity': 'info',
                })

        # Ports
        ports_el = host_el.find('ports')
        if ports_el is None:
            continue

        for port_el in ports_el.findall('port'):
            port_num   = int(port_el.get('portid', 0))
            protocol   = port_el.get('protocol', 'tcp')
            state_el   = port_el.find('state')
            state      = state_el.get('state', '') if state_el is not None else ''

            if state != 'open':
                continue

            service_el = port_el.find('service')
            svc_name   = service_el.get('name', 'unknown')    if service_el is not None else 'unknown'
            svc_product= service_el.get('product', '')        if service_el is not None else ''
            svc_version= service_el.get('version', '')        if service_el is not None else ''
            svc_extra  = service_el.get('extrainfo', '')      if service_el is not None else ''
            svc_full   = ' '.join(filter(None, [svc_product, svc_version, svc_extra]))

            # Collect script output
            scripts = {}
            for script_el in port_el.findall('script'):
                scripts[script_el.get('id', '')] = script_el.get('output', '')

            # Determine severity
            if port_num in HIGH_RISK_PORTS:
                svc_label, severity, risk_desc = HIGH_RISK_PORTS[port_num]
                desc = (f'Host: {ip} | Port: {port_num}/{protocol} | '
                        f'Service: {svc_full or svc_label} | Risk: {risk_desc}')
                logger.finding(severity, f'Risky port open: {port_num}/{protocol} ({svc_label})', desc)
                findings.append({
                    'module': MODULE_NAME, 'type': 'risky_port',
                    'target': ip, 'port': port_num, 'protocol': protocol,
                    'service': svc_full or svc_label, 'severity': severity,
                })
            else:
                desc = f'Host: {ip} | Port: {port_num}/{protocol} | Service: {svc_full or svc_name}'
                logger.finding('info', f'Open port: {port_num}/{protocol} ({svc_name})', desc)
                findings.append({
                    'module': MODULE_NAME, 'type': 'open_port',
                    'target': ip, 'port': port_num, 'protocol': protocol,
                    'service': svc_full or svc_name, 'severity': 'info',
                })

            # Flag default credentials hints from nmap scripts
            for sid, sout in scripts.items():
                if 'default credentials' in sout.lower() or 'valid credentials' in sout.lower():
                    logger.finding('critical', f'Default credentials confirmed on {port_num}/{protocol}',
                                   f'nmap script {sid}: {sout[:300]}')
                    findings.append({
                        'module': MODULE_NAME, 'type': 'default_credentials',
                        'target': ip, 'port': port_num, 'script': sid,
                        'output': sout[:500], 'severity': 'critical',
                    })

                # CVE mentions in script output
                import re
                cves = re.findall(r'CVE-\d{4}-\d+', sout)
                for cve in set(cves):
                    logger.finding('high', f'CVE reference in nmap script: {cve}',
                                   f'Port: {port_num}/{protocol} | Script: {sid} | {cve}')
                    findings.append({
                        'module': MODULE_NAME, 'type': 'cve_reference',
                        'target': ip, 'port': port_num, 'cve': cve, 'severity': 'high',
                    })

    return findings
