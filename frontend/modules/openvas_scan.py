"""
openvas_scan.py — OpenVAS/GVM vulnerability scanner integration
Tool: hexavault-openvas Docker container (immauss/openvas) running on port 9392
Library: python-gvm (pip install python-gvm)
"""
import os
import socket
import time
from typing import Dict, List
from urllib.parse import urlparse

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'openvas_scan'

OPENVAS_PORT = int(os.getenv('OPENVAS_PORT', '9390'))  # gvmd GMP port (9392 is the HTTP web UI)
OPENVAS_USER = os.getenv('OPENVAS_USER', 'admin')
OPENVAS_PASS = os.getenv('OPENVAS_PASS', 'change_me_openvas_password')


def _get_openvas_host() -> str:
    """
    Return the OpenVAS host address.
    Preference order:
      1. OPENVAS_HOST env var (explicit override)
      2. hexavault-openvas container IP via Docker SDK
      3. 127.0.0.1 fallback (if port is published)
    """
    explicit = os.getenv('OPENVAS_HOST', '')
    if explicit:
        return explicit
    # Try Docker SDK to get the container's IP on its network
    try:
        import docker as _docker
        client = _docker.from_env()
        container = client.containers.get('hexavault-openvas')
        nets = container.attrs.get('NetworkSettings', {}).get('Networks', {})
        for net_data in nets.values():
            ip = net_data.get('IPAddress', '')
            if ip:
                return ip
    except Exception:
        pass
    return '127.0.0.1'


OPENVAS_HOST = _get_openvas_host()

# CVSS → WebBox severity mapping
def _cvss_to_severity(cvss: float) -> str:
    if cvss >= 9.0: return 'critical'
    if cvss >= 7.0: return 'high'
    if cvss >= 4.0: return 'medium'
    if cvss >= 0.1: return 'low'
    return 'info'


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Launch an OpenVAS scan on the target and return parsed findings.
    Connects to the local hexavault-openvas container on port 9392.
    """
    findings: List[Dict] = []
    parsed = urlparse(target if '://' in target else 'https://' + target)
    host = parsed.hostname or target

    # OpenVAS requires IP address — resolve hostname
    try:
        host_ip = socket.gethostbyname(host)
        logger.info(f'[openvas] Resolved {host} → {host_ip}')
    except socket.gaierror:
        host_ip = host  # fallback: try as-is

    logger.info(f'[openvas] Connecting to GVM at {OPENVAS_HOST}:{OPENVAS_PORT}')

    # Check if container is reachable
    if not _is_port_open(OPENVAS_HOST, OPENVAS_PORT):
        logger.warning(f'[openvas] GVM not reachable at {OPENVAS_HOST}:{OPENVAS_PORT}. '
                       'Ensure hexavault-openvas container is running.')
        return findings

    try:
        from gvm.connections import TLSConnection
        from gvm.protocols.gmp import Gmpv224  # Use v224 directly — gvmd 22.7 is GMP 22.x compatible
        from gvm.transforms import EtreeTransform
        import xml.etree.ElementTree as ET
    except ImportError:
        logger.error('[openvas] python-gvm not installed. Run: pip install python-gvm==22.7.0')
        return findings

    try:
        connection = TLSConnection(hostname=OPENVAS_HOST, port=OPENVAS_PORT)
        transform  = EtreeTransform()
        gmp = Gmpv224(connection=connection, transform=transform)
        gmp.connect()

        try:
            # Authenticate
            gmp.authenticate(OPENVAS_USER, OPENVAS_PASS)
            logger.info(f'[openvas] Authenticated as {OPENVAS_USER}')

            # Get default scanner and config IDs
            scanners = gmp.get_scanners()
            scanner_id = _get_openvas_scanner_id(scanners)
            if not scanner_id:
                logger.error('[openvas] No OpenVAS scanner found')
                return findings

            configs = gmp.get_scan_configs()
            config_id = _get_full_and_fast_config_id(configs)
            if not config_id:
                logger.error('[openvas] No scan config found')
                return findings

            # Create target — hosts must be a list of IPs
            logger.info(f'[openvas] Creating scan target for {host} ({host_ip})')
            target_res = gmp.create_target(
                name=f'webbox_{host}_{int(time.time())}',
                hosts=[host_ip],
                port_range='T:1-1024,T:8080,T:8443,T:8888',
            )
            target_id = target_res.get('id')

            if not target_id:
                logger.error('[openvas] Failed to create target')
                return findings

            # Create task
            task_res = gmp.create_task(
                name=f'webbox_scan_{host}_{int(time.time())}',
                config_id=config_id,
                target_id=target_id,
                scanner_id=scanner_id,
            )
            task_id = task_res.get('id')

            if not task_id:
                logger.error('[openvas] Failed to create task')
                return findings

            # Start task
            gmp.start_task(task_id)
            logger.info(f'[openvas] Scan task {task_id} started')

            # Poll until done (max 30 min)
            findings = _poll_and_collect(gmp, task_id, host, logger, timeout=1800)

            # Cleanup
            try:
                gmp.delete_task(task_id, ultimate=True)
                gmp.delete_target(target_id, ultimate=True)
            except Exception:
                pass

        finally:
            gmp.disconnect()

    except Exception as e:
        logger.error(f'[openvas] Error: {e}')

    logger.info(f'[openvas] Complete — {len(findings)} finding(s)')
    return findings


def _poll_and_collect(gmp, task_id: str, host: str,
                      logger: WebBoxLogger, timeout: int = 1800) -> List[Dict]:
    findings: List[Dict] = []
    import xml.etree.ElementTree as ET

    elapsed = 0
    poll_interval = 30

    while elapsed < timeout:
        try:
            status_res = gmp.get_task(task_id)
            status = status_res.find('.//status')
            progress = status_res.find('.//progress')

            status_text   = status.text   if status   is not None else 'Unknown'
            progress_text = progress.text if progress is not None else '0'

            logger.info(f'[openvas] Scan status: {status_text} ({progress_text}%)')

            if status_text in ('Done', 'Stopped', 'Interrupted'):
                break

            time.sleep(poll_interval)
            elapsed += poll_interval
        except Exception as e:
            logger.warning(f'[openvas] Poll error: {e}')
            time.sleep(poll_interval)
            elapsed += poll_interval

    # Retrieve results
    try:
        results_res = gmp.get_results(task_id=task_id)
        for result_el in results_res.findall('.//result'):
            name_el    = result_el.find('name')
            desc_el    = result_el.find('description')
            host_el    = result_el.find('host')
            port_el    = result_el.find('port')
            severity_el= result_el.find('severity')
            nvt_el     = result_el.find('nvt')

            name      = name_el.text      if name_el    is not None else 'Unknown'
            desc      = desc_el.text      if desc_el    is not None else ''
            rhost     = host_el.text      if host_el    is not None else host
            port      = port_el.text      if port_el    is not None else ''
            cvss_str  = severity_el.text  if severity_el is not None else '0'
            oid       = nvt_el.get('oid', '') if nvt_el  is not None else ''

            try:
                cvss = float(cvss_str)
            except ValueError:
                cvss = 0.0

            if cvss < 0:  # OpenVAS uses -1 for log entries
                continue

            severity = _cvss_to_severity(cvss)
            detail   = f'Host: {rhost} | Port: {port} | CVSS: {cvss} | OID: {oid}'
            logger.finding(severity, f'[OpenVAS] {name}',
                           f'{detail}\n{(desc or "")[:500]}')

            findings.append({
                'module': MODULE_NAME,
                'type': 'vulnerability',
                'target': rhost,
                'port': port,
                'name': name,
                'description': (desc or '')[:500],
                'cvss': cvss,
                'oid': oid,
                'severity': severity,
            })
    except Exception as e:
        logger.error(f'[openvas] Result retrieval error: {e}')

    return findings


def _is_port_open(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except (socket.error, OSError):
        return False


def _get_openvas_scanner_id(scanners_xml) -> str:
    for scanner in scanners_xml.findall('.//scanner'):
        stype = scanner.find('type')
        if stype is not None and stype.text == '2':  # OpenVAS scanner type
            return scanner.get('id', '')
    # Fallback: return first scanner
    first = scanners_xml.find('.//scanner')
    return first.get('id', '') if first is not None else ''


def _get_full_and_fast_config_id(configs_xml) -> str:
    for cfg in configs_xml.findall('.//config'):
        name_el = cfg.find('name')
        if name_el is not None and 'full and fast' in name_el.text.lower():
            return cfg.get('id', '')
    first = configs_xml.find('.//config')
    return first.get('id', '') if first is not None else ''
