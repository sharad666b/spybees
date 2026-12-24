"""
openvas_scan.py — OpenVAS/GVM vulnerability scanner integration
Tool: gvmd running locally via Unix socket /run/gvm/gvmd.sock
Library: python-gvm==21.10.0 (pip install python-gvm==21.10.0)
"""
import os
import socket
import time
from typing import Dict, List
from urllib.parse import urlparse

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'openvas_scan'

OPENVAS_SOCK = os.getenv('OPENVAS_SOCK', '/run/gvm/gvmd.sock')
OPENVAS_USER = os.getenv('OPENVAS_USER', 'admin')
OPENVAS_PASS = os.getenv('OPENVAS_PASS', 'admin123')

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
    Connects to local gvmd via Unix socket /run/gvm/gvmd.sock.
    """
    findings: List[Dict] = []

    # Strip scheme so we work with the raw host/range string
    import re as _re
    _raw = target.strip()
    _raw = _re.sub(r'^https?://', '', _raw).rstrip('/')

    # Detect CIDR / wildcard / dash-range BEFORE urlparse so that
    # urlparse can't eat the /prefix (it treats /24 as a URL path).
    _is_range = bool(_re.match(
        r'^\d{1,3}(?:\.\d{1,3}){0,3}(?:/\d{1,2}|(?:\.\*)+|-\S+)?$', _raw
    ))

    if _is_range:
        host_ip = _raw          # pass CIDR / range straight to gvmd
        host    = _raw          # keep `host` defined for use later in the function
        # Calculate host count for display
        try:
            import ipaddress as _ipmod
            _net = _ipmod.ip_network(host_ip, strict=False)
            _hcount = _net.num_addresses - 2 if _net.prefixlen < 32 else 1
            logger.info(f'[openvas] Range/CIDR target: {host_ip} ({_hcount} hosts)')
        except Exception:
            logger.info(f'[openvas] Using range/CIDR target directly: {host_ip}')
    else:
        parsed = urlparse(target if '://' in target else 'https://' + target)
        host = parsed.hostname or target
        # OpenVAS requires IP address — resolve hostname
        try:
            host_ip = socket.gethostbyname(host)
            logger.info(f'[openvas] Resolved {host} → {host_ip}')
        except socket.gaierror:
            host_ip = host  # fallback: try as-is

    # Check if gvmd Unix socket exists
    if not os.path.exists(OPENVAS_SOCK):
        logger.warning(f'[openvas] gvmd socket not found at {OPENVAS_SOCK}. '
                       'Ensure gvmd service is running: systemctl start gvmd')
        return findings

    logger.info(f'[openvas] Connecting to GVM via Unix socket {OPENVAS_SOCK}')

    try:
        from gvm.connections import UnixSocketConnection
        from gvm.protocols.gmp import Gmpv214
        from gvm.transforms import EtreeTransform
    except ImportError:
        logger.error('[openvas] python-gvm not installed. Run: pip install python-gvm==21.10.0')
        return findings

    try:
        connection = UnixSocketConnection(path=OPENVAS_SOCK)
        transform  = EtreeTransform()
        gmp = Gmpv214(connection=connection, transform=transform)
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

            # Create target — hosts can be an IP, CIDR, or range
            logger.info(f'[openvas] Creating scan target: {host_ip}')
            target_res = gmp.create_target(
                name=f'webbox_{host_ip}_{int(time.time())}',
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

            # Poll until done (max 2h) — pass stop_event so the stop
            # button actually tells gvmd to halt the running task.
            stop_event = config.get('stop_event') if config else None
            findings = _poll_and_collect(gmp, task_id, host, logger,
                                         timeout=7200, stop_event=stop_event)

            # Cleanup — only delete the task/target once gvmd confirms the
            # scan actually reached a terminal state. If polling gave up
            # (timeout) while the scan was still running, leave the task in
            # place so it keeps running and results aren't lost/orphaned.
            try:
                final_status = gmp.get_task(task_id).find('.//status')
                final_status_text = final_status.text if final_status is not None else ''
                if final_status_text in ('Done', 'Stopped', 'Interrupted'):
                    gmp.delete_task(task_id, ultimate=True)
                    gmp.delete_target(target_id, ultimate=True)
                else:
                    logger.warning(f'[openvas] Task {task_id} still {final_status_text or "unknown"} '
                                    f'after polling gave up — leaving it running in GVM instead of deleting it')
            except Exception:
                pass

        finally:
            gmp.disconnect()

    except Exception as e:
        logger.error(f'[openvas] Error: {e}')

    logger.info(f'[openvas] Complete — {len(findings)} finding(s)')
    return findings


def _poll_and_collect(gmp, task_id: str, host: str,
                      logger: WebBoxLogger, timeout: int = 7200,
                      stop_event=None) -> List[Dict]:
    findings: List[Dict] = []
    import xml.etree.ElementTree as ET

    elapsed = 0
    poll_interval = 30   # seconds between gvmd status polls
    tick          = 2    # seconds per stop-event check tick

    def _interruptible_sleep(seconds):
        """Sleep in small ticks so stop_event is checked frequently."""
        for _ in range(int(seconds / tick)):
            if stop_event and stop_event.is_set():
                return
            time.sleep(tick)

    def _kill_orphan_openvas_procs():
        """Kill any leftover 'openvas: testing' child processes.
        gvmd marks the task stopped but does NOT kill its spawned scanners,
        which keep running at 100% CPU until killed explicitly."""
        import subprocess as _sp
        try:
            result = _sp.run(
                ['pgrep', '-f', 'openvas: testing'],
                capture_output=True, text=True
            )
            pids = result.stdout.strip().split()
            if pids:
                _sp.run(['kill', '-9'] + pids, capture_output=True)
                logger.info(f'[openvas] Killed {len(pids)} orphan scanner process(es)')
        except Exception as _ke:
            logger.warning(f'[openvas] Could not kill orphan scanners: {_ke}')

    def _wait_for_gvmd_stop(wait_timeout=120):
        """Poll gvmd until it confirms the task is no longer Running,
        then kill any orphaned scanner child processes."""
        logger.info('[openvas] Waiting for gvmd to confirm task stopped…')
        for _ in range(wait_timeout // tick):
            try:
                st = gmp.get_task(task_id).find('.//status')
                if st is not None and st.text in ('Stopped', 'Interrupted', 'Done'):
                    logger.info(f'[openvas] gvmd confirmed: {st.text}')
                    _kill_orphan_openvas_procs()
                    return
            except Exception:
                pass
            time.sleep(tick)
        # Timeout — kill orphans anyway
        _kill_orphan_openvas_procs()
        logger.warning('[openvas] gvmd did not confirm stop within timeout')

    while elapsed < timeout:
        # Check stop event every tick — don't wait a full poll_interval
        if stop_event and stop_event.is_set():
            logger.info(f'[openvas] Stop requested — sending stop_task to gvmd ({task_id})')
            try:
                gmp.stop_task(task_id)
            except Exception as e:
                logger.warning(f'[openvas] Could not stop task: {e}')
            # Wait until gvmd actually stops (releases CPU)
            _wait_for_gvmd_stop()
            break

        try:
            status_res = gmp.get_task(task_id)
            status = status_res.find('.//status')
            progress = status_res.find('.//progress')

            status_text   = status.text   if status   is not None else 'Unknown'
            progress_text = progress.text if progress is not None else '0'

            logger.info(f'[openvas] Scan status: {status_text} ({progress_text}%)')

            if status_text in ('Done', 'Stopped', 'Interrupted'):
                break

            # Interruptible sleep — wakes up every 2s to check stop_event
            _interruptible_sleep(poll_interval)
            elapsed += poll_interval
        except Exception as e:
            logger.warning(f'[openvas] Poll error: {e}')
            _interruptible_sleep(poll_interval)
            elapsed += poll_interval

    # Retrieve results
    try:
        results_res = gmp.get_results(task_id=task_id)
        for result_el in results_res.findall('.//result'):
            name_el     = result_el.find('name')
            desc_el     = result_el.find('description')
            host_el     = result_el.find('host')
            port_el     = result_el.find('port')
            severity_el = result_el.find('severity')
            threat_el   = result_el.find('threat')
            nvt_el      = result_el.find('nvt')

            name     = (name_el.text    or '').strip() if name_el    is not None else 'Unknown'
            desc     = (desc_el.text    or '').strip() if desc_el    is not None else ''
            rhost    = (host_el.text    or '').strip() if host_el    is not None else host
            port     = (port_el.text    or '').strip() if port_el    is not None else ''
            cvss_str = (severity_el.text or '0').strip() if severity_el is not None else '0'
            threat   = (threat_el.text  or '').strip() if threat_el  is not None else ''
            oid      = nvt_el.get('oid', '') if nvt_el is not None else ''

            # Extract NVT sub-fields: family, solution, CVE IDs, summary
            family        = ''
            solution_type = ''
            solution      = ''
            cve_ids       = ''
            summary       = ''
            if nvt_el is not None:
                fam_el  = nvt_el.find('family')
                sol_el  = nvt_el.find('solution')
                tags_el = nvt_el.find('tags')
                refs_el = nvt_el.find('refs')

                family        = (fam_el.text or '').strip() if fam_el is not None else ''
                solution      = (sol_el.text or '').strip() if sol_el is not None else ''
                solution_type = sol_el.get('type', '') if sol_el is not None else ''

                # CVE IDs from <ref type="cve" id="CVE-XXXX"/>
                if refs_el is not None:
                    cves = [r.get('id', '') for r in refs_el.findall('ref')
                            if r.get('type', '').lower() == 'cve']
                    cve_ids = ', '.join(cves)

                # Summary from tags string: "summary=...|insight=..."
                if tags_el is not None and tags_el.text:
                    for part in tags_el.text.split('|'):
                        if part.strip().startswith('summary='):
                            summary = part.split('=', 1)[1].strip()
                            break

            try:
                cvss = float(cvss_str)
            except ValueError:
                cvss = 0.0

            if cvss < 0:  # OpenVAS uses -1 for log/info entries
                continue

            severity = _cvss_to_severity(cvss)

            logger.finding(severity, f'[OpenVAS] {name}',
                           f'Host: {rhost} | Port: {port} | CVSS: {cvss} | CVEs: {cve_ids}')

            findings.append({
                'module':        MODULE_NAME,
                'type':          'vulnerability',
                'title':         name,
                'host':          rhost,
                'target':        rhost,
                'port':          port,
                'threat':        threat,
                'severity':      severity,
                'cvss':          cvss,
                'cvss_score':    cvss,
                'family':        family,
                'solution_type': solution_type,
                'solution':      solution,
                'cve_ids':       cve_ids,
                'summary':       summary,
                'description':   desc[:1000],
                'oid':           oid,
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
