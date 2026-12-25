"""
Spybees Web Dashboard
Flask-based web interface for Spybees security scanner
"""
import eventlet
eventlet.monkey_patch()
import os
import sys
import csv
import io
import json
import re
import threading
import queue as _stdlib_queue
import hashlib
import hmac
import urllib.request
from datetime import datetime

# ── Ensure all security tool binaries are in PATH ─────────────────────────────
_TOOL_PATHS = ['/root/go/bin', '/usr/local/go/bin', '/usr/local/bin',
               '/usr/bin', '/bin', '/usr/sbin', '/sbin', '/snap/bin']
_current_path = os.environ.get('PATH', '')
for _p in _TOOL_PATHS:
    if _p not in _current_path:
        _current_path = _p + os.pathsep + _current_path
os.environ['PATH'] = _current_path

# ── Scan-command detection regexes (module-level, used in api_ai_chat) ────────
#
# _AI_SCAN_VERB_RE  — broad: any prompt starting with a pentesting action verb.
#   Used as the last-resort fallback inside the except block so that an
#   unexpected exception never silently routes a scan command to the LLM.
#
# _SCAN_CMD_GATE_RE — precise: matches only prompts that name a specific scan
#   tool or scan type (nmap, nikto, nuclei, sqlmap, port scan, vuln scan, …).
#   Used as the FINAL GATE before ai.generate() — ensures that even when the
#   command router returns None (no command detected), explicit scan commands
#   are never forwarded to the language model.  General security questions
#   ("check for OWASP issues", "analyze this finding") are intentionally NOT
#   matched so they still reach the LLM for free-form AI answers.

_AI_SCAN_VERB_RE = re.compile(
    r'^(?:run|execute|launch|start|do|perform|scan|recon|test|check|probe|enumerate|'
    r'discover|assess|audit|fuzz|exploit|analyze|analyse|identify)\b',
    re.IGNORECASE,
)

_SCAN_CMD_GATE_RE = re.compile(
    r'^(?:'
    # verb + explicit tool/scan-type keyword
    r'(?:run|execute|launch|start|do|perform|try)\s+(?:a\s+|an\s+)?(?:full\s+|quick\s+|fast\s+)?'
    r'(?:nmap|nikto|nuclei|sqlmap|port[\s-]?scan|network\s+scan|'
    r'vulnerability\s+scan|vuln\s+scan|security\s+scan|pentest\s+scan|'
    r'recon(?:naissance)?(?:\s+scan)?|web\s+scan|complete\s+scan)'
    # bare "scan target|host|url|domain|ip" invocation
    r'|scan\s+(?:target|host|url|domain|ip|my\s+site|my\s+server)'
    # bare tool names used as imperatives: "nmap example.com", "nikto ..."
    r'|(?:nmap|nikto|nuclei|sqlmap)\s+\S'
    r')',
    re.IGNORECASE,
)
from pathlib import Path
from urllib.parse import urlparse
from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for, flash, Response
from flask_socketio import SocketIO, emit

try:
    import psutil as _psutil
    _PSUTIL_OK = True
except ImportError:
    _psutil = None
    _PSUTIL_OK = False

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.logger import WebBoxLogger
from core.orchestrator import ScanOrchestrator
from core.report_generator import ReportGenerator
from core import utils
import auth

app = Flask(__name__)
# ── Security hardening ────────────────────────────────────────────────────────
_secret_key = os.environ.get('FLASK_SECRET_KEY', '')
if not _secret_key or _secret_key in ('change-me-in-production', 'change-me-to-a-random-64-char-string'):
    import secrets as _sec
    _secret_key = _sec.token_hex(32)
    print(f"[WARNING] FLASK_SECRET_KEY not set — generated ephemeral key. "
          f"Set FLASK_SECRET_KEY in .env to persist sessions across restarts.", flush=True)
app.config['SECRET_KEY'] = _secret_key
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('FLASK_ENV') == 'production' and os.environ.get('FLASK_FORCE_HTTPS', '0') == '1'
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50 MB upload limit
app.config['START_TIME'] = datetime.utcnow()

# ── CORS: restrict to same origin; loosen only if ALLOWED_ORIGINS env is set ──
_allowed_origins = os.environ.get('ALLOWED_ORIGINS', '').strip()
_cors_origins = [o.strip() for o in _allowed_origins.split(',') if o.strip()] if _allowed_origins else []
socketio = SocketIO(
    app,
    cors_allowed_origins=_cors_origins if _cors_origins else "*",
    async_mode="eventlet",
    ping_timeout=60,
    ping_interval=25,
)
auth.init_auth(app)


# === bughunter_addon begin (auto-inserted; safe to remove with the add-on) ===
try:
    from bughunter_addon.web import register_bughunter
    register_bughunter(app)
except Exception as _bh_err:
    import sys as _bh_sys
    print(f"[bughunter] add-on NOT loaded: {_bh_err}", file=_bh_sys.stderr)
# === bughunter_addon end ===
# Add custom Jinja2 filters
@app.template_filter('basename')
def basename_filter(path):
    return os.path.basename(str(path))

# Global scan state
active_scans = {}
scan_history = []
stop_events  = {}   # scan_id -> threading.Event  (set to stop a scan)
MAX_LOG_LINES = 200  # max log lines stored per scan

# ── System metrics broadcaster ─────────────────────────────────────────────────
_metrics_thread_started = False
_metrics_thread_lock = threading.Lock()


def _metrics_broadcaster():
    """Background task: emit system_metrics to all clients every second."""
    if not _PSUTIL_OK:
        return
    while True:
        try:
            cpu = _psutil.cpu_percent(interval=1)  # blocks ~1 s (the poll interval)
            vm = _psutil.virtual_memory()
            socketio.emit('system_metrics', {
                'cpu':          round(cpu, 1),
                'ram':          round(vm.percent, 1),
                'ram_used_gb':  round(vm.used  / (1024 ** 3), 2),
                'ram_total_gb': round(vm.total / (1024 ** 3), 2),
                'cpu_cores':    _psutil.cpu_count(logical=False) or 1,
                'cpu_threads':  _psutil.cpu_count(logical=True)  or 1,
            })
        except Exception:
            import time as _time
            _time.sleep(1)

# Bulk scan state
bulk_jobs = {}  # bulk_id -> { targets, done, total, errors, status, scan_ids }

# Cache of already-scanned hosts (built once at startup, updated as scans complete)
_scanned_hosts_cache = set()
_scanned_hosts_lock  = threading.Lock()

def _norm_target(t: str) -> str:
    """Normalize a target URL to a canonical string used for dedup comparison.

    Compares the FULL URL (scheme + host + path), NOT just the hostname.
    This means https://10.0.1.1/app1 and https://new-domain.com are treated
    as different targets even if they resolve to the same IP.
    """
    t = str(t).strip()
    if '://' not in t:
        t = 'https://' + t
    parsed = urlparse(t)
    # scheme + netloc + path (lowercased, trailing slash stripped)
    norm = f"{parsed.scheme}://{parsed.netloc.lower()}{parsed.path.rstrip('/')}"
    return norm


def _build_scanned_cache():
    """Populate _scanned_hosts_cache with full normalized URLs from all report.json files."""
    global _scanned_hosts_cache
    base = Path(__file__).parent.parent / 'reports'
    if not base.exists():
        return
    hosts = set()
    for entry in base.iterdir():
        jf = entry / 'report.json'
        if not jf.exists():
            continue
        try:
            with open(jf) as f:
                rdata = json.load(f)
            t = rdata.get('target', '')
            if t:
                hosts.add(_norm_target(t))
        except Exception:
            pass
    with _scanned_hosts_lock:
        _scanned_hosts_cache = hosts
    print(f'[CACHE] Built scanned-hosts cache: {len(hosts)} hosts')


def _cache_add_host(target):
    """Add a newly-completed target to the cache."""
    norm = _norm_target(target)
    if norm:
        with _scanned_hosts_lock:
            _scanned_hosts_cache.add(norm)

# Stop-all flag and file upload history
_stop_all_active = False           # True after "Stop All Scans" pressed
file_upload_history = []           # [{filename, upload_time, bulk_id, targets_count, status, duration}]

# ── File-level queue ────────────────────────────────────────────────────────
# Files are processed one at a time (sequential). Within each file up to
# batch_size (default 100) scans run concurrently (sliding window).
_file_queue        = _stdlib_queue.Queue()  # bulk_ids waiting to run
_file_queue_list   = []                     # ordered list for UI (same items as queue)
_current_file_bulk = None                   # bulk_id of the currently active file
_file_queue_lock   = threading.Lock()       # guards _current_file_bulk & _file_queue_list


class WebLogger(WebBoxLogger):
    """Extended logger that emits to WebSocket and stores data in active_scans"""

    def __init__(self, scan_id, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.scan_id = scan_id

    def _push_log(self, level: str, message: str):
        """Emit WebSocket log event and store in active_scans."""
        socketio.emit('scan_log', {
            'scan_id': self.scan_id,
            'level': level,
            'message': message,
            'time': datetime.now().strftime('%H:%M:%S'),
        })
        # Store last MAX_LOG_LINES lines
        if self.scan_id in active_scans:
            log = active_scans[self.scan_id].setdefault('log', [])
            log.append({'level': level, 'message': message,
                        'time': datetime.now().strftime('%H:%M:%S')})
            if len(log) > MAX_LOG_LINES:
                active_scans[self.scan_id]['log'] = log[-MAX_LOG_LINES:]

    def info(self, message: str):
        super().info(message)
        self._push_log('info', message)

    def warning(self, message: str):
        super().warning(message)
        self._push_log('warning', message)

    def error(self, message: str):
        super().error(message)
        self._push_log('error', message)

    def success(self, message: str):
        super().success(message)
        self._push_log('success', message)

    def finding(self, severity: str, title: str, description: str = "", module: str = ""):
        super().finding(severity, title, description, module)
        finding_data = {
            'severity': severity,
            'title': title,
            'description': description,
            'module': module or self.current_module,
            'time': datetime.now().strftime('%H:%M:%S'),
            'status': 'open',
        }
        # Persist finding in active_scans
        if self.scan_id in active_scans:
            scan = active_scans[self.scan_id]
            scan.setdefault('findings', []).append(finding_data)
            scan['findings_count'] = len(scan['findings'])

        socketio.emit('scan_finding', {
            'scan_id': self.scan_id,
            **finding_data,
        })

        # Fire webhook for critical/high findings
        if severity.lower() in ('critical', 'high'):
            threading.Thread(
                target=_fire_webhooks,
                args=(severity, title, self.scan_id),
                daemon=True
            ).start()

    def print_module_start(self, module_name: str):
        super().print_module_start(module_name)
        self._push_log('info', f'━━━ Starting: {module_name} ━━━')

    def print_module_end(self, module_name: str, findings_count: int, elapsed_time: float):
        super().print_module_end(module_name, findings_count, elapsed_time)
        self._push_log('success', f'━━━ Done: {module_name} — {findings_count} finding(s) in {elapsed_time:.1f}s ━━━')

    def print_scan_summary(self, target: str, profile: str, total_time: float):
        super().print_scan_summary(target, profile, total_time)
        self._push_log('success', f'Scan complete — {len(self.findings)} total finding(s) in {total_time:.0f}s')


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route('/')
def index():
    return render_template('dashboard.html',
                           active_scans=active_scans,
                           scan_history=scan_history[-2000:])


@app.route('/scan/new')
def new_scan():
    return render_template('new_scan.html')


@app.route('/api/scan/start', methods=['POST'])
def start_scan():
    global _stop_all_active
    _stop_all_active = False  # Explicit user action resets the stop-all flag
    try:
        data = request.json
        target = data.get('target')
        profile = data.get('profile', 'standard')
        modules = data.get('modules', [])

        # IDOR-specific auth config (passed through to idor_scan module)
        idor_config = {
            'idor_mode':        data.get('idor_mode', 'passive'),
            'idor_cookie_a':    data.get('idor_cookie_a', ''),
            'idor_cookie_b':    data.get('idor_cookie_b', ''),
            'idor_header_a':    data.get('idor_header_a', ''),
            'idor_header_b':    data.get('idor_header_b', ''),
            # OWASP category selector — list of 'A01'..'A10' codes (empty = all)
            'owasp_categories': data.get('owasp_categories', []),
            # OWASP custom payloads dict — keys: A01, A01_paths, A03_ssti, A03_cmdi, A05, A07, A10
            'owasp_payloads':   data.get('owasp_payloads', {}),
            # Auto pentest mode — Phase 3 exploitation engine
            'auto_pentest':     data.get('auto_pentest', False),
        }

        # Audit profile (Q1/Q2/…) this scan belongs to — explicit choice from the
        # scan form, falling back to whichever profile is currently open for today.
        _requested_profile_id = (data.get('audit_profile_id') or '').strip() or None
        _ap = _get_audit_profile(_requested_profile_id) if _requested_profile_id else _default_audit_profile()
        audit_profile_id    = _ap['id']    if _ap else None
        audit_profile_label = _ap['label'] if _ap else None

        # ── IP range / CIDR / wildcard / single-IP handling ──────────────────
        if target and utils.is_ip_range(target):
            # Normalise wildcard (192.168.0.*) → CIDR (192.168.0.0/24)
            normalized_range = utils.normalize_ip_target(target)

            # Wildcards and CIDRs are passed as a SINGLE scan target so that
            # network scanners (OpenVAS, nmap) receive the whole subnet as one
            # job.  Dash-ranges (1.2.3.1-50) are still expanded to bulk jobs.
            is_dash_range = re.match(
                r'^\d{1,3}(?:\.\d{1,3}){3}-(?:\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})$',
                target.strip()
            )
            if not is_dash_range:
                # Single scan — bypass validate_url, pass CIDR/IP directly
                scan_id = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                scan_info = {
                    'id': scan_id, 'target': normalized_range, 'profile': profile,
                    'status': 'running', 'start_time': datetime.now().isoformat(),
                    'findings_count': 0, 'modules': modules if modules else None,
                    'findings': [], 'log': [],
                    'idor_mode': idor_config.get('idor_mode', 'passive'),
                    'audit_profile_id': audit_profile_id, 'audit_profile_label': audit_profile_label,
                }
                active_scans[scan_id] = scan_info
                scan_history.append(scan_info)
                stop_evt = threading.Event()
                stop_events[scan_id] = stop_evt
                thread = threading.Thread(
                    target=run_scan_background,
                    args=(scan_id, normalized_range, profile, modules, idor_config, stop_evt)
                )
                thread.daemon = True
                thread.start()
                return jsonify({
                    'success': True, 'scan_id': scan_id,
                    'message': f'Scan started for {normalized_range}',
                })

            # Dash-range → expand to individual IPs → bulk scan
            expanded = utils.expand_ip_range(target)
            if not expanded:
                return jsonify({'success': False, 'error': f'Could not expand IP range: {target}'}), 400
            bulk_id = f"bulk_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}"
            queue_items = [{'index': i, 'target': t, 'status': 'waiting', 'scan_id': None}
                           for i, t in enumerate(expanded)]
            bulk_jobs[bulk_id] = {
                'id': bulk_id, 'targets': expanded, 'profile': profile,
                'modules': modules, 'idor_config': idor_config,
                'total': len(expanded), 'done': 0, 'skipped': [],
                'errors': [], 'scan_ids': [], 'status': 'queued',
                'started': datetime.now().isoformat(),
                'original_filename': target,
                'queue_items': queue_items, 'batch_size': 10,
                'audit_profile_id': audit_profile_id, 'audit_profile_label': audit_profile_label,
            }
            file_upload_history.append({
                'filename': target, 'upload_time': datetime.now().isoformat(),
                'bulk_id': bulk_id, 'targets_count': len(expanded),
                'status': 'queued', 'start_time': datetime.now().isoformat(),
                'end_time': None, 'duration': None,
            })
            stop_evt = threading.Event()
            stop_events[bulk_id] = stop_evt
            _enqueue_file(bulk_id)
            _save_bulk_jobs()
            return jsonify({
                'success': True, 'bulk_id': bulk_id,
                'is_ip_range': True, 'total': len(expanded),
                'message': f'IP range {target} expanded to {len(expanded)} hosts',
            })
        # ─────────────────────────────────────────────────────────────────────

        is_valid, normalized_target = utils.validate_url(target)
        if not is_valid:
            return jsonify({'success': False, 'error': 'Invalid target URL'}), 400

        scan_id = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

        scan_info = {
            'id': scan_id,
            'target': normalized_target,
            'profile': profile,
            'status': 'running',
            'start_time': datetime.now().isoformat(),
            'findings_count': 0,
            'modules': modules if modules else None,
            'findings': [],
            'log': [],
            'idor_mode': idor_config.get('idor_mode', 'passive'),
            'audit_profile_id': audit_profile_id,
            'audit_profile_label': audit_profile_label,
        }

        active_scans[scan_id] = scan_info
        scan_history.append(scan_info)

        stop_evt = threading.Event()
        stop_events[scan_id] = stop_evt

        thread = threading.Thread(
            target=run_scan_background,
            args=(scan_id, normalized_target, profile, modules, idor_config, stop_evt)
        )
        thread.daemon = True
        thread.start()

        return jsonify({
            'success': True,
            'scan_id': scan_id,
            'message': f'Scan started for {normalized_target}'
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


def run_scan_background(scan_id, target, profile, modules, idor_config=None, stop_event=None):
    try:
        logger = WebLogger(scan_id, verbose=True)
        _base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        _reports_dir = os.path.join(_base_dir, 'reports')
        os.makedirs(_reports_dir, exist_ok=True)
        # Prepare scan_logs directory for HTTP request logs
        _scan_logs_dir = os.path.join(_base_dir, 'scan_logs', scan_id)
        os.makedirs(_scan_logs_dir, exist_ok=True)
        config = {'report_dir': _reports_dir, 'verbose': True, 'scan_id': scan_id}
        # Merge IDOR auth config so idor_scan module can read it
        if idor_config:
            config.update(idor_config)
        orchestrator = ScanOrchestrator(logger, config)

        socketio.emit('scan_started', {
            'scan_id': scan_id,
            'target': target,
            'profile': profile,
        })

        results = orchestrator.run_scan(target, profile, modules, stop_event=stop_event)

        if results:
            report_gen  = ReportGenerator(logger)
            html_report = None
            pentest_rpt = None
            rdir        = results.get('report_dir', '')

            # Build report-safe results: exclude false_positives from reports
            report_results = dict(results)
            all_findings   = results.get('findings', [])
            report_results['findings'] = [
                f for f in all_findings
                if f.get('validation_status', 'unverified') != 'false_positive'
            ]

            # Tag this report with its audit profile (Q1/Q2/…) and, if part of a
            # bulk upload, the source filename — so quarter/domain/file exports
            # never mix results across audit periods.
            _scan_meta = active_scans.get(scan_id, {})
            if _scan_meta.get('audit_profile_id'):
                report_results['audit_profile_id']    = _scan_meta.get('audit_profile_id')
                report_results['audit_profile_label'] = _scan_meta.get('audit_profile_label')
            if _scan_meta.get('bulk_id'):
                report_results['bulk_id'] = _scan_meta.get('bulk_id')
                report_results['original_filename'] = bulk_jobs.get(
                    _scan_meta['bulk_id'], {}).get('original_filename', '')

            try:
                html_report = report_gen.generate_html_report(report_results)
                report_gen.generate_json_report(report_results)
                logger.success(f"Standard report: {html_report}")
            except Exception as e:
                logger.error(f"Standard report error: {e}")

            # Generate professional pentest report
            if rdir:
                try:
                    from core.pentest_report import save as save_pentest_report
                    pentest_rpt = save_pentest_report(results, rdir)
                    logger.success(f"Pentest report: {pentest_rpt}")
                except Exception as e:
                    logger.error(f"Pentest report error: {e}")

            # ── Auto-save CSV for IP range scans ──────────────────────────
            # Each IP range scan gets its own CSV saved alongside the report.
            # File name: ip_range_<sanitized_range>_<timestamp>.csv
            if rdir and utils.is_ip_range(re.sub(r'^https?://', '', target).rstrip('/')):
                try:
                    _range_raw   = re.sub(r'^https?://', '', target).rstrip('/')
                    _range_safe  = re.sub(r'[/\\*]', '_', _range_raw)  # e.g. 192.168.0.0_24
                    _ts          = datetime.now().strftime('%Y%m%d_%H%M%S')
                    _csv_path    = os.path.join(rdir, f'ip_range_{_range_safe}_{_ts}.csv')
                    _all_findings = results.get('findings', [])
                    with open(_csv_path, 'w', newline='', encoding='utf-8') as _cf:
                        _writer = csv.writer(_cf)
                        _writer.writerow([
                            'host', 'port', 'vulnerability_name', 'threat',
                            'severity', 'cvss_score', 'family', 'solution_type',
                            'solution', 'cve_ids', 'summary', 'description',
                            'module', 'url', 'timestamp'
                        ])
                        for _f in _all_findings:
                            _writer.writerow([
                                _f.get('host', _f.get('target', _f.get('ip', _range_raw))),
                                _f.get('port', ''),
                                _f.get('title', _f.get('name', '')),
                                _f.get('threat', ''),
                                _f.get('severity', ''),
                                _f.get('cvss_score', _f.get('cvss', '')),
                                _f.get('family', ''),
                                _f.get('solution_type', ''),
                                _f.get('solution', ''),
                                _f.get('cve_ids', ''),
                                _f.get('summary', ''),
                                _f.get('description', ''),
                                _f.get('module', ''),
                                _f.get('url', ''),
                                _f.get('timestamp', ''),
                            ])
                    logger.success(f"IP range CSV: {_csv_path}")
                    active_scans[scan_id]['ip_range_csv'] = _csv_path
                except Exception as _ce:
                    logger.error(f"IP range CSV save error: {_ce}")
            # ──────────────────────────────────────────────────────────────

            exploited = results.get('exploited_count', 0)
            fc        = len(results.get('findings', []))
            fp_count  = results.get('false_positive_count', 0)
            tp_count  = results.get('true_positive_count', 0)
            un_count  = results.get('unverified_count', 0)

            # Don't overwrite 'stopped' status set by stop_scan route
            _final_status = 'stopped' if (stop_event and stop_event.is_set()) else 'completed'
            active_scans[scan_id].update({
                'status':               _final_status,
                'end_time':             datetime.now().isoformat(),
                'findings_count':       fc,
                'exploited_count':      exploited,
                'false_positive_count': fp_count,
                'true_positive_count':  tp_count,
                'unverified_count':     un_count,
                'report_dir':           rdir,
                'pentest_report':       pentest_rpt,
            })

            # Update scanned-hosts cache so future skip_existing checks are instant
            _cache_add_host(active_scans[scan_id].get('target', ''))

            _ip_range_csv = active_scans[scan_id].get('ip_range_csv')
            socketio.emit('scan_completed', {
                'scan_id':              scan_id,
                'findings_count':       fc,
                'exploited_count':      exploited,
                'false_positive_count': fp_count,
                'true_positive_count':  tp_count,
                'unverified_count':     un_count,
                'report_dir':           rdir,
                'pentest_report':       os.path.basename(pentest_rpt) if pentest_rpt else None,
                'ip_range_csv':         os.path.basename(_ip_range_csv) if _ip_range_csv else None,
                'ip_range_csv_dir':     os.path.basename(rdir) if (rdir and _ip_range_csv) else None,
            })

            # ── AI post-scan analysis (only for AI-chat-initiated scans) ──
            if active_scans.get(scan_id, {}).get('initiated_by') == 'ai_chat':
                def _emit_ai_analysis(sid, res):
                    try:
                        ai = _get_ai()
                        if not ai.is_available():
                            return
                        # Merge live findings (accumulated in active_scans) into results
                        merged = dict(res)
                        merged['findings'] = active_scans.get(sid, {}).get('findings', res.get('findings', []))
                        # Use the richer deep analysis (6 fields) for AI-chat scans
                        analysis = ai.analyze_findings_deep(merged)
                        socketio.emit('scan_ai_analysis', {
                            'scan_id':       sid,
                            'analysis':      analysis,
                            'analysis_type': 'deep',
                        })
                    except Exception as _ae:
                        app.logger.warning(f'AI scan analysis error: {_ae}')

                _t_ai = threading.Thread(target=_emit_ai_analysis, args=(scan_id, results), daemon=True)
                _t_ai.start()
            # ──────────────────────────────────────────────────────────────
        else:
            active_scans[scan_id]['status'] = 'failed'
            socketio.emit('scan_failed', {'scan_id': scan_id})

        orchestrator.cleanup()

    except Exception as e:
        if scan_id in active_scans:
            active_scans[scan_id]['status'] = 'failed'
            active_scans[scan_id]['error'] = str(e)
        socketio.emit('scan_failed', {'scan_id': scan_id, 'error': str(e)})


@app.route('/api/scan/<scan_id>')
def get_scan_status(scan_id):
    if scan_id in active_scans:
        return jsonify({'success': True, 'scan': active_scans[scan_id]})
    return jsonify({'success': False, 'error': 'Scan not found'}), 404


@app.route('/api/scan/<scan_id>/findings')
def get_scan_findings(scan_id):
    if scan_id in active_scans:
        return jsonify({
            'success': True,
            'findings': active_scans[scan_id].get('findings', []),
            'count': active_scans[scan_id].get('findings_count', 0),
        })
    return jsonify({'success': False, 'error': 'Scan not found'}), 404


@app.route('/api/scan/<scan_id>/log')
def get_scan_log(scan_id):
    if scan_id in active_scans:
        return jsonify({
            'success': True,
            'log': active_scans[scan_id].get('log', []),
        })
    return jsonify({'success': False, 'error': 'Scan not found'}), 404


@app.route('/api/scan/<scan_id>/stop', methods=['POST'])
def stop_scan(scan_id):
    if scan_id in stop_events:
        stop_events[scan_id].set()
        if scan_id in active_scans:
            active_scans[scan_id]['status'] = 'stopped'
        socketio.emit('scan_failed', {'scan_id': scan_id, 'error': 'Stopped by user'})
        return jsonify({'success': True, 'message': 'Stop signal sent'})
    return jsonify({'success': False, 'error': 'Scan not found or already finished'}), 404


# ── File-queue helpers ──────────────────────────────────────────────────────

def _emit_file_queue_update():
    """Broadcast current file-queue state to all WebSocket clients."""
    pending = []
    for bid in list(_file_queue_list):
        job = bulk_jobs.get(bid, {})
        pending.append({
            'bulk_id':       bid,
            'filename':      job.get('original_filename', 'unknown'),
            'targets_count': job.get('total', 0),
            'status':        'queued',
        })
    current_info = None
    if _current_file_bulk and _current_file_bulk in bulk_jobs:
        job = bulk_jobs[_current_file_bulk]
        current_info = {
            'bulk_id':       _current_file_bulk,
            'filename':      job.get('original_filename', 'unknown'),
            'targets_count': job.get('total', 0),
            'done':          job.get('done', 0),
            'status':        job.get('status', 'running'),
        }
    socketio.emit('file_queue_update', {'current': current_info, 'pending': pending})


def _start_bulk_job(bulk_id):
    """
    Launch a ThreadPoolExecutor for the bulk job.
    Up to batch_size (default 100) scans run concurrently; when one finishes
    the next target starts automatically — true sliding-window parallelism.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    job         = bulk_jobs[bulk_id]
    targets     = job['targets']
    profile     = job['profile']
    modules     = job['modules']
    idor_config = job['idor_config']
    batch_size  = job['batch_size']          # e.g. 100
    stop_evt    = stop_events[bulk_id]
    total       = len(targets)
    audit_profile_id    = job.get('audit_profile_id')
    audit_profile_label = job.get('audit_profile_label')

    # Guard: skip zero-target jobs immediately
    if total == 0:
        print(f"[BULK] {bulk_id} — zero targets, marking completed and advancing queue")
        job['status'] = 'completed'
        _save_bulk_jobs()
        _advance_file_queue(bulk_id)
        return

    job['status'] = 'running'

    fh_entry   = next((e for e in file_upload_history if e.get('bulk_id') == bulk_id), None)
    _start_iso = fh_entry['start_time'] if fh_entry else datetime.now().isoformat()
    if fh_entry:
        fh_entry['status'] = 'running'

    queue_items = job['queue_items']
    socketio.emit('queue_update', {'bulk_id': bulk_id, 'items': queue_items})
    _emit_file_queue_update()

    print(f"[BULK] {bulk_id} — starting {total} targets, {batch_size} concurrent workers")

    # ── Single-target worker (runs inside the thread pool) ─────────────
    def _run_one(target, b_id, item_idx):
        if stop_evt.is_set():
            bulk_jobs[b_id]['queue_items'][item_idx]['status'] = 'stopped'
            socketio.emit('queue_update', {'bulk_id': b_id,
                                           'items': bulk_jobs[b_id]['queue_items']})
            return

        bulk_jobs[b_id]['queue_items'][item_idx]['status'] = 'running'
        socketio.emit('queue_update', {'bulk_id': b_id, 'items': bulk_jobs[b_id]['queue_items']})

        try:
            is_valid, normalized = utils.validate_url(target)
            if not is_valid:
                print(f"[BULK] INVALID target skipped: {target}")
                bulk_jobs[b_id]['errors'].append(f"{target}: invalid URL — skipped")
                bulk_jobs[b_id]['queue_items'][item_idx]['status'] = 'failed'
                return

            # Unique scan_id: include thread-id to guarantee uniqueness across parallel calls
            scan_id = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}_{threading.get_ident() % 100000}"
            print(f"[BULK] → Starting scan #{item_idx+1}/{total}: {normalized}  (scan_id={scan_id})")

            scan_info = {
                'id': scan_id, 'target': normalized, 'profile': profile,
                'status': 'running', 'start_time': datetime.now().isoformat(),
                'findings_count': 0, 'modules': modules or None,
                'findings': [], 'log': [],
                'idor_mode': idor_config.get('idor_mode', 'passive'),
                'bulk_id': b_id,
                'audit_profile_id': audit_profile_id,
                'audit_profile_label': audit_profile_label,
            }
            active_scans[scan_id] = scan_info
            scan_history.append(scan_info)
            bulk_jobs[b_id]['scan_ids'].append(scan_id)
            bulk_jobs[b_id]['queue_items'][item_idx]['scan_id'] = scan_id

            socketio.emit('bulk_progress', {
                'bulk_id': b_id,
                'done':    bulk_jobs[b_id]['done'],
                'total':   total,
                'target':  normalized,
                'scan_id': scan_id,
            })

            s_evt = threading.Event()
            stop_events[scan_id] = s_evt

            run_scan_background(scan_id, normalized, profile, modules, idor_config, s_evt)

            final = active_scans.get(scan_id, {}).get('status', 'completed')
            final = final if final in ('completed', 'failed', 'stopped') else 'completed'
            bulk_jobs[b_id]['queue_items'][item_idx]['status'] = final
            print(f"[BULK] ✓ Finished scan #{item_idx+1}/{total}: {normalized}  status={final}")

        except Exception as exc:
            bulk_jobs[b_id]['errors'].append(f"{target}: {exc} — skipped")
            bulk_jobs[b_id]['queue_items'][item_idx]['status'] = 'failed'
            print(f"[BULK] ✗ Error scan #{item_idx+1}/{total}: {target}  err={exc}")

        finally:
            bulk_jobs[b_id]['done'] += 1
            socketio.emit('queue_update', {'bulk_id': b_id,
                                           'items': bulk_jobs[b_id]['queue_items']})
            if _current_file_bulk == b_id:
                _emit_file_queue_update()

    # ── add-targets endpoint support ───────────────────────────────────
    # Store a callable so the add-targets route can inject new targets.
    # We use a shared executor reference set once the pool is live.
    _executor_ref = [None]

    def _dispatch_new(new_target, item_idx):
        ex = _executor_ref[0]
        if ex and not stop_evt.is_set():
            ex.submit(_run_one, new_target, bulk_id, item_idx)

    job['_dispatch_new'] = _dispatch_new

    # ── Main orchestration thread ──────────────────────────────────────
    def _run_bulk():
        with ThreadPoolExecutor(max_workers=batch_size) as executor:
            _executor_ref[0] = executor
            futures = {}
            for idx, target in enumerate(targets):
                if stop_evt.is_set():
                    # Mark remaining waiting targets as stopped
                    for qi in bulk_jobs[bulk_id]['queue_items']:
                        if qi['status'] == 'waiting':
                            qi['status'] = 'stopped'
                    socketio.emit('queue_update', {'bulk_id': bulk_id,
                                                   'items': bulk_jobs[bulk_id]['queue_items']})
                    break
                f = executor.submit(_run_one, target, bulk_id, idx)
                futures[f] = idx

            # Wait for all submitted futures (executor.__exit__ also does this,
            # but we use as_completed to log completions in order)
            for fut in as_completed(futures):
                try:
                    fut.result()
                except Exception as exc:
                    print(f"[BULK] Unhandled future exception: {exc}")

            _executor_ref[0] = None  # pool is closed

        # ── Job finalisation ──────────────────────────────────────────
        final_status = 'stopped' if stop_evt.is_set() else 'completed'
        bulk_jobs[bulk_id]['status'] = final_status
        running_now = sum(1 for s in active_scans.values() if s.get('bulk_id') == bulk_id and s.get('status') == 'running')
        print(f"[BULK] {bulk_id} — DONE  status={final_status}  done={bulk_jobs[bulk_id]['done']}/{total}  still-running={running_now}")

        _end = datetime.now()
        _dur = (_end - datetime.fromisoformat(_start_iso)).total_seconds()
        if fh_entry:
            fh_entry['status']   = final_status
            fh_entry['end_time'] = _end.isoformat()
            fh_entry['duration'] = f"{int(_dur // 60)}m {int(_dur % 60)}s"

        socketio.emit('bulk_complete', {
            'bulk_id': bulk_id,
            'total':   total,
            'errors':  bulk_jobs[bulk_id]['errors'],
        })

        _save_bulk_jobs()
        _advance_file_queue(bulk_id)   # pass own id so the guard works correctly

    threading.Thread(target=_run_bulk, daemon=True, name=f"bulk-{bulk_id}").start()


def _advance_file_queue(finished_bulk_id):
    """Called when bulk job `finished_bulk_id` finishes.
    Starts the next queued file, but ONLY if _current_file_bulk still points to us.

    Race-condition guard
    --------------------
    Without the ownership check, this sequence causes two files to run at once:

      Thread-A (_advance for file1):  lock → queue empty → _current = None  → release
      Thread-B (_enqueue file2):      lock → _current is None → _current = file2 → release → start file2
      Thread-C (_enqueue file3):      lock → _current is None  ← stale write from Thread-A!
                                      → _current = file3 → release → start file3
                                      *** file2 AND file3 both running ***

    Fix: inside the lock we bail out if _current_file_bulk is no longer our id.
    """
    global _current_file_bulk
    next_id    = None
    should_act = False

    with _file_queue_lock:
        print(f"[QUEUE] _advance called by {finished_bulk_id} | CURRENT={_current_file_bulk} | QUEUE={list(_file_queue_list)}")

        # Guard: only act if we are still the registered current file.
        # If _enqueue_file already claimed the slot for a new file, leave it alone.
        if _current_file_bulk != finished_bulk_id:
            print(f"[QUEUE] _advance SKIPPED — current is already {_current_file_bulk}, not us ({finished_bulk_id})")
            return

        should_act = True
        # Pop next, skipping duplicates of already-completed/stopped jobs
        while not _file_queue.empty():
            candidate = _file_queue.get()
            if candidate in _file_queue_list:
                _file_queue_list.remove(candidate)
            job_status = bulk_jobs.get(candidate, {}).get('status', '')
            if job_status in ('completed', 'stopped', 'failed'):
                print(f"[QUEUE] Skipping already-{job_status} duplicate: {candidate}")
                continue
            job_total = bulk_jobs.get(candidate, {}).get('total', -1)
            if job_total == 0:
                bulk_jobs[candidate]['status'] = 'completed'
                _save_bulk_jobs()
                print(f"[QUEUE] Skipping zero-target job: {candidate}")
                continue
            next_id = candidate
            break
        if next_id:
            _current_file_bulk = next_id          # hand off ownership
            print(f"[QUEUE] Handing off to next file: {next_id}")
        else:
            _current_file_bulk = None             # nobody waiting — go idle
            print(f"[QUEUE] Queue empty — going idle")

    # Heavy work (socketio + thread creation) happens OUTSIDE the lock
    if should_act:
        _emit_file_queue_update()
        if next_id:
            _start_bulk_job(next_id)


def _enqueue_file(bulk_id):
    """Start the bulk job immediately if the system is idle, otherwise queue it.

    Invariant: _current_file_bulk is set to the running file's id for the entire
    duration of that file's execution.  It is ONLY changed:
      • here (when we claim an idle slot or queue the file)
      • in _advance_file_queue (when ownership is handed to the next file)
      • in stop_all_scans (emergency stop)

    _start_bulk_job is NEVER called from anywhere else.
    """
    global _current_file_bulk
    should_start = False

    with _file_queue_lock:
        print(f"[QUEUE] _enqueue {bulk_id} | CURRENT={_current_file_bulk} | QUEUE={list(_file_queue_list)}")

        if _current_file_bulk is None:
            # System is idle — claim the slot immediately
            _current_file_bulk = bulk_id
            should_start = True
            print(f"[QUEUE] Slot free — starting {bulk_id} immediately")
        else:
            # Another file is running — add to the waiting list
            _file_queue.put(bulk_id)
            _file_queue_list.append(bulk_id)
            bulk_jobs[bulk_id]['status'] = 'queued'
            print(f"[QUEUE] {bulk_id} queued behind {_current_file_bulk} | pending={list(_file_queue_list)}")

    # Heavy work OUTSIDE the lock — no risk of holding lock during socketio/thread calls
    _emit_file_queue_update()
    if should_start:
        _start_bulk_job(bulk_id)


@app.route('/api/bulk-scan/start', methods=['POST'])
def start_bulk_scan():
    """Accept a list of targets; queue the file and run with sliding-window concurrency."""
    global _stop_all_active
    _stop_all_active = False  # Explicit user action resets the stop-all flag
    try:
        data     = request.json
        targets  = data.get('targets', [])
        profile  = data.get('profile', 'standard')
        modules  = data.get('modules', [])
        skip_existing     = data.get('skip_existing', True)
        original_filename = data.get('original_filename', '')
        # Batch size: how many scans run concurrently (1–200, default 100)
        batch_size = max(1, min(200, int(data.get('batch_size', 100))))
        idor_config = {
            'idor_mode':        data.get('idor_mode', 'passive'),
            'idor_cookie_a':    data.get('idor_cookie_a', ''),
            'idor_cookie_b':    data.get('idor_cookie_b', ''),
            'idor_header_a':    data.get('idor_header_a', ''),
            'idor_header_b':    data.get('idor_header_b', ''),
            'owasp_categories': data.get('owasp_categories', []),
            'owasp_payloads':   data.get('owasp_payloads', {}),
            'auto_pentest':     data.get('auto_pentest', False),
        }

        # Audit profile (Q1/Q2/…) this whole file/batch belongs to.
        _requested_profile_id = (data.get('audit_profile_id') or '').strip() or None
        _ap = _get_audit_profile(_requested_profile_id) if _requested_profile_id else _default_audit_profile()
        audit_profile_id    = _ap['id']    if _ap else None
        audit_profile_label = _ap['label'] if _ap else None

        if not targets:
            return jsonify({'success': False, 'error': 'No targets provided'}), 400

        # Deduplicate targets preserving order
        seen = set()
        targets = [t for t in targets if t and not (t in seen or seen.add(t))]

        # If skip_existing: compare full normalized URL (scheme+host+path),
        # so same IP with a different URL/domain is treated as a new target.
        skipped = []
        if skip_existing:
            with _scanned_hosts_lock:
                already_scanned = set(_scanned_hosts_cache)
            filtered = []
            for t in targets:
                if _norm_target(t) in already_scanned:
                    skipped.append(t)
                else:
                    filtered.append(t)
            targets = filtered
            # If ALL targets already scanned, return immediately with clear message
            if not targets:
                return jsonify({
                    'success':  True,
                    'bulk_id':  None,
                    'total':    0,
                    'skipped':  len(skipped),
                    'all_skipped': True,
                    'message':  f'All {len(skipped)} targets already scanned. Uncheck "Skip already-scanned" to re-scan.',
                })

        bulk_id = f"bulk_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}"

        # Per-target queue items — used for live queue visualization
        queue_items = [
            {'index': i, 'target': t, 'status': 'waiting', 'scan_id': None}
            for i, t in enumerate(targets)
        ]

        bulk_jobs[bulk_id] = {
            'id':                bulk_id,
            'targets':           targets,
            'profile':           profile,
            'modules':           modules,
            'idor_config':       idor_config,
            'total':             len(targets),
            'done':              0,
            'skipped':           skipped,
            'errors':            [],
            'scan_ids':          [],
            'status':            'queued',   # will become 'running' when _start_bulk_job fires
            'started':           datetime.now().isoformat(),
            'original_filename': original_filename,
            'queue_items':       queue_items,
            'batch_size':        batch_size,
            'audit_profile_id':    audit_profile_id,
            'audit_profile_label': audit_profile_label,
        }

        # Track in file upload history
        _start_iso = datetime.now().isoformat()
        fh_entry = {
            'filename':      original_filename or 'manual_input',
            'upload_time':   _start_iso,
            'bulk_id':       bulk_id,
            'targets_count': len(targets),
            'status':        'queued',
            'start_time':    _start_iso,
            'end_time':      None,
            'duration':      None,
            'audit_profile_id':    audit_profile_id,
            'audit_profile_label': audit_profile_label,
        }
        file_upload_history.append(fh_entry)

        stop_evt = threading.Event()
        stop_events[bulk_id] = stop_evt

        # Enqueue: starts immediately if idle, otherwise waits behind current file
        _enqueue_file(bulk_id)
        _save_bulk_jobs()

        return jsonify({
            'success':  True,
            'bulk_id':  bulk_id,
            'total':    len(targets),
            'skipped':  len(skipped),
            'queued':   bulk_jobs[bulk_id]['status'] == 'queued',
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


_JOB_INTERNAL_KEYS = {'_dispatch_new', '_extra_threads', 'idor_config'}

def _serialise_job(job):
    """Return a JSON-safe copy of a bulk job dict (drops callable/thread fields)."""
    return {k: v for k, v in job.items() if k not in _JOB_INTERNAL_KEYS}


@app.route('/api/bulk-scan/<bulk_id>/status')
def bulk_scan_status(bulk_id):
    job = bulk_jobs.get(bulk_id)
    if not job:
        return jsonify({'success': False, 'error': 'Bulk job not found'}), 404
    return jsonify({'success': True, **_serialise_job(job)})


@app.route('/api/bulk-scan/<bulk_id>/stop', methods=['POST'])
def stop_bulk_scan(bulk_id):
    if bulk_id in stop_events:
        stop_events[bulk_id].set()
        if bulk_id in bulk_jobs:
            bulk_jobs[bulk_id]['status'] = 'stopped'
        return jsonify({'success': True})
    return jsonify({'success': False, 'error': 'Bulk job not found'}), 404


@app.route('/api/bulk-scan/<bulk_id>/resume', methods=['POST'])
def resume_bulk_scan(bulk_id):
    """Create a new bulk job from the unfinished targets of a stopped/failed job."""
    job = bulk_jobs.get(bulk_id)
    if not job:
        return jsonify({'success': False, 'error': 'Bulk job not found'}), 404
    if job.get('status') not in ('stopped', 'failed', 'completed'):
        return jsonify({'success': False, 'error': 'Job is still running — stop it first'}), 400

    # Collect targets that did NOT finish successfully
    queue_items = job.get('queue_items', [])
    targets_all = job.get('targets', [])
    done_statuses = {'completed', 'failed'}  # don't re-scan these

    remaining = []
    for qi in queue_items:
        if qi.get('status') not in done_statuses:
            t = targets_all[qi['index']] if qi['index'] < len(targets_all) else None
            if t:
                remaining.append(t)

    if not remaining:
        return jsonify({'success': False, 'error': 'No remaining targets — all done or failed'}), 400

    # Create a new bulk job for the remaining targets
    new_bulk_id = f"bulk_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}_resume"
    orig_fname  = job.get('original_filename', '')
    # Prefix filename with "resume_" so user can distinguish it
    resume_fname = f"resume_{orig_fname}" if orig_fname else 'resume_scan.txt'

    new_queue_items = [
        {'index': i, 'target': t, 'status': 'waiting', 'scan_id': None}
        for i, t in enumerate(remaining)
    ]

    bulk_jobs[new_bulk_id] = {
        'id':                new_bulk_id,
        'targets':           remaining,
        'profile':           job.get('profile', 'standard'),
        'modules':           job.get('modules', []),
        'idor_config':       job.get('idor_config', {}),
        'total':             len(remaining),
        'done':              0,
        'skipped':           [],
        'errors':            [],
        'scan_ids':          [],
        'status':            'queued',
        'started':           datetime.now().isoformat(),
        'original_filename': resume_fname,
        'resumed_from':      bulk_id,
        'queue_items':       new_queue_items,
        'batch_size':        job.get('batch_size', 100),
    }

    stop_evt = threading.Event()
    stop_events[new_bulk_id] = stop_evt

    _start_iso = datetime.now().isoformat()
    file_upload_history.append({
        'filename':      resume_fname,
        'upload_time':   _start_iso,
        'bulk_id':       new_bulk_id,
        'targets_count': len(remaining),
        'status':        'queued',
        'start_time':    _start_iso,
        'end_time':      None,
        'duration':      None,
    })

    _enqueue_file(new_bulk_id)

    return jsonify({
        'success':       True,
        'new_bulk_id':   new_bulk_id,
        'resumed_from':  bulk_id,
        'remaining':     len(remaining),
        'original_total': job.get('total', 0),
    })


@app.route('/api/bulk-scan/<bulk_id>/add-targets', methods=['POST'])
def bulk_scan_add_targets(bulk_id):
    """Append more targets into an existing running queue."""
    job = bulk_jobs.get(bulk_id)
    if not job:
        return jsonify({'success': False, 'error': 'Bulk job not found'}), 404
    if job.get('status') not in ('running',):
        return jsonify({'success': False, 'error': f"Job is {job.get('status')} — can only add to a running queue"}), 400

    dispatch = job.get('_dispatch_new')
    if not dispatch:
        return jsonify({'success': False, 'error': 'Queue dispatcher not available'}), 500

    data     = request.json or {}
    new_targets       = data.get('targets', [])
    added_filename    = data.get('original_filename', '')

    if not new_targets:
        return jsonify({'success': False, 'error': 'No targets provided'}), 400

    # Deduplicate against already-queued targets
    existing = {qi['target'] for qi in job.get('queue_items', [])}
    added = []
    skipped = []
    for t in new_targets:
        if not t:
            continue
        is_valid, normalized = utils.validate_url(t)
        if not is_valid:
            skipped.append(t)
            continue
        if normalized in existing:
            skipped.append(t)
            continue
        existing.add(normalized)
        added.append((t, normalized))

    if not added:
        return jsonify({'success': False, 'error': 'All targets already in queue or invalid'}), 400

    # Append queue items and dispatch
    for raw_t, normalized in added:
        item_idx = len(job['queue_items'])
        job['queue_items'].append({
            'index':   item_idx,
            'target':  normalized,
            'status':  'waiting',
            'scan_id': None,
        })
        job['total'] += 1
        dispatch(normalized, item_idx)

    # Record in file upload history
    file_upload_history.append({
        'filename':      added_filename or 'added_to_queue',
        'upload_time':   datetime.now().isoformat(),
        'bulk_id':       bulk_id,
        'targets_count': len(added),
        'status':        'running',
        'start_time':    datetime.now().isoformat(),
        'end_time':      None,
        'duration':      None,
    })

    socketio.emit('queue_update', {'bulk_id': bulk_id, 'items': job['queue_items']})
    return jsonify({'success': True, 'added': len(added), 'skipped': len(skipped)})


@app.route('/api/bulk-scans')
def list_bulk_scans():
    return jsonify({'success': True, 'bulk_jobs': [_serialise_job(j) for j in bulk_jobs.values()]})


@app.route('/api/bulk-scan/<bulk_id>/delete', methods=['POST'])
def delete_bulk_scan(bulk_id):
    """Remove a stopped/incomplete bulk job entry from the in-memory list."""
    job = bulk_jobs.get(bulk_id)
    if not job:
        return jsonify({'success': False, 'error': 'Bulk job not found'}), 404
    if job.get('status') == 'running':
        return jsonify({'success': False, 'error': 'Cannot delete a running job — stop it first'}), 400
    bulk_jobs.pop(bulk_id, None)
    stop_events.pop(bulk_id, None)
    return jsonify({'success': True})


@app.route('/api/file-queue')
def get_file_queue():
    """Return the current file-level queue state for polling fallback."""
    pending = []
    for bid in list(_file_queue_list):
        job = bulk_jobs.get(bid, {})
        pending.append({
            'bulk_id':       bid,
            'filename':      job.get('original_filename', 'unknown'),
            'targets_count': job.get('total', 0),
            'status':        'queued',
        })
    current_info = None
    if _current_file_bulk and _current_file_bulk in bulk_jobs:
        job = bulk_jobs[_current_file_bulk]
        current_info = {
            'bulk_id':       _current_file_bulk,
            'filename':      job.get('original_filename', 'unknown'),
            'targets_count': job.get('total', 0),
            'done':          job.get('done', 0),
            'status':        job.get('status', 'running'),
        }
    return jsonify({'success': True, 'current': current_info, 'pending': pending})


# ---------------------------------------------------------------------------
# Stop-all, dashboard stats, file upload history
# ---------------------------------------------------------------------------

@app.route('/api/scan/stop-all', methods=['POST'])
def stop_all_scans():
    """Stop every running and queued scan immediately."""
    global _stop_all_active
    _stop_all_active = True
    stopped_count = 0

    # Signal every known stop event (covers both scans and bulk jobs)
    for evt in list(stop_events.values()):
        evt.set()

    # Mark all running scans as stopped
    for scan in active_scans.values():
        if scan.get('status') == 'running':
            scan['status'] = 'stopped'
            stopped_count += 1

    # Mark all running/queued bulk jobs as stopped + their waiting queue items
    for job in bulk_jobs.values():
        if job.get('status') in ('running', 'queued'):
            job['status'] = 'stopped'
        for qi in job.get('queue_items', []):
            if qi.get('status') == 'waiting':
                qi['status'] = 'stopped'

    # Clear the file-level queue
    global _current_file_bulk
    with _file_queue_lock:
        while not _file_queue.empty():
            try:
                _file_queue.get_nowait()
            except Exception:
                pass
        _file_queue_list.clear()
        _current_file_bulk = None
    _emit_file_queue_update()

    # Update file upload history entries
    for entry in file_upload_history:
        if entry.get('status') in ('running', 'queued'):
            entry['status'] = 'stopped'

    socketio.emit('all_scans_stopped', {'stopped_count': stopped_count})
    return jsonify({'success': True, 'stopped_count': stopped_count})


@app.route('/api/scan/reset-stop', methods=['POST'])
def reset_stop_all():
    """Clear the stop-all flag so new scans can start."""
    global _stop_all_active
    _stop_all_active = False
    return jsonify({'success': True})


@app.route('/api/dashboard-stats')
def dashboard_stats():
    """Combined: live scan dashboard stats + aggregate report metrics."""
    # ── Live scan counts ────────────────────────────────────────────────────
    running   = sum(1 for s in active_scans.values() if s.get('status') == 'running')
    completed = sum(1 for s in active_scans.values() if s.get('status') == 'completed')
    failed    = sum(1 for s in active_scans.values() if s.get('status') == 'failed')
    stopped   = sum(1 for s in active_scans.values() if s.get('status') == 'stopped')

    # Count items still waiting in all active bulk queues
    queued = 0
    for job in bulk_jobs.values():
        if job.get('status') == 'running':
            queued += sum(1 for qi in job.get('queue_items', [])
                          if qi.get('status') == 'waiting')

    # First running scan (for "Current Scan" display)
    current_scan = None
    for scan in active_scans.values():
        if scan.get('status') == 'running':
            current_scan = {
                'id':      scan['id'],
                'target':  scan['target'],
                'profile': scan.get('profile', ''),
            }
            break

    # ── Aggregate finding metrics from disk reports ────────────────────────
    reports = _load_all_reports()
    total_findings = critical_count = fp_count = tp_count = un_count = 0
    for rpt in reports:
        for f in rpt.get('findings', []):
            total_findings += 1
            if f.get('severity', '').lower() == 'critical':
                critical_count += 1
            vs = f.get('validation_status', 'unverified')
            if vs == 'false_positive':   fp_count += 1
            elif vs == 'true_positive':  tp_count += 1
            else:                        un_count += 1
    for scan in active_scans.values():
        if scan.get('status') == 'running':
            fp_count += scan.get('false_positive_count', 0)
            tp_count += scan.get('true_positive_count', 0)
            un_count += scan.get('unverified_count', 0)

    return jsonify({
        'success':         True,
        # Live dashboard fields
        'running':         running,
        'queued':          queued,
        'completed':       completed,
        'failed':          failed,
        'stopped':         stopped,
        'current_scan':    current_scan,
        'stop_all_active': _stop_all_active,
        # Legacy fields used by existing refreshGlobalStats()
        'active_scans':    running,
        'total_scans':     len(scan_history),
        'total_findings':  total_findings,
        'critical':        critical_count,
        'false_positives': fp_count,
        'true_positives':  tp_count,
        'unverified':      un_count,
    })


@app.route('/api/file-history')
def api_file_history():
    """Return uploaded file history (most recent first, deduplicated by bulk_id)."""
    seen_bulk = set()
    deduped = []
    for entry in reversed(file_upload_history):
        bid = entry.get('bulk_id')
        if bid and bid in seen_bulk:
            continue
        if bid:
            seen_bulk.add(bid)
        # Enrich with live bulk job progress
        enriched = dict(entry)
        if bid and bid in bulk_jobs:
            job = bulk_jobs[bid]
            enriched['done']  = job.get('done', 0)
            enriched['total'] = job.get('total', entry.get('targets_count', 0))
            # Sync status from live job
            enriched['status'] = job.get('status', entry.get('status'))
        deduped.append(enriched)
    return jsonify({'success': True, 'history': deduped})


@app.route('/api/scans')
def get_scans():
    return jsonify({
        'success': True,
        'active_scans': list(active_scans.values()),
        'scan_history': scan_history[-2000:],
    })


@app.route('/reports')
def reports_list():
    base_dir = Path(__file__).parent.parent
    reports_dir = base_dir / 'reports'
    reports = []

    if reports_dir.exists():
        for report_dir in sorted(reports_dir.iterdir(), reverse=True):
            if report_dir.is_dir():
                html_report = report_dir / 'report.html'
                json_report = report_dir / 'report.json'

                # Parse target + timestamp from dir name: "host_YYYYMMDD_HHMMSS"
                dir_parts = report_dir.name.rsplit('_', 2)
                parsed_target = dir_parts[0].replace('_', '.') if len(dir_parts) == 3 else report_dir.name

                report_info = {
                    'name':      report_dir.name,
                    'path':      str(report_dir),
                    'has_html':  html_report.exists(),
                    'has_json':  json_report.exists(),
                    'timestamp': datetime.fromtimestamp(report_dir.stat().st_mtime).isoformat(),
                    'target':    parsed_target,
                    'profile':   None,
                    'findings_count': None,
                }

                if json_report.exists():
                    try:
                        with open(json_report) as f:
                            data = json.load(f)
                            report_info['target'] = data.get('target') or parsed_target
                            report_info['profile'] = data.get('profile')
                            report_info['findings_count'] = len(data.get('findings', []))
                    except Exception:
                        pass

                reports.append(report_info)

    return render_template('reports.html', reports=reports)


@app.route('/reports/<path:report_name>')
def view_report(report_name):
    base_dir = Path(__file__).parent.parent
    report_path = base_dir / 'reports' / report_name / 'report.html'
    if report_path.exists():
        return send_file(str(report_path))
    return "Report not found", 404


@app.route('/reports/<path:report_name>/pentest')
def view_pentest_report(report_name):
    base_dir = Path(__file__).parent.parent
    report_path = base_dir / 'reports' / report_name / 'pentest_report.html'
    if report_path.exists():
        return send_file(str(report_path))
    return "Pentest report not found — run scan with Auto Pentest Mode enabled", 404


@app.route('/reports/<path:report_name>/pdf')
def report_pdf(report_name):
    """Generate a PDF version of the pentest report via WeasyPrint.
    ?tp_only=1  — include only true_positive findings."""
    tp_only  = request.args.get('tp_only', '0') == '1'
    base_dir = Path(__file__).parent.parent
    json_path = base_dir / 'reports' / report_name / 'report.json'

    if not json_path.exists():
        return jsonify({'error': 'Report not found'}), 404

    try:
        scan_data = json.loads(json_path.read_text(encoding='utf-8'))
    except Exception as e:
        return jsonify({'error': f'Could not load report: {e}'}), 500

    try:
        from weasyprint import HTML as WP_HTML
        from core.pentest_report import generate as gen_report
        html_str  = gen_report(scan_data, tp_only=tp_only)
        pdf_bytes = WP_HTML(string=html_str, base_url=str(base_dir)).write_pdf()
        suffix    = '_verified' if tp_only else ''
        fname     = f'pentest_report{suffix}_{report_name}.pdf'
        return Response(
            pdf_bytes,
            mimetype='application/pdf',
            headers={'Content-Disposition': f'attachment; filename="{fname}"'},
        )
    except ImportError:
        return jsonify({'error': 'WeasyPrint is not installed. Run: pip install weasyprint'}), 503
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/reports/<path:report_name>/json')
def view_report_json(report_name):
    base_dir = Path(__file__).parent.parent
    report_path = base_dir / 'reports' / report_name / 'report.json'
    if report_path.exists():
        return send_file(str(report_path))
    return jsonify({'error': 'Report not found'}), 404


@app.route('/api/modules')
def get_modules():
    modules = [
        # Core checks
        {'id': 'security_headers',   'name': 'Security Headers',    'description': 'Analyse HTTP security headers',              'category': 'Core',         'status': 'stable'},
        {'id': 'info_disclosure',    'name': 'Info Disclosure',      'description': 'Detect leaked info (server, debug, paths)',   'category': 'Core',         'status': 'stable'},
        {'id': 'ssl_tls',            'name': 'SSL/TLS',              'description': 'Certificates, weak ciphers, protocol issues', 'category': 'Core',         'status': 'stable'},
        {'id': 'cors_check',         'name': 'CORS Check',           'description': 'Cross-Origin misconfiguration testing',       'category': 'Core',         'status': 'stable'},
        # Recon & discovery
        {'id': 'subdomain_discovery','name': 'Subdomain Discovery',  'description': 'subfinder + amass + crt.sh + dnsx',          'category': 'Recon',        'status': 'stable'},
        {'id': 'exposure_scan',      'name': 'Exposure Scan',        'description': 'Port scan + HTTP probe (Shodan-free)',        'category': 'Recon',        'status': 'stable'},
        {'id': 'directory_enum',     'name': 'Directory Enum',       'description': 'dirsearch — HTTP 200 OK results only',       'category': 'Recon',        'status': 'stable'},
        # Vulnerability scanning
        {'id': 'vulnerability_scan', 'name': 'Vuln Scan',            'description': 'nuclei CVEs + misconfig templates',          'category': 'Vulns',        'status': 'stable'},
        {'id': 'injection_tests',    'name': 'Injection Tests',      'description': 'SQLMap, Dalfox (SQLi + XSS)',                 'category': 'Vulns',        'status': 'stable'},
        {'id': 'nmap_scan',          'name': 'Port Scan (nmap)',      'description': 'Service version + script scanning',          'category': 'Vulns',        'status': 'stable'},
        {'id': 'openvas_scan',       'name': 'OpenVAS Deep Scan',    'description': 'Full OpenVAS/GVM vulnerability scan',         'category': 'Vulns',        'status': 'stable'},
        # Application
        {'id': 'js_analysis',        'name': 'JS Analysis',          'description': 'Secrets, endpoints, outdated libs in JS',    'category': 'Application',  'status': 'stable'},
        {'id': 'api_security',       'name': 'API Security',         'description': 'API endpoint testing',                       'category': 'Application',  'status': 'stable'},
        {'id': 'api_discovery',      'name': 'API Discovery',        'description': 'katana crawl + swagger/GraphQL probe',       'category': 'Application',  'status': 'stable'},
        {'id': 'wordpress_scan',     'name': 'WordPress Scan',       'description': 'wpscan + manual WP checks',                  'category': 'Application',  'status': 'stable'},
        # Credentials
        {'id': 'default_creds',      'name': 'Default Credentials',  'description': 'Test common admin/panel default passwords',  'category': 'Credentials',  'status': 'stable'},
        # OSINT
        {'id': 'takeover_detection', 'name': 'Subdomain Takeover',   'description': 'nuclei takeover + CNAME fingerprint check',  'category': 'OSINT',        'status': 'stable'},
        {'id': 'github_secrets',     'name': 'GitHub Secret Leaks',  'description': 'trufflehog + GitHub code search',            'category': 'OSINT',        'status': 'stable'},
        {'id': 'cloud_exposure',     'name': 'Cloud Bucket Exposure', 'description': 'S3, GCS, Azure, DigitalOcean bucket probe',  'category': 'OSINT',        'status': 'stable'},
        {'id': 'google_dork',        'name': 'Google Dorking',       'description': '26 automated dorks via googlesearch-python', 'category': 'OSINT',        'status': 'stable'},
        # IDOR
        {'id': 'idor_scan',          'name': 'IDOR Detection',        'description': 'katana+gau+waybackurls endpoint discovery + ID fuzzing + response diffing', 'category': 'Vulns', 'status': 'stable'},
        # OWASP Top 10
        {'id': 'owasp_scan',         'name': 'OWASP Top 10',          'description': 'A01-A10 full coverage: SSTI, XXE, CMDI, LDAP, SSRF, JWT attacks, path traversal, misconfig', 'category': 'Vulns', 'status': 'stable'},
    ]
    return jsonify({'success': True, 'modules': modules})


@app.route('/settings')
def settings():
    return render_template('settings.html')


# ---------------------------------------------------------------------------
# Visualizations
# ---------------------------------------------------------------------------

def _load_all_reports():
    """Return list of report dicts loaded from reports/*.json files."""
    base_dir = Path(__file__).parent.parent
    reports_dir = base_dir / 'reports'
    reports = []
    if not reports_dir.exists():
        return reports
    for rdir in sorted(reports_dir.iterdir(), reverse=True):
        if not rdir.is_dir():
            continue
        jf = rdir / 'report.json'
        if not jf.exists():
            continue
        try:
            with open(jf) as f:
                data = json.load(f)
            data['_name'] = rdir.name
            reports.append(data)
        except Exception:
            pass
    return reports


def _severity_counts(findings):
    counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
    for f in findings:
        s = f.get('severity', 'info').lower()
        if s in counts:
            counts[s] += 1
    return counts


def _risk_score(counts):
    weights = {'critical': 10, 'high': 7, 'medium': 5, 'low': 2, 'info': 1}
    return sum(counts.get(s, 0) * w for s, w in weights.items())


def _extract_domain(target):
    if not target:
        return ''
    try:
        parsed = urlparse(target if '://' in target else 'https://' + target)
        return parsed.hostname or target
    except Exception:
        return target


@app.route('/visualizations')
def visualizations():
    return render_template('visualizations.html', audit_profiles=_load_audit_profiles())


@app.route('/api/visualizations')
def api_visualizations():
    """Return aggregated stats across all reports, optionally filtered by domain
    and/or audit profile (Q1/Q2/…) — so a profile's dashboard never mixes other
    quarters' data in."""
    domain_filter = request.args.get('domain', '').strip()
    profile_filter = request.args.get('audit_profile_id', '').strip()
    all_reports = _load_all_reports()

    def _matches(rpt):
        if domain_filter and _extract_domain(rpt.get('target', '')) != domain_filter:
            return False
        if profile_filter and rpt.get('audit_profile_id') != profile_filter:
            return False
        return True

    reports = [r for r in all_reports if _matches(r)]

    result = []
    for rpt in reports:
        findings = rpt.get('findings', [])
        counts = _severity_counts(findings)
        # module breakdown
        module_counts = {}
        for f in findings:
            m = f.get('module', 'unknown') or 'unknown'
            module_counts[m] = module_counts.get(m, 0) + 1
        result.append({
            'name': rpt['_name'],
            'target': rpt.get('target', ''),
            'domain': _extract_domain(rpt.get('target', '')),
            'profile': rpt.get('profile', ''),
            'audit_profile_id': rpt.get('audit_profile_id', ''),
            'audit_profile_label': rpt.get('audit_profile_label', ''),
            'start_time': rpt.get('start_time', ''),
            'duration': rpt.get('duration', 0),
            'findings_count': len(findings),
            'severity_counts': counts,
            'module_counts': module_counts,
            'risk_score': _risk_score(counts),
        })

    # Aggregate totals (same filtered set)
    all_findings_flat = [f for rpt in reports for f in rpt.get('findings', [])]
    totals = _severity_counts(all_findings_flat)
    # Domain dropdown scoped to the profile (if any) but not to the domain filter itself
    domain_scope = [r for r in all_reports if not profile_filter or r.get('audit_profile_id') == profile_filter]
    domains = sorted({_extract_domain(r.get('target','')) for r in domain_scope if r.get('target')})

    return jsonify({
        'success': True,
        'reports': result,
        'domains': domains,
        'totals': totals,
        'risk_score': _risk_score(totals),
    })


@app.route('/api/visualizations/<path:report_name>/findings')
def api_viz_findings(report_name):
    """Return findings for a specific report, optionally filtered by severity."""
    severity_filter = request.args.get('severity', '').strip().lower()
    base_dir = Path(__file__).parent.parent
    jf = base_dir / 'reports' / report_name / 'report.json'
    if not jf.exists():
        return jsonify({'success': False, 'error': 'Report not found'}), 404
    try:
        with open(jf) as f:
            data = json.load(f)
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

    findings = data.get('findings', [])
    if severity_filter and severity_filter != 'all':
        findings = [f for f in findings if f.get('severity', '').lower() == severity_filter]

    return jsonify({'success': True, 'findings': findings, 'count': len(findings)})


@app.route('/api/reports/<path:report_name>/download-csv/<filename>')
def download_ip_range_csv(report_name, filename):
    """Download an auto-saved IP range CSV from a report folder."""
    base_dir = Path(__file__).parent.parent
    csv_path = base_dir / 'reports' / report_name / filename
    if not csv_path.exists():
        return jsonify({'error': 'CSV not found'}), 404
    return send_file(str(csv_path), mimetype='text/csv',
                     as_attachment=True, download_name=filename)


@app.route('/api/visualizations/<path:report_name>/export/<fmt>')
def api_viz_export(report_name, fmt):
    """Export report findings as csv, json, or html."""
    base_dir = Path(__file__).parent.parent
    jf = base_dir / 'reports' / report_name / 'report.json'
    if not jf.exists():
        return jsonify({'error': 'Report not found'}), 404

    with open(jf) as f:
        data = json.load(f)

    findings = data.get('findings', [])
    target   = data.get('target', report_name)

    if fmt == 'json':
        return Response(
            json.dumps({'target': target, 'findings': findings}, indent=2),
            mimetype='application/json',
            headers={'Content-Disposition': f'attachment; filename="{report_name}.json"'}
        )

    if fmt == 'csv':
        def _extract_url(finding):
            """Extract a clean URL from the finding — checks dedicated url
            field first, then parses it out of the description if present."""
            # 1. Dedicated url field
            if finding.get('url'):
                return finding['url']
            # 2. Parse "URL: <url>" pattern from description
            desc = finding.get('description', '')
            m = re.search(r'URL:\s*(https?://\S+)', desc)
            if m:
                return m.group(1).rstrip('|').strip()
            # 3. Bare URL anywhere in description
            m = re.search(r'https?://[^\s|,]+', desc)
            if m:
                return m.group(0).strip()
            return ''

        def _clean_description(finding):
            """Return description with the 'URL: <url>' prefix removed so
            it doesn't duplicate what is now in the url column."""
            desc = finding.get('description', '')
            # Remove leading "URL: <url> | " or "URL: <url>\n"
            desc = re.sub(r'^URL:\s*https?://\S+\s*\|?\s*', '', desc).strip()
            return desc

        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(['severity', 'title', 'url', 'description', 'module', 'timestamp'])
        for f in findings:
            writer.writerow([
                f.get('severity', ''),
                f.get('title', ''),
                _extract_url(f),
                _clean_description(f),
                f.get('module', ''),
                f.get('timestamp', ''),
            ])
        return Response(
            out.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': f'attachment; filename="{report_name}.csv"'}
        )

    if fmt == 'html':
        sev_colors = {'critical': '#ef4444', 'high': '#f97316',
                      'medium': '#eab308', 'low': '#3b82f6', 'info': '#6b7280'}
        counts = _severity_counts(findings)
        rows = ''
        for f in sorted(findings, key=lambda x: ['critical','high','medium','low','info'].index(
                x.get('severity','info').lower()) if x.get('severity','info').lower() in
                ['critical','high','medium','low','info'] else 5):
            s   = f.get('severity', 'info').lower()
            col = sev_colors.get(s, '#6b7280')
            rows += (f'<tr><td><span style="color:{col};font-weight:700">{s.upper()}</span></td>'
                     f'<td>{f.get("title","")}</td>'
                     f'<td style="color:#555;font-size:12px">{f.get("module","")}</td>'
                     f'<td style="color:#555;font-size:12px">{(f.get("description","") or "")[:120]}</td></tr>\n')
        html = f"""<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>Report: {target}</title>
<style>body{{font-family:system-ui,sans-serif;padding:40px;background:#f5f7fb;color:#1e1e3a}}
h1{{color:#7c3aed}}table{{width:100%;border-collapse:collapse;margin-top:20px;background:#fff;border-radius:10px;overflow:hidden;box-shadow:0 1px 6px rgba(0,0,0,.08)}}
th{{padding:10px 14px;background:#f0f2f8;font-size:12px;text-transform:uppercase;letter-spacing:.5px;text-align:left}}
td{{padding:10px 14px;border-bottom:1px solid #e5e7eb;font-size:13px}}</style></head>
<body><h1>Security Report</h1><p><b>Target:</b> {target}</p>
<p><b>Total Findings:</b> {len(findings)} — Critical: {counts['critical']}, High: {counts['high']}, Medium: {counts['medium']}, Low: {counts['low']}, Info: {counts['info']}</p>
<table><tr><th>Severity</th><th>Title</th><th>Module</th><th>Description</th></tr>
{rows}</table></body></html>"""
        return Response(
            html, mimetype='text/html',
            headers={'Content-Disposition': f'attachment; filename="{report_name}.html"'}
        )

    return jsonify({'error': f'Unknown format: {fmt}'}), 400


@app.route('/api/tools')
def get_tools():
    tools = {
        'scanning': [
            {'name': 'Nuclei',    'command': 'nuclei -version',   'category': 'Vulnerability Scanner'},
            {'name': 'Nikto',     'command': 'nikto -Version',    'category': 'Web Server Scanner'},
            {'name': 'WPScan',    'command': 'wpscan --version',  'category': 'WordPress Scanner'},
        ],
        'fuzzing': [
            {'name': 'ffuf',        'command': 'ffuf -V',              'category': 'Web Fuzzer'},
            {'name': 'Gobuster',    'command': 'gobuster version',     'category': 'Directory Brute-forcer'},
            {'name': 'Feroxbuster', 'command': 'feroxbuster --version','category': 'Content Discovery'},
            {'name': 'wfuzz',       'command': 'wfuzz --version',      'category': 'Web Fuzzer'},
            {'name': 'Dirsearch',   'command': 'python3 -m dirsearch --version', 'category': 'Path Scanner'},
        ],
        'injection': [
            {'name': 'SQLMap',  'command': 'sqlmap --version',  'category': 'SQL Injection'},
            {'name': 'Dalfox',  'command': 'dalfox version',    'category': 'XSS Scanner'},
            {'name': 'XSStrike','command': 'xsstrike --version','category': 'XSS Detection'},
            {'name': 'Commix',  'command': 'commix --version',  'category': 'Command Injection'},
        ],
        'recon': [
            {'name': 'Subfinder',    'command': 'subfinder -version',       'category': 'Subdomain Enum'},
            {'name': 'Amass',        'command': 'amass version',            'category': 'Subdomain Enum'},
            {'name': 'dnsx',         'command': 'dnsx -version',            'category': 'DNS Resolver'},
            {'name': 'naabu',        'command': 'naabu -version',           'category': 'Port Scanner'},
            {'name': 'httpx',        'command': 'httpx -version',           'category': 'HTTP Probe'},
            {'name': 'Katana',       'command': 'katana -version',          'category': 'Web Crawler'},
            {'name': 'waybackurls',  'command': 'waybackurls -h',           'category': 'URL Archiver'},
            {'name': 'gau',          'command': 'gau --version',            'category': 'URL Fetcher'},
            {'name': 'trufflehog',   'command': 'trufflehog --version',     'category': 'Secret Scanner'},
            {'name': 'cloud-enum',   'command': 'cloud_enum --version',     'category': 'Cloud Enum'},
        ],
        'ssl': [
            {'name': 'testssl.sh', 'command': 'testssl.sh --version', 'category': 'SSL/TLS Testing'},
            {'name': 'SSLyze',     'command': 'sslyze --version',     'category': 'SSL Analyzer'},
        ],
        'javascript': [
            {'name': 'LinkFinder',   'command': 'linkfinder --help',   'category': 'JS Endpoint Finder'},
            {'name': 'SecretFinder', 'command': 'secretfinder --help', 'category': 'Secret Detection'},
            {'name': 'retire.js',    'command': 'retire --version',    'category': 'Vuln JS Detection'},
        ],
        'misc': [
            {'name': 'Arjun',      'command': 'arjun --version',      'category': 'Parameter Discovery'},
            {'name': 'CORScanner', 'command': 'cors-scanner --version','category': 'CORS Testing'},
            {'name': 'git-dumper', 'command': 'git-dumper --help',    'category': 'Git Extractor'},
            {'name': 'nmap',       'command': 'nmap --version',       'category': 'Network Scanner'},
        ],
        'python': [
            {'name': 'Python', 'command': 'python3 --version', 'category': 'Runtime'},
            {'name': 'pip',    'command': 'pip3 --version',    'category': 'Package Manager'},
        ],
    }

    import subprocess as sp
    for category in tools.values():
        for tool in category:
            try:
                result = sp.run(
                    tool['command'].split(),
                    capture_output=True, text=True, timeout=5
                )
                combined = (result.stdout + result.stderr).strip()
                if combined:
                    tool['version'] = combined.split('\n')[0][:100]
                    tool['status'] = 'installed'
                else:
                    tool['version'] = 'Not found'
                    tool['status'] = 'missing'
            except FileNotFoundError:
                tool['version'] = 'Not installed'
                tool['status'] = 'missing'
            except Exception:
                tool['version'] = 'Check failed'
                tool['status'] = 'unknown'

    return jsonify({'success': True, 'tools': tools})


# ---------------------------------------------------------------------------
# Dashboard stats (includes validation metrics)
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# AI Assistant routes (Ollama integration)
# ---------------------------------------------------------------------------

_ai_engine = None


def _get_ai():
    """Lazy-initialize AIEngine singleton."""
    global _ai_engine
    if _ai_engine is None:
        from core.ai_engine import AIEngine
        _ai_engine = AIEngine()
    return _ai_engine


@app.route('/ai')
def ai_page():
    return render_template('ai_assistant.html')


@app.route('/api/system/metrics')
def api_system_metrics():
    """One-shot system metrics snapshot (used on initial page load)."""
    if not _PSUTIL_OK:
        return jsonify({'error': 'psutil not available'}), 503
    try:
        cpu = _psutil.cpu_percent(interval=0.1)
        vm = _psutil.virtual_memory()
        return jsonify({
            'cpu':          round(cpu, 1),
            'ram':          round(vm.percent, 1),
            'ram_used_gb':  round(vm.used  / (1024 ** 3), 2),
            'ram_total_gb': round(vm.total / (1024 ** 3), 2),
            'cpu_cores':    _psutil.cpu_count(logical=False) or 1,
            'cpu_threads':  _psutil.cpu_count(logical=True)  or 1,
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/system/info')
def api_system_info():
    """System information for the Settings › About tab."""
    import platform as _platform
    import flask as _flask
    try:
        reports_dir = Path(app.root_path) / 'reports'
        report_count = len(list(reports_dir.glob('*.html'))) if reports_dir.exists() else 0
    except Exception:
        report_count = 0
    start_time = app.config.get('START_TIME')
    if start_time:
        from datetime import timedelta
        uptime_secs = (datetime.utcnow() - start_time).total_seconds()
        days, rem = divmod(int(uptime_secs), 86400)
        hours, rem = divmod(rem, 3600)
        mins = rem // 60
        uptime_str = (f"{days}d " if days else "") + f"{hours}h {mins}m"
    else:
        uptime_str = "—"
    return jsonify({
        'platform':       _platform.system() + ' ' + _platform.machine(),
        'python_version': sys.version.split()[0],
        'flask_version':  _flask.__version__,
        'uptime':         uptime_str,
        'port':           os.environ.get('WEBBOX_PORT', '5000'),
        'report_count':   report_count,
    })


@app.route('/api/settings/webhooks', methods=['GET', 'POST'])
def api_settings_webhooks():
    """Get or update webhook URLs (stored in .env at runtime via os.environ)."""
    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        slack   = data.get('slack_webhook_url', '').strip()
        discord = data.get('discord_webhook_url', '').strip()
        os.environ['SLACK_WEBHOOK_URL']   = slack
        os.environ['DISCORD_WEBHOOK_URL'] = discord
        return jsonify({'message': 'Webhook URLs updated for this session. Set them in .env to persist across restarts.'})
    return jsonify({
        'slack_webhook_url':   os.environ.get('SLACK_WEBHOOK_URL', ''),
        'discord_webhook_url': os.environ.get('DISCORD_WEBHOOK_URL', ''),
    })


@app.route('/api/settings/webhooks/test', methods=['POST'])
def api_settings_webhooks_test():
    """Send a test notification to configured webhooks."""
    import urllib.request as _req, urllib.error
    slack   = os.environ.get('SLACK_WEBHOOK_URL', '').strip()
    discord = os.environ.get('DISCORD_WEBHOOK_URL', '').strip()
    sent, errors = [], []
    payload_json = json.dumps({'text': '✅ SpyBees webhook test — connection is working!'}).encode()
    for name, url in [('Slack', slack), ('Discord', discord)]:
        if not url:
            continue
        try:
            r = _req.urlopen(_req.Request(url, data=payload_json,
                             headers={'Content-Type': 'application/json'}, method='POST'), timeout=5)
            sent.append(name)
        except urllib.error.URLError as e:
            errors.append(f'{name}: {e.reason}')
    if not slack and not discord:
        return jsonify({'message': 'No webhooks configured. Add Slack or Discord URL first.'}), 400
    msg = ('Sent to: ' + ', '.join(sent) if sent else 'No messages sent') + ((' | Errors: ' + '; '.join(errors)) if errors else '')
    return jsonify({'message': msg})


@app.route('/api/openvas/status')
def api_openvas_status():
    """Check OpenVAS/GVM connectivity."""
    host = os.environ.get('OPENVAS_HOST', '').strip()
    port = int(os.environ.get('OPENVAS_GVM_PORT', '9390'))
    if not host:
        return jsonify({'connected': False, 'error': 'OPENVAS_HOST not set'})
    import socket as _sock
    try:
        s = _sock.create_connection((host, port), timeout=3)
        s.close()
        return jsonify({'connected': True, 'version': f'GVM at {host}:{port}'})
    except Exception as e:
        return jsonify({'connected': False, 'error': str(e)})


@app.route('/api/ai/status')
def api_ai_status():
    ai = _get_ai()
    available = ai.is_available()
    models    = ai.list_models() if available else []
    return jsonify({
        'available': available,
        'model':     ai.default_model,
        'models':    models,
    })


@app.route('/api/ai/analyze-finding', methods=['POST'])
def api_ai_analyze_finding():
    finding  = request.json or {}
    analysis = _get_ai().analyze_finding(finding)
    return jsonify({'success': 'error' not in analysis, 'analysis': analysis})


@app.route('/api/ai/summarize-scan', methods=['POST'])
def api_ai_summarize_scan():
    data    = request.json or {}
    scan_id = data.get('scan_id', '')

    # Look up scan in memory first, then on disk
    scan = active_scans.get(scan_id)
    if not scan:
        for rpt in _load_all_reports():
            if rpt.get('_name') == scan_id:
                scan = rpt
                break
    if not scan:
        return jsonify({'success': False, 'error': 'Scan not found'}), 404

    analysis = _get_ai().summarize_scan(scan)

    # Persist summary into report.json so it survives page refresh
    if 'error' not in analysis:
        report_path = Path(__file__).parent.parent / 'reports' / scan_id / 'report.json'
        if report_path.exists():
            try:
                with open(report_path) as f:
                    report_data = json.load(f)
                report_data['ai_summary'] = analysis
                with open(report_path, 'w') as f:
                    json.dump(report_data, f, indent=2)
            except Exception:
                pass

    return jsonify({'success': 'error' not in analysis, 'analysis': analysis})


@app.route('/api/ai/scan-analysis/<scan_id>', methods=['GET'])
def api_ai_scan_analysis(scan_id):
    """
    On-demand structured AI analysis of a completed scan.
    Returns: scan_summary, open_ports, detected_services,
             potential_vulnerabilities, risk_level, risk_score,
             recommended_next_tests
    """
    scan = active_scans.get(scan_id)
    if not scan:
        for rpt in _load_all_reports():
            if rpt.get('_name') == scan_id:
                scan = rpt
                break
    if not scan:
        return jsonify({'success': False, 'error': 'Scan not found'}), 404

    ai = _get_ai()
    if not ai.is_available():
        return jsonify({'success': False, 'error': 'Ollama is not available'}), 503

    analysis = ai.analyze_scan_completion(scan)
    return jsonify({'success': 'error' not in analysis, 'analysis': analysis})


@app.route('/api/ai/attack-paths/<scan_id>', methods=['GET'])
def api_ai_attack_paths(scan_id):
    """
    On-demand attack chain detection for a completed scan.
    Tries deterministic AttackPathEngine first, then LLM fallback.
    Returns: { success, scan_id, attack_paths, risk_summary, critical_entry_points }
    """
    scan = active_scans.get(scan_id)
    if not scan:
        for rpt in _load_all_reports():
            if rpt.get('_name') == scan_id:
                scan = rpt
                break
    if not scan:
        return jsonify({'success': False, 'error': 'Scan not found'}), 404

    ai = _get_ai()
    result = ai.detect_attack_paths(scan)
    return jsonify({
        'success':               True,
        'scan_id':               scan_id,
        'attack_paths':          result.get('attack_paths', []),
        'risk_summary':          result.get('risk_summary', ''),
        'critical_entry_points': result.get('critical_entry_points', []),
    })


@app.route('/api/ai/memory', methods=['GET'])
def api_ai_memory_list():
    """
    List all targets stored in pentester memory.
    Returns: { success, targets: [{target, scan_count, last_updated, vuln_count, risk_summary}] }
    """
    try:
        from core.pentest_memory import PentestMemory
        targets = PentestMemory().list_targets()
        return jsonify({'success': True, 'targets': targets})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/ai/memory/<path:target>', methods=['GET', 'DELETE'])
def api_ai_memory_target(target):
    """
    GET  — retrieve full memory record for a target.
    DELETE — remove memory record for a target.
    """
    try:
        from core.pentest_memory import PentestMemory
        pm = PentestMemory()
        if request.method == 'DELETE':
            deleted = pm.delete(target)
            return jsonify({'success': deleted,
                            'message': 'Memory deleted' if deleted else 'Not found'})
        # GET
        memory = pm.load(target)
        if memory is None:
            return jsonify({'success': False, 'error': 'No memory found for this target'}), 404
        return jsonify({'success': True, 'memory': memory})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/ai/chat', methods=['POST'])
def api_ai_chat():
    data    = request.json or {}
    prompt  = data.get('prompt', '').strip()
    scan_id = data.get('scan_id', '')
    model   = data.get('model', '') or None
    do_stream = request.args.get('stream') == '1'

    if not prompt:
        return jsonify({'success': False, 'error': 'prompt is required'}), 400

    # Resolve scan context if provided
    context = None
    if scan_id:
        context = active_scans.get(scan_id)
        if not context:
            for rpt in _load_all_reports():
                if rpt.get('_name') == scan_id:
                    context = rpt
                    break

    # Load pentester memory for this target (enriches AI context)
    _memory = None
    if context:
        try:
            from core.pentest_memory import PentestMemory
            _memory = PentestMemory().load(context.get('target', ''))
        except Exception:
            pass

    # ══════════════════════════════════════════════════════════════════════════
    # ROUTING FLOW — REQUIRED EXECUTION ORDER:
    #   Phase 1  Command detection  (router, isolated try/except)
    #   Phase 2  Command execution  (if Phase 1 returned a command)
    #   Phase 3  Scan-command gate  (final safety net before AI)
    #   Phase 4  AI generation      (only when no command was matched)
    # ══════════════════════════════════════════════════════════════════════════

    # ── Phase 1: Command detection ─────────────────────────────────────────
    # The router runs BEFORE ai_engine.generate() is ever called.
    # Detection is isolated in its own try/except so an import error or
    # parse error cannot cause execution to skip Phase 2/3 and land in Phase 4.
    _cmd = None
    _cmd_detect_err = None
    try:
        from core.ai_command_router import AICommandRouter
        _cmd = AICommandRouter().detect(prompt, context)
    except Exception as _de:
        _cmd_detect_err = str(_de)
        app.logger.warning(f'AI command router detection error: {_de}')

    # ── Phase 2: Command execution ─────────────────────────────────────────
    # Only runs if Phase 1 successfully returned a command dict.
    # Each branch RETURNS directly; nothing falls through to Phase 3/4.
    if _cmd:
        cmd = _cmd
        action = cmd.get('action', 'exploit')
        try:

            # ── Exploit / PoC verification ────────────────────────────────
            if action == 'exploit':
                if not cmd.get('target'):
                    vuln_label = (cmd.get('vuln_type') or 'vulnerability').replace('_', ' ')
                    return jsonify({
                        'success': True,
                        'type':    'exploit_result',
                        'exploit': {
                            'exploit_type':   cmd.get('vuln_type', ''),
                            'target':         '',
                            'status':         'error',
                            'payloads_tried': [],
                            'request':        {'method': '', 'url': '', 'params': {}},
                            'response':       {'status_code': 0, 'excerpt': ''},
                            'proof':          (
                                f'No target URL found. Please select a scan in the sidebar '
                                f'or include a URL in your prompt, e.g.: '
                                f'"exploit {vuln_label} on https://example.com"'
                            ),
                            'sensitive_data': [],
                        },
                        'analysis': {},
                    })
                from core.ai_exploit_engine import AIExploitEngine
                evidence = AIExploitEngine().run(
                    cmd['vuln_type'], cmd['target'], cmd.get('finding')
                )
                analysis = _get_ai().analyze_exploit_result(evidence, cmd['vuln_type'])
                return jsonify({
                    'success':  True,
                    'type':     'exploit_result',
                    'exploit':  evidence,
                    'analysis': analysis,
                })

            # ── Action commands: scan / network_scan / vuln_scan / report ─
            if action == 'report':
                # Generate and return the pentest report for the current context
                if context:
                    from core import pentest_report
                    report_name = context.get('_name', context.get('scan_id', 'latest'))
                    return jsonify({
                        'success':  True,
                        'type':     'action_result',
                        'action':   'report',
                        'target':   cmd.get('target') or context.get('target', ''),
                        'response': (
                            f'Pentest report ready for **{context.get("target","?")}**. '
                            f'[View HTML Report](/reports/{report_name}/pentest) | '
                            f'[Download PDF](/reports/{report_name}/pdf)'
                        ),
                    })
                return jsonify({
                    'success':  True,
                    'type':     'action_result',
                    'action':   'report',
                    'response': 'No scan selected. Please select a completed scan first.',
                })

            # ── AI Analysis (no network scan) ───────────────────────────
            if action == 'ai_analysis':
                if not context:
                    return jsonify({
                        'success':  True,
                        'type':     'action_result',
                        'action':   'ai_analysis',
                        'response': (
                            'No scan selected. Please select a completed scan '
                            'in the sidebar to run AI analysis.'
                        ),
                    })
                _ai_eng = _get_ai()
                if not _ai_eng.is_available():
                    return jsonify({'success': False, 'error': 'Ollama is not available'}), 503
                _deep = _ai_eng.analyze_findings_deep(context)
                # Also detect attack chains for the full picture
                _paths = {}
                try:
                    _paths = _ai_eng.detect_attack_paths(context)
                except Exception:
                    pass
                return jsonify({
                    'success':      'error' not in _deep,
                    'type':         'deep_analysis',
                    'action':       'ai_analysis',
                    'analysis':     _deep,
                    'attack_paths': _paths,
                })

            # scan / network_scan / nikto_scan / nuclei_scan / vuln_scan ──
            _action_target = cmd.get('target')

            if not _action_target:
                return jsonify({
                    'success':  True,
                    'type':     'action_command',
                    'action':   action,
                    'response': (
                        f'No target found for **{action.replace("_", " ")}**. '
                        f'Include a domain in your prompt, e.g.: '
                        f'"{cmd["original_prompt"].split()[0]} example.com"'
                    ),
                })

            # Sanitize + dispatch through whitelisted scan runners
            from core.scan_runners import dispatch_scan as _dispatch_scan
            try:
                _spec = _dispatch_scan(action, _action_target)
            except ValueError as _ve:
                return jsonify({
                    'success':  True,
                    'type':     'action_command',
                    'action':   action,
                    'response': f'Target rejected: **{_ve}**',
                })

            norm_target = _spec['target']
            _profile    = _spec['profile']
            _modules    = _spec['modules']
            _tool       = _spec['tool']
            _scan_id    = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

            # Build the structured command dict shown in the UI card
            _formatted_cmd = {
                'command': 'scan',
                'tool':    _tool,
                'target':  norm_target,
            }

            _scan_info = {
                'id':                  _scan_id,
                'target':              norm_target,
                'profile':             _profile,
                'status':              'running',
                'start_time':          datetime.now().isoformat(),
                'findings_count':      0,
                'modules':             _modules,
                'findings':            [],
                'log':                 [],
                'idor_mode':           'passive',
                'initiated_by':        'ai_chat',
                'initiated_by_action': action,
                'tool':                _tool,
            }
            active_scans[_scan_id]  = _scan_info
            scan_history.append(_scan_info)

            _stop_evt = threading.Event()
            stop_events[_scan_id] = _stop_evt

            _t = threading.Thread(
                target=run_scan_background,
                args=(_scan_id, norm_target, _profile, _modules, {}, _stop_evt),
            )
            _t.daemon = True
            _t.start()

            return jsonify({
                'success':         True,
                'type':            'scan_started',
                'action':          action,
                'scan_id':         _scan_id,
                'target':          norm_target,
                'profile':         _profile,
                'tool':            _tool,
                'formatted_command': _formatted_cmd,
                'description':     cmd.get('description', ''),
                'response':        (
                    f'**{_tool.upper()} scan** started for `{norm_target}` '
                    f'(profile: {_profile}, ID: `{_scan_id}`).\n'
                    f'Track progress on the [Dashboard](/) or in the sidebar.'
                ),
            })

        except Exception as _cmd_err:
            # Phase 2 execution error — return an error card, never fall through to AI
            app.logger.warning(f'AI command execution error: {_cmd_err}')
            return jsonify({
                'success': False,
                'type':    'error',
                'response': (
                    f'Command routing failed: `{_cmd_err}`\n\n'
                    f'Please try again with a valid target URL.'
                ),
            })

    # ── Phase 3: Scan-command gate ─────────────────────────────────────────
    # Belt-and-suspenders: if Phase 1 returned nothing (router found no match
    # or detection errored) but the prompt clearly looks like a tool / scan
    # invocation, block it before it reaches the LLM.
    if _cmd is None and _SCAN_CMD_GATE_RE.match(prompt.strip()):
        return jsonify({
            'success': True,
            'type':    'action_command',
            'action':  'scan',
            'response': (
                'Scan command detected but no target was identified. '
                'Please include a hostname or URL:\n\n'
                '• `run nmap on example.com`\n'
                '• `run nikto on https://example.com`\n'
                '• `run nuclei on example.com`\n'
                '• `scan example.com`\n'
                '• `start vulnerability scan on example.com`'
                + (f'\n\n_(Detection note: {_cmd_detect_err})_' if _cmd_detect_err else '')
            ),
        })

    # ── Phase 4: AI generation ─────────────────────────────────────────────
    # Only reached when Phases 1–3 found no command to execute.
    ai = _get_ai()

    if do_stream:
        def _sse():
            try:
                for token in ai.generate(prompt, model=model, stream=True,
                                         context=context, memory=_memory):
                    yield f"data: {json.dumps({'token': token})}\n\n"
            except Exception as e:
                yield f"data: {json.dumps({'error': str(e)})}\n\n"
            yield "data: [DONE]\n\n"

        return Response(
            _sse(),
            mimetype='text/event-stream',
            headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'},
        )
    else:
        try:
            response = ai.chat(prompt, context=context, model=model, memory=_memory)
            ok = not response.startswith('[Error:')
            return jsonify({'success': ok, 'response': response})
        except Exception as e:
            return jsonify({'success': False, 'error': str(e)}), 500


# ---------------------------------------------------------------------------
# Webhook helpers
# ---------------------------------------------------------------------------

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SCAN_LOGS_DIR = os.path.join(_BASE_DIR, 'scan_logs')
_WEBHOOKS_FILE  = os.path.join(_SCAN_LOGS_DIR, 'webhooks.json')
_SCHEDULES_FILE = os.path.join(_SCAN_LOGS_DIR, 'schedules.json')
_BULK_JOBS_FILE = os.path.join(_SCAN_LOGS_DIR, 'bulk_jobs.json')
_AUDIT_PROFILES_FILE = os.path.join(_SCAN_LOGS_DIR, 'audit_profiles.json')


# ---------------------------------------------------------------------------
# Audit Profile helpers (Q1/Q2/Q3/Q4-style scan grouping)
# ---------------------------------------------------------------------------

def _load_audit_profiles() -> list:
    if not os.path.isfile(_AUDIT_PROFILES_FILE):
        return []
    try:
        with open(_AUDIT_PROFILES_FILE) as f:
            return json.load(f)
    except Exception:
        return []


def _save_audit_profiles(profiles: list):
    os.makedirs(_SCAN_LOGS_DIR, exist_ok=True)
    with open(_AUDIT_PROFILES_FILE, 'w') as f:
        json.dump(profiles, f, indent=2)


def _get_audit_profile(profile_id):
    if not profile_id:
        return None
    return next((p for p in _load_audit_profiles() if p['id'] == profile_id), None)


def _default_audit_profile():
    """Whichever OPEN profile's date range contains today, if unambiguous."""
    today = datetime.now().strftime('%Y-%m-%d')
    profiles = _load_audit_profiles()
    in_range = [p for p in profiles
                if p.get('status') == 'open' and p.get('start_date', '') <= today <= p.get('end_date', '')]
    if len(in_range) == 1:
        return in_range[0]
    open_profiles = [p for p in profiles if p.get('status') == 'open']
    return open_profiles[0] if len(open_profiles) == 1 else None


def _load_webhooks() -> list:
    if not os.path.isfile(_WEBHOOKS_FILE):
        return []
    try:
        with open(_WEBHOOKS_FILE) as f:
            return json.load(f)
    except Exception:
        return []


def _save_webhooks(hooks: list):
    os.makedirs(_SCAN_LOGS_DIR, exist_ok=True)
    with open(_WEBHOOKS_FILE, 'w') as f:
        json.dump(hooks, f, indent=2)


def _fire_webhooks(severity: str, title: str, scan_id: str):
    """Fire all active webhooks for a finding. Runs in a daemon thread."""
    hooks = _load_webhooks()
    for hook in hooks:
        if not hook.get('active', True):
            continue
        events = hook.get('events', ['critical', 'high'])
        if severity.lower() not in [e.lower() for e in events]:
            continue
        try:
            payload = json.dumps({
                'event': 'finding',
                'severity': severity,
                'title': title,
                'scan_id': scan_id,
                'timestamp': datetime.now().isoformat(),
            }).encode('utf-8')
            hook_url = hook.get('url', '')
            if not hook_url:
                continue
            req = urllib.request.Request(
                hook_url,
                data=payload,
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            secret = hook.get('secret', '')
            if secret:
                sig = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
                req.add_header('X-WebBox-Signature', f'sha256={sig}')
            urllib.request.urlopen(req, timeout=5)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# App Logs routes
# ---------------------------------------------------------------------------

@app.route('/app-logs')
def app_logs():
    return render_template('app_logs.html')


@app.route('/api/app-logs/scans')
def api_app_logs_scans():
    """Return list of scan IDs that have HTTP request logs."""
    try:
        sys.path.insert(0, _BASE_DIR)
        from core import http_logger
        scan_ids = http_logger.get_all_scan_ids()
        return jsonify({'success': True, 'scan_ids': scan_ids})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/app-logs')
def api_app_logs():
    """Paginated + filtered HTTP request log browser."""
    try:
        from core import http_logger

        scan_id_filter  = request.args.get('scan_id', '').strip()
        module_filter   = request.args.get('module', '').strip().lower()
        owasp_filter    = request.args.get('owasp', '').strip().upper()
        method_filter   = request.args.get('method', '').strip().upper()
        domain_filter   = request.args.get('domain', '').strip().lower()
        url_filter      = request.args.get('url', '').strip().lower()
        status_min      = request.args.get('status_min', type=int)
        status_max      = request.args.get('status_max', type=int)
        page            = max(1, request.args.get('page', 1, type=int))
        per_page        = min(500, max(10, request.args.get('per_page', 50, type=int)))

        # Collect records
        if scan_id_filter:
            records = http_logger.get_records(scan_id_filter)
        else:
            all_ids = http_logger.get_all_scan_ids()
            records = []
            for sid in all_ids[:50]:  # cap at 50 scans to avoid memory blow-up
                records.extend(http_logger.get_records(sid))

        # Apply filters
        def _passes(r):
            if module_filter and r.get('module', '').lower() != module_filter:
                return False
            if owasp_filter and r.get('owasp_category', '').upper() != owasp_filter:
                return False
            if method_filter and r.get('method', '').upper() != method_filter:
                return False
            url = r.get('url', '').lower()
            if domain_filter and domain_filter not in url:
                return False
            if url_filter and url_filter not in url:
                return False
            sc = r.get('status_code') or 0
            if status_min is not None and sc < status_min:
                return False
            if status_max is not None and sc > status_max:
                return False
            return True

        filtered = [r for r in records if _passes(r)]

        # Sort newest first
        filtered.sort(key=lambda r: r.get('timestamp', ''), reverse=True)

        total = len(filtered)
        start = (page - 1) * per_page
        page_records = filtered[start:start + per_page]

        # Stats
        errors = sum(1 for r in filtered if (r.get('status_code') or 0) >= 400)
        times = [r['response_time_ms'] for r in filtered if r.get('response_time_ms') is not None]
        avg_time = round(sum(times) / len(times), 1) if times else 0
        unique_urls = len({r.get('url', '') for r in filtered})

        return jsonify({
            'success': True,
            'records': page_records,
            'total': total,
            'page': page,
            'per_page': per_page,
            'stats': {
                'total_requests': total,
                'unique_urls': unique_urls,
                'error_count': errors,
                'avg_response_time_ms': avg_time,
            }
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/app-logs/export/<fmt>')
def api_app_logs_export(fmt):
    """Export HTTP request logs as CSV or JSON."""
    try:
        from core import http_logger

        scan_id_filter = request.args.get('scan_id', '').strip()
        module_filter  = request.args.get('module', '').strip().lower()
        owasp_filter   = request.args.get('owasp', '').strip().upper()
        method_filter  = request.args.get('method', '').strip().upper()
        domain_filter  = request.args.get('domain', '').strip().lower()
        url_filter     = request.args.get('url', '').strip().lower()

        if scan_id_filter:
            records = http_logger.get_records(scan_id_filter)
        else:
            all_ids = http_logger.get_all_scan_ids()
            records = []
            for sid in all_ids[:50]:
                records.extend(http_logger.get_records(sid))

        def _passes(r):
            if module_filter and r.get('module', '').lower() != module_filter:
                return False
            if owasp_filter and r.get('owasp_category', '').upper() != owasp_filter:
                return False
            if method_filter and r.get('method', '').upper() != method_filter:
                return False
            url = r.get('url', '').lower()
            if domain_filter and domain_filter not in url:
                return False
            if url_filter and url_filter not in url:
                return False
            return True

        filtered = [r for r in records if _passes(r)]
        filtered.sort(key=lambda r: r.get('timestamp', ''), reverse=True)

        if fmt == 'json':
            return Response(
                json.dumps(filtered, indent=2),
                mimetype='application/json',
                headers={'Content-Disposition': 'attachment; filename="http_logs.json"'}
            )

        if fmt == 'csv':
            out = io.StringIO()
            writer = csv.writer(out)
            writer.writerow(['timestamp', 'scan_id', 'module', 'owasp_category', 'method',
                             'url', 'status_code', 'response_size', 'response_time_ms'])
            for r in filtered:
                writer.writerow([
                    r.get('timestamp', ''), r.get('scan_id', ''), r.get('module', ''),
                    r.get('owasp_category', ''), r.get('method', ''), r.get('url', ''),
                    r.get('status_code', ''), r.get('response_size', ''), r.get('response_time_ms', ''),
                ])
            return Response(
                out.getvalue(),
                mimetype='text/csv',
                headers={'Content-Disposition': 'attachment; filename="http_logs.csv"'}
            )

        return jsonify({'error': f'Unknown format: {fmt}'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


# ---------------------------------------------------------------------------
# Vulnerability Status Tracking
# ---------------------------------------------------------------------------

@app.route('/findings')
def findings_page():
    return render_template('findings.html')


@app.route('/api/findings')
def api_all_findings():
    """Aggregate findings across all reports with optional filters."""
    severity_filter   = request.args.get('severity', '').strip().lower()
    status_filter     = request.args.get('status', '').strip().lower()
    val_status_filter = request.args.get('validation_status', '').strip().lower()
    domain_filter     = request.args.get('domain', '').strip().lower()
    module_filter     = request.args.get('module', '').strip().lower()
    profile_filter    = request.args.get('audit_profile_id', '').strip()

    reports = _load_all_reports()
    all_findings = []
    for rpt in reports:
        domain = _extract_domain(rpt.get('target', ''))
        if domain_filter and domain_filter not in domain.lower():
            continue
        if profile_filter and rpt.get('audit_profile_id') != profile_filter:
            continue
        for idx, f in enumerate(rpt.get('findings', [])):
            entry = dict(f)
            entry['scan_id']     = rpt.get('_name', '')
            entry['target']      = rpt.get('target', '')
            entry['domain']      = domain
            entry['finding_idx'] = idx
            entry['audit_profile_id']    = rpt.get('audit_profile_id', '')
            entry['audit_profile_label'] = rpt.get('audit_profile_label', '')
            entry['original_filename']   = rpt.get('original_filename', '')
            entry.setdefault('status', 'open')
            entry.setdefault('validation_status', 'unverified')
            entry.setdefault('confidence_score', None)
            if severity_filter and entry.get('severity', '').lower() != severity_filter:
                continue
            if status_filter and entry.get('status', '').lower() != status_filter:
                continue
            if val_status_filter and entry.get('validation_status', 'unverified') != val_status_filter:
                continue
            if module_filter and (entry.get('module', '') or '').lower() != module_filter:
                continue
            all_findings.append(entry)

    # Sort: critical first, then by confidence descending
    sev_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
    all_findings.sort(key=lambda f: (
        sev_order.get(f.get('severity', 'info').lower(), 5),
        -(f.get('confidence_score') or 0)
    ))

    return jsonify({'success': True, 'findings': all_findings, 'count': len(all_findings)})


@app.route('/api/findings/export/burp')
def export_findings_burp_xml():
    """Export findings as Burp Suite XML for import into Burp Pro."""
    import xml.etree.ElementTree as ET
    from xml.dom import minidom
    from datetime import datetime, timezone

    severity_filter   = request.args.get('severity', '').strip().lower()
    status_filter     = request.args.get('status', '').strip().lower()
    domain_filter     = request.args.get('domain', '').strip().lower()
    val_filter        = request.args.get('validation_status', '').strip().lower()
    profile_filter    = request.args.get('audit_profile_id', '').strip()

    reports = _load_all_reports()
    findings = []
    for rpt in reports:
        domain = _extract_domain(rpt.get('target', ''))
        if domain_filter and domain_filter not in domain.lower():
            continue
        if profile_filter and rpt.get('audit_profile_id') != profile_filter:
            continue
        for idx, f in enumerate(rpt.get('findings', [])):
            entry = dict(f)
            entry['scan_id']     = rpt.get('_name', '')
            entry['target']      = rpt.get('target', '')
            entry['domain']      = domain
            entry['finding_idx'] = idx
            entry.setdefault('status', 'open')
            entry.setdefault('validation_status', 'unverified')
            if severity_filter and entry.get('severity', '').lower() != severity_filter:
                continue
            if status_filter and entry.get('status', '').lower() != status_filter:
                continue
            if val_filter and entry.get('validation_status', 'unverified') != val_filter:
                continue
            findings.append(entry)

    # Map severities to Burp format
    sev_map = {'critical': 'High', 'high': 'High', 'medium': 'Medium', 'low': 'Low', 'info': 'Information'}
    conf_map = {'true_positive': 'Certain', 'unverified': 'Tentative', 'false_positive': 'False positive'}

    now_str = datetime.now(timezone.utc).strftime('%a %b %d %H:%M:%S GMT %Y')
    issues_el = ET.Element('issues', attrib={'burpVersion': '2023.10', 'exportTime': now_str})

    for serial, f in enumerate(findings, start=1):
        issue = ET.SubElement(issues_el, 'issue')
        ET.SubElement(issue, 'serialNumber').text = str(serial)
        ET.SubElement(issue, 'type').text = '0x00100300'
        ET.SubElement(issue, 'name').text = f.get('title', 'Unknown Finding')
        target = f.get('target', '')
        ET.SubElement(issue, 'host', attrib={'ip': ''}).text = target
        path_val = '/'
        try:
            from urllib.parse import urlparse
            parsed = urlparse(f.get('url') or target)
            path_val = parsed.path or '/'
        except Exception:
            pass
        ET.SubElement(issue, 'path').text = path_val
        ET.SubElement(issue, 'location').text = f.get('url') or target
        ET.SubElement(issue, 'severity').text = sev_map.get(f.get('severity', 'info').lower(), 'Information')
        ET.SubElement(issue, 'confidence').text = conf_map.get(f.get('validation_status', 'unverified'), 'Tentative')
        desc = f.get('description', '') or ''
        module = f.get('module', '') or ''
        scan_id = f.get('scan_id', '') or ''
        ET.SubElement(issue, 'issueBackground').text = desc
        ET.SubElement(issue, 'issueDetail').text = (
            f"Module: {module}\nScan: {scan_id}\n"
            f"Confidence Score: {f.get('confidence_score', 'N/A')}\n"
            f"Validation: {f.get('validation_status', 'unverified')}\n"
            + (f"Evidence: {f.get('evidence', '')}" if f.get('evidence') else '')
        )
        ET.SubElement(issue, 'remediationBackground').text = f.get('remediation', '') or ''

    xml_str = minidom.parseString(ET.tostring(issues_el, encoding='unicode')).toprettyxml(indent='  ')
    # Remove the extra XML declaration added by toprettyxml (we add our own)
    lines = xml_str.split('\n')
    if lines[0].startswith('<?xml'):
        lines = lines[1:]
    xml_out = '<?xml version="1.0"?>\n' + '\n'.join(lines)

    from flask import Response
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f'burp_findings_{timestamp}.xml'
    return Response(
        xml_out,
        mimetype='application/xml',
        headers={'Content-Disposition': f'attachment; filename="{filename}"'}
    )


@app.route('/api/scan/<scan_id>/findings/<int:idx>/status', methods=['PATCH'])
def update_finding_status(scan_id, idx):
    """Update the status of a specific finding (open/confirmed/false_positive/resolved)."""
    data = request.json or {}
    new_status = data.get('status', 'open')
    allowed = {'open', 'confirmed', 'false_positive', 'resolved', 'in_progress'}
    if new_status not in allowed:
        return jsonify({'success': False, 'error': f'Invalid status. Use: {allowed}'}), 400

    # Update in active_scans memory
    if scan_id in active_scans:
        findings = active_scans[scan_id].get('findings', [])
        if 0 <= idx < len(findings):
            findings[idx]['status'] = new_status

    # Update on disk
    base_dir = Path(__file__).parent.parent
    json_path = base_dir / 'reports' / scan_id / 'report.json'
    if json_path.exists():
        try:
            with open(json_path) as f:
                rpt = json.load(f)
            findings = rpt.get('findings', [])
            if 0 <= idx < len(findings):
                findings[idx]['status'] = new_status
                rpt['findings'] = findings
                with open(json_path, 'w') as f:
                    json.dump(rpt, f, indent=2)
        except Exception as e:
            return jsonify({'success': False, 'error': str(e)}), 500

    return jsonify({'success': True, 'status': new_status})


# ---------------------------------------------------------------------------
# Asset Inventory
# ---------------------------------------------------------------------------

@app.route('/assets')
def assets_page():
    return render_template('assets.html')


@app.route('/api/asset-inventory')
def api_asset_inventory():
    """Aggregate assets (domains) across all reports."""
    reports = _load_all_reports()
    assets = {}

    for rpt in reports:
        domain = _extract_domain(rpt.get('target', ''))
        if not domain:
            continue
        findings = rpt.get('findings', [])
        counts = _severity_counts(findings)
        score = _risk_score(counts)
        open_count = sum(1 for f in findings if f.get('status', 'open') == 'open')

        if domain not in assets:
            assets[domain] = {
                'domain': domain,
                'last_scan': rpt.get('start_time', ''),
                'last_scan_id': rpt.get('_name', ''),
                'risk_score': score,
                'findings': dict(counts),
                'open_findings': open_count,
                'scan_count': 1,
            }
        else:
            existing = assets[domain]
            # Keep latest scan
            if rpt.get('start_time', '') > existing['last_scan']:
                existing['last_scan'] = rpt.get('start_time', '')
                existing['last_scan_id'] = rpt.get('_name', '')
                existing['risk_score'] = score
                existing['findings'] = dict(counts)
                existing['open_findings'] = open_count
            existing['scan_count'] += 1

    result = sorted(assets.values(), key=lambda a: a['risk_score'], reverse=True)
    return jsonify({'success': True, 'assets': result, 'count': len(result)})


# ---------------------------------------------------------------------------
# Webhook management
# ---------------------------------------------------------------------------

@app.route('/api/webhooks', methods=['GET'])
def api_webhooks_get():
    return jsonify({'success': True, 'webhooks': _load_webhooks()})


@app.route('/api/webhooks', methods=['POST'])
def api_webhooks_post():
    data = request.json or {}
    hook_url = data.get('url', '').strip()
    if not hook_url:
        return jsonify({'success': False, 'error': 'url is required'}), 400
    hooks = _load_webhooks()
    new_hook = {
        'id': datetime.now().strftime('%Y%m%d%H%M%S%f'),
        'url': hook_url,
        'events': data.get('events', ['critical', 'high']),
        'secret': data.get('secret', ''),
        'active': data.get('active', True),
        'created_at': datetime.now().isoformat(),
    }
    hooks.append(new_hook)
    _save_webhooks(hooks)
    return jsonify({'success': True, 'webhook': new_hook})


@app.route('/api/webhooks/<hook_id>', methods=['DELETE'])
def api_webhooks_delete(hook_id):
    hooks = _load_webhooks()
    hooks = [h for h in hooks if h.get('id') != hook_id]
    _save_webhooks(hooks)
    return jsonify({'success': True})


# ---------------------------------------------------------------------------
# Scan Scheduling (APScheduler)
# ---------------------------------------------------------------------------

def _load_schedules() -> list:
    if not os.path.isfile(_SCHEDULES_FILE):
        return []
    try:
        with open(_SCHEDULES_FILE) as f:
            return json.load(f)
    except Exception:
        return []


def _save_schedules(schedules: list):
    os.makedirs(_SCAN_LOGS_DIR, exist_ok=True)
    with open(_SCHEDULES_FILE, 'w') as f:
        json.dump(schedules, f, indent=2)


def _run_scheduled_scan(schedule_id: str):
    """Triggered by APScheduler — start a scan for the given schedule."""
    schedules = _load_schedules()
    sch = next((s for s in schedules if s['id'] == schedule_id), None)
    if not sch or not sch.get('enabled', True):
        return
    target  = sch.get('target', '')
    profile = sch.get('profile', 'standard')
    if not target:
        return
    scan_id = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    scan_info = {
        'id': scan_id, 'target': target, 'profile': profile,
        'status': 'running', 'start_time': datetime.now().isoformat(),
        'findings_count': 0, 'modules': None, 'findings': [], 'log': [],
        'idor_mode': 'passive',
    }
    active_scans[scan_id] = scan_info
    scan_history.append(scan_info)
    stop_evt = threading.Event()
    stop_events[scan_id] = stop_evt
    t = threading.Thread(
        target=run_scan_background,
        args=(scan_id, target, profile, None, None, stop_evt),
        daemon=True
    )
    t.start()


# Try to start APScheduler if installed
_scheduler = None
try:
    from apscheduler.schedulers.background import BackgroundScheduler
    _scheduler = BackgroundScheduler()
    _scheduler.start()

    def _reload_schedules_into_apscheduler():
        """Load persisted schedules into APScheduler on startup."""
        for sch in _load_schedules():
            if not sch.get('enabled', True):
                continue
            _add_apscheduler_job(sch)

    def _add_apscheduler_job(sch: dict):
        job_id = f"sch_{sch['id']}"
        if _scheduler.get_job(job_id):
            return
        trigger_type = sch.get('trigger', 'interval')
        try:
            if trigger_type == 'cron':
                from apscheduler.triggers.cron import CronTrigger
                trigger = CronTrigger.from_crontab(sch.get('cron', '0 2 * * *'))
            else:
                from apscheduler.triggers.interval import IntervalTrigger
                hours = int(sch.get('interval_hours', 24))
                trigger = IntervalTrigger(hours=hours)
            _scheduler.add_job(
                _run_scheduled_scan, trigger=trigger,
                id=job_id, args=[sch['id']], replace_existing=True
            )
        except Exception:
            pass

except ImportError:
    _scheduler = None
    def _reload_schedules_into_apscheduler():
        pass
    def _add_apscheduler_job(sch):
        pass


@app.route('/api/schedules', methods=['GET'])
def api_schedules_get():
    return jsonify({'success': True, 'schedules': _load_schedules()})


@app.route('/api/schedules', methods=['POST'])
def api_schedules_post():
    data = request.json or {}
    target = data.get('target', '').strip()
    if not target:
        return jsonify({'success': False, 'error': 'target is required'}), 400
    schedules = _load_schedules()
    sch = {
        'id':             datetime.now().strftime('%Y%m%d%H%M%S%f'),
        'target':         target,
        'profile':        data.get('profile', 'standard'),
        'trigger':        data.get('trigger', 'interval'),
        'interval_hours': int(data.get('interval_hours', 24)),
        'cron':           data.get('cron', '0 2 * * *'),
        'enabled':        data.get('enabled', True),
        'created_at':     datetime.now().isoformat(),
    }
    schedules.append(sch)
    _save_schedules(schedules)
    _add_apscheduler_job(sch)
    return jsonify({'success': True, 'schedule': sch})


@app.route('/api/schedules/<sch_id>', methods=['DELETE'])
def api_schedules_delete(sch_id):
    schedules = _load_schedules()
    schedules = [s for s in schedules if s.get('id') != sch_id]
    _save_schedules(schedules)
    if _scheduler:
        try:
            _scheduler.remove_job(f'sch_{sch_id}')
        except Exception:
            pass
    return jsonify({'success': True})


# ---------------------------------------------------------------------------
# Tool-wise export
# ---------------------------------------------------------------------------

def _extract_finding_url(finding):
    """Extract a clean URL from a finding — dedicated field first,
    then parsed from 'URL: <url>' pattern in the description."""
    if finding.get('url'):
        return finding['url']
    desc = finding.get('description', '')
    m = re.search(r'URL:\s*(https?://\S+)', desc)
    if m:
        return m.group(1).rstrip('|').strip()
    m = re.search(r'https?://[^\s|,]+', desc)
    if m:
        return m.group(0).strip()
    return ''

def _clean_finding_description(finding):
    """Return description with the leading 'URL: <url> | ' prefix stripped
    since the URL is now in its own column."""
    desc = finding.get('description', '')
    desc = re.sub(r'^URL:\s*https?://\S+\s*\|?\s*', '', desc).strip()
    return desc


def _all_reports_findings(targets_filter=None, audit_profile_id=None):
    """Yield (target, scan_date, scan_time, finding) for every finding across all reports.

    targets_filter:    optional set of normalised host strings to restrict results to.
                        Compared against the 'target' field in each report.json.
    audit_profile_id:  optional — restrict to reports tagged with this audit profile
                        (e.g. "Q1_2026"). Reports scanned before profiles existed, or
                        without a profile selected, are excluded when this is set.

    Each yielded `finding` dict additionally carries (when known) the underlying
    report's audit-profile / bulk-upload metadata under '_audit_profile_id',
    '_audit_profile_label', '_bulk_id', '_original_filename' — used by profile-aware
    exports and summaries without having to change this function's return shape.
    """
    base = Path(__file__).parent.parent / 'reports'
    if not base.exists():
        return

    # Normalise a target URL to bare host for comparison
    def _norm(t):
        return str(t).replace('https://', '').replace('http://', '').rstrip('/').split('/')[0].lower()

    norm_filter = None
    if targets_filter:
        norm_filter = {_norm(t) for t in targets_filter}

    for entry in base.iterdir():
        if not entry.is_dir():
            continue
        jf = entry / 'report.json'
        if not jf.exists():
            continue
        try:
            with open(jf) as f:
                data = json.load(f)
            target = data.get('target', entry.name)
            if norm_filter and _norm(target) not in norm_filter:
                continue
            if audit_profile_id and data.get('audit_profile_id') != audit_profile_id:
                continue
            # Parse date/time from folder name: host_YYYYMMDD_HHMMSS
            parts = entry.name.rsplit('_', 2)
            if len(parts) == 3:
                raw_date, raw_time = parts[1], parts[2]
                scan_date = f"{raw_date[:4]}-{raw_date[4:6]}-{raw_date[6:]}"
                scan_time = f"{raw_time[:2]}:{raw_time[2:4]}:{raw_time[4:]}"
            else:
                scan_date = scan_time = ''
            _rpt_profile_id    = data.get('audit_profile_id')
            _rpt_profile_label = data.get('audit_profile_label')
            _rpt_bulk_id        = data.get('bulk_id')
            _rpt_original_file  = data.get('original_filename')
            for finding in data.get('findings', []):
                finding['_audit_profile_id']    = _rpt_profile_id
                finding['_audit_profile_label'] = _rpt_profile_label
                finding['_bulk_id']              = _rpt_bulk_id
                finding['_original_filename']    = _rpt_original_file
                yield target, scan_date, scan_time, finding
        except Exception:
            continue


@app.route('/tool-export')
def tool_export_page():
    """Page for per-tool CSV exports."""
    base = Path(__file__).parent.parent / 'reports'
    modules_seen = set()
    total_findings = 0
    targets_seen = set()
    if base.exists():
        for entry in base.iterdir():
            jf = entry / 'report.json'
            if not jf.exists():
                continue
            try:
                with open(jf) as f:
                    data = json.load(f)
                targets_seen.add(data.get('target', entry.name))
                for finding in data.get('findings', []):
                    modules_seen.add(finding.get('module', 'unknown'))
                    total_findings += 1
            except Exception:
                continue
    return render_template('tool_export.html',
                           tools=sorted(modules_seen),
                           total_findings=total_findings,
                           total_targets=len(targets_seen),
                           audit_profiles=_load_audit_profiles())


@app.route('/api/export/tools')
def api_export_tools():
    """Return list of available tools/modules with finding counts.

    Optional ?bulk_id=            — limit to one bulk job's scans.
    Optional ?audit_profile_id=   — limit to one audit-profile's (Q1/Q2/…) scans.
    """
    from collections import Counter
    bulk_id           = request.args.get('bulk_id', '').strip()
    audit_profile_id  = request.args.get('audit_profile_id', '').strip() or None
    targets_filter = None
    if bulk_id and bulk_id in bulk_jobs:
        targets_filter = set(bulk_jobs[bulk_id].get('targets', []))

    counts = Counter()
    targets_per_module = {}
    for target, scan_date, scan_time, finding in _all_reports_findings(targets_filter, audit_profile_id):
        mod = finding.get('module', 'unknown')
        counts[mod] += 1
        targets_per_module.setdefault(mod, set()).add(target)
    result = [
        {'module': m, 'findings': c, 'targets': len(targets_per_module[m])}
        for m, c in sorted(counts.items())
    ]
    return jsonify({'success': True, 'tools': result})


@app.route('/api/export/tool-csv/<tool_name>')
def api_export_tool_csv(tool_name):
    """Export findings for a specific tool/module as CSV.

    Optional query params:
      ?bulk_id=<id>           — limit to findings from that bulk job and use the
                                job's original_filename as the CSV file stem.
      ?audit_profile_id=<id>  — limit to findings from that audit profile (Q1/Q2/…).
      ?domain=<host>          — limit to findings from that single domain/target.
    """
    targets_filter, audit_profile_id, bulk_id, domain, original_filename = _resolve_export_filters()

    # Pre-build open-ports index for nmap (target → sorted list of ports)
    nmap_ports_by_target: dict = {}
    if tool_name == 'nmap_scan':
        for tgt, _, _, f in _all_reports_findings(targets_filter, audit_profile_id):
            if f.get('module') == 'nmap_scan' and f.get('port'):
                nmap_ports_by_target.setdefault(tgt, set()).add(int(f['port']))

    # Pre-build js findings index for js_analysis (js_url → categorised dict)
    js_findings_by_url: dict = {}
    if tool_name == 'js_analysis':
        _JS_CATEGORY_MAP = {
            'Email Address': 'email',
            'Mailchimp API Key': 'email',
            'Generic API Key': 'api_key',
            'Google API Key': 'api_key',
            'AWS Access Key': 'api_key',
            'AWS Secret Key': 'api_key',
            'Stripe API Key': 'api_key',
            'Sendgrid API Key': 'api_key',
            'Twilio API Key': 'api_key',
            'GitHub Token': 'token',
            'Google OAuth': 'token',
            'Slack Token': 'token',
            'Slack Webhook': 'token',
            'JWT Token': 'token',
            'Private Key': 'private_key',
            'Basic Auth URL': 'credentials',
            'Password in Variable': 'credentials',
            'Firebase URL': 'url',
            'Internal IP': 'internal_ip',
        }
        for _, _, _, f in _all_reports_findings(targets_filter, audit_profile_id):
            if f.get('module') != 'js_analysis':
                continue
            js_url = f.get('target', '')
            if not js_url:
                continue
            cat = _JS_CATEGORY_MAP.get(f.get('secret_type', ''), 'other')
            match_val = f.get('match', f.get('finding', ''))
            if match_val:
                js_findings_by_url.setdefault(js_url, {}).setdefault(cat, [])
                if match_val not in js_findings_by_url[js_url][cat]:
                    js_findings_by_url[js_url][cat].append(match_val)

    rows = []
    for target, scan_date, scan_time, finding in _all_reports_findings(targets_filter, audit_profile_id):
        if finding.get('module', '') != tool_name:
            continue
        row = {
            'target':         target,
            'scan_date':      scan_date,
            'scan_time':      scan_time,
            'host':           finding.get('host', finding.get('target', target)),
            'port':           finding.get('port', ''),
            'severity':       finding.get('severity', ''),
            'title':          finding.get('title', finding.get('name', '')),
            'threat':         finding.get('threat', ''),
            'cvss_score':     finding.get('cvss_score', finding.get('cvss', '')),
            'family':         finding.get('family', ''),
            'solution_type':  finding.get('solution_type', ''),
            'solution':       finding.get('solution', ''),
            'cve_ids':        finding.get('cve_ids', ''),
            'summary':        finding.get('summary', ''),
            'url':            _extract_finding_url(finding),
            'description':    _clean_finding_description(finding),
            'module':         finding.get('module', ''),
            'status':         finding.get('status', ''),
            'confidence':     finding.get('confidence_score', ''),
            'timestamp':      finding.get('timestamp', ''),
            'audit_profile':  finding.get('_audit_profile_label', '') or '',
            'source_file':    finding.get('_original_filename', '') or '',
        }
        # ── nmap: add Open Ports summary column ───────────────────────────
        if tool_name == 'nmap_scan':
            ports = nmap_ports_by_target.get(target, set())
            row['open_ports'] = ', '.join(str(p) for p in sorted(ports)) if ports else ''
        # ── js_analysis: add Vulnerable URL + Findings columns ────────────
        if tool_name == 'js_analysis':
            js_url = finding.get('target', '')
            row['vulnerable_url'] = js_url
            cats = js_findings_by_url.get(js_url, {})
            row['findings'] = json.dumps(cats, ensure_ascii=False) if cats else ''
        rows.append(row)

    if not rows:
        return jsonify({'error': f'No findings found for tool: {tool_name}'}), 404

    # Build CSV filename: {tool}_{domain}.csv  OR  {tool}_{original_stem}.csv  OR  {tool}_{profile}.csv  OR  {tool}_results.csv
    if domain:
        csv_filename = f"{tool_name}_{domain}.csv"
    elif original_filename:
        stem = Path(original_filename).stem
        csv_filename = f"{tool_name}_{stem}.csv"
    elif audit_profile_id:
        _ap_label = rows[0].get('audit_profile') or audit_profile_id
        csv_filename = f"{tool_name}_{_ap_label}.csv"
    else:
        csv_filename = f"{tool_name}_results.csv"

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=rows[0].keys())
    writer.writeheader()
    writer.writerows(rows)

    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename="{csv_filename}"'}
    )


@app.route('/api/export/tool-csv-by-targets/<tool_name>', methods=['POST'])
def api_export_tool_csv_by_targets(tool_name):
    """Export CSV for one tool filtered by an explicit target list + custom filename.

    Body JSON: { "targets": [...], "filename": "targets.txt" }
    Returns CSV named {tool_name}_{stem}.csv
    """
    data = request.json or {}
    targets_filter    = set(data.get('targets', []))
    original_filename = data.get('filename', '')

    rows = []
    for target, scan_date, scan_time, finding in _all_reports_findings(targets_filter or None):
        if finding.get('module', '') != tool_name:
            continue
        rows.append({
            'target':        target,
            'scan_date':     scan_date,
            'scan_time':     scan_time,
            'host':          finding.get('host', finding.get('target', target)),
            'port':          finding.get('port', ''),
            'severity':      finding.get('severity', ''),
            'title':         finding.get('title', finding.get('name', '')),
            'threat':        finding.get('threat', ''),
            'cvss_score':    finding.get('cvss_score', finding.get('cvss', '')),
            'family':        finding.get('family', ''),
            'solution_type': finding.get('solution_type', ''),
            'solution':      finding.get('solution', ''),
            'cve_ids':       finding.get('cve_ids', ''),
            'summary':       finding.get('summary', ''),
            'url':           _extract_finding_url(finding),
            'description':   _clean_finding_description(finding),
            'module':        finding.get('module', ''),
            'status':        finding.get('status', ''),
            'confidence':    finding.get('confidence_score', ''),
            'timestamp':     finding.get('timestamp', ''),
        })

    if not rows:
        return jsonify({'error': f'No findings for tool: {tool_name}'}), 404

    stem = Path(original_filename).stem if original_filename else 'results'
    csv_filename = f"{tool_name}_{stem}.csv"

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=rows[0].keys())
    writer.writeheader()
    writer.writerows(rows)

    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename="{csv_filename}"'}
    )


@app.route('/api/export/tools-by-targets', methods=['POST'])
def api_export_tools_by_targets():
    """Return tool list filtered by explicit target list.

    Body JSON: { "targets": [...] }
    """
    from collections import Counter
    data = request.json or {}
    targets_filter = set(data.get('targets', [])) or None

    counts = Counter()
    targets_per_module = {}
    for target, scan_date, scan_time, finding in _all_reports_findings(targets_filter):
        mod = finding.get('module', 'unknown')
        counts[mod] += 1
        targets_per_module.setdefault(mod, set()).add(target)
    result = [
        {'module': m, 'findings': c, 'targets': len(targets_per_module[m])}
        for m, c in sorted(counts.items())
    ]
    return jsonify({'success': True, 'tools': result})


def _resolve_export_filters():
    """Shared filter resolution for the all-tools/tool-specific export routes.
    Precedence when multiple are given: domain > bulk_id (each export button on
    the UI only ever sets one of these, plus audit_profile_id).

    Returns (targets_filter, audit_profile_id, bulk_id, domain, original_filename).
    """
    bulk_id           = request.args.get('bulk_id', '').strip()
    audit_profile_id  = request.args.get('audit_profile_id', '').strip() or None
    domain            = request.args.get('domain', '').strip()
    targets_filter     = None
    original_filename  = ''
    if domain:
        targets_filter = {domain}
    elif bulk_id and bulk_id in bulk_jobs:
        targets_filter    = set(bulk_jobs[bulk_id].get('targets', []))
        original_filename = bulk_jobs[bulk_id].get('original_filename', '')
    return targets_filter, audit_profile_id, bulk_id, domain, original_filename


@app.route('/api/export/all-tools-csv')
def api_export_all_tools_csv():
    """Export all findings from all tools as a single CSV.

    Optional ?audit_profile_id= / ?bulk_id= / ?domain= — combinable scope filters.
    """
    targets_filter, audit_profile_id, bulk_id, domain, original_filename = _resolve_export_filters()
    rows = []
    for target, scan_date, scan_time, finding in _all_reports_findings(targets_filter, audit_profile_id):
        rows.append({
            'target':         target,
            'scan_date':      scan_date,
            'scan_time':      scan_time,
            'module':         finding.get('module', ''),
            'severity':       finding.get('severity', ''),
            'title':          finding.get('title', ''),
            'description':    finding.get('description', ''),
            'status':         finding.get('status', ''),
            'cvss_score':     finding.get('cvss_score', ''),
            'confidence':     finding.get('confidence_score', ''),
            'timestamp':      finding.get('timestamp', ''),
            'audit_profile':  finding.get('_audit_profile_label', '') or '',
            'source_file':    finding.get('_original_filename', '') or '',
        })

    if not rows:
        return jsonify({'error': 'No findings found'}), 404

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=rows[0].keys())
    writer.writeheader()
    writer.writerows(rows)

    if domain:
        _fname = f'all_tools_{domain}.csv'
    elif original_filename:
        _fname = f'all_tools_{Path(original_filename).stem}.csv'
    elif audit_profile_id:
        _fname = f"all_tools_{rows[0].get('audit_profile') or audit_profile_id}.csv"
    else:
        _fname = 'all_tools_results.csv'

    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename="{_fname}"'}
    )


@app.route('/api/export/all-tools-xlsx')
def api_export_all_tools_xlsx():
    """Colour-coded xlsx version of all-tools-csv — one sheet per tool, findings
    highlighted by severity (critical=red, high=orange, medium=yellow, low=blue,
    info=grey). Same ?bulk_id= / ?audit_profile_id= / ?domain= filters as the CSV export.
    """
    targets_filter, audit_profile_id, bulk_id, domain, original_filename = _resolve_export_filters()

    all_findings = []
    for target, scan_date, scan_time, finding in _all_reports_findings(targets_filter, audit_profile_id):
        f = dict(finding)
        f['_target']    = target
        f['_scan_date'] = scan_date
        all_findings.append(f)

    if not all_findings:
        return jsonify({'error': 'No findings found'}), 404

    label = all_findings[0].get('_audit_profile_label') or 'All Scans'
    wb = _build_all_tools_workbook(all_findings, label, datetime.now())

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)

    if domain:
        fname = f'all_tools_{domain}.xlsx'
    elif original_filename:
        fname = f'all_tools_{Path(original_filename).stem}.xlsx'
    elif audit_profile_id:
        fname = f'all_tools_{label}.xlsx'
    else:
        fname = 'all_tools_results.xlsx'

    return send_file(buf, as_attachment=True, download_name=fname,
                     mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')


@app.route('/api/export/tool-xlsx/<tool_name>')
def api_export_tool_xlsx(tool_name):
    """Colour-coded single-tool xlsx — same data/filters as tool-csv, styled like
    the Profile Management report bundle (severity-highlighted cells).
    """
    targets_filter, audit_profile_id, bulk_id, domain, original_filename = _resolve_export_filters()

    mfinds = []
    for target, scan_date, scan_time, finding in _all_reports_findings(targets_filter, audit_profile_id):
        if finding.get('module', '') != tool_name:
            continue
        f = dict(finding)
        f['_target']    = target
        f['_scan_date'] = scan_date
        mfinds.append(f)

    if not mfinds:
        return jsonify({'error': f'No findings found for tool: {tool_name}'}), 404

    import openpyxl
    from openpyxl.styles import Border, Side
    wb = openpyxl.Workbook()
    if 'Sheet' in wb.sheetnames:
        del wb['Sheet']
    thin = Side(style='thin', color='FFD0D0D0')
    bdr  = Border(left=thin, right=thin, top=thin, bottom=thin)
    ws = wb.create_sheet(tool_name.replace('_', ' ').title()[:31])
    _write_module_sheet(ws, tool_name, mfinds, bdr)

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)

    label = mfinds[0].get('_audit_profile_label') or ''
    if domain:
        fname = f'{tool_name}_{domain}.xlsx'
    elif original_filename:
        fname = f'{tool_name}_{Path(original_filename).stem}.xlsx'
    elif label:
        fname = f'{tool_name}_{label}.xlsx'
    else:
        fname = f'{tool_name}_results.xlsx'

    return send_file(buf, as_attachment=True, download_name=fname,
                     mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')


# ---------------------------------------------------------------------------
# Audit Profiles (Profile Management) — Q1/Q2/Q3/Q4-style scan grouping
# ---------------------------------------------------------------------------

def _enrich_profiles_with_stats(profiles):
    """Attach live 'stats' (completed) and 'running' (in-progress) info to each
    profile dict in place. Shared by the page route and the polled API so the
    Profile Management dashboard can refresh without a full page reload."""
    reports = _load_all_reports()
    for p in profiles:
        p_reports = [r for r in reports if r.get('audit_profile_id') == p['id']]
        findings = [f for r in p_reports for f in r.get('findings', [])]
        domains = {r.get('target', '') for r in p_reports if r.get('target')}
        p['stats'] = {
            'domains':  len(domains),
            'scans':    len(p_reports),
            'findings': len(findings),
            'severity': _severity_counts(findings),
        }
        running_scans = [s for s in active_scans.values()
                          if s.get('status') == 'running' and s.get('audit_profile_id') == p['id']]
        p['running'] = {
            'count':   len(running_scans),
            'targets': [s.get('target', '') for s in running_scans[:5]],
        }
    return profiles


@app.route('/profiles')
def audit_profiles_page():
    """Profile Management — create/manage audit-period profiles (e.g. Q1_2026)
    and see live per-profile stats so quarterly results never get mixed together."""
    profiles = _enrich_profiles_with_stats(_load_audit_profiles())
    # Newest audit period first
    profiles.sort(key=lambda p: p.get('start_date', ''), reverse=True)
    today = datetime.now().strftime('%Y-%m-%d')
    return render_template('audit_profiles.html', profiles=profiles, today=today)


@app.route('/profiles/<profile_id>/export')
def profile_export_page(profile_id):
    """Dedicated export hub for one audit profile — export everything, or narrow
    to a single domain, a single uploaded file, or a single tool. Completely
    separate from the global Tool Export page (which mixes every profile)."""
    profile = _get_audit_profile(profile_id)
    if not profile:
        return redirect(url_for('audit_profiles_page'))
    summary = _compute_profile_summary(profile_id)
    return render_template('profile_export.html', profile=profile, **summary)


@app.route('/api/audit-profiles')
def api_list_audit_profiles():
    profiles = _load_audit_profiles()
    if request.args.get('stats') == '1':
        profiles = _enrich_profiles_with_stats(profiles)
    return jsonify({'success': True, 'profiles': profiles})


@app.route('/api/audit-profiles', methods=['POST'])
def api_create_audit_profile():
    data = request.json or {}
    label      = (data.get('label') or '').strip()
    start_date = (data.get('start_date') or '').strip()
    end_date   = (data.get('end_date') or '').strip()

    if not label or not start_date or not end_date:
        return jsonify({'success': False, 'error': 'label, start_date and end_date are required'}), 400
    try:
        datetime.strptime(start_date, '%Y-%m-%d')
        datetime.strptime(end_date, '%Y-%m-%d')
    except ValueError:
        return jsonify({'success': False, 'error': 'Dates must be in YYYY-MM-DD format'}), 400
    if end_date < start_date:
        return jsonify({'success': False, 'error': 'end_date must be on or after start_date'}), 400

    profiles = _load_audit_profiles()
    if any(p['label'].lower() == label.lower() for p in profiles):
        return jsonify({'success': False, 'error': f'A profile named "{label}" already exists'}), 400

    profile = {
        'id':         f"profile_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}",
        'label':      label,
        'start_date': start_date,
        'end_date':   end_date,
        'status':     'open',
        'created_at': datetime.now().isoformat(),
    }
    profiles.append(profile)
    _save_audit_profiles(profiles)
    return jsonify({'success': True, 'profile': profile})


@app.route('/api/audit-profiles/<profile_id>/close', methods=['POST'])
def api_close_audit_profile(profile_id):
    profiles = _load_audit_profiles()
    p = next((p for p in profiles if p['id'] == profile_id), None)
    if not p:
        return jsonify({'success': False, 'error': 'Profile not found'}), 404
    p['status'] = 'closed'
    _save_audit_profiles(profiles)
    return jsonify({'success': True, 'profile': p})


@app.route('/api/audit-profiles/<profile_id>/reopen', methods=['POST'])
def api_reopen_audit_profile(profile_id):
    profiles = _load_audit_profiles()
    p = next((p for p in profiles if p['id'] == profile_id), None)
    if not p:
        return jsonify({'success': False, 'error': 'Profile not found'}), 404
    p['status'] = 'open'
    _save_audit_profiles(profiles)
    return jsonify({'success': True, 'profile': p})


@app.route('/api/audit-profiles/<profile_id>', methods=['DELETE'])
def api_delete_audit_profile(profile_id):
    """Delete the profile itself only. Past scans/findings already tagged with
    it are left untouched on disk — this never touches report.json files."""
    profiles = _load_audit_profiles()
    remaining = [p for p in profiles if p['id'] != profile_id]
    if len(remaining) == len(profiles):
        return jsonify({'success': False, 'error': 'Profile not found'}), 404
    _save_audit_profiles(remaining)
    return jsonify({'success': True})


def _compute_profile_summary(profile_id):
    """Breakdown of one profile's results — by domain, by tool, by uploaded file
    (keyed by bulk_id, which is what the export routes actually filter on)."""
    from collections import defaultdict
    by_domain = defaultdict(lambda: {'findings': 0, 'severity': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}})
    by_tool   = defaultdict(int)
    by_file   = defaultdict(lambda: {'findings': 0, 'domains': set(), 'filename': ''})

    for target, scan_date, scan_time, finding in _all_reports_findings(audit_profile_id=profile_id):
        sev = (finding.get('severity') or 'info').lower()
        by_domain[target]['findings'] += 1
        if sev in by_domain[target]['severity']:
            by_domain[target]['severity'][sev] += 1
        by_tool[finding.get('module', 'unknown')] += 1
        bulk_id = finding.get('_bulk_id')
        if bulk_id:
            by_file[bulk_id]['findings'] += 1
            by_file[bulk_id]['domains'].add(target)
            by_file[bulk_id]['filename'] = finding.get('_original_filename') or bulk_id

    return {
        'by_domain': {k: v for k, v in by_domain.items()},
        'by_tool':   dict(by_tool),
        'by_file':   {k: {'findings': v['findings'], 'domains': len(v['domains']), 'filename': v['filename']}
                      for k, v in by_file.items()},
    }


@app.route('/api/audit-profiles/<profile_id>/summary')
def api_audit_profile_summary(profile_id):
    profile = _get_audit_profile(profile_id)
    if not profile:
        return jsonify({'success': False, 'error': 'Profile not found'}), 404
    return jsonify({'success': True, 'profile': profile, **_compute_profile_summary(profile_id)})


# ---------------------------------------------------------------------------
# Quarterly Audit Reports
# ---------------------------------------------------------------------------

_AUDIT_REPORTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    'audit_reports'
)


def _get_quarter_label(dt: datetime) -> str:
    """Return a human-readable quarter label like 'Q2_2026'."""
    q = (dt.month - 1) // 3 + 1
    return f'Q{q}_{dt.year}'


def _build_wpscan_xlsx(findings: list, wb):
    """Populate the WPScan sheet in the workbook."""
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    SEV_COLORS = {
        'critical': 'FFD32F2F',
        'high':     'FFF57C00',
        'medium':   'FFF9A825',
        'low':      'FF1565C0',
        'info':     'FF546E7A',
    }

    ws = wb.create_sheet('WPScan')
    headers = ['URL', 'Finding Type', 'Severity', 'Plugin/Theme/Version', 'Description', 'Recommendation']
    header_fill = PatternFill('solid', fgColor='FF6A0DAD')
    header_font = Font(bold=True, color='FFFFFFFF', size=11)
    thin = Side(style='thin', color='FFD0D0D0')
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    for col, h in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col, value=h)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal='center', vertical='center', wrap_text=True)
        cell.border = border

    wp_types = {
        'cms_detected', 'wp_version', 'wp_core_version', 'core_vulnerability',
        'plugin_installed', 'plugin_outdated', 'plugin_vulnerability',
        'theme_installed', 'theme_outdated', 'theme_vulnerability',
        'user_enumeration', 'wordpress_issue', 'sensitive_file', 'wordpress_misc',
    }
    wp_findings = [f for f in findings if f.get('module') == 'wordpress_scan'
                   or f.get('type') in wp_types]

    for row_idx, f in enumerate(wp_findings, 2):
        sev  = f.get('severity', 'info').lower()
        url  = f.get('url') or f.get('target', '')
        ftype = f.get('finding_type') or f.get('type', '').replace('_', ' ').title()
        extra = (f.get('plugin') or f.get('theme') or f.get('version') or
                 f.get('username') or f.get('title') or '')
        desc  = f.get('description', '')
        rec   = f.get('recommendation', '')

        row_data = [url, ftype, sev.capitalize(), extra, desc, rec]
        fill_color = SEV_COLORS.get(sev, 'FFFFFFFF')

        for col, val in enumerate(row_data, 1):
            cell = ws.cell(row=row_idx, column=col, value=val)
            cell.alignment = Alignment(wrap_text=True, vertical='top')
            cell.border = border
            if col == 3:  # severity column
                cell.fill = PatternFill('solid', fgColor=fill_color)
                cell.font = Font(bold=True, color='FFFFFFFF')

    col_widths = [50, 30, 14, 30, 70, 55]
    for i, w in enumerate(col_widths, 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.row_dimensions[1].height = 22


def _build_dirsearch_xlsx(findings: list, wb):
    """Populate the Dirsearch sheet in the workbook."""
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    ws = wb.create_sheet('Dirsearch')
    headers = ['URL', 'Path', 'Status Code', 'Content Length', 'Remarks']
    header_fill = PatternFill('solid', fgColor='FF1565C0')
    header_font = Font(bold=True, color='FFFFFFFF', size=11)
    thin = Side(style='thin', color='FFD0D0D0')
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    for col, h in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col, value=h)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal='center', vertical='center', wrap_text=True)
        cell.border = border

    dir_findings = [f for f in findings if f.get('type') == 'directory_enum'
                    or f.get('module') == 'directory_enum']

    for row_idx, f in enumerate(dir_findings, 2):
        _desc   = f.get('description', '') or ''
        _title  = f.get('title', '') or ''
        url     = f.get('url', '')
        path    = f.get('path', '')
        status  = 200
        size    = f.get('content_length') or f.get('size') or ''
        remarks = f.get('remarks', '')

        # Parse URL/path/size from title+description for logger-based findings
        if not url:
            m = re.search(r'URL:\s*(\S+)', _desc)
            if m: url = m.group(1).rstrip('|').strip()
        if not url and _title:
            m = re.search(r'(https?://\S+)', _title)
            if m: url = m.group(1).rstrip('|').strip()
        if not path and url:
            try:
                from urllib.parse import urlparse as _up
                path = _up(url).path or '/'
            except Exception:
                pass
        if not size:
            m = re.search(r'Size:\s*(\d+)', _desc)
            if m: size = int(m.group(1))
        m = re.search(r'HTTP\s+(\d{3})', _desc)
        if m: status = int(m.group(1))
        if not remarks:
            parts = _desc.split('|')
            if len(parts) > 3:
                remarks = parts[-1].strip()

        row_data = [url, path, status, size, remarks]
        for col, val in enumerate(row_data, 1):
            cell = ws.cell(row=row_idx, column=col, value=val)
            cell.alignment = Alignment(wrap_text=True, vertical='top')
            cell.border = border

    col_widths = [60, 40, 14, 18, 55]
    for i, w in enumerate(col_widths, 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.row_dimensions[1].height = 22


def _build_js_disclosure_xlsx(findings: list, wb):
    """Populate the JS Disclosure sheet in the workbook."""
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    SEV_COLORS = {
        'critical': 'FFD32F2F',
        'high':     'FFF57C00',
        'medium':   'FFF9A825',
        'low':      'FF1565C0',
        'info':     'FF546E7A',
    }

    ws = wb.create_sheet('JS_Disclosure')
    headers = ['JS File', 'Finding Type', 'Severity', 'Matched Value (Masked)', 'Description', 'Recommendation']
    header_fill = PatternFill('solid', fgColor='FF00695C')
    header_font = Font(bold=True, color='FFFFFFFF', size=11)
    thin = Side(style='thin', color='FFD0D0D0')
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    for col, h in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col, value=h)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal='center', vertical='center', wrap_text=True)
        cell.border = border

    js_findings = [f for f in findings if f.get('module') == 'js_analysis'
                   and f.get('type') in ('js_secret', 'secretfinder')]

    for row_idx, f in enumerate(js_findings, 2):
        sev      = f.get('severity', 'info').lower()
        js_file  = f.get('target', '')
        ftype    = f.get('finding_type') or f.get('secret_type', '')
        # Prefer the raw 'match' field — 'matched_value' may still be a masked
        # value on findings from before unmasking was enabled.
        evidence = f.get('match') or f.get('matched_value') or ''
        desc     = f.get('description', '')
        rec      = f.get('recommendation', '')

        row_data = [js_file, ftype, sev.capitalize(), evidence, desc, rec]
        fill_color = SEV_COLORS.get(sev, 'FFFFFFFF')

        for col, val in enumerate(row_data, 1):
            cell = ws.cell(row=row_idx, column=col, value=val)
            cell.alignment = Alignment(wrap_text=True, vertical='top')
            cell.border = border
            if col == 3:
                cell.fill = PatternFill('solid', fgColor=fill_color)
                cell.font = Font(bold=True, color='FFFFFFFF')

    col_widths = [60, 30, 14, 40, 70, 55]
    for i, w in enumerate(col_widths, 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.row_dimensions[1].height = 22


@app.route('/quarterly-audit')
def quarterly_audit_page():
    """Quarterly audit report generation page."""
    os.makedirs(_AUDIT_REPORTS_DIR, exist_ok=True)
    existing = []
    for f in sorted(Path(_AUDIT_REPORTS_DIR).iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if f.suffix == '.xlsx':
            existing.append({
                'filename': f.name,
                'size_kb':  round(f.stat().st_size / 1024, 1),
                'created':  datetime.fromtimestamp(f.stat().st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
            })
    return render_template('quarterly_audit.html', existing_reports=existing,
                           audit_profiles=_load_audit_profiles())


@app.route('/api/audit-reports')
def api_audit_reports_list():
    """List all previously generated audit xlsx files."""
    os.makedirs(_AUDIT_REPORTS_DIR, exist_ok=True)
    reports = []
    for f in sorted(Path(_AUDIT_REPORTS_DIR).iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if f.suffix == '.xlsx':
            reports.append({
                'filename': f.name,
                'size_kb':  round(f.stat().st_size / 1024, 1),
                'created':  datetime.fromtimestamp(f.stat().st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
                'download_url': f'/api/audit-reports/download/{f.name}',
            })
    return jsonify({'success': True, 'reports': reports, 'count': len(reports)})


@app.route('/api/audit-reports/download/<path:filename>')
def api_audit_report_download(filename):
    """Download a specific audit xlsx file."""
    filepath = Path(_AUDIT_REPORTS_DIR) / filename
    if not filepath.exists() or not filepath.is_file():
        return jsonify({'error': 'File not found'}), 404
    # Safety: prevent path traversal
    try:
        filepath.resolve().relative_to(Path(_AUDIT_REPORTS_DIR).resolve())
    except ValueError:
        return jsonify({'error': 'Invalid path'}), 400
    from flask import send_file
    return send_file(str(filepath), as_attachment=True,
                     download_name=filename,
                     mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')


_SEV_COLORS = {
    'critical': 'FFD32F2F', 'high': 'FFF57C00',
    'medium': 'FFF9A825',   'low':  'FF1565C0', 'info': 'FF546E7A',
}
_SHEET_COLORS = {
    'nmap_scan':          'FF1565C0', 'nuclei':             'FFD32F2F',
    'nikto':              'FFF57C00', 'wordpress_scan':     'FF6A0DAD',
    'directory_enum':     'FF1565C0', 'js_analysis':        'FF00695C',
    'subdomain_discovery':'FF0097A7', 'ssl_tls':            'FF2E7D32',
    'security_headers':   'FF4527A0', 'cors_check':         'FF6D4C41',
    'info_disclosure':    'FF558B2F', 'openvas_scan':       'FFB71C1C',
    'default':            'FF37474F',
}


def _module_sheet_headers(mod: str) -> list:
    """Column headers for one tool's xlsx sheet — matches _write_module_sheet's row_vals order."""
    if mod == 'directory_enum':
        return ['Target', 'Scan Date', 'URL', 'Path', 'Status', 'Size (bytes)', 'Remarks', 'Severity']
    if mod == 'js_analysis':
        return ['Target', 'Scan Date', 'JS File', 'Finding Type', 'Severity', 'Matched Value', 'Description', 'Recommendation']
    if mod == 'wordpress_scan':
        return ['Target', 'Scan Date', 'URL', 'Finding Type', 'Severity', 'Detail', 'Description', 'Recommendation']
    if mod == 'nmap_scan':
        return ['Target', 'Scan Date', 'Host', 'Port', 'Protocol', 'Service', 'State', 'Severity', 'Description']
    if mod == 'nuclei':
        return ['Target', 'Scan Date', 'URL', 'Template', 'Severity', 'Title', 'Description', 'CVE']
    if mod == 'openvas_scan':
        return ['Target', 'Scan Date', 'Host', 'Port', 'Severity', 'CVSS', 'Title', 'Solution']
    return ['Target', 'Scan Date', 'URL', 'Severity', 'Title', 'Description', 'Recommendation', 'Status']


def _write_module_sheet(ws, mod: str, mfinds: list, bdr, header_fill_color=None):
    """Write one colour-coded tool sheet (header row + one row per finding, severity
    cell highlighted). Shared by the combined all-tools workbook and the single-tool
    xlsx export so both stay visually identical."""
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter

    headers = _module_sheet_headers(mod)
    fill_color = header_fill_color or _SHEET_COLORS.get(mod, _SHEET_COLORS['default'])

    h_fill = PatternFill('solid', fgColor=fill_color)
    h_font = Font(bold=True, color='FFFFFFFF', size=10)
    for col, h in enumerate(headers, 1):
        c = ws.cell(row=1, column=col, value=h)
        c.font = h_font; c.fill = h_fill; c.border = bdr
        c.alignment = Alignment(horizontal='center', vertical='center', wrap_text=True)

    sev_col = 5 if mod in ('directory_enum', 'js_analysis', 'wordpress_scan',
                            'nmap_scan', 'nuclei', 'openvas_scan') else 4

    for row_i, f in enumerate(mfinds, 2):
        sev = (f.get('severity') or 'info').lower()
        sev_fill = PatternFill('solid', fgColor=_SEV_COLORS.get(sev, 'FF546E7A'))
        sev_font = Font(bold=True, color='FFFFFFFF', size=9)

        if mod == 'directory_enum':
            _desc = f.get('description', '') or ''
            _title = f.get('title', '') or ''
            _url  = f.get('url') or ''
            _path = f.get('path') or ''
            _size = f.get('size') or f.get('content_length') or ''
            _http_status = 200
            if not _url:
                _m = re.search(r'URL:\s*(\S+)', _desc)
                if _m: _url = _m.group(1).rstrip('|').strip()
            if not _url and _title:
                _m = re.search(r'(https?://\S+)', _title)
                if _m: _url = _m.group(1).rstrip('|').strip()
            if not _path and _url:
                try:
                    from urllib.parse import urlparse
                    _path = urlparse(_url).path or '/'
                except Exception:
                    _path = ''
            if not _size:
                _m = re.search(r'Size:\s*(\d+)', _desc)
                if _m: _size = int(_m.group(1))
            _m = re.search(r'HTTP\s+(\d{3})', _desc)
            if _m: _http_status = int(_m.group(1))
            row_vals = [
                f.get('_target', ''), f.get('_scan_date', ''),
                _url, _path,
                _http_status, _size,
                f.get('remarks', '') or '', sev.capitalize(),
            ]
        elif mod == 'js_analysis':
            row_vals = [
                f.get('_target', ''), f.get('_scan_date', ''),
                f.get('target', ''), f.get('finding_type') or f.get('secret_type', ''),
                sev.capitalize(), f.get('match') or f.get('matched_value') or '',
                f.get('description', '')[:300], f.get('recommendation', ''),
            ]
        elif mod == 'wordpress_scan':
            row_vals = [
                f.get('_target', ''), f.get('_scan_date', ''),
                f.get('url') or f.get('target', ''),
                f.get('finding_type') or f.get('type', ''),
                sev.capitalize(),
                f.get('plugin') or f.get('theme') or f.get('version') or f.get('username') or f.get('title', ''),
                f.get('description', '')[:300], f.get('recommendation', ''),
            ]
        elif mod == 'nmap_scan':
            row_vals = [
                f.get('_target', ''), f.get('_scan_date', ''),
                f.get('host', f.get('target', '')), f.get('port', ''),
                f.get('protocol', ''), f.get('service', ''),
                f.get('state', ''), sev.capitalize(), f.get('description', '')[:200],
            ]
        elif mod == 'nuclei':
            row_vals = [
                f.get('_target', ''), f.get('_scan_date', ''),
                f.get('url') or f.get('target', ''), f.get('template_id', ''),
                sev.capitalize(), f.get('title') or f.get('name', ''),
                f.get('description', '')[:300], f.get('cve_ids', ''),
            ]
        elif mod == 'openvas_scan':
            row_vals = [
                f.get('_target', ''), f.get('_scan_date', ''),
                f.get('host', f.get('target', '')), f.get('port', ''),
                sev.capitalize(), f.get('cvss_score', ''),
                f.get('title') or f.get('name', ''), f.get('solution', '')[:200],
            ]
        else:
            row_vals = [
                f.get('_target', ''), f.get('_scan_date', ''),
                f.get('url') or f.get('target', ''), sev.capitalize(),
                f.get('title') or f.get('name', ''), f.get('description', '')[:300],
                f.get('recommendation', ''), f.get('status', ''),
            ]

        for col, val in enumerate(row_vals, 1):
            c = ws.cell(row=row_i, column=col, value=val)
            c.alignment = Alignment(wrap_text=True, vertical='top')
            c.border = bdr
            if col == sev_col:
                c.fill = sev_fill; c.font = sev_font

    for col in range(1, len(headers) + 1):
        ws.column_dimensions[get_column_letter(col)].width = 22 if col > 2 else 30
    ws.row_dimensions[1].height = 20


def _build_all_tools_workbook(all_findings: list, label: str, now, note: str = ''):
    """Build (not save) a colour-coded xlsx: cover + summary + one sheet per tool.
    `all_findings` entries need '_target'/'_scan_date' set (see _all_reports_findings
    callers) so each row can show which target/date a finding came from."""
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter
    from collections import defaultdict

    by_module: dict = defaultdict(list)
    for f in all_findings:
        by_module[f.get('module', 'unknown')].append(f)

    wb = openpyxl.Workbook()
    if 'Sheet' in wb.sheetnames:
        del wb['Sheet']

    cov = wb.create_sheet('Audit Info', 0)
    cov['A1'] = 'Spybees Audit Export — All Tools'
    cov['A1'].font = Font(bold=True, size=16, color='FF6A0DAD')
    cov['A2'] = f'Scope: {label}'
    cov['A3'] = f'Generated: {now.strftime("%Y-%m-%d %H:%M:%S")}'
    cov['A4'] = f'Total Findings: {len(all_findings)}'
    if note:
        cov['A5'] = note
    cov.column_dimensions['A'].width = 60

    sum_ws = wb.create_sheet('Summary', 1)
    sum_headers = ['Tool', 'Findings', 'Critical', 'High', 'Medium', 'Low', 'Info']
    sh_fill = PatternFill('solid', fgColor='FF37474F')
    sh_font = Font(bold=True, color='FFFFFFFF', size=11)
    thin = Side(style='thin', color='FFD0D0D0')
    bdr  = Border(left=thin, right=thin, top=thin, bottom=thin)
    for col, h in enumerate(sum_headers, 1):
        c = sum_ws.cell(row=1, column=col, value=h)
        c.font = sh_font; c.fill = sh_fill; c.border = bdr
        c.alignment = Alignment(horizontal='center')
    for row_i, (mod, mfinds) in enumerate(sorted(by_module.items()), 2):
        sev_count = {s: sum(1 for f in mfinds if (f.get('severity') or '').lower() == s)
                     for s in ('critical', 'high', 'medium', 'low', 'info')}
        for col, val in enumerate([mod, len(mfinds), sev_count['critical'],
                                    sev_count['high'], sev_count['medium'],
                                    sev_count['low'],  sev_count['info']], 1):
            c = sum_ws.cell(row=row_i, column=col, value=val)
            c.border = bdr
            c.alignment = Alignment(horizontal='center' if col > 1 else 'left')
    for i, w in enumerate([28, 12, 12, 10, 12, 10, 10], 1):
        sum_ws.column_dimensions[get_column_letter(i)].width = w

    for mod, mfinds in sorted(by_module.items()):
        sheet_name = mod.replace('_', ' ').title()[:31]
        ws = wb.create_sheet(sheet_name)
        _write_module_sheet(ws, mod, mfinds, bdr)

    return wb


@app.route('/api/export/quarterly-audit', methods=['POST'])
def api_export_quarterly_audit():
    """Generate three independent xlsx audit reports for a specific audit period.

    Each call creates brand-new timestamped files. Historical reports are NEVER
    modified or overwritten.

    Body JSON (optional):
      {
        "targets":    ["example.com", ...],  // limit scope; omit for all
        "profile_id": "profile_...",         // limit to one Audit Profile (Q1/Q2/…) —
                                              // matches scans explicitly tagged with it,
                                              // more reliable than date_from/date_to alone
                                              // since a late/backdated scan is still tagged
        "audit_label": "Q2_2026",            // override the quarter label
        "date_from":  "2026-04-01",          // only include scans on/after this date
        "date_to":    "2026-06-30"           // only include scans on/before this date
      }

    When date_from / date_to are provided, only findings from scans within that
    window are included — so Q1 and Q2 reports never contain each other's data.
    """
    try:
        import openpyxl
        from openpyxl.styles import Font, PatternFill, Alignment
    except ImportError:
        return jsonify({'error': 'openpyxl not installed. Run: pip install openpyxl'}), 500

    os.makedirs(_AUDIT_REPORTS_DIR, exist_ok=True)

    body              = request.json or {}
    targets_filter    = set(body.get('targets', [])) or None
    profile_id        = (body.get('profile_id') or '').strip() or None
    audit_profile     = _get_audit_profile(profile_id) if profile_id else None
    now               = datetime.now()
    timestamp         = now.strftime('%Y-%m-%d_%H%M%S')
    audit_label       = body.get('audit_label') or (audit_profile['label'] if audit_profile else _get_quarter_label(now))
    date_from_str     = body.get('date_from', '').strip()   # 'YYYY-MM-DD'
    date_to_str       = body.get('date_to', '').strip()     # 'YYYY-MM-DD'

    # Parse optional date window
    date_from = date_to = None
    try:
        if date_from_str:
            date_from = datetime.strptime(date_from_str, '%Y-%m-%d').date()
        if date_to_str:
            date_to = datetime.strptime(date_to_str, '%Y-%m-%d').date()
    except ValueError:
        return jsonify({'error': 'Invalid date format. Use YYYY-MM-DD.'}), 400

    # Collect findings, applying the profile tag (if given) + date window if specified
    all_findings = []
    for target, scan_date, scan_time, finding in _all_reports_findings(targets_filter, profile_id):
        # Date window filter
        if date_from or date_to:
            try:
                sd = datetime.strptime(scan_date, '%Y-%m-%d').date() if scan_date else None
            except ValueError:
                sd = None
            if sd:
                if date_from and sd < date_from:
                    continue
                if date_to and sd > date_to:
                    continue
        f = dict(finding)
        f['_target']    = target
        f['_scan_date'] = scan_date
        f['_scan_time'] = scan_time
        all_findings.append(f)

    date_range_note = ''
    if audit_profile:
        date_range_note = f"Audit Profile: {audit_profile['label']} ({audit_profile['start_date']} → {audit_profile['end_date']})"
    if date_from or date_to:
        date_range_note += (' | ' if date_range_note else '') + f'Date range: {date_from_str or "start"} → {date_to_str or "now"}'

    generated = []

    def _make_xlsx(sheet_builder, report_name: str, findings: list) -> dict:
        """Create one xlsx file, never overwriting existing files."""
        filename  = f'{report_name}_{timestamp}.xlsx'
        filepath  = Path(_AUDIT_REPORTS_DIR) / filename

        # Guarantee uniqueness — add microseconds if somehow the file exists
        if filepath.exists():
            filename = f'{report_name}_{now.strftime("%Y-%m-%d_%H%M%S%f")}.xlsx'
            filepath = Path(_AUDIT_REPORTS_DIR) / filename

        wb = openpyxl.Workbook()
        # Remove default sheet
        if 'Sheet' in wb.sheetnames:
            del wb['Sheet']

        # Cover sheet
        cover = wb.create_sheet('Audit Info', 0)
        cover['A1'] = 'Spybees Quarterly Audit Report'
        cover['A1'].font = Font(bold=True, size=16, color='FF6A0DAD')
        cover['A2'] = f'Report: {report_name}'
        cover['A3'] = f'Audit Period: {audit_label}'
        cover['A4'] = f'Generated: {now.strftime("%Y-%m-%d %H:%M:%S")}'
        cover['A5'] = f'Total Findings: {len(findings)}'
        if date_range_note:
            cover['A6'] = date_range_note
            cover['A7'] = 'Note: This report is independent. Previous audit reports are not modified.'
        else:
            cover['A6'] = 'Note: This report is independent. Previous audit reports are not modified.'
        cover.column_dimensions['A'].width = 60

        sheet_builder(findings, wb)

        wb.save(str(filepath))
        return {
            'filename':     filename,
            'filepath':     str(filepath),
            'findings':     len(findings),
            'download_url': f'/api/audit-reports/download/{filename}',
        }

    # ── 1. Specialised reports (WPScan / Dirsearch / JS Disclosure) ──────────
    wp_findings  = [f for f in all_findings if f.get('module') == 'wordpress_scan']
    dir_findings = [f for f in all_findings
                    if f.get('type') == 'directory_enum' or f.get('module') == 'directory_enum']
    js_findings  = [f for f in all_findings
                    if f.get('module') == 'js_analysis'
                    and f.get('type') in ('js_secret', 'secretfinder')]

    generated.append(_make_xlsx(_build_wpscan_xlsx,        'WPScan_Report',       wp_findings))
    generated.append(_make_xlsx(_build_dirsearch_xlsx,     'Dirsearch_Report',    dir_findings))
    generated.append(_make_xlsx(_build_js_disclosure_xlsx, 'JS_Disclosure_Report', js_findings))

    # ── 2. All-tools combined xlsx (one sheet per tool, colour-coded by severity) ─
    all_tools_wb = _build_all_tools_workbook(all_findings, audit_label, now, date_range_note)
    by_module_count = len({f.get('module', 'unknown') for f in all_findings})

    # Save combined workbook
    combined_name = f'Quarterly_Audit_ALL_{audit_label}_{timestamp}.xlsx'
    combined_path = Path(_AUDIT_REPORTS_DIR) / combined_name
    if combined_path.exists():
        combined_name = f'Quarterly_Audit_ALL_{audit_label}_{now.strftime("%Y-%m-%d_%H%M%S%f")}.xlsx'
        combined_path = Path(_AUDIT_REPORTS_DIR) / combined_name
    all_tools_wb.save(str(combined_path))
    generated.insert(0, {
        'filename':     combined_name,
        'filepath':     str(combined_path),
        'findings':     len(all_findings),
        'download_url': f'/api/audit-reports/download/{combined_name}',
        'label':        f'All Tools — {by_module_count} sheets',
    })

    return jsonify({
        'success':        True,
        'audit_label':    audit_label,
        'timestamp':      timestamp,
        'date_range':     date_range_note or None,
        'total_findings': len(all_findings),
        'reports':        generated,
        'message':        (f'{len(generated)} audit reports generated for {audit_label}. '
                           'Historical reports were not modified.'),
    })


# ---------------------------------------------------------------------------
# Sanity Check
# ---------------------------------------------------------------------------

@app.route('/sanity-check')
def sanity_check_page():
    """Domain sanity check dashboard."""
    base = Path(__file__).parent.parent / 'reports'
    targets = set()
    if base.exists():
        for entry in base.iterdir():
            jf = entry / 'report.json'
            if not jf.exists():
                continue
            try:
                with open(jf) as f:
                    data = json.load(f)
                t = data.get('target', '').strip()
                if t:
                    targets.add(t)
            except Exception:
                continue
    return render_template('sanity_check.html', targets=sorted(targets))


@app.route('/api/sanity-check', methods=['POST'])
def api_sanity_check():
    """Run domain sanity checks against a list of targets.

    Body JSON: { "targets": ["example.com", ...] }
    Returns:   { "results": [ {target, dns, http, https, ssl, redirects, headers, status}, ... ] }
    """
    import socket as _sock
    import ssl as _ssl
    import urllib.request as _req
    import urllib.error as _uerr
    from datetime import timezone as _tz, datetime as _dt

    data = request.json or {}
    raw_targets = data.get('targets', [])
    if not raw_targets:
        return jsonify({'error': 'No targets provided'}), 400

    results = []

    for raw in raw_targets[:50]:  # cap at 50
        raw = str(raw).strip()
        # Normalise to bare hostname
        parsed = urlparse(raw if '://' in raw else 'https://' + raw)
        host = parsed.hostname or raw.split('/')[0]
        result = {
            'target': host,
            'dns':       {'ok': False, 'ip': '', 'error': ''},
            'http':      {'ok': False, 'status': 0, 'error': ''},
            'https':     {'ok': False, 'status': 0, 'error': ''},
            'ssl':       {'ok': False, 'valid': False, 'expiry': '', 'issuer': '', 'error': ''},
            'redirects': {'ok': True, 'chain': []},
            'headers':   {'ok': False, 'missing': [], 'present': {}},
            'overall':   'unknown',
        }

        # 1 — DNS resolution
        try:
            ip = _sock.gethostbyname(host)
            result['dns'] = {'ok': True, 'ip': ip, 'error': ''}
        except Exception as e:
            result['dns'] = {'ok': False, 'ip': '', 'error': str(e)}
            results.append({**result, 'overall': 'failed'})
            continue

        # 2 — HTTP response
        for scheme in ('http', 'https'):
            url = f'{scheme}://{host}'
            try:
                req = _req.Request(url, headers={'User-Agent': 'Spybees/1.0'})
                with _req.urlopen(req, timeout=8) as resp:
                    code = resp.status
                    final_url = resp.url
                    resp_headers = dict(resp.headers)
                result[scheme] = {'ok': True, 'status': code, 'error': ''}
                if scheme == 'https':
                    # Collect redirect chain
                    if final_url.rstrip('/') != url.rstrip('/'):
                        result['redirects']['chain'].append({'from': url, 'to': final_url})
                    # Security headers check
                    _SECURITY_HEADERS = [
                        'Strict-Transport-Security',
                        'X-Frame-Options',
                        'X-Content-Type-Options',
                        'Content-Security-Policy',
                        'Referrer-Policy',
                        'Permissions-Policy',
                    ]
                    present = {}
                    missing = []
                    for h in _SECURITY_HEADERS:
                        val = resp_headers.get(h, resp_headers.get(h.lower(), ''))
                        if val:
                            present[h] = val
                        else:
                            missing.append(h)
                    result['headers'] = {'ok': len(missing) == 0, 'missing': missing, 'present': present}
            except _uerr.HTTPError as e:
                result[scheme] = {'ok': False, 'status': e.code, 'error': str(e)}
            except Exception as e:
                result[scheme] = {'ok': False, 'status': 0, 'error': str(e)[:120]}

        # 3 — SSL certificate
        try:
            ctx = _ssl.create_default_context()
            with _sock.create_connection((host, 443), timeout=8) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    cert = tls_sock.getpeercert()
                    not_after = cert.get('notAfter', '')
                    issuer_dict = dict(x[0] for x in cert.get('issuer', []))
                    issuer = issuer_dict.get('organizationName', issuer_dict.get('commonName', 'Unknown'))
                    # Parse expiry
                    expiry_str = ''
                    valid = True
                    if not_after:
                        try:
                            exp_dt = _dt.strptime(not_after, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=_tz.utc)
                            expiry_str = exp_dt.strftime('%Y-%m-%d')
                            if exp_dt < _dt.now(_tz.utc):
                                valid = False
                        except Exception:
                            expiry_str = not_after
                    result['ssl'] = {'ok': valid, 'valid': valid, 'expiry': expiry_str, 'issuer': issuer, 'error': ''}
        except _ssl.SSLCertVerificationError as e:
            result['ssl'] = {'ok': False, 'valid': False, 'expiry': '', 'issuer': '', 'error': str(e)[:120]}
        except Exception as e:
            result['ssl'] = {'ok': False, 'valid': False, 'expiry': '', 'issuer': '', 'error': str(e)[:120]}

        # Overall status
        checks = [result['dns']['ok'], result['https']['ok'], result['ssl']['ok']]
        if all(checks):
            overall = 'ok'
        elif any(checks):
            overall = 'warning'
        else:
            overall = 'failed'
        result['overall'] = overall

        results.append(result)

    return jsonify({'results': results})


# ---------------------------------------------------------------------------
# Takeover Detection Results
# ---------------------------------------------------------------------------

@app.route('/takeover')
def takeover_page():
    """Subdomain takeover detection results dashboard."""
    return render_template('takeover.html')


@app.route('/api/takeover/results')
def api_takeover_results():
    """Return aggregated takeover findings from all reports."""
    _SERVICE_MAP = {
        'github':     'GitHub Pages',
        'heroku':     'Heroku',
        'amazon_s3':  'AWS S3',
        'azure':      'Azure',
        'netlify':    'Netlify',
        'shopify':    'Shopify',
        'fastly':     'Fastly',
        'ghost':      'Ghost.io',
        'surge':      'Surge.sh',
        'bitbucket':  'Bitbucket',
        'statuspage': 'StatusPage.io',
        'uservoice':  'UserVoice',
        'zendesk':    'Zendesk',
        'wordpress':  'WordPress',
        'tumblr':     'Tumblr',
        'unbounce':   'Unbounce',
        'vercel':     'Vercel',
        'cloudfront': 'CloudFront',
        'cname_not_found': 'Unknown (NXDOMAIN)',
    }

    _CNAME_SERVICE_MAP = [
        (r'\.github\.io$|\.github\.com$',  'GitHub Pages'),
        (r'\.heroku|herokudns',             'Heroku'),
        (r'\.s3\.amazonaws|s3-website',     'AWS S3'),
        (r'\.azurewebsites\.net$',          'Azure'),
        (r'\.netlify\.app$|\.netlify\.com$','Netlify'),
        (r'\.vercel\.app$',                 'Vercel'),
        (r'\.pages\.dev$',                  'Cloudflare Pages'),
        (r'\.shopify\.com$',                'Shopify'),
        (r'\.fastly\.net$',                 'Fastly'),
        (r'\.surge\.sh$',                   'Surge.sh'),
        (r'\.zendesk\.com$',                'Zendesk'),
        (r'\.wordpress\.com$',              'WordPress'),
        (r'\.tumblr\.com$',                 'Tumblr'),
    ]

    findings_out = []
    seen = set()

    for target, scan_date, scan_time, finding in _all_reports_findings():
        if finding.get('module') != 'takeover_detection':
            continue

        subdomain = finding.get('target', target)
        cname     = finding.get('cname', '')
        ftype     = finding.get('type', '')
        service   = finding.get('service', '')
        fp        = finding.get('fingerprint', '')
        template  = finding.get('template', '')
        severity  = finding.get('severity', 'info')

        # Determine service provider — prefer the stored provider field (new findings),
        # fall back to mapping for legacy findings that only have service/cname
        provider = (finding.get('provider', '')
                    or _SERVICE_MAP.get(service, service.replace('_', ' ').title() if service else ''))
        if not provider and cname:
            import re as _re
            for pattern, pname in _CNAME_SERVICE_MAP:
                if _re.search(pattern, cname, _re.IGNORECASE):
                    provider = pname
                    break

        # Determine display status — prefer stored validation_status (new findings),
        # derive from type/severity for legacy findings
        stored_status = finding.get('validation_status', '')
        if stored_status in ('Vulnerable', 'Candidate', 'Safe'):
            status = stored_status
        elif ftype in ('dangling_cname', 'takeover_fingerprint', 'nuclei_takeover') or severity == 'critical':
            status = 'Vulnerable'
        elif ftype == 'susceptible_cname' or severity in ('high', 'medium'):
            status = 'Candidate'
        else:
            status = 'Safe'

        # Proof: prefer stored proof field, then legacy fields
        proof = (finding.get('proof', '')
                 or fp or template
                 or finding.get('pattern', '')
                 or finding.get('description', '')[:120])

        key = (subdomain, cname, ftype)
        if key in seen:
            continue
        seen.add(key)

        findings_out.append({
            'subdomain':  subdomain,
            'cname':      cname,
            'provider':   provider or 'Unknown',
            'status':     status,
            'severity':   severity,
            'proof':      proof,
            'type':       ftype,
            'scan_date':  scan_date,
            'target':     target,
        })

    # Sort: Vulnerable first, then Candidate, then Safe
    _order = {'Vulnerable': 0, 'Candidate': 1, 'Safe': 2}
    findings_out.sort(key=lambda x: (_order.get(x['status'], 3), x['subdomain']))

    return jsonify({'success': True, 'results': findings_out, 'total': len(findings_out)})


# ---------------------------------------------------------------------------
# Nmap open-ports summary API
# ---------------------------------------------------------------------------

@app.route('/api/nmap/open-ports')
def api_nmap_open_ports():
    """Return aggregated open-ports table from all nmap findings."""
    from collections import defaultdict
    ports_by_target: dict = defaultdict(set)
    services_by_target: dict = defaultdict(dict)

    for target, scan_date, scan_time, finding in _all_reports_findings():
        if finding.get('module') != 'nmap_scan':
            continue
        port = finding.get('port')
        if not port:
            continue
        try:
            pnum = int(port)
        except (ValueError, TypeError):
            continue
        ports_by_target[target].add(pnum)
        svc = finding.get('service', '')
        if svc and pnum not in services_by_target[target]:
            services_by_target[target][pnum] = svc

    results = []
    for target, ports in sorted(ports_by_target.items()):
        port_list = sorted(ports)
        results.append({
            'target':     target,
            'open_ports': ', '.join(str(p) for p in port_list),
            'port_count': len(port_list),
            'services':   {str(p): services_by_target[target].get(p, '') for p in port_list},
        })

    return jsonify({'success': True, 'results': results, 'total': len(results)})


# ---------------------------------------------------------------------------
# JS Analysis findings API
# ---------------------------------------------------------------------------

@app.route('/api/js-analysis/findings')
def api_js_analysis_findings():
    """Return structured JS analysis findings grouped by JS file URL."""
    from collections import defaultdict

    _JS_CATEGORY_MAP = {
        'Email Address': 'email',
        'Mailchimp API Key': 'email',
        'Generic API Key': 'api_key',
        'Google API Key': 'api_key',
        'AWS Access Key': 'api_key',
        'AWS Secret Key': 'api_key',
        'Stripe API Key': 'api_key',
        'Sendgrid API Key': 'api_key',
        'Twilio API Key': 'api_key',
        'GitHub Token': 'token',
        'Google OAuth': 'token',
        'Slack Token': 'token',
        'Slack Webhook': 'token',
        'JWT Token': 'token',
        'Private Key': 'private_key',
        'Basic Auth URL': 'credentials',
        'Password in Variable': 'credentials',
        'Firebase URL': 'url',
        'Internal IP': 'internal_ip',
    }

    by_url: dict = defaultdict(lambda: {'target': '', 'vulnerable_url': '', 'findings': defaultdict(list), 'severity': 'info', 'scan_date': ''})

    for target, scan_date, _, finding in _all_reports_findings():
        if finding.get('module') != 'js_analysis':
            continue
        js_url = finding.get('target', '')
        if not js_url:
            continue
        entry = by_url[js_url]
        entry['target']       = target
        entry['vulnerable_url'] = js_url
        entry['scan_date']    = scan_date

        stype = finding.get('secret_type', '')
        match = finding.get('match', finding.get('finding', ''))
        sev   = finding.get('severity', 'info')
        if stype and match:
            cat = _JS_CATEGORY_MAP.get(stype, 'other')
            if match not in entry['findings'][cat]:
                entry['findings'][cat].append(match)
            # Escalate severity
            _sev_order = ['info', 'low', 'medium', 'high', 'critical']
            if _sev_order.index(sev) > _sev_order.index(entry['severity']):
                entry['severity'] = sev

    results = []
    for url, entry in sorted(by_url.items()):
        results.append({
            'target':        entry['target'],
            'vulnerable_url': entry['vulnerable_url'],
            'findings':      dict(entry['findings']),
            'severity':      entry['severity'],
            'scan_date':     entry['scan_date'],
        })

    results.sort(key=lambda x: x['severity'], reverse=True)
    return jsonify({'success': True, 'results': results, 'total': len(results)})


# ---------------------------------------------------------------------------
# WebSocket handlers
# ---------------------------------------------------------------------------

@socketio.on('connect')
def handle_connect():
    global _metrics_thread_started
    emit('connected', {'message': 'Connected to Spybees'})
    with _metrics_thread_lock:
        if not _metrics_thread_started:
            socketio.start_background_task(_metrics_broadcaster)
            _metrics_thread_started = True


@socketio.on('subscribe_scan')
def handle_subscribe(data):
    scan_id = data.get('scan_id')
    emit('subscribed', {'scan_id': scan_id})


def _save_bulk_jobs():
    """Persist bulk_jobs metadata to disk (survives Flask restarts)."""
    try:
        os.makedirs(_SCAN_LOGS_DIR, exist_ok=True)
        safe = {}
        for bid, job in bulk_jobs.items():
            safe[bid] = {k: v for k, v in job.items() if k not in _JOB_INTERNAL_KEYS
                         and not callable(v)}
        with open(_BULK_JOBS_FILE, 'w') as f:
            json.dump(safe, f)
    except Exception as e:
        print(f'[BULK] Failed to save bulk_jobs: {e}')


def _load_bulk_jobs_from_disk():
    """Restore bulk_jobs from disk on startup."""
    global bulk_jobs
    if not os.path.exists(_BULK_JOBS_FILE):
        return
    try:
        with open(_BULK_JOBS_FILE) as f:
            saved = json.load(f)
        for bid, job in saved.items():
            # Mark any previously running/queued jobs as stopped (they can't resume automatically)
            if job.get('status') in ('running', 'queued'):
                job['status'] = 'stopped'
            bulk_jobs[bid] = job
        print(f'[BULK] Loaded {len(saved)} bulk jobs from disk')
    except Exception as e:
        print(f'[BULK] Failed to load bulk_jobs: {e}')


def _load_scan_history_from_disk():
    """Populate scan_history from existing report.json files on startup."""
    _base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    reports_root = os.path.join(_base, 'reports')
    if not os.path.isdir(reports_root):
        return
    for entry in sorted(os.scandir(reports_root), key=lambda e: e.stat().st_mtime):
        if not entry.is_dir():
            continue
        json_path = os.path.join(entry.path, 'report.json')
        if not os.path.isfile(json_path):
            continue
        try:
            with open(json_path) as f:
                data = json.load(f)
            scan_id = entry.name  # directory name is the scan id / report name
            # Don't add duplicates
            if any(s.get('id') == scan_id for s in scan_history):
                continue
            findings = data.get('findings', [])
            scan_history.append({
                'id':             scan_id,
                'target':         data.get('target', 'Unknown'),
                'profile':        data.get('profile', 'N/A'),
                'status':         'completed',
                'start_time':     data.get('start_time', ''),
                'end_time':       data.get('end_time', ''),
                'findings_count': len(findings),
                'findings':       findings,
                'report_dir':     entry.path,
                'log':            [],
                'ai_summary':     data.get('ai_summary'),
            })
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Dangling DNS / Subdomain Takeover Monitor — dashboard for the
# dangling_dns_monitor scan module. Purely additive: reads/writes only its
# own state file (scan_logs/dangling_dns_state.json), never touches any
# other feature's data or routes.
# ---------------------------------------------------------------------------
_DANGLING_DNS_STATE_FILE = os.path.join(_SCAN_LOGS_DIR, 'dangling_dns_state.json')


def _load_dangling_dns_state():
    if not os.path.exists(_DANGLING_DNS_STATE_FILE):
        return {}
    try:
        with open(_DANGLING_DNS_STATE_FILE) as f:
            return json.load(f)
    except Exception:
        return {}


def _save_dangling_dns_state(state):
    tmp = _DANGLING_DNS_STATE_FILE + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, _DANGLING_DNS_STATE_FILE)


@app.route('/dangling-dns')
def dangling_dns_page():
    """Dangling DNS / subdomain takeover monitor dashboard."""
    return render_template('dangling_dns.html')


@app.route('/api/dangling-dns')
def api_dangling_dns_list():
    """Flatten the per-domain state store into one list for the dashboard."""
    state = _load_dangling_dns_state()
    items = []
    for domain, entries in state.items():
        for key, finding in entries.items():
            row = dict(finding)
            row['domain'] = domain
            row['key'] = key
            items.append(row)
    items.sort(key=lambda r: r.get('last_checked_at', ''), reverse=True)
    return jsonify({'success': True, 'items': items})


@app.route('/api/dangling-dns/update', methods=['POST'])
def api_dangling_dns_update():
    """Admin-settable status/notes on one tracked finding. A rescan never
    overwrites a false_positive call; it can only reopen a record if the
    same dangling condition is detected again on a later run."""
    data = request.json or {}
    domain = (data.get('domain') or '').strip()
    key = (data.get('key') or '').strip()
    if not domain or not key:
        return jsonify({'success': False, 'error': 'domain and key are required'}), 400

    state = _load_dangling_dns_state()
    entry = state.get(domain, {}).get(key)
    if not entry:
        return jsonify({'success': False, 'error': 'Finding not found'}), 404

    if 'status' in data:
        if data['status'] not in ('open', 'resolved', 'false_positive'):
            return jsonify({'success': False, 'error': 'Invalid status'}), 400
        entry['status'] = data['status']
    if 'notes' in data:
        entry['notes'] = str(data['notes'])[:2000]

    _save_dangling_dns_state(state)
    return jsonify({'success': True, 'item': entry})


# ── Agent Loop — xbow-style autonomous VAPT ───────────────────────────────────

@app.route('/agent')
def agent_page():
    return render_template('agent.html')


@app.route('/api/agent/run', methods=['POST'])
def api_agent_run():
    """Start an autonomous agent session against a target.

    Body (JSON):
        target          str  — URL to test (required)
        objective       str  — What to find (default: "Find all security vulnerabilities")
        max_iterations  int  — Agent loop limit (default 20, max 50)
        auth_headers    dict — Optional authentication headers
        auth_cookies    dict — Optional session cookies
    """
    try:
        from bughunter_addon import agent_loop
    except ImportError as exc:
        return jsonify({'success': False, 'error': f'Agent module not available: {exc}'}), 500

    data      = request.json or {}
    target    = (data.get('target') or '').strip()
    objective = (data.get('objective') or 'Find all security vulnerabilities in the target application').strip()
    max_iter  = min(int(data.get('max_iterations', 20)), 50)
    auth_hdrs = data.get('auth_headers') or None
    auth_cks  = data.get('auth_cookies') or None

    if not target:
        return jsonify({'success': False, 'error': 'target is required'}), 400
    if not target.startswith(('http://', 'https://')):
        target = 'https://' + target

    session_id = agent_loop.create_session(
        target=target,
        objective=objective,
        max_iterations=max_iter,
        auth_headers=auth_hdrs,
        auth_cookies=auth_cks,
    )
    return jsonify({
        'success': True,
        'session_id': session_id,
        'target': target,
        'objective': objective,
        'max_iterations': max_iter,
    })


@app.route('/api/agent/status/<session_id>', methods=['GET'])
def api_agent_status(session_id):
    """Poll the status and partial results of a running agent session."""
    try:
        from bughunter_addon import agent_loop
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500

    session = agent_loop.get_session(session_id)
    if session is None:
        return jsonify({'success': False, 'error': 'Session not found'}), 404
    return jsonify({'success': True, **session.to_dict()})


@app.route('/api/agent/stop/<session_id>', methods=['POST'])
def api_agent_stop(session_id):
    """Stop a running agent session."""
    try:
        from bughunter_addon import agent_loop
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500

    stopped = agent_loop.stop_session(session_id)
    if stopped:
        return jsonify({'success': True, 'message': 'Agent session stopped'})
    return jsonify({'success': False, 'error': 'Session not found or already finished'}), 404


@app.route('/api/agent/sessions', methods=['GET'])
def api_agent_sessions():
    """List all agent sessions (active and completed)."""
    try:
        from bughunter_addon import agent_loop
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500

    with agent_loop._SESSIONS_LOCK:
        sessions = [s.to_dict() for s in agent_loop._SESSIONS.values()]
    sessions.sort(key=lambda s: s.get('session_id', ''), reverse=True)
    return jsonify({'success': True, 'sessions': sessions, 'total': len(sessions)})


# ── VAPT Campaign routes ──────────────────────────────────────────────────────

@app.route('/campaign')
def campaign_page():
    return render_template('campaign.html')


@app.route('/api/campaign/start', methods=['POST'])
def api_campaign_start():
    """Start a full VAPT campaign against one or more targets."""
    try:
        from bughunter_addon import vapt_pipeline
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500

    data = request.get_json(force=True, silent=True) or {}
    raw_targets = data.get('targets', '')
    if isinstance(raw_targets, str):
        targets = [t.strip() for t in raw_targets.splitlines() if t.strip()]
    elif isinstance(raw_targets, list):
        targets = [str(t).strip() for t in raw_targets if str(t).strip()]
    else:
        targets = []

    if not targets:
        return jsonify({'success': False, 'error': 'No targets provided'}), 400
    if len(targets) > 20:
        return jsonify({'success': False, 'error': 'Max 20 targets per campaign'}), 400

    auth_cookies = data.get('auth_cookies') or {}
    if isinstance(auth_cookies, str):
        # Accept "key=value; key2=value2" format
        auth_cookies = dict(
            part.strip().split('=', 1)
            for part in auth_cookies.split(';')
            if '=' in part.strip()
        )

    try:
        campaign_id = vapt_pipeline.create_campaign(
            targets=targets,
            auth_cookies=auth_cookies,
            max_vectors_per_target=int(data.get('max_vectors', 5)),
            max_iterations_per_vector=int(data.get('max_iterations', 10)),
            ffuf_wordlist=data.get('wordlist', 'common'),
        )
    except Exception as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500

    return jsonify({'success': True, 'campaign_id': campaign_id, 'targets': targets})


@app.route('/api/campaign/<campaign_id>/status', methods=['GET'])
def api_campaign_status(campaign_id):
    """Poll campaign status and per-target progress."""
    try:
        from bughunter_addon import vapt_pipeline
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500

    campaign = vapt_pipeline.get_campaign(campaign_id)
    if campaign is None:
        return jsonify({'success': False, 'error': 'Campaign not found'}), 404

    return jsonify({'success': True, **campaign.to_status_dict()})


@app.route('/api/campaign/<campaign_id>/stop', methods=['POST'])
def api_campaign_stop(campaign_id):
    """Stop a running campaign."""
    try:
        from bughunter_addon import vapt_pipeline
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500

    stopped = vapt_pipeline.stop_campaign(campaign_id)
    if stopped:
        return jsonify({'success': True, 'message': 'Campaign stop signal sent'})
    return jsonify({'success': False, 'error': 'Campaign not found'}), 404


@app.route('/api/campaign/<campaign_id>/resume', methods=['POST'])
def api_campaign_resume(campaign_id):
    """Resume a persisted campaign (webbox restarted mid-run)."""
    try:
        from bughunter_addon import vapt_pipeline
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500

    rid = vapt_pipeline.resume_campaign(campaign_id)
    if rid:
        return jsonify({'success': True, 'campaign_id': rid, 'message': 'Campaign resumed'})
    return jsonify({'success': False, 'error': 'Campaign not found in store or has no targets'}), 404


@app.route('/api/campaign/<campaign_id>/report', methods=['GET'])
def api_campaign_report(campaign_id):
    """Download the campaign report. ?format=html|json|pdf|jira."""
    try:
        from bughunter_addon import vapt_pipeline, report_builder, report_exporters
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500

    campaign = vapt_pipeline.get_campaign(campaign_id)
    if campaign is None:
        return jsonify({'success': False, 'error': 'Campaign not found'}), 404

    fmt = (request.args.get('format') or 'html').lower()
    from flask import Response
    if fmt == 'json':
        data = report_builder.build_json_report(campaign)
        return jsonify(data)
    if fmt == 'jira':
        data = report_exporters.build_jira_issues(
            campaign,
            project_key=request.args.get('project', 'SEC'),
            include_suspected=request.args.get('include_suspected','0') == '1',
        )
        return jsonify(data)
    if fmt == 'pdf':
        import tempfile, os
        with tempfile.NamedTemporaryFile(suffix='.pdf', delete=False) as tmp:
            pdf_path = report_exporters.build_pdf_report(campaign, tmp.name)
        if not pdf_path:
            return jsonify({'success': False, 'error': 'PDF render failed'}), 500
        with open(pdf_path, 'rb') as fh:
            data = fh.read()
        try:
            os.remove(pdf_path)
        except Exception:
            pass
        return Response(
            data,
            mimetype='application/pdf',
            headers={
                'Content-Disposition': f'attachment; filename="vapt_{campaign_id[:8]}.pdf"'
            }
        )

    html = report_builder.build_html_report(campaign)
    return Response(
        html,
        mimetype='text/html',
        headers={
            'Content-Disposition': f'attachment; filename="vapt_{campaign_id[:8]}.html"'
        }
    )


@app.route('/api/campaigns', methods=['GET'])
def api_campaigns_list():
    """List all campaigns."""
    try:
        from bughunter_addon import vapt_pipeline
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500

    return jsonify({'success': True, 'campaigns': vapt_pipeline.list_campaigns()})


# ── Scheduled recurring VAPT campaigns ────────────────────────────────────────
# Distinct from /api/schedules/* which drives the apscheduler scan jobs.

@app.route('/api/vapt-schedules', methods=['GET'])
def api_vapt_schedules_list():
    try:
        from bughunter_addon import scheduler as vs
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500
    return jsonify({'success': True, 'schedules': vs.list_schedules()})


@app.route('/api/vapt-schedules', methods=['POST'])
def api_vapt_schedules_create():
    try:
        from bughunter_addon import scheduler as vs
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500
    data = request.get_json(force=True, silent=True) or {}
    targets = data.get('targets') or []
    if isinstance(targets, str):
        targets = [t.strip() for t in targets.splitlines() if t.strip()]
    if not targets:
        return jsonify({'success': False, 'error': 'targets required'}), 400
    sid = vs.create_schedule(
        name=data.get('name', 'Unnamed schedule'),
        targets=targets,
        interval_sec=int(data.get('interval_sec', 86400)),
        options={
            'auth_cookies': data.get('auth_cookies') or None,
            'auth_flow':    data.get('auth_flow') or None,
            'max_vectors_per_target':   int(data.get('max_vectors', 4)),
            'max_iterations_per_vector': int(data.get('max_iterations', 6)),
            'ffuf_wordlist': data.get('wordlist', 'common'),
        },
    )
    return jsonify({'success': True, 'schedule_id': sid})


@app.route('/api/vapt-schedules/<schedule_id>', methods=['DELETE'])
def api_vapt_schedules_delete(schedule_id):
    try:
        from bughunter_addon import scheduler as vs
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500
    ok = vs.delete_schedule(schedule_id)
    return jsonify({'success': ok})


@app.route('/api/vapt-schedules/<schedule_id>/toggle', methods=['POST'])
def api_vapt_schedules_toggle(schedule_id):
    try:
        from bughunter_addon import scheduler as vs
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500
    data = request.get_json(force=True, silent=True) or {}
    ok = vs.toggle_schedule(schedule_id, bool(data.get('enabled', True)))
    return jsonify({'success': ok})


# ── CI/CD webhook ─────────────────────────────────────────────────────────────

@app.route('/api/webhook/scan', methods=['POST'])
def api_webhook_scan():
    """CI/CD-friendly endpoint that fires a one-shot campaign.

    Accepts the same JSON body as /api/campaign/start but authenticates
    via an X-SpyBees-Token header matching SPYBEES_WEBHOOK_TOKEN env.
    """
    expected = os.environ.get('SPYBEES_WEBHOOK_TOKEN', '')
    if not expected:
        return jsonify({'success': False,
                        'error': 'SPYBEES_WEBHOOK_TOKEN not configured'}), 503
    token = request.headers.get('X-SpyBees-Token', '')
    if token != expected:
        return jsonify({'success': False, 'error': 'bad token'}), 401
    try:
        from bughunter_addon import vapt_pipeline
    except ImportError as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500
    data = request.get_json(force=True, silent=True) or {}
    targets = data.get('targets') or []
    if isinstance(targets, str):
        targets = [t.strip() for t in targets.splitlines() if t.strip()]
    if not targets:
        return jsonify({'success': False, 'error': 'targets required'}), 400
    try:
        cid = vapt_pipeline.create_campaign(
            targets=targets,
            auth_cookies=data.get('auth_cookies') or None,
            auth_flow=data.get('auth_flow') or None,
            max_vectors_per_target=int(data.get('max_vectors', 4)),
            max_iterations_per_vector=int(data.get('max_iterations', 6)),
            ffuf_wordlist=data.get('wordlist', 'common'),
        )
    except Exception as exc:
        return jsonify({'success': False, 'error': str(exc)}), 500
    return jsonify({'success': True, 'campaign_id': cid,
                    'status_url': f'/api/campaign/{cid}/status',
                    'report_url': f'/api/campaign/{cid}/report'})


if __name__ == '__main__':
    os.makedirs('reports', exist_ok=True)
    os.makedirs('uploads', exist_ok=True)
    os.makedirs(_SCAN_LOGS_DIR, exist_ok=True)
    _load_bulk_jobs_from_disk()
    _load_scan_history_from_disk()
    _build_scanned_cache()
    _reload_schedules_into_apscheduler()
    print("Spybees Dashboard starting...")
    print("Access at: http://localhost:5000")
    socketio.run(app, host='0.0.0.0', port=5000, debug=False, use_reloader=False, allow_unsafe_werkzeug=True)
