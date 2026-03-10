"""
WebBox Web Dashboard
Flask-based web interface for WebBox security scanner
"""
import os
import sys
import csv
import io
import json
import re
import threading
import hashlib
import hmac
import urllib.request
from datetime import datetime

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

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.logger import WebBoxLogger
from core.orchestrator import ScanOrchestrator
from core.report_generator import ReportGenerator
from core import utils

app = Flask(__name__)
app.config['SECRET_KEY'] = 'webbox-secret-key-change-in-production'
app.config['UPLOAD_FOLDER'] = 'uploads'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Add custom Jinja2 filters
@app.template_filter('basename')
def basename_filter(path):
    return os.path.basename(str(path))

# Global scan state
active_scans = {}
scan_history = []
stop_events  = {}   # scan_id -> threading.Event  (set to stop a scan)
MAX_LOG_LINES = 200  # max log lines stored per scan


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
                           scan_history=scan_history[-20:])


@app.route('/scan/new')
def new_scan():
    return render_template('new_scan.html')


@app.route('/api/scan/start', methods=['POST'])
def start_scan():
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

            exploited = results.get('exploited_count', 0)
            fc        = len(results.get('findings', []))
            fp_count  = results.get('false_positive_count', 0)
            tp_count  = results.get('true_positive_count', 0)
            un_count  = results.get('unverified_count', 0)

            active_scans[scan_id].update({
                'status':               'completed',
                'end_time':             datetime.now().isoformat(),
                'findings_count':       fc,
                'exploited_count':      exploited,
                'false_positive_count': fp_count,
                'true_positive_count':  tp_count,
                'unverified_count':     un_count,
                'report_dir':           rdir,
                'pentest_report':       pentest_rpt,
            })

            socketio.emit('scan_completed', {
                'scan_id':              scan_id,
                'findings_count':       fc,
                'exploited_count':      exploited,
                'false_positive_count': fp_count,
                'true_positive_count':  tp_count,
                'unverified_count':     un_count,
                'report_dir':           rdir,
                'pentest_report':       os.path.basename(pentest_rpt) if pentest_rpt else None,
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


@app.route('/api/scans')
def get_scans():
    return jsonify({
        'success': True,
        'active_scans': list(active_scans.values()),
        'scan_history': scan_history[-20:],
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
    return render_template('visualizations.html')


@app.route('/api/visualizations')
def api_visualizations():
    """Return aggregated stats across all reports, optionally filtered by domain."""
    domain_filter = request.args.get('domain', '').strip()
    reports = _load_all_reports()

    result = []
    for rpt in reports:
        domain = _extract_domain(rpt.get('target', ''))
        if domain_filter and domain != domain_filter:
            continue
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
            'domain': domain,
            'profile': rpt.get('profile', ''),
            'start_time': rpt.get('start_time', ''),
            'duration': rpt.get('duration', 0),
            'findings_count': len(findings),
            'severity_counts': counts,
            'module_counts': module_counts,
            'risk_score': _risk_score(counts),
        })

    # Aggregate totals
    all_findings_flat = []
    for rpt in ([r for r in _load_all_reports()
                 if not domain_filter or _extract_domain(r.get('target','')) == domain_filter]):
        all_findings_flat.extend(rpt.get('findings', []))

    totals = _severity_counts(all_findings_flat)
    domains = sorted({_extract_domain(r.get('target','')) for r in _load_all_reports() if r.get('target')})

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
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(['severity', 'title', 'description', 'module', 'timestamp'])
        for f in findings:
            writer.writerow([
                f.get('severity', ''), f.get('title', ''),
                f.get('description', ''), f.get('module', ''), f.get('timestamp', '')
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

@app.route('/api/dashboard-stats')
def api_dashboard_stats():
    """Aggregate scan + finding + validation metrics across all reports."""
    reports = _load_all_reports()
    total_findings  = 0
    critical_count  = 0
    fp_count        = 0
    tp_count        = 0
    un_count        = 0

    for rpt in reports:
        for f in rpt.get('findings', []):
            total_findings += 1
            if f.get('severity', '').lower() == 'critical':
                critical_count += 1
            vs = f.get('validation_status', 'unverified')
            if vs == 'false_positive':
                fp_count += 1
            elif vs == 'true_positive':
                tp_count += 1
            else:
                un_count += 1

    # Also count from in-memory active scans (running scans not yet on disk)
    for scan in active_scans.values():
        if scan.get('status') == 'running':
            fp_count += scan.get('false_positive_count', 0)
            tp_count += scan.get('true_positive_count', 0)
            un_count += scan.get('unverified_count', 0)

    active_count   = sum(1 for s in active_scans.values() if s.get('status') == 'running')
    total_scans    = len(scan_history)

    return jsonify({
        'success':         True,
        'active_scans':    active_count,
        'total_scans':     total_scans,
        'total_findings':  total_findings,
        'critical':        critical_count,
        'false_positives': fp_count,
        'true_positives':  tp_count,
        'unverified':      un_count,
    })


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
_WEBHOOKS_FILE = os.path.join(_SCAN_LOGS_DIR, 'webhooks.json')
_SCHEDULES_FILE = os.path.join(_SCAN_LOGS_DIR, 'schedules.json')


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
                req.add_header('X-HexaVault-Signature', f'sha256={sig}')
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

    reports = _load_all_reports()
    all_findings = []
    for rpt in reports:
        domain = _extract_domain(rpt.get('target', ''))
        if domain_filter and domain_filter not in domain.lower():
            continue
        for idx, f in enumerate(rpt.get('findings', [])):
            entry = dict(f)
            entry['scan_id']     = rpt.get('_name', '')
            entry['target']      = rpt.get('target', '')
            entry['domain']      = domain
            entry['finding_idx'] = idx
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
# WebSocket handlers
# ---------------------------------------------------------------------------

@socketio.on('connect')
def handle_connect():
    emit('connected', {'message': 'Connected to WebBox'})


@socketio.on('subscribe_scan')
def handle_subscribe(data):
    scan_id = data.get('scan_id')
    emit('subscribed', {'scan_id': scan_id})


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


if __name__ == '__main__':
    os.makedirs('reports', exist_ok=True)
    os.makedirs('uploads', exist_ok=True)
    os.makedirs(_SCAN_LOGS_DIR, exist_ok=True)
    _load_scan_history_from_disk()
    _reload_schedules_into_apscheduler()
    print("WebBox Dashboard starting...")
    print("Access at: http://localhost:5000")
    socketio.run(app, host='0.0.0.0', port=5000, debug=False, use_reloader=False, allow_unsafe_werkzeug=True)
