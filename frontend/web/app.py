"""
WebBox Web Dashboard
Flask-based web interface for WebBox security scanner
"""
import os
import sys
import json
import threading
from datetime import datetime
from pathlib import Path
from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for, flash
from flask_socketio import SocketIO, emit
from werkzeug.utils import secure_filename

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.logger import WebBoxLogger
from core.orchestrator import ScanOrchestrator
from core.report_generator import ReportGenerator
from core import utils

app = Flask(__name__)
app.config['SECRET_KEY'] = 'webbox-secret-key-change-in-production'
app.config['UPLOAD_FOLDER'] = 'uploads'
socketio = SocketIO(app, cors_allowed_origins="*")

# Add custom Jinja2 filters
@app.template_filter('basename')
def basename_filter(path):
    """Get basename of a path"""
    return os.path.basename(str(path))

# Global scan state
active_scans = {}
scan_history = []


class WebLogger(WebBoxLogger):
    """Extended logger that emits to WebSocket"""

    def __init__(self, scan_id, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.scan_id = scan_id

    def info(self, message: str):
        super().info(message)
        socketio.emit('scan_log', {
            'scan_id': self.scan_id,
            'level': 'info',
            'message': message
        })

    def finding(self, severity: str, title: str, description: str = ""):
        super().finding(severity, title, description)
        socketio.emit('scan_finding', {
            'scan_id': self.scan_id,
            'severity': severity,
            'title': title,
            'description': description
        })


@app.route('/')
def index():
    """Dashboard home page"""
    return render_template('dashboard.html',
                         active_scans=active_scans,
                         scan_history=scan_history[-10:])


@app.route('/scan/new')
def new_scan():
    """New scan page"""
    return render_template('new_scan.html')


@app.route('/api/scan/start', methods=['POST'])
def start_scan():
    """Start a new scan"""
    try:
        data = request.json
        target = data.get('target')
        profile = data.get('profile', 'standard')
        modules = data.get('modules', [])

        # Validate target
        is_valid, normalized_target = utils.validate_url(target)
        if not is_valid:
            return jsonify({'success': False, 'error': 'Invalid target URL'}), 400

        # Generate scan ID
        scan_id = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

        # Create scan info
        scan_info = {
            'id': scan_id,
            'target': normalized_target,
            'profile': profile,
            'status': 'running',
            'start_time': datetime.now().isoformat(),
            'findings_count': 0,
            'modules': modules if modules else None
        }

        active_scans[scan_id] = scan_info
        scan_history.append(scan_info)

        # Start scan in background thread
        thread = threading.Thread(target=run_scan_background,
                                 args=(scan_id, normalized_target, profile, modules))
        thread.daemon = True
        thread.start()

        return jsonify({
            'success': True,
            'scan_id': scan_id,
            'message': f'Scan started for {normalized_target}'
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


def run_scan_background(scan_id, target, profile, modules):
    """Run scan in background thread"""
    try:
        # Create logger
        logger = WebLogger(scan_id, verbose=True)

        # Build config
        config = {
            'report_dir': 'reports',
            'verbose': True
        }

        # Initialize orchestrator
        orchestrator = ScanOrchestrator(logger, config)

        # Emit scan start
        socketio.emit('scan_started', {
            'scan_id': scan_id,
            'target': target,
            'profile': profile
        })

        # Run scan
        results = orchestrator.run_scan(target, profile, modules)

        if results:
            # Generate reports
            report_gen = ReportGenerator(logger)
            try:
                html_report = report_gen.generate_html_report(results)
                json_report = report_gen.generate_json_report(results)
                logger.success(f"Reports generated: {html_report}")
            except Exception as e:
                logger.error(f"Failed to generate reports: {e}")

            # Update scan info
            active_scans[scan_id].update({
                'status': 'completed',
                'end_time': datetime.now().isoformat(),
                'findings_count': len(results.get('findings', [])),
                'report_dir': results.get('report_dir')
            })

            # Emit completion
            socketio.emit('scan_completed', {
                'scan_id': scan_id,
                'findings_count': len(results.get('findings', [])),
                'report_dir': results.get('report_dir')
            })
        else:
            active_scans[scan_id]['status'] = 'failed'
            socketio.emit('scan_failed', {'scan_id': scan_id})

        # Cleanup
        orchestrator.cleanup()

    except Exception as e:
        active_scans[scan_id]['status'] = 'failed'
        active_scans[scan_id]['error'] = str(e)
        socketio.emit('scan_failed', {
            'scan_id': scan_id,
            'error': str(e)
        })


@app.route('/api/scan/<scan_id>')
def get_scan_status(scan_id):
    """Get scan status"""
    if scan_id in active_scans:
        return jsonify({'success': True, 'scan': active_scans[scan_id]})
    else:
        return jsonify({'success': False, 'error': 'Scan not found'}), 404


@app.route('/api/scans')
def get_scans():
    """Get all scans"""
    return jsonify({
        'success': True,
        'active_scans': list(active_scans.values()),
        'scan_history': scan_history[-20:]
    })


@app.route('/reports')
def reports_list():
    """List all reports"""
    # Reports are in parent directory (webbox root)
    base_dir = Path(__file__).parent.parent
    reports_dir = base_dir / 'reports'
    reports = []

    if reports_dir.exists():
        for report_dir in sorted(reports_dir.iterdir(), reverse=True):
            if report_dir.is_dir():
                html_report = report_dir / 'report.html'
                json_report = report_dir / 'report.json'

                report_info = {
                    'name': report_dir.name,
                    'path': str(report_dir),
                    'has_html': html_report.exists(),
                    'has_json': json_report.exists(),
                    'timestamp': datetime.fromtimestamp(report_dir.stat().st_mtime).isoformat()
                }

                # Try to load JSON for summary
                if json_report.exists():
                    try:
                        with open(json_report) as f:
                            data = json.load(f)
                            report_info['target'] = data.get('target')
                            report_info['profile'] = data.get('profile')
                            report_info['findings_count'] = len(data.get('findings', []))
                    except:
                        pass

                reports.append(report_info)

    return render_template('reports.html', reports=reports)


@app.route('/reports/<path:report_name>')
def view_report(report_name):
    """View specific report"""
    # Reports are in parent directory (webbox root)
    base_dir = Path(__file__).parent.parent
    report_path = base_dir / 'reports' / report_name / 'report.html'

    if report_path.exists():
        return send_file(str(report_path))
    else:
        return "Report not found", 404


@app.route('/reports/<path:report_name>/json')
def view_report_json(report_name):
    """View report JSON"""
    # Reports are in parent directory (webbox root)
    base_dir = Path(__file__).parent.parent
    report_path = base_dir / 'reports' / report_name / 'report.json'

    if report_path.exists():
        return send_file(str(report_path))
    else:
        return jsonify({'error': 'Report not found'}), 404


@app.route('/api/modules')
def get_modules():
    """Get available modules"""
    modules = [
        {'id': 'recon', 'name': 'Reconnaissance', 'description': 'Information gathering', 'status': 'beta'},
        {'id': 'security_headers', 'name': 'Security Headers', 'description': 'Security headers analysis', 'status': 'stable'},
        {'id': 'info_disclosure', 'name': 'Info Disclosure', 'description': 'Information disclosure checks', 'status': 'stable'},
        {'id': 'ssl_tls', 'name': 'SSL/TLS', 'description': 'SSL/TLS testing', 'status': 'beta'},
        {'id': 'directory_enum', 'name': 'Directory Enum', 'description': 'Directory enumeration', 'status': 'beta'},
        {'id': 'vulnerability_scan', 'name': 'Vuln Scan', 'description': 'Vulnerability scanning', 'status': 'beta'},
        {'id': 'injection_tests', 'name': 'Injection Tests', 'description': 'SQL, XSS, Command injection', 'status': 'beta'},
        {'id': 'api_security', 'name': 'API Security', 'description': 'API security testing', 'status': 'beta'},
        {'id': 'js_analysis', 'name': 'JS Analysis', 'description': 'JavaScript analysis', 'status': 'beta'},
        {'id': 'cors_check', 'name': 'CORS Check', 'description': 'CORS testing', 'status': 'beta'}
    ]
    return jsonify({'success': True, 'modules': modules})


@app.route('/settings')
def settings():
    """Settings page"""
    return render_template('settings.html')


@app.route('/api/tools')
def get_tools():
    """Get installed tools and their versions"""
    tools = {
        'scanning': [
            {'name': 'Nuclei', 'command': 'nuclei -version', 'category': 'Vulnerability Scanner'},
            {'name': 'Nikto', 'command': 'nikto -Version', 'category': 'Web Server Scanner'},
            {'name': 'WPScan', 'command': 'wpscan --version', 'category': 'WordPress Scanner'},
        ],
        'fuzzing': [
            {'name': 'ffuf', 'command': 'ffuf -V', 'category': 'Web Fuzzer'},
            {'name': 'Gobuster', 'command': 'gobuster version', 'category': 'Directory Brute-forcer'},
            {'name': 'Feroxbuster', 'command': 'feroxbuster --version', 'category': 'Content Discovery'},
            {'name': 'wfuzz', 'command': 'wfuzz --version', 'category': 'Web Fuzzer'},
            {'name': 'Dirsearch', 'command': 'dirsearch --version', 'category': 'Path Scanner'},
        ],
        'injection': [
            {'name': 'SQLMap', 'command': 'sqlmap --version', 'category': 'SQL Injection'},
            {'name': 'Dalfox', 'command': 'dalfox version', 'category': 'XSS Scanner'},
            {'name': 'XSStrike', 'command': 'xsstrike --version', 'category': 'XSS Detection'},
            {'name': 'Commix', 'command': 'commix --version', 'category': 'Command Injection'},
        ],
        'recon': [
            {'name': 'Subfinder', 'command': 'subfinder -version', 'category': 'Subdomain Enum'},
            {'name': 'httpx', 'command': 'httpx -version', 'category': 'HTTP Probe'},
            {'name': 'Katana', 'command': 'katana -version', 'category': 'Web Crawler'},
            {'name': 'waybackurls', 'command': 'waybackurls -h', 'category': 'URL Archiver'},
            {'name': 'gau', 'command': 'gau --version', 'category': 'URL Fetcher'},
            {'name': 'Hakrawler', 'command': 'hakrawler --version', 'category': 'Web Crawler'},
        ],
        'ssl': [
            {'name': 'testssl.sh', 'command': 'testssl.sh --version', 'category': 'SSL/TLS Testing'},
            {'name': 'SSLyze', 'command': 'sslyze --version', 'category': 'SSL Analyzer'},
        ],
        'javascript': [
            {'name': 'LinkFinder', 'command': 'linkfinder --help', 'category': 'JS Endpoint Finder'},
            {'name': 'SecretFinder', 'command': 'secretfinder --help', 'category': 'Secret Detection'},
            {'name': 'retire.js', 'command': 'retire --version', 'category': 'Vuln JS Detection'},
        ],
        'misc': [
            {'name': 'Arjun', 'command': 'arjun --version', 'category': 'Parameter Discovery'},
            {'name': 'CORScanner', 'command': 'cors-scanner --version', 'category': 'CORS Testing'},
            {'name': 'git-dumper', 'command': 'git-dumper --help', 'category': 'Git Extractor'},
            {'name': 'nmap', 'command': 'nmap --version', 'category': 'Network Scanner'},
        ],
        'python': [
            {'name': 'Python', 'command': 'python3 --version', 'category': 'Runtime'},
            {'name': 'pip', 'command': 'pip3 --version', 'category': 'Package Manager'},
        ]
    }

    # Try to get versions from Docker container
    try:
        from core.scanner_engine import ScannerEngine
        from core.logger import WebBoxLogger

        logger = WebBoxLogger(verbose=False)
        engine = ScannerEngine(logger)

        for category in tools.values():
            for tool in category:
                try:
                    exit_code, output, stderr = engine.execute_command(tool['command'])
                    if exit_code == 0 or output:
                        # Extract version from output
                        version_line = (output + stderr).split('\n')[0] if output or stderr else 'Installed'
                        tool['version'] = version_line.strip()[:100]  # Limit length
                        tool['status'] = 'installed'
                    else:
                        tool['version'] = 'Not found'
                        tool['status'] = 'missing'
                except Exception as e:
                    tool['version'] = 'Check failed'
                    tool['status'] = 'unknown'

        engine.cleanup()

    except Exception as e:
        # Docker not available, mark all as unknown
        for category in tools.values():
            for tool in category:
                tool['version'] = 'Docker not running'
                tool['status'] = 'unavailable'

    return jsonify({'success': True, 'tools': tools})


@socketio.on('connect')
def handle_connect():
    """Handle WebSocket connection"""
    emit('connected', {'message': 'Connected to WebBox'})


@socketio.on('subscribe_scan')
def handle_subscribe(data):
    """Subscribe to scan updates"""
    scan_id = data.get('scan_id')
    emit('subscribed', {'scan_id': scan_id})


if __name__ == '__main__':
    # Create necessary directories
    os.makedirs('reports', exist_ok=True)
    os.makedirs('uploads', exist_ok=True)

    # Run app
    print("🌐 WebBox Dashboard starting...")
    print("📍 Access at: http://localhost:5000")
    socketio.run(app, host='0.0.0.0', port=5000, debug=True, allow_unsafe_werkzeug=True)
