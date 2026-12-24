"""Main scanning orchestrator for WebBox"""
import time
import os
import re
from typing import Dict, List, Optional
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# Absolute path to the frontend/ root (one level up from core/)
_FRONTEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine
from core import utils


class ScanOrchestrator:
    """Orchestrates security scanning workflow"""

    def __init__(self, logger: WebBoxLogger, config: Dict):
        """
        Initialize scan orchestrator

        Args:
            logger: WebBoxLogger instance
            config: Configuration dictionary
        """
        self.logger = logger
        self.config = config
        self.engine = ScannerEngine(logger)

        # Scan state
        self.target = None
        self.scan_results = {
            'target': None,
            'profile': None,
            'start_time': None,
            'end_time': None,
            'modules_run': [],
            'findings': []
        }

    def run_scan(self, target: str, profile: str, modules: List[str] = None, stop_event=None) -> Dict:
        """
        Execute security scan

        Args:
            target: Target URL
            profile: Scan profile (quick, standard, deep)
            modules: List of modules to run (None = all from profile)

        Returns:
            Scan results dictionary
        """
        # Validate target — bypass URL validation for IP ranges / CIDR / wildcards
        _raw = re.sub(r'^https?://', '', target.strip()).rstrip('/')
        if utils.is_ip_range(_raw):
            normalized_target = utils.normalize_ip_target(_raw)
        else:
            is_valid, normalized_target = utils.validate_url(target)
            if not is_valid:
                self.logger.error(f"Invalid target URL: {target}")
                return None

        self.target = normalized_target
        self.scan_results['target'] = normalized_target
        # Make stop_event available to modules (e.g. openvas_scan) via config
        self.config['stop_event'] = stop_event
        self.scan_results['profile'] = profile
        self.scan_results['start_time'] = datetime.now().isoformat()

        # Load profile configuration
        profile_config = self._load_profile_config(profile)
        if not profile_config:
            self.logger.error(f"Profile '{profile}' not found")
            return None

        # Merge profile options into self.config so modules + exploit engine can read them
        profile_opts = profile_config.get('options', {})
        for k, v in profile_opts.items():
            self.config.setdefault(k, v)   # runtime config wins; profile fills gaps

        # Determine modules to run
        modules_to_run = modules or profile_config.get('modules', [])
        if 'all' in modules_to_run:
            modules_to_run = self._get_all_modules()

        auto_flag = '⚡ AUTO-EXPLOIT ON' if self.config.get('auto_pentest') else ''
        self.logger.info(f"Starting scan of {normalized_target}")
        self.logger.info(f"Profile: {profile.upper()}  {auto_flag}")
        self.logger.info(f"Modules: {', '.join(modules_to_run)}\n")

        # Create report directory
        report_dir = utils.create_report_dir(normalized_target, self.config.get('report_dir', 'reports'))
        self.scan_results['report_dir'] = report_dir

        scan_start = time.time()

        # Run modules
        for module_name in modules_to_run:
            if stop_event and stop_event.is_set():
                self.logger.warning("Scan stopped by user")
                break
            try:
                self._run_module(module_name, profile_config, report_dir)
            except Exception as e:
                self.logger.error(f"Module '{module_name}' failed: {e}")
                continue

        scan_end = time.time()

        # Flush HTTP request logs to disk
        scan_id = self.config.get('scan_id', '')
        if scan_id:
            try:
                from core import http_logger
                http_logger.flush_to_disk(scan_id)
            except Exception:
                pass

        # Get findings from logger
        detection_findings = self.logger.get_findings()
        self.scan_results['findings'] = detection_findings

        # ── Phase 3: Automated Exploitation ───────────────────────────────────
        if self.config.get('auto_pentest', False) and detection_findings:
            self.logger.info('')
            self.logger.info('═' * 60)
            self.logger.info('  PHASE 3 — AUTOMATED EXPLOITATION ENGINE')
            self.logger.info('═' * 60)
            try:
                from modules.exploit_engine import ExploitEngine
                exploit_eng = ExploitEngine(self.logger, self.config)
                enriched = exploit_eng.run(detection_findings, normalized_target)
                self.scan_results['findings'] = enriched
                exploited_count = sum(1 for f in enriched if f.get('exploited'))
                self.scan_results['exploited_count'] = exploited_count
                self.logger.success(f'Exploitation phase complete: {exploited_count}/{len(enriched)} exploited')
            except Exception as e:
                self.logger.error(f'Exploitation phase error: {e}')
        else:
            # Still assign CVSS scores even without full exploitation
            try:
                from modules.exploit_engine import _cvss_for
                for f in self.scan_results['findings']:
                    if 'cvss_score' not in f:
                        score, vector = _cvss_for(f.get('title', ''))
                        f['cvss_score']  = score
                        f['cvss_vector'] = vector
            except Exception:
                pass

        # ── Phase: Global Validation Engine (dedup + HTTP re-verify) ──────────
        self.logger.info('')
        self.logger.info('── Global Validation Engine ── deduplicating & probing findings…')
        try:
            from core.validation_engine import GlobalValidationEngine
            gve = GlobalValidationEngine(self.logger, timeout=10)
            self.scan_results['findings'] = gve.process(
                self.scan_results['findings'], normalized_target
            )
        except Exception as e:
            self.logger.error(f'Global validation error: {e}')

        # ── Phase: Multi-Scanner Correlation Engine ────────────────────────────
        self.logger.info('')
        self.logger.info('── Correlation Engine ── grouping cross-module findings…')
        try:
            from core.correlation_engine import CorrelationEngine
            self.scan_results['findings'] = CorrelationEngine().correlate(
                self.scan_results['findings']
            )
            correlated = sum(
                1 for f in self.scan_results['findings']
                if f.get('scanner_count', 1) > 1
            )
            self.logger.info(f'   Correlation complete: {correlated} cross-module finding(s) boosted')
        except Exception as e:
            self.logger.error(f'Correlation engine error: {e}')

        # ── Phase: Evidence Verification Engine (aggressive / autopentest only) ─
        if self.config.get('aggressive') or self.config.get('auto_pentest'):
            self.logger.info('')
            self.logger.info('── Evidence Verifier ── running batch PoC verification…')
            try:
                from core.evidence_verifier import EvidenceVerifier
                self.scan_results['findings'] = EvidenceVerifier(
                    self.logger, timeout=15
                ).verify_batch(
                    self.scan_results['findings'],
                    normalized_target,
                    max_verify=15,
                )
            except Exception as e:
                self.logger.error(f'Evidence verifier error: {e}')

        # ── Phase: Confidence Scoring Engine ──────────────────────────────────
        self.logger.info('')
        self.logger.info('── Confidence Engine ── computing final confidence scores…')
        try:
            from core.confidence_engine import score_findings
            self.scan_results['findings'] = score_findings(
                self.scan_results['findings'], logger=self.logger
            )
        except Exception as e:
            self.logger.error(f'Confidence engine error: {e}')

        # ── Phase: Validation Engine ───────────────────────────────────────────
        self.logger.info('')
        self.logger.info('── Validation Engine ── final classification…')
        try:
            from core.validator import run_validation
            self.scan_results['findings'] = run_validation(
                self.scan_results['findings'],
                normalized_target,
                self.logger,
            )
            # Compute summary counts for scan_results
            fp_count = sum(
                1 for f in self.scan_results['findings']
                if f.get('validation_status') == 'false_positive'
            )
            tp_count = sum(
                1 for f in self.scan_results['findings']
                if f.get('validation_status') == 'true_positive'
            )
            un_count = sum(
                1 for f in self.scan_results['findings']
                if f.get('validation_status') == 'unverified'
            )
            self.scan_results['false_positive_count'] = fp_count
            self.scan_results['true_positive_count']  = tp_count
            self.scan_results['unverified_count']     = un_count
        except Exception as e:
            self.logger.error(f'Validation engine error: {e}')

        # ── Phase: Attack Path Detection ───────────────────────────────────────
        self.logger.info('')
        self.logger.info('── Attack Path Engine ── detecting exploit chains…')
        try:
            from core.attack_path_engine import AttackPathEngine
            ap_result = AttackPathEngine().detect(
                self.scan_results['findings'], normalized_target
            )
            self.scan_results['attack_paths'] = ap_result
            n_chains = len(ap_result.get('attack_paths', []))
            if n_chains:
                self.logger.info(f'   {n_chains} attack chain(s) detected')
        except Exception as e:
            self.logger.error(f'Attack path engine error: {e}')

        scan_duration = time.time() - scan_start
        self.scan_results['end_time'] = datetime.now().isoformat()
        self.scan_results['duration'] = scan_duration
        self.scan_results['auto_pentest'] = self.config.get('auto_pentest', False)

        # Print summary
        self.logger.print_scan_summary(normalized_target, profile, scan_duration)

        # ── Phase: Pentester Memory ────────────────────────────────────────────
        try:
            from core.pentest_memory import PentestMemory
            PentestMemory().save(normalized_target, self.scan_results)
            self.logger.info('── Pentester memory updated')
        except Exception as _mem_err:
            self.logger.warning(f'Memory save failed: {_mem_err}')

        return self.scan_results

    def _load_profile_config(self, profile: str) -> Optional[Dict]:
        """Load scan profile configuration"""
        config_path = os.path.join(_FRONTEND_DIR, 'config', 'scan_profiles.yaml')
        profiles = utils.load_config(config_path)
        return profiles.get(profile)

    def _get_all_modules(self) -> List[str]:
        """Get list of all available modules"""
        return [
            # Core / quick
            'security_headers',
            'info_disclosure',
            'ssl_tls',
            'cors_check',
            # Recon & discovery
            'subdomain_discovery',
            'exposure_scan',
            'directory_enum',
            # Vulnerability scanning
            'vulnerability_scan',
            'injection_tests',
            'nmap_scan',
            'openvas_scan',
            # Application-specific
            'js_analysis',
            'api_security',
            'api_discovery',
            'wordpress_scan',
            # Credential & auth
            'default_creds',
            # OSINT / cloud
            'takeover_detection',
            'github_secrets',
            'cloud_exposure',
            'google_dork',
            # IDOR detection (deep scan)
            'idor_scan',
            # OWASP Top 10
            'owasp_scan',
            # Scheduled dangling-DNS / subdomain-takeover monitor
            'dangling_dns_monitor',
        ]

    def _run_module(self, module_name: str, profile_config: Dict, report_dir: str):
        """
        Run a specific scanning module

        Args:
            module_name: Name of module to run
            profile_config: Profile configuration
            report_dir: Report directory path
        """
        self.logger.print_module_start(module_name.replace('_', ' ').title())

        module_start = time.time()

        # Import and run module dynamically
        try:
            import importlib
            from core import http_logger
            known_modules = {
                # Legacy / original modules
                'recon', 'security_headers', 'info_disclosure', 'ssl_tls',
                'directory_enum', 'vulnerability_scan', 'injection_tests',
                'api_security', 'js_analysis', 'cors_check',
                # New modules
                'nmap_scan', 'openvas_scan', 'subdomain_discovery',
                'takeover_detection', 'api_discovery', 'default_creds',
                'wordpress_scan', 'github_secrets', 'cloud_exposure',
                'google_dork', 'exposure_scan',
                # IDOR detection
                'idor_scan',
                # OWASP Top 10
                'owasp_scan',
                # Scheduled dangling-DNS / subdomain-takeover monitor
                'dangling_dns_monitor',
            }
            if module_name not in known_modules:
                self.logger.warning(f"Unknown module: {module_name}")
                return
            mod = importlib.import_module(f'modules.{module_name}')

            # Skip stub modules cleanly — no http_logger install, no findings
            if getattr(mod, 'IS_STUB', False):
                self.logger.warning(
                    f'[{module_name}] Not yet implemented — skipping'
                )
                self.scan_results['modules_run'].append({
                    'name': module_name, 'findings_count': 0,
                    'duration': 0, 'skipped': True,
                })
                return

            # Install HTTP logging hook for this module
            scan_id = self.config.get('scan_id', '')
            http_logger.install(scan_id, module_name)
            # owasp_scan has a module-level session created at import time; reset it
            if hasattr(mod, '_SESSION'):
                import requests
                mod._SESSION = requests.Session()

            self.logger.current_module = module_name
            try:
                findings = mod.run(self.target, self.engine, self.logger, profile_config)
            finally:
                http_logger.uninstall()
            self.logger.current_module = ''

            module_end = time.time()
            module_duration = module_end - module_start

            # Record module execution
            self.scan_results['modules_run'].append({
                'name': module_name,
                'findings_count': len(findings) if findings else 0,
                'duration': module_duration
            })

            self.logger.print_module_end(
                module_name.replace('_', ' ').title(),
                len(findings) if findings else 0,
                module_duration
            )

        except ImportError as e:
            self.logger.warning(f"Module '{module_name}' not implemented yet: {e}")
        except Exception as e:
            self.logger.error(f"Module '{module_name}' failed: {e}")
            raise

    def parallel_scan(self, targets: List[str], profile: str) -> List[Dict]:
        """
        Run scans on multiple targets in parallel

        Args:
            targets: List of target URLs
            profile: Scan profile

        Returns:
            List of scan results
        """
        results = []
        max_workers = self.config.get('max_parallel_scans', 3)

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_target = {
                executor.submit(self.run_scan, target, profile): target
                for target in targets
            }

            for future in as_completed(future_to_target):
                target = future_to_target[future]
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    self.logger.error(f"Scan of {target} failed: {e}")

        return results

    def cleanup(self):
        """Cleanup resources"""
        if self.engine:
            self.engine.cleanup()
