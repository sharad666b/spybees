"""Main scanning orchestrator for WebBox"""
import time
import os
from typing import Dict, List, Optional
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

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

    def run_scan(self, target: str, profile: str, modules: List[str] = None) -> Dict:
        """
        Execute security scan

        Args:
            target: Target URL
            profile: Scan profile (quick, standard, deep)
            modules: List of modules to run (None = all from profile)

        Returns:
            Scan results dictionary
        """
        # Validate target
        is_valid, normalized_target = utils.validate_url(target)
        if not is_valid:
            self.logger.error(f"Invalid target URL: {target}")
            return None

        self.target = normalized_target
        self.scan_results['target'] = normalized_target
        self.scan_results['profile'] = profile
        self.scan_results['start_time'] = datetime.now().isoformat()

        # Load profile configuration
        profile_config = self._load_profile_config(profile)
        if not profile_config:
            self.logger.error(f"Profile '{profile}' not found")
            return None

        # Determine modules to run
        modules_to_run = modules or profile_config.get('modules', [])
        if 'all' in modules_to_run:
            modules_to_run = self._get_all_modules()

        self.logger.info(f"Starting scan of {normalized_target}")
        self.logger.info(f"Profile: {profile.upper()}")
        self.logger.info(f"Modules: {', '.join(modules_to_run)}\n")

        # Create report directory
        report_dir = utils.create_report_dir(normalized_target, self.config.get('report_dir', 'reports'))
        self.scan_results['report_dir'] = report_dir

        scan_start = time.time()

        # Run modules
        for module_name in modules_to_run:
            try:
                self._run_module(module_name, profile_config, report_dir)
            except Exception as e:
                self.logger.error(f"Module '{module_name}' failed: {e}")
                continue

        scan_end = time.time()
        scan_duration = scan_end - scan_start

        self.scan_results['end_time'] = datetime.now().isoformat()
        self.scan_results['duration'] = scan_duration

        # Get findings from logger
        self.scan_results['findings'] = self.logger.get_findings()

        # Print summary
        self.logger.print_scan_summary(normalized_target, profile, scan_duration)

        return self.scan_results

    def _load_profile_config(self, profile: str) -> Optional[Dict]:
        """Load scan profile configuration"""
        config_path = os.path.join('config', 'scan_profiles.yaml')
        profiles = utils.load_config(config_path)
        return profiles.get(profile)

    def _get_all_modules(self) -> List[str]:
        """Get list of all available modules"""
        return [
            'recon',
            'security_headers',
            'info_disclosure',
            'ssl_tls',
            'directory_enum',
            'vulnerability_scan',
            'injection_tests',
            'api_security',
            'js_analysis',
            'cors_check'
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

        # Import and run module
        try:
            if module_name == 'recon':
                from modules import recon
                findings = recon.run(self.target, self.engine, self.logger, profile_config)
            elif module_name == 'security_headers':
                from modules import security_headers
                findings = security_headers.run(self.target, self.engine, self.logger, profile_config)
            elif module_name == 'info_disclosure':
                from modules import info_disclosure
                findings = info_disclosure.run(self.target, self.engine, self.logger, profile_config)
            elif module_name == 'ssl_tls':
                from modules import ssl_tls
                findings = ssl_tls.run(self.target, self.engine, self.logger, profile_config)
            elif module_name == 'directory_enum':
                from modules import directory_enum
                findings = directory_enum.run(self.target, self.engine, self.logger, profile_config)
            elif module_name == 'vulnerability_scan':
                from modules import vulnerability_scan
                findings = vulnerability_scan.run(self.target, self.engine, self.logger, profile_config)
            elif module_name == 'injection_tests':
                from modules import injection_tests
                findings = injection_tests.run(self.target, self.engine, self.logger, profile_config)
            elif module_name == 'api_security':
                from modules import api_security
                findings = api_security.run(self.target, self.engine, self.logger, profile_config)
            elif module_name == 'js_analysis':
                from modules import js_analysis
                findings = js_analysis.run(self.target, self.engine, self.logger, profile_config)
            elif module_name == 'cors_check':
                from modules import cors_check
                findings = cors_check.run(self.target, self.engine, self.logger, profile_config)
            else:
                self.logger.warning(f"Unknown module: {module_name}")
                return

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
