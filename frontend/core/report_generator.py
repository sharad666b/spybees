"""Report generation for WebBox scanner"""
import os
import json
from datetime import datetime
from typing import Dict, List
from jinja2 import Template, Environment, FileSystemLoader

from core.logger import WebBoxLogger
from core import utils


class ReportGenerator:
    """Generate reports in various formats"""

    def __init__(self, logger: WebBoxLogger):
        """
        Initialize report generator

        Args:
            logger: WebBoxLogger instance
        """
        self.logger = logger

        # Setup Jinja2 environment
        template_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'templates')
        self.jinja_env = Environment(loader=FileSystemLoader(template_dir))

    def generate_html_report(self, scan_results: Dict) -> str:
        """
        Generate HTML report

        Args:
            scan_results: Scan results dictionary

        Returns:
            Path to generated HTML report
        """
        try:
            template = self.jinja_env.get_template('report_template.html')

            # Process findings by severity
            findings_by_severity = self._group_findings_by_severity(scan_results['findings'])

            # Calculate statistics
            stats = self._calculate_statistics(scan_results)

            # Render template
            html_content = template.render(
                target=scan_results['target'],
                profile=scan_results['profile'],
                scan_date=scan_results['start_time'],
                duration=scan_results.get('duration', 0),
                findings_by_severity=findings_by_severity,
                stats=stats,
                modules=scan_results.get('modules_run', []),
                total_findings=len(scan_results['findings'])
            )

            # Save report
            report_dir = scan_results.get('report_dir', 'reports')
            report_path = os.path.join(report_dir, 'report.html')

            with open(report_path, 'w') as f:
                f.write(html_content)

            self.logger.debug(f"HTML report generated: {report_path}")
            return report_path

        except Exception as e:
            self.logger.error(f"Failed to generate HTML report: {e}")
            raise

    def generate_json_report(self, scan_results: Dict) -> str:
        """
        Generate JSON report

        Args:
            scan_results: Scan results dictionary

        Returns:
            Path to generated JSON report
        """
        try:
            report_dir = scan_results.get('report_dir', 'reports')
            report_path = os.path.join(report_dir, 'report.json')

            utils.save_json(scan_results, report_path)

            self.logger.debug(f"JSON report generated: {report_path}")
            return report_path

        except Exception as e:
            self.logger.error(f"Failed to generate JSON report: {e}")
            raise

    def generate_batch_report(self, batch_results: List[Dict]) -> str:
        """
        Generate combined report for batch scans

        Args:
            batch_results: List of scan results

        Returns:
            Path to generated report
        """
        try:
            # Create batch report directory
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            batch_dir = os.path.join('reports', f'batch_{timestamp}')
            os.makedirs(batch_dir, exist_ok=True)

            # Generate individual reports
            for idx, result in enumerate(batch_results, 1):
                result['report_dir'] = os.path.join(batch_dir, f'scan_{idx}')
                os.makedirs(result['report_dir'], exist_ok=True)

                self.generate_html_report(result)
                self.generate_json_report(result)

            # Generate summary
            summary = {
                'batch_date': datetime.now().isoformat(),
                'total_targets': len(batch_results),
                'results': batch_results
            }

            summary_path = os.path.join(batch_dir, 'batch_summary.json')
            utils.save_json(summary, summary_path)

            self.logger.success(f"Batch report generated in: {batch_dir}")
            return batch_dir

        except Exception as e:
            self.logger.error(f"Failed to generate batch report: {e}")
            raise

    def _group_findings_by_severity(self, findings: List[Dict]) -> Dict:
        """Group findings by severity level"""
        grouped = {
            'critical': [],
            'high': [],
            'medium': [],
            'low': [],
            'info': []
        }

        for finding in findings:
            severity = finding.get('severity', 'info').lower()
            if severity in grouped:
                grouped[severity].append(finding)

        return grouped

    def _calculate_statistics(self, scan_results: Dict) -> Dict:
        """Calculate scan statistics"""
        findings = scan_results['findings']

        stats = {
            'total_findings': len(findings),
            'critical': sum(1 for f in findings if f['severity'].lower() == 'critical'),
            'high': sum(1 for f in findings if f['severity'].lower() == 'high'),
            'medium': sum(1 for f in findings if f['severity'].lower() == 'medium'),
            'low': sum(1 for f in findings if f['severity'].lower() == 'low'),
            'info': sum(1 for f in findings if f['severity'].lower() == 'info'),
            'modules_executed': len(scan_results.get('modules_run', [])),
            'duration': scan_results.get('duration', 0)
        }

        return stats
