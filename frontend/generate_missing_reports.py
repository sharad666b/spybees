#!/usr/bin/env python3
"""Generate missing HTML reports for existing scans"""
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.logger import WebBoxLogger
from core.report_generator import ReportGenerator
from core import utils

def main():
    logger = WebBoxLogger()
    report_gen = ReportGenerator(logger)

    reports_dir = Path('reports')

    for scan_dir in reports_dir.iterdir():
        if not scan_dir.is_dir() or scan_dir.name.startswith('.'):
            continue

        html_report = scan_dir / 'report.html'
        json_report = scan_dir / 'report.json'

        # If JSON exists but HTML doesn't, generate HTML
        if json_report.exists() and not html_report.exists():
            print(f"Generating HTML report for {scan_dir.name}...")
            try:
                data = utils.load_json(str(json_report))
                data['report_dir'] = str(scan_dir)
                report_gen.generate_html_report(data)
                print(f"✅ Generated: {html_report}")
            except Exception as e:
                print(f"❌ Failed: {e}")
        elif not json_report.exists() and not html_report.exists():
            print(f"⚠️  No JSON data for {scan_dir.name}, skipping...")

    print("\n✅ Done!")

if __name__ == '__main__':
    main()
