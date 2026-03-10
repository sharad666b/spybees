#!/usr/bin/env python3
"""
HexaVault Module Test Harness
Runs each module against testphp.vulnweb.com and saves structured JSON results.
Usage: python3 test_modules.py [--module MODULE_NAME] [--quick]
"""
import sys
import os
import json
import time
import argparse
import traceback
from typing import Dict, List, Any
from datetime import datetime
from pathlib import Path

# ── path setup ────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.logger import WebBoxLogger


# ── Mock ScannerEngine (no Docker required) ───────────────────
class MockScannerEngine:
    """Lightweight mock — modules run tools locally, not via Docker."""
    def __init__(self, logger):
        self.logger = logger

    def execute_command(self, cmd, workdir='/scans'):
        return 1, '', 'MockEngine: Docker not used by this module'

    def check_tool_installed(self, tool):
        import shutil
        return shutil.which(tool) is not None


TARGET  = 'https://testphp.vulnweb.com'
RESULTS_DIR = Path('results/testphp.vulnweb.com')

MODULES_TO_TEST = [
    'nmap_scan',
    'subdomain_discovery',
    'directory_enum',
    'exposure_scan',
    'vulnerability_scan',
    'injection_tests',
    'js_analysis',
    'api_discovery',
    'wordpress_scan',
    'default_creds',
    'takeover_detection',
    'github_secrets',
    'cloud_exposure',
    'google_dork',
    'openvas_scan',
]

# Per-module config overrides for quick testing
MODULE_CONFIGS: Dict[str, Dict] = {
    'nmap_scan':           {'aggressive': False, 'threads': 5},
    'directory_enum':      {'extensions': ['php', 'html', 'txt'], 'threads': 5},
    'subdomain_discovery': {},
    'exposure_scan':       {'aggressive': False},
    'vulnerability_scan':  {'aggressive': False},
    'injection_tests':     {'sqlmap_level': 1, 'sqlmap_risk': 1, 'threads': 3},
    'js_analysis':         {},
    'api_discovery':       {},
    'wordpress_scan':      {},
    'default_creds':       {},
    'takeover_detection':  {},
    'github_secrets':      {},
    'cloud_exposure':      {},
    'google_dork':         {'aggressive': False},
    'openvas_scan':        {},
}


def run_module(module_name: str, target: str, logger: WebBoxLogger,
               config: Dict) -> Dict[str, Any]:
    """Import and run a single module. Returns structured result."""
    result = {
        'module': module_name,
        'target': target,
        'status': 'unknown',
        'findings': [],
        'finding_count': 0,
        'duration_sec': 0,
        'error': None,
        'timestamp': datetime.now().isoformat(),
    }

    start = time.time()
    engine = MockScannerEngine(logger)

    try:
        import importlib
        mod = importlib.import_module(f'modules.{module_name}')
        logger.print_module_start(module_name)
        findings = mod.run(target, engine, logger, config)

        if not isinstance(findings, list):
            findings = []

        result['findings']      = findings
        result['finding_count'] = len(findings)
        result['status']        = 'ok'

    except ModuleNotFoundError as e:
        result['status'] = 'module_not_found'
        result['error']  = str(e)
        logger.error(f'[{module_name}] Module file not found: {e}')
    except Exception as e:
        result['status'] = 'error'
        result['error']  = str(e)
        result['traceback'] = traceback.format_exc()
        logger.error(f'[{module_name}] Exception: {e}')

    result['duration_sec'] = round(time.time() - start, 2)
    logger.print_module_end(module_name, result['finding_count'], result['duration_sec'])
    return result


def save_result(module_name: str, result: Dict):
    """Write result to JSON file."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = RESULTS_DIR / f'{module_name}.json'
    with open(out_path, 'w') as f:
        json.dump(result, f, indent=2, default=str)
    return out_path


def print_report(all_results: List[Dict]):
    """Print final diagnostic table."""
    print('\n' + '='*90)
    print('  HEXAVAULT MODULE DIAGNOSTIC REPORT')
    print('='*90)
    print(f"  Target : {TARGET}")
    print(f"  Time   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print('='*90)
    header = f"{'Module':<25} {'Tool(s)':<22} {'Status':<10} {'Findings':>8} {'Duration':>10} {'Issue'}"
    print(header)
    print('-'*90)

    TOOL_MAP = {
        'nmap_scan':           'nmap',
        'subdomain_discovery': 'subfinder+crt.sh',
        'directory_enum':      'dirsearch',
        'exposure_scan':       'naabu+httpx+nuclei',
        'vulnerability_scan':  'nuclei',
        'injection_tests':     'sqlmap+dalfox',
        'js_analysis':         'gau+waybackurls',
        'api_discovery':       'katana+requests',
        'wordpress_scan':      'wpscan+requests',
        'default_creds':       'nuclei+requests',
        'takeover_detection':  'nuclei+subfinder',
        'github_secrets':      'trufflehog+API',
        'cloud_exposure':      'cloud_enum+HTTP',
        'google_dork':         'googlesearch-py',
        'openvas_scan':        'openvas/gvm',
    }

    STATUS_ICON = {
        'ok':               '[OK]     ',
        'error':            '[ERROR]  ',
        'module_not_found': '[MISSING]',
        'unknown':          '[?]      ',
    }

    totals = {'ok': 0, 'error': 0, 'findings': 0}

    for r in all_results:
        name     = r['module']
        tool     = TOOL_MAP.get(name, 'N/A')
        status   = r['status']
        icon     = STATUS_ICON.get(status, '[?]')
        count    = r['finding_count']
        duration = f"{r['duration_sec']}s"
        issue    = ''

        if status == 'error':
            err = r.get('error', '')
            issue = err[:45] if err else 'Unknown error'
            totals['error'] += 1
        elif status == 'module_not_found':
            issue = 'Module file missing'
            totals['error'] += 1
        else:
            totals['ok'] += 1

        totals['findings'] += count

        print(f"{name:<25} {tool:<22} {icon:<10} {count:>8} {duration:>10}   {issue}")

    print('='*90)
    print(f"  SUMMARY — Modules OK: {totals['ok']} | Failed: {totals['error']} | "
          f"Total findings: {totals['findings']}")
    print(f"  Results saved to: {RESULTS_DIR}/")
    print('='*90)


def main():
    parser = argparse.ArgumentParser(description='HexaVault Module Test Harness')
    parser.add_argument('--module', help='Run only this module')
    parser.add_argument('--quick', action='store_true', help='Skip slow modules')
    args = parser.parse_args()

    logger = WebBoxLogger(verbose=False)
    logger.print_banner()
    print(f'\n[*] Test Target: {TARGET}')
    print(f'[*] Results Dir: {RESULTS_DIR}\n')

    SLOW_MODULES = {'injection_tests', 'google_dork', 'openvas_scan', 'github_secrets'}

    if args.module:
        modules = [args.module]
    elif args.quick:
        modules = [m for m in MODULES_TO_TEST if m not in SLOW_MODULES]
    else:
        modules = MODULES_TO_TEST

    all_results: List[Dict] = []

    for module_name in modules:
        config = MODULE_CONFIGS.get(module_name, {})
        result = run_module(module_name, TARGET, logger, config)
        path   = save_result(module_name, result)
        print(f'  → Saved: {path}')
        all_results.append(result)

    print_report(all_results)

    # Save consolidated report
    consolidated_path = RESULTS_DIR / '_diagnostic_report.json'
    with open(consolidated_path, 'w') as f:
        json.dump({
            'target':    TARGET,
            'timestamp': datetime.now().isoformat(),
            'modules':   all_results,
        }, f, indent=2, default=str)
    print(f'\n[*] Consolidated report: {consolidated_path}')


if __name__ == '__main__':
    main()
