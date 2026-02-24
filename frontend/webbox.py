#!/usr/bin/env python3
"""
WebBox - Web Application Blackbox Testing Toolkit
Professional Pentesting Edition
"""
import os
import sys
import click
from dotenv import load_dotenv
from typing import List, Optional

from core.logger import WebBoxLogger
from core.orchestrator import ScanOrchestrator
from core import utils
from core.report_generator import ReportGenerator


# Load environment variables
load_dotenv()


@click.group()
@click.version_option(version='1.0.0')
def cli():
    """WebBox - Web Application Blackbox Testing Toolkit"""
    pass


@cli.command()
@click.option('-t', '--target', required=True, help='Target URL to scan')
@click.option('-p', '--profile', default='standard', type=click.Choice(['quick', 'standard', 'deep']),
              help='Scan profile to use')
@click.option('-m', '--modules', help='Comma-separated list of modules to run (default: all from profile)')
@click.option('-o', '--output', default='terminal,html', help='Output format (terminal, html, json)')
@click.option('-r', '--report-dir', default='reports', help='Report output directory')
@click.option('--cookie', help='Authentication cookie')
@click.option('--header', multiple=True, help='Custom headers (can be used multiple times)')
@click.option('--proxy', help='Proxy URL (e.g., http://127.0.0.1:8080)')
@click.option('--rate-limit', type=int, help='Rate limit in requests per second')
@click.option('--threads', type=int, help='Number of threads for parallel scanning')
@click.option('--timeout', type=int, help='Timeout in seconds for each module')
@click.option('-v', '--verbose', is_flag=True, help='Enable verbose output')
@click.option('--no-banner', is_flag=True, help='Disable banner')
def scan(target: str, profile: str, modules: Optional[str], output: str,
         report_dir: str, cookie: Optional[str], header: tuple,
         proxy: Optional[str], rate_limit: Optional[int],
         threads: Optional[int], timeout: Optional[int],
         verbose: bool, no_banner: bool):
    """Run security scan on target"""

    # Initialize logger
    logger = WebBoxLogger(verbose=verbose)

    if not no_banner:
        logger.print_banner()

    # Legal disclaimer
    logger.warning("This tool is for authorized security testing only!")
    logger.info("Ensure you have permission to test the target.\n")

    # Build configuration
    config = {
        'report_dir': report_dir,
        'proxy': proxy,
        'rate_limit': rate_limit or int(os.getenv('RATE_LIMIT', 10)),
        'threads': threads or int(os.getenv('DEFAULT_THREADS', 10)),
        'timeout': timeout or int(os.getenv('DEFAULT_TIMEOUT', 1800)),
        'cookie': cookie,
        'headers': dict([h.split(':', 1) for h in header]) if header else {},
        'verbose': verbose
    }

    # Parse modules
    module_list = None
    if modules:
        module_list = [m.strip() for m in modules.split(',')]

    # Initialize orchestrator
    orchestrator = ScanOrchestrator(logger, config)

    try:
        # Run scan
        results = orchestrator.run_scan(target, profile, module_list)

        if not results:
            logger.error("Scan failed to complete")
            sys.exit(1)

        # Generate reports
        output_formats = [f.strip() for f in output.split(',')]

        if 'html' in output_formats or 'json' in output_formats:
            report_gen = ReportGenerator(logger)

            if 'html' in output_formats:
                html_path = report_gen.generate_html_report(results)
                logger.success(f"HTML report saved to: {html_path}")

            if 'json' in output_formats:
                json_path = report_gen.generate_json_report(results)
                logger.success(f"JSON report saved to: {json_path}")

        logger.info("\nScan complete!")

    except KeyboardInterrupt:
        logger.warning("\nScan interrupted by user")
        sys.exit(130)
    except Exception as e:
        logger.error(f"Scan failed: {e}")
        if verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)
    finally:
        orchestrator.cleanup()


@cli.command()
@click.option('-l', '--list', 'targets_file', required=True, help='File containing list of targets')
@click.option('-p', '--profile', default='standard', type=click.Choice(['quick', 'standard', 'deep']),
              help='Scan profile to use')
@click.option('-o', '--output', default='terminal,html', help='Output format')
@click.option('-r', '--report-dir', default='reports', help='Report output directory')
@click.option('-v', '--verbose', is_flag=True, help='Enable verbose output')
def batch(targets_file: str, profile: str, output: str, report_dir: str, verbose: bool):
    """Run scans on multiple targets from file"""

    logger = WebBoxLogger(verbose=verbose)
    logger.print_banner()

    # Read targets
    targets = utils.read_file_lines(targets_file)
    if not targets:
        logger.error(f"No targets found in {targets_file}")
        sys.exit(1)

    logger.info(f"Loaded {len(targets)} targets from {targets_file}\n")

    # Build config
    config = {
        'report_dir': report_dir,
        'verbose': verbose,
        'max_parallel_scans': int(os.getenv('MAX_PARALLEL_SCANS', 3))
    }

    orchestrator = ScanOrchestrator(logger, config)

    try:
        results = orchestrator.parallel_scan(targets, profile)

        logger.success(f"\nCompleted scanning {len(results)} targets")

        # Generate combined report
        if 'html' in output:
            report_gen = ReportGenerator(logger)
            report_gen.generate_batch_report(results)

    except KeyboardInterrupt:
        logger.warning("\nBatch scan interrupted")
        sys.exit(130)
    except Exception as e:
        logger.error(f"Batch scan failed: {e}")
        sys.exit(1)
    finally:
        orchestrator.cleanup()


@cli.command()
def modules():
    """List available scanning modules"""
    logger = WebBoxLogger()

    logger.console.print("\n[bold cyan]Available Modules:[/bold cyan]\n")

    modules_info = [
        ("recon", "Reconnaissance and information gathering"),
        ("security_headers", "Security headers analysis"),
        ("info_disclosure", "Information disclosure checks"),
        ("ssl_tls", "SSL/TLS security testing"),
        ("directory_enum", "Directory and file enumeration"),
        ("vulnerability_scan", "Vulnerability scanning (Nuclei, Nikto)"),
        ("injection_tests", "Injection vulnerability testing (SQL, XSS, etc.)"),
        ("api_security", "API security testing"),
        ("js_analysis", "JavaScript file analysis"),
        ("cors_check", "CORS misconfiguration testing")
    ]

    for name, description in modules_info:
        logger.console.print(f"  [cyan]{name:20}[/cyan] {description}")

    logger.console.print("")


@cli.command()
@click.option('-c', '--check', is_flag=True, help='Check if Docker containers are running')
@click.option('-b', '--build', is_flag=True, help='Build Docker containers')
@click.option('-u', '--up', is_flag=True, help='Start Docker containers')
@click.option('-d', '--down', is_flag=True, help='Stop Docker containers')
def docker(check: bool, build: bool, up: bool, down: bool):
    """Manage Docker containers"""
    logger = WebBoxLogger()

    if check:
        logger.info("Checking Docker containers...")
        os.system("docker ps --filter name=webbox")

    elif build:
        logger.info("Building Docker containers...")
        os.chdir('docker')
        os.system("docker-compose build")
        os.chdir('..')
        logger.success("Build complete!")

    elif up:
        logger.info("Starting Docker containers...")
        os.chdir('docker')
        os.system("docker-compose up -d")
        os.chdir('..')
        logger.success("Containers started!")

    elif down:
        logger.info("Stopping Docker containers...")
        os.chdir('docker')
        os.system("docker-compose down")
        os.chdir('..')
        logger.success("Containers stopped!")

    else:
        logger.info("Use --check, --build, --up, or --down")


@cli.command()
def version():
    """Show version information"""
    logger = WebBoxLogger()
    logger.console.print("\n[bold cyan]WebBox v1.0.0[/bold cyan]")
    logger.console.print("Web Application Blackbox Testing Toolkit")
    logger.console.print("Professional Pentesting Edition\n")


if __name__ == '__main__':
    cli()
