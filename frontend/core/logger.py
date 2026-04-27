"""Terminal logging and output formatting for WebBox"""
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.syntax import Syntax
from rich.markdown import Markdown
from typing import Dict, List, Optional
from datetime import datetime
import sys


class WebBoxLogger:
    """Colored terminal logger for WebBox scanner"""

    def __init__(self, verbose: bool = False):
        """
        Initialize logger

        Args:
            verbose: Enable verbose output
        """
        self.console = Console()
        self.verbose = verbose
        self.findings = []
        self.current_module = ''
        self.request_logs = []
        self.current_test_case = ''
        self.current_owasp_category = ''

        # Severity colors
        self.severity_colors = {
            'critical': 'bold red',
            'high': 'red',
            'medium': 'yellow',
            'low': 'blue',
            'info': 'cyan',
            'success': 'green',
            'warning': 'yellow',
            'error': 'red'
        }

    def print_banner(self):
        """Print WebBox banner"""
        banner = """
╦ ╦┌─┐┌┐ ╔╗ ┌─┐─┐ ┬
║║║├┤ ├┴┐╠╩╗│ │┌┴┬┘
╚╩╝└─┘└─┘╚═╝└─┘┴ └─
        """
        self.console.print(banner, style="bold cyan")
        self.console.print("Web Application Blackbox Testing Toolkit", style="cyan")
        self.console.print("Professional Pentesting Edition\n", style="dim cyan")

    def info(self, message: str):
        """Print info message"""
        self.console.print(f"[cyan][*][/cyan] {message}")

    def success(self, message: str):
        """Print success message"""
        self.console.print(f"[green][✓][/green] {message}")

    def warning(self, message: str):
        """Print warning message"""
        self.console.print(f"[yellow][!][/yellow] {message}")

    def error(self, message: str):
        """Print error message"""
        self.console.print(f"[red][✗][/red] {message}")

    def debug(self, message: str):
        """Print debug message (only in verbose mode)"""
        if self.verbose:
            self.console.print(f"[dim][DEBUG][/dim] {message}")

    def finding(self, severity: str, title: str, description: str = "", module: str = ""):
        """
        Log a security finding

        Args:
            severity: Severity level (critical, high, medium, low, info)
            title: Finding title
            description: Finding description
            module: Module that generated this finding (defaults to current_module)
        """
        color = self.severity_colors.get(severity.lower(), 'white')
        icon = self._get_severity_icon(severity)

        self.console.print(f"\n[{color}]{icon} [{severity.upper()}] {title}[/{color}]")
        if description:
            self.console.print(f"  {description}", style="dim")

        # Store finding
        self.findings.append({
            'severity': severity,
            'title': title,
            'description': description,
            'module': module or self.current_module,
            'timestamp': datetime.now().isoformat(),
            'status': 'open',
        })

    def _get_severity_icon(self, severity: str) -> str:
        """Get icon for severity level"""
        icons = {
            'critical': '🔴',
            'high': '🟠',
            'medium': '🟡',
            'low': '🔵',
            'info': 'ℹ️'
        }
        return icons.get(severity.lower(), '•')

    def print_module_start(self, module_name: str):
        """Print module start message"""
        self.console.print(f"\n[bold cyan]═══ Starting {module_name} Module ═══[/bold cyan]")

    def print_module_end(self, module_name: str, findings_count: int, elapsed_time: float):
        """Print module completion message"""
        self.console.print(
            f"[cyan]═══ {module_name} Complete: {findings_count} findings in {elapsed_time:.2f}s ═══[/cyan]\n"
        )

    def print_scan_summary(self, target: str, profile: str, total_time: float):
        """
        Print scan summary

        Args:
            target: Target URL
            profile: Scan profile used
            total_time: Total scan time in seconds
        """
        # Count findings by severity
        severity_counts = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0
        }

        for finding in self.findings:
            severity = finding['severity'].lower()
            if severity in severity_counts:
                severity_counts[severity] += 1

        total_findings = sum(severity_counts.values())

        # Create summary table
        table = Table(title="Scan Summary", show_header=True, header_style="bold cyan")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="white")

        table.add_row("Target", target)
        table.add_row("Profile", profile.upper())
        table.add_row("Total Findings", str(total_findings))
        table.add_row("Scan Duration", f"{total_time:.2f}s")

        self.console.print("\n")
        self.console.print(table)

        # Findings breakdown
        if total_findings > 0:
            findings_table = Table(title="Findings by Severity", show_header=True, header_style="bold")
            findings_table.add_column("Severity", style="bold")
            findings_table.add_column("Count", justify="right")

            for severity, count in severity_counts.items():
                if count > 0:
                    color = self.severity_colors.get(severity, 'white')
                    findings_table.add_row(
                        f"[{color}]{severity.upper()}[/{color}]",
                        f"[{color}]{count}[/{color}]"
                    )

            self.console.print("\n")
            self.console.print(findings_table)

    def print_detailed_findings(self):
        """Print detailed findings report"""
        if not self.findings:
            self.info("No findings to display")
            return

        # Sort by severity (critical first)
        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
        sorted_findings = sorted(
            self.findings,
            key=lambda x: severity_order.get(x['severity'].lower(), 5)
        )

        self.console.print("\n[bold cyan]═══ Detailed Findings ═══[/bold cyan]\n")

        for idx, finding in enumerate(sorted_findings, 1):
            severity = finding['severity']
            color = self.severity_colors.get(severity.lower(), 'white')

            panel = Panel(
                f"{finding['description']}",
                title=f"[{color}]{idx}. [{severity.upper()}] {finding['title']}[/{color}]",
                border_style=color
            )
            self.console.print(panel)

    def create_progress(self, description: str):
        """
        Create a progress bar

        Args:
            description: Progress description

        Returns:
            Progress object
        """
        return Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=self.console
        )

    def print_tool_output(self, tool_name: str, output: str, max_lines: int = 20):
        """
        Print tool output (truncated if too long)

        Args:
            tool_name: Name of the tool
            output: Tool output
            max_lines: Maximum lines to display
        """
        if not self.verbose:
            return

        lines = output.split('\n')
        if len(lines) > max_lines:
            lines = lines[:max_lines] + [f"... ({len(lines) - max_lines} more lines)"]

        self.console.print(f"\n[dim]--- {tool_name} Output ---[/dim]")
        for line in lines:
            self.console.print(f"[dim]{line}[/dim]")
        self.console.print("[dim]" + "-" * 40 + "[/dim]\n")

    def print_error_panel(self, error_title: str, error_message: str):
        """Print error in a panel"""
        panel = Panel(
            error_message,
            title=f"[red]❌ {error_title}[/red]",
            border_style="red"
        )
        self.console.print(panel)

    def ask_confirmation(self, question: str) -> bool:
        """
        Ask user for confirmation

        Args:
            question: Question to ask

        Returns:
            Boolean response
        """
        response = self.console.input(f"[yellow]?[/yellow] {question} [y/N]: ")
        return response.lower() in ('y', 'yes')

    def log_request(self, record: dict):
        """Store an HTTP request/response record."""
        self.request_logs.append(record)

    def get_findings(self) -> List[Dict]:
        """Return all logged findings"""
        return self.findings

    def clear_findings(self):
        """Clear all findings"""
        self.findings = []
