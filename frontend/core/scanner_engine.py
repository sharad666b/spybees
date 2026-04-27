"""Docker container execution engine for WebBox"""
import docker
import os
from typing import Dict, List, Optional, Tuple
from docker.models.containers import Container
from core.logger import WebBoxLogger


class ScannerEngine:
    """Handles execution of security tools in Docker containers"""

    def __init__(self, logger: WebBoxLogger, tools_container: str = "webbox-tools"):
        """
        Initialize scanner engine

        Args:
            logger: WebBoxLogger instance
            tools_container: Name of the tools container
        """
        self.logger = logger
        self.tools_container_name = tools_container

        try:
            self.client = docker.from_env()
            self.logger.debug(f"Docker client initialized")
        except docker.errors.DockerException as e:
            self.logger.error(f"Failed to initialize Docker client: {e}")
            raise

        self.container = None

    def get_container(self) -> Container:
        """
        Get or find the tools container

        Returns:
            Docker container object
        """
        if self.container:
            return self.container

        try:
            self.container = self.client.containers.get(self.tools_container_name)
            self.logger.debug(f"Found container: {self.tools_container_name}")
            return self.container
        except docker.errors.NotFound:
            self.logger.error(f"Container '{self.tools_container_name}' not found. Is docker-compose running?")
            raise
        except docker.errors.APIError as e:
            self.logger.error(f"Docker API error: {e}")
            raise

    def execute_command(self, command: str, workdir: str = "/scans") -> Tuple[int, str, str]:
        """
        Execute command in tools container

        Args:
            command: Command to execute
            workdir: Working directory

        Returns:
            Tuple of (exit_code, stdout, stderr)
        """
        container = self.get_container()

        try:
            self.logger.debug(f"Executing command: {command}")

            exec_result = container.exec_run(
                cmd=f"/bin/bash -c '{command}'",
                workdir=workdir,
                demux=True,
                tty=False
            )

            exit_code = exec_result.exit_code
            stdout = exec_result.output[0].decode('utf-8') if exec_result.output[0] else ""
            stderr = exec_result.output[1].decode('utf-8') if exec_result.output[1] else ""

            if exit_code != 0:
                self.logger.debug(f"Command failed with exit code {exit_code}")
                if stderr:
                    self.logger.debug(f"Error: {stderr[:200]}")

            return exit_code, stdout, stderr

        except Exception as e:
            self.logger.error(f"Failed to execute command: {e}")
            return -1, "", str(e)

    def check_tool_installed(self, tool_name: str) -> bool:
        """
        Check if a tool is installed in the container

        Args:
            tool_name: Name of the tool

        Returns:
            Boolean indicating if tool is available
        """
        exit_code, _, _ = self.execute_command(f"which {tool_name}")
        return exit_code == 0

    def run_nuclei(self, target: str, templates: List[str] = None, output_file: str = None) -> Tuple[int, str]:
        """
        Run Nuclei scanner

        Args:
            target: Target URL
            templates: List of template tags to use
            output_file: Output file path

        Returns:
            Tuple of (exit_code, output)
        """
        cmd_parts = ["nuclei", "-u", target, "-silent"]

        if templates:
            for template in templates:
                cmd_parts.extend(["-t", template])

        if output_file:
            cmd_parts.extend(["-o", output_file, "-json"])

        command = " ".join(cmd_parts)
        exit_code, stdout, stderr = self.execute_command(command)

        return exit_code, stdout + stderr

    def run_nikto(self, target: str, output_file: str = None) -> Tuple[int, str]:
        """
        Run Nikto scanner

        Args:
            target: Target URL
            output_file: Output file path

        Returns:
            Tuple of (exit_code, output)
        """
        cmd_parts = ["nikto", "-h", target, "-nointeractive"]

        if output_file:
            cmd_parts.extend(["-o", output_file, "-Format", "json"])

        command = " ".join(cmd_parts)
        exit_code, stdout, stderr = self.execute_command(command)

        return exit_code, stdout + stderr

    def run_sqlmap(self, target: str, options: Dict = None) -> Tuple[int, str]:
        """
        Run SQLMap

        Args:
            target: Target URL
            options: Additional SQLMap options

        Returns:
            Tuple of (exit_code, output)
        """
        cmd_parts = ["sqlmap", "-u", target, "--batch", "--random-agent"]

        if options:
            if options.get('level'):
                cmd_parts.extend(["--level", str(options['level'])])
            if options.get('risk'):
                cmd_parts.extend(["--risk", str(options['risk'])])
            if options.get('threads'):
                cmd_parts.extend(["--threads", str(options['threads'])])

        command = " ".join(cmd_parts)
        exit_code, stdout, stderr = self.execute_command(command)

        return exit_code, stdout + stderr

    def run_ffuf(self, target: str, wordlist: str, extensions: List[str] = None, output_file: str = None) -> Tuple[int, str]:
        """
        Run ffuf directory fuzzer

        Args:
            target: Target URL (with FUZZ keyword)
            wordlist: Path to wordlist
            extensions: File extensions to fuzz
            output_file: Output file path

        Returns:
            Tuple of (exit_code, output)
        """
        cmd_parts = ["ffuf", "-u", target, "-w", wordlist, "-mc", "all", "-fc", "404"]

        if extensions:
            cmd_parts.extend(["-e", ",".join(extensions)])

        if output_file:
            cmd_parts.extend(["-o", output_file, "-of", "json"])

        command = " ".join(cmd_parts)
        exit_code, stdout, stderr = self.execute_command(command)

        return exit_code, stdout + stderr

    def run_gobuster(self, target: str, wordlist: str, extensions: List[str] = None) -> Tuple[int, str]:
        """
        Run Gobuster directory bruteforcer

        Args:
            target: Target URL
            wordlist: Path to wordlist
            extensions: File extensions

        Returns:
            Tuple of (exit_code, output)
        """
        cmd_parts = ["gobuster", "dir", "-u", target, "-w", wordlist, "-q"]

        if extensions:
            cmd_parts.extend(["-x", ",".join(extensions)])

        command = " ".join(cmd_parts)
        exit_code, stdout, stderr = self.execute_command(command)

        return exit_code, stdout + stderr

    def run_dalfox(self, target: str, output_file: str = None) -> Tuple[int, str]:
        """
        Run Dalfox XSS scanner

        Args:
            target: Target URL
            output_file: Output file path

        Returns:
            Tuple of (exit_code, output)
        """
        cmd_parts = ["dalfox", "url", target, "--silence"]

        if output_file:
            cmd_parts.extend(["-o", output_file])

        command = " ".join(cmd_parts)
        exit_code, stdout, stderr = self.execute_command(command)

        return exit_code, stdout + stderr

    def run_testssl(self, target: str, output_file: str = None) -> Tuple[int, str]:
        """
        Run testssl.sh

        Args:
            target: Target hostname
            output_file: Output file path

        Returns:
            Tuple of (exit_code, output)
        """
        cmd_parts = ["testssl.sh", "--quiet"]

        if output_file:
            cmd_parts.extend(["--jsonfile", output_file])

        cmd_parts.append(target)

        command = " ".join(cmd_parts)
        exit_code, stdout, stderr = self.execute_command(command)

        return exit_code, stdout + stderr

    def run_httpx(self, target: str, options: Dict = None) -> Tuple[int, str]:
        """
        Run httpx probe

        Args:
            target: Target URL or file
            options: Additional options

        Returns:
            Tuple of (exit_code, output)
        """
        cmd_parts = ["httpx", "-u", target, "-silent"]

        if options:
            if options.get('tech_detect'):
                cmd_parts.append("-td")
            if options.get('status_code'):
                cmd_parts.append("-sc")
            if options.get('title'):
                cmd_parts.append("-title")

        command = " ".join(cmd_parts)
        exit_code, stdout, stderr = self.execute_command(command)

        return exit_code, stdout + stderr

    def run_custom_command(self, command: str) -> Tuple[int, str]:
        """
        Run custom command in container

        Args:
            command: Command to run

        Returns:
            Tuple of (exit_code, output)
        """
        exit_code, stdout, stderr = self.execute_command(command)
        return exit_code, stdout + stderr

    def cleanup(self):
        """Cleanup resources"""
        if self.client:
            self.client.close()
            self.logger.debug("Docker client closed")
