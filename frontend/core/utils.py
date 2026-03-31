"""Utility functions for WebBox scanner"""
import re
import os
import json
import yaml
from datetime import datetime
from urllib.parse import urlparse, urljoin
from typing import Dict, List, Optional, Tuple
import validators


def is_ip_range(target: str) -> bool:
    """Return True if target looks like an IP, CIDR block, wildcard, or dash-range."""
    t = target.strip()
    # CIDR: 1.2.3.4/24
    if re.match(r'^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$', t):
        return True
    # Wildcard: 192.168.0.*  or  192.168.*.*
    if re.match(r'^\d{1,3}(?:\.\d{1,3}){0,2}(?:\.\*)+$', t):
        return True
    # Dash range short: 1.2.3.4-50  or full: 1.2.3.4-1.2.3.50
    if re.match(r'^\d{1,3}(?:\.\d{1,3}){3}-(?:\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})$', t):
        return True
    # Single bare IP: 1.2.3.4
    if re.match(r'^\d{1,3}(?:\.\d{1,3}){3}$', t):
        return True
    return False


def normalize_ip_target(target: str) -> str:
    """
    Normalize an IP range input to a clean CIDR string suitable for network
    scanners (OpenVAS, nmap).  Returns the original string unchanged if it is
    not a wildcard or range shorthand.

    Examples:
        192.168.0.*      →  192.168.0.0/24
        192.168.*.*      →  192.168.0.0/16
        10.*.*.*         →  10.0.0.0/8
        192.168.0.1/24   →  192.168.0.1/24   (unchanged)
        192.168.0.1      →  192.168.0.1       (unchanged)
    """
    t = target.strip()
    # Wildcard → CIDR
    m = re.match(r'^(\d{1,3}(?:\.\d{1,3})*)(\.\*)+$', t)
    if m:
        octets = m.group(1).split('.')
        wildcards = t.count('.*')          # count all .* occurrences
        prefix = (4 - wildcards) * 8
        full_octets = octets + ['0'] * wildcards
        return '.'.join(full_octets[:4]) + f'/{prefix}'
    return t


def expand_ip_range(target: str, max_hosts: int = 1024) -> List[str]:
    """
    Expand an IP / CIDR / dash-range into a list of 'http://IP' URLs.
    Capped at max_hosts (default 1024) for safety.
    """
    import ipaddress as _ip
    t = target.strip()
    hosts: List[str] = []
    try:
        if '/' in t:
            # CIDR
            for addr in _ip.ip_network(t, strict=False).hosts():
                hosts.append(f'http://{addr}')
                if len(hosts) >= max_hosts:
                    break
        elif '-' in t:
            # Dash range
            left, right = t.rsplit('-', 1)
            start = _ip.ip_address(left)
            end = _ip.ip_address(right) if '.' in right else \
                  _ip.ip_address('.'.join(str(start).split('.')[:3]) + '.' + right)
            cur = int(start)
            fin = int(end)
            while cur <= fin and len(hosts) < max_hosts:
                hosts.append(f'http://{_ip.ip_address(cur)}')
                cur += 1
        else:
            # Single IP
            hosts.append(f'http://{_ip.ip_address(t)}')
    except ValueError:
        pass
    return hosts


def validate_url(url: str) -> Tuple[bool, str]:
    """
    Validate and normalize URL

    Args:
        url: URL to validate

    Returns:
        Tuple of (is_valid, normalized_url)
    """
    # Add scheme if missing
    if not url.startswith(('http://', 'https://')):
        url = f'https://{url}'

    # Validate URL
    if not validators.url(url):
        return False, url

    return True, url


def parse_target(target: str) -> Dict[str, str]:
    """
    Parse target URL into components

    Args:
        target: Target URL

    Returns:
        Dictionary with URL components
    """
    parsed = urlparse(target)
    return {
        'scheme': parsed.scheme,
        'netloc': parsed.netloc,
        'hostname': parsed.hostname,
        'port': parsed.port,
        'path': parsed.path,
        'domain': parsed.netloc,
        'base_url': f"{parsed.scheme}://{parsed.netloc}"
    }


def is_in_scope(url: str, base_url: str, allow_subdomains: bool = True) -> bool:
    """
    Check if URL is in scope

    Args:
        url: URL to check
        base_url: Base target URL
        allow_subdomains: Whether to allow subdomains

    Returns:
        Boolean indicating if URL is in scope
    """
    target_parsed = urlparse(base_url)
    url_parsed = urlparse(url)

    target_domain = target_parsed.netloc
    url_domain = url_parsed.netloc

    if allow_subdomains:
        # Check if URL domain ends with target domain
        return url_domain == target_domain or url_domain.endswith(f'.{target_domain}')
    else:
        return url_domain == target_domain


def sanitize_filename(filename: str) -> str:
    """
    Sanitize filename by removing invalid characters

    Args:
        filename: Original filename

    Returns:
        Sanitized filename
    """
    # Remove invalid characters
    filename = re.sub(r'[<>:"/\\|?*]', '_', filename)
    # Remove multiple underscores
    filename = re.sub(r'_{2,}', '_', filename)
    return filename


def create_report_dir(target: str, base_dir: str = 'reports') -> str:
    """
    Create report directory for target

    Args:
        target: Target URL or name
        base_dir: Base reports directory

    Returns:
        Path to created report directory
    """
    # Parse target to get domain
    parsed = urlparse(target)
    domain = parsed.netloc or target

    # Create timestamp
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')

    # Create directory name
    dirname = f"{sanitize_filename(domain)}_{timestamp}"
    dirpath = os.path.join(base_dir, dirname)

    # Create directories
    os.makedirs(dirpath, exist_ok=True)
    os.makedirs(os.path.join(dirpath, 'raw_results'), exist_ok=True)

    return dirpath


def load_config(config_path: str) -> Dict:
    """
    Load YAML configuration file

    Args:
        config_path: Path to config file

    Returns:
        Configuration dictionary
    """
    if not os.path.exists(config_path):
        return {}

    with open(config_path, 'r') as f:
        return yaml.safe_load(f) or {}


def save_json(data: Dict, filepath: str):
    """
    Save data as JSON file

    Args:
        data: Data to save
        filepath: Output file path
    """
    with open(filepath, 'w') as f:
        json.dump(data, f, indent=2, default=str)


def load_json(filepath: str) -> Dict:
    """
    Load JSON file

    Args:
        filepath: Path to JSON file

    Returns:
        Loaded data
    """
    if not os.path.exists(filepath):
        return {}

    with open(filepath, 'r') as f:
        return json.load(f)


def parse_severity(severity: str) -> int:
    """
    Convert severity string to numeric value for sorting

    Args:
        severity: Severity string (critical, high, medium, low, info)

    Returns:
        Numeric severity value
    """
    severity_map = {
        'critical': 5,
        'high': 4,
        'medium': 3,
        'low': 2,
        'info': 1,
        'informational': 1
    }
    return severity_map.get(severity.lower(), 0)


def extract_domain(url: str) -> str:
    """
    Extract domain from URL

    Args:
        url: URL string

    Returns:
        Domain name
    """
    parsed = urlparse(url)
    return parsed.netloc or url


def read_file_lines(filepath: str) -> List[str]:
    """
    Read file and return non-empty lines

    Args:
        filepath: Path to file

    Returns:
        List of lines
    """
    if not os.path.exists(filepath):
        return []

    with open(filepath, 'r') as f:
        return [line.strip() for line in f if line.strip() and not line.startswith('#')]


def format_time_elapsed(seconds: float) -> str:
    """
    Format elapsed time in human-readable format

    Args:
        seconds: Time in seconds

    Returns:
        Formatted time string
    """
    if seconds < 60:
        return f"{seconds:.1f}s"
    elif seconds < 3600:
        minutes = seconds / 60
        return f"{minutes:.1f}m"
    else:
        hours = seconds / 3600
        return f"{hours:.1f}h"


def is_tool_installed(tool_name: str, container_exec_func) -> bool:
    """
    Check if a tool is installed in the container

    Args:
        tool_name: Name of the tool
        container_exec_func: Function to execute commands in container

    Returns:
        Boolean indicating if tool is installed
    """
    try:
        result = container_exec_func(f"which {tool_name}")
        return result.exit_code == 0
    except Exception:
        return False


def merge_dicts(dict1: Dict, dict2: Dict) -> Dict:
    """
    Deep merge two dictionaries

    Args:
        dict1: First dictionary
        dict2: Second dictionary

    Returns:
        Merged dictionary
    """
    result = dict1.copy()
    for key, value in dict2.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = merge_dicts(result[key], value)
        else:
            result[key] = value
    return result
