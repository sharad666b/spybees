"""
Credential Scope Matching Utility

Determines whether a credential's scope matches a given target.

Scope Types:
    - "*"              : Matches all targets
    - "example.com"    : Exact domain match
    - "*.example.com"  : Wildcard domain (subdomains only)
    - "192.168.1.10"   : Exact IPv4 match
    - "10.0.0.0/8"     : CIDR block match

Target Types:
    - Domain           : "example.com"
    - IP Address       : "192.168.1.1"
    - URL              : "https://example.com:8080/path"

Examples:
    >>> match_scope_to_target("*", "example.com")
    True

    >>> match_scope_to_target("example.com", "example.com")
    True

    >>> match_scope_to_target("example.com", "sub.example.com")
    False

    >>> match_scope_to_target("*.example.com", "sub.example.com")
    True

    >>> match_scope_to_target("*.example.com", "example.com")
    False

    >>> match_scope_to_target("*.example.com", "deep.sub.example.com")
    True

    >>> match_scope_to_target("192.168.1.10", "192.168.1.10")
    True

    >>> match_scope_to_target("10.0.0.0/8", "10.255.255.255")
    True

    >>> match_scope_to_target("10.0.0.0/8", "11.0.0.1")
    False

    >>> match_scope_to_target("example.com", "https://example.com/path")
    True
"""

import ipaddress
import re
from typing import Optional
from urllib.parse import urlparse

from logger import logger


IPV4_PATTERN = re.compile(
    r"^((25[0-5]|(2[0-4]|1\d|[1-9]|)\d)\.){3}(25[0-5]|(2[0-4]|1\d|[1-9]|)\d)$"
)

CIDR_PATTERN = re.compile(
    r"^((25[0-5]|(2[0-4]|1\d|[1-9]|)\d)\.){3}(25[0-5]|(2[0-4]|1\d|[1-9]|)\d)/([0-9]|[1-2][0-9]|3[0-2])$"
)


def _extract_hostname(target: str) -> str:
    """
    Extract hostname from a target string.

    Handles:
        - Plain domains: "example.com" -> "example.com"
        - IP addresses: "192.168.1.1" -> "192.168.1.1"
        - URLs: "https://example.com:8080/path" -> "example.com"
        - URLs with IP: "http://192.168.1.1:8080" -> "192.168.1.1"

    Examples:
        >>> _extract_hostname("example.com")
        "example.com"
        >>> _extract_hostname("https://example.com:8080/path?q=1")
        "example.com"
        >>> _extract_hostname("192.168.1.1")
        "192.168.1.1"
        >>> _extract_hostname("http://192.168.1.1:8080")
        "192.168.1.1"
    """
    target = target.strip().lower()

    if "://" in target:
        parsed = urlparse(target)
        hostname = parsed.hostname or parsed.netloc.split(":")[0]
        return hostname.lower() if hostname else target

    if ":" in target and not IPV4_PATTERN.match(target.split(":")[0]):
        return target.split(":")[0].lower()

    return target


def _is_ip_address(value: str) -> bool:
    """Check if value is a valid IPv4 address."""
    return bool(IPV4_PATTERN.match(value))


def _is_cidr(value: str) -> bool:
    """Check if value is a valid CIDR notation."""
    return bool(CIDR_PATTERN.match(value))


def _match_wildcard_domain(scope: str, target_hostname: str) -> bool:
    """
    Match wildcard domain scope against target hostname.

    Wildcard "*.example.com" matches:
        - sub.example.com (YES)
        - deep.sub.example.com (YES)
        - example.com (NO - must be subdomain)
        - notexample.com (NO)

    Examples:
        >>> _match_wildcard_domain("*.example.com", "sub.example.com")
        True
        >>> _match_wildcard_domain("*.example.com", "deep.sub.example.com")
        True
        >>> _match_wildcard_domain("*.example.com", "example.com")
        False
        >>> _match_wildcard_domain("*.example.com", "fakeexample.com")
        False
    """
    if not scope.startswith("*."):
        return False

    base_domain = scope[2:]

    if target_hostname == base_domain:
        return False

    if target_hostname.endswith("." + base_domain):
        return True

    return False


def _match_ip_to_cidr(cidr_scope: str, target_ip: str) -> bool:
    """
    Match IP address against CIDR block.

    Examples:
        >>> _match_ip_to_cidr("10.0.0.0/8", "10.0.0.1")
        True
        >>> _match_ip_to_cidr("10.0.0.0/8", "10.255.255.255")
        True
        >>> _match_ip_to_cidr("10.0.0.0/8", "11.0.0.1")
        False
        >>> _match_ip_to_cidr("192.168.1.0/24", "192.168.1.100")
        True
        >>> _match_ip_to_cidr("192.168.1.0/24", "192.168.2.1")
        False
    """
    try:
        network = ipaddress.ip_network(cidr_scope, strict=False)
        ip = ipaddress.ip_address(target_ip)
        return ip in network
    except ValueError:
        return False


def match_scope_to_target(scope: str, target: str) -> bool:
    """
    Determine if a credential scope matches a target.

    Args:
        scope: Credential scope (*, domain, *.domain, IP, or CIDR)
        target: Target to match (domain, IP, or URL)

    Returns:
        True if scope matches target, False otherwise

    Matching Rules:
        1. "*" matches everything
        2. Exact domain matches exact domain only
        3. Wildcard domain (*.example.com) matches subdomains only
        4. Exact IP matches exact IP only
        5. CIDR matches any IP within the block

    Examples:
        >>> match_scope_to_target("*", "anything.com")
        True

        >>> match_scope_to_target("example.com", "example.com")
        True

        >>> match_scope_to_target("example.com", "https://example.com/path")
        True

        >>> match_scope_to_target("example.com", "sub.example.com")
        False

        >>> match_scope_to_target("*.example.com", "api.example.com")
        True

        >>> match_scope_to_target("*.example.com", "example.com")
        False

        >>> match_scope_to_target("192.168.1.10", "192.168.1.10")
        True

        >>> match_scope_to_target("10.0.0.0/8", "10.100.50.25")
        True

        >>> match_scope_to_target("10.0.0.0/8", "172.16.0.1")
        False
    """
    scope = scope.strip().lower()
    target_hostname = _extract_hostname(target)

    if scope == "*":
        return True

    if scope.startswith("*."):
        return _match_wildcard_domain(scope, target_hostname)

    if _is_cidr(scope):
        if _is_ip_address(target_hostname):
            return _match_ip_to_cidr(scope, target_hostname)
        return False

    if _is_ip_address(scope):
        return scope == target_hostname

    return scope == target_hostname


def filter_credentials_for_target(
    credentials: list,
    target: str,
) -> list:
    """
    Filter a list of credentials to only those matching the target.

    Args:
        credentials: List of ResolvedCredential objects
        target: Target to match against

    Returns:
        List of credentials whose scope matches the target

    Example:
        >>> creds = [
        ...     ResolvedCredential(type="token", scope="*", ...),
        ...     ResolvedCredential(type="http_basic", scope="example.com", ...),
        ...     ResolvedCredential(type="api_key", scope="other.com", ...),
        ... ]
        >>> filter_credentials_for_target(creds, "example.com")
        [creds[0], creds[1]]  # "*" and "example.com" match
    """
    matched = []
    for cred in credentials:
        if match_scope_to_target(cred.scope, target):
            matched.append(cred)
            logger.debug(
                "Credential scope matched",
                credential_type=cred.type,
                scope=cred.scope,
                target=target,
            )
    return matched
