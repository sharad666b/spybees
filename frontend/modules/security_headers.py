"""Security Headers Analysis Module"""
import requests
from typing import Dict, List
from urllib.parse import urlparse

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Run security headers checks

    Args:
        target: Target URL
        engine: Scanner engine instance
        logger: Logger instance
        config: Module configuration

    Returns:
        List of findings
    """
    findings = []

    try:
        # Make HTTP request to target
        logger.info(f"Checking security headers for {target}")

        response = requests.get(target, timeout=10, verify=False, allow_redirects=True)
        headers = response.headers

        # Check for missing/misconfigured security headers
        findings.extend(_check_security_headers(headers, target, logger))

        # Check cookie security
        if 'Set-Cookie' in headers:
            findings.extend(_check_cookie_security(headers, target, logger))

        # Check CORS configuration
        findings.extend(_check_cors(target, logger))

    except requests.exceptions.RequestException as e:
        logger.error(f"Failed to connect to {target}: {e}")

    return findings


def _check_security_headers(headers: Dict, target: str, logger: WebBoxLogger) -> List[Dict]:
    """Check for security headers"""
    findings = []

    # Define expected security headers
    security_headers = {
        'Strict-Transport-Security': {
            'severity': 'high',
            'description': 'Missing HSTS header - Site vulnerable to protocol downgrade attacks'
        },
        'Content-Security-Policy': {
            'severity': 'medium',
            'description': 'Missing CSP header - No protection against XSS and data injection attacks'
        },
        'X-Frame-Options': {
            'severity': 'medium',
            'description': 'Missing X-Frame-Options - Site vulnerable to clickjacking attacks'
        },
        'X-Content-Type-Options': {
            'severity': 'low',
            'description': 'Missing X-Content-Type-Options - Browser may MIME-sniff responses'
        },
        'X-XSS-Protection': {
            'severity': 'low',
            'description': 'Missing X-XSS-Protection header'
        },
        'Referrer-Policy': {
            'severity': 'info',
            'description': 'Missing Referrer-Policy - Referrer information may leak'
        },
        'Permissions-Policy': {
            'severity': 'info',
            'description': 'Missing Permissions-Policy header'
        }
    }

    # Check each security header
    for header_name, header_info in security_headers.items():
        if header_name not in headers:
            logger.finding(
                severity=header_info['severity'],
                title=f"Missing Security Header: {header_name}",
                description=f"{header_info['description']}\nURL: {target}"
            )
            findings.append({
                'type': 'missing_header',
                'header': header_name,
                'severity': header_info['severity'],
                'url': target
            })

    # Check for insecure values
    if 'X-Frame-Options' in headers:
        if headers['X-Frame-Options'].upper() not in ['DENY', 'SAMEORIGIN']:
            logger.finding(
                severity='medium',
                title="Weak X-Frame-Options Configuration",
                description=f"X-Frame-Options set to: {headers['X-Frame-Options']}\nURL: {target}"
            )
            findings.append({
                'type': 'weak_header',
                'header': 'X-Frame-Options',
                'value': headers['X-Frame-Options'],
                'severity': 'medium',
                'url': target
            })

    # Check for information disclosure headers
    disclosure_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version', 'X-AspNetMvc-Version']
    for header_name in disclosure_headers:
        if header_name in headers:
            logger.finding(
                severity='info',
                title=f"Information Disclosure: {header_name}",
                description=f"{header_name}: {headers[header_name]}\nURL: {target}"
            )
            findings.append({
                'type': 'info_disclosure',
                'header': header_name,
                'value': headers[header_name],
                'severity': 'info',
                'url': target
            })

    return findings


def _check_cookie_security(headers: Dict, target: str, logger: WebBoxLogger) -> List[Dict]:
    """Check cookie security flags"""
    findings = []

    cookies = headers.get('Set-Cookie', '')
    if not cookies:
        return findings

    # Check for missing Secure flag
    if 'secure' not in cookies.lower() and target.startswith('https'):
        logger.finding(
            severity='medium',
            title="Cookie Missing Secure Flag",
            description=f"Cookies set without Secure flag on HTTPS site\nURL: {target}"
        )
        findings.append({
            'type': 'insecure_cookie',
            'issue': 'missing_secure_flag',
            'severity': 'medium',
            'url': target
        })

    # Check for missing HttpOnly flag
    if 'httponly' not in cookies.lower():
        logger.finding(
            severity='medium',
            title="Cookie Missing HttpOnly Flag",
            description=f"Cookies set without HttpOnly flag - vulnerable to XSS cookie theft\nURL: {target}"
        )
        findings.append({
            'type': 'insecure_cookie',
            'issue': 'missing_httponly_flag',
            'severity': 'medium',
            'url': target
        })

    # Check for missing SameSite attribute
    if 'samesite' not in cookies.lower():
        logger.finding(
            severity='low',
            title="Cookie Missing SameSite Attribute",
            description=f"Cookies set without SameSite attribute - vulnerable to CSRF\nURL: {target}"
        )
        findings.append({
            'type': 'insecure_cookie',
            'issue': 'missing_samesite',
            'severity': 'low',
            'url': target
        })

    return findings


def _check_cors(target: str, logger: WebBoxLogger) -> List[Dict]:
    """Check CORS configuration"""
    findings = []

    try:
        # Test with malicious origin
        response = requests.get(
            target,
            headers={'Origin': 'https://evil.com'},
            timeout=10,
            verify=False
        )

        acao = response.headers.get('Access-Control-Allow-Origin')
        acac = response.headers.get('Access-Control-Allow-Credentials')

        # Check for wildcard CORS with credentials
        if acao == '*' and acac == 'true':
            logger.finding(
                severity='high',
                title="Insecure CORS Configuration",
                description=f"CORS allows any origin with credentials\nURL: {target}"
            )
            findings.append({
                'type': 'cors_misconfiguration',
                'issue': 'wildcard_with_credentials',
                'severity': 'high',
                'url': target
            })

        # Check for origin reflection
        elif acao == 'https://evil.com':
            logger.finding(
                severity='high',
                title="CORS Origin Reflection",
                description=f"CORS reflects arbitrary origins\nURL: {target}"
            )
            findings.append({
                'type': 'cors_misconfiguration',
                'issue': 'origin_reflection',
                'severity': 'high',
                'url': target
            })

    except requests.exceptions.RequestException:
        pass

    return findings
