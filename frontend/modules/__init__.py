"""WebBox scanning modules"""

# All available module names — used by orchestrator and UI
ALL_MODULES = [
    # Core checks
    'security_headers',
    'info_disclosure',
    'ssl_tls',
    'cors_check',
    # Recon & discovery
    'subdomain_discovery',
    'exposure_scan',
    'directory_enum',
    # Vulnerability scanning
    'vulnerability_scan',
    'injection_tests',
    'nmap_scan',
    'openvas_scan',
    # Application-specific
    'js_analysis',
    'api_security',
    'api_discovery',
    'wordpress_scan',
    # Credential & auth
    'default_creds',
    # OSINT / cloud
    'takeover_detection',
    'github_secrets',
    'cloud_exposure',
    'google_dork',
    # IDOR
    'idor_scan',
    # OWASP Top 10
    'owasp_scan',
]

# Human-readable display names
MODULE_LABELS = {
    'security_headers':   'Security Headers',
    'info_disclosure':    'Information Disclosure',
    'ssl_tls':            'SSL/TLS Analysis',
    'cors_check':         'CORS Misconfiguration',
    'subdomain_discovery':'Subdomain Discovery',
    'exposure_scan':      'Internet Exposure Scan',
    'directory_enum':     'Directory Enumeration',
    'vulnerability_scan': 'Vulnerability Scan (nuclei)',
    'injection_tests':    'Injection Tests (SQLi/XSS)',
    'nmap_scan':          'Port Scan (nmap)',
    'openvas_scan':       'OpenVAS Deep Scan',
    'js_analysis':        'JavaScript Analysis',
    'api_security':       'API Security',
    'api_discovery':      'API Discovery',
    'wordpress_scan':     'WordPress Scan',
    'default_creds':      'Default Credentials',
    'takeover_detection': 'Subdomain Takeover',
    'github_secrets':     'GitHub Secret Leaks',
    'cloud_exposure':     'Cloud Bucket Exposure',
    'google_dork':        'Google Dorking',
}

# Modules grouped by category for the UI
MODULE_CATEGORIES = {
    'Core': ['security_headers', 'info_disclosure', 'ssl_tls', 'cors_check'],
    'Recon': ['subdomain_discovery', 'exposure_scan', 'directory_enum'],
    'Vulnerabilities': ['vulnerability_scan', 'injection_tests', 'nmap_scan', 'openvas_scan'],
    'Application': ['js_analysis', 'api_security', 'api_discovery', 'wordpress_scan'],
    'Credentials': ['default_creds'],
    'OSINT': ['takeover_detection', 'github_secrets', 'cloud_exposure', 'google_dork'],
}

# Modules that require external tools (shown differently in UI when tool absent)
REQUIRES_TOOLS = {
    'directory_enum':     ['dirsearch (pip install dirsearch)'],
    'subdomain_discovery':['subfinder', 'amass', 'dnsx', 'httpx'],
    'exposure_scan':      ['naabu', 'httpx', 'nuclei'],
    'vulnerability_scan': ['nuclei'],
    'injection_tests':    ['sqlmap', 'dalfox'],
    'nmap_scan':          ['nmap'],
    'openvas_scan':       ['openvas/gvm (docker: hexavault-openvas)', 'python-gvm'],
    'js_analysis':        ['gau', 'waybackurls', 'SecretFinder (optional)'],
    'api_discovery':      ['katana', 'nuclei'],
    'wordpress_scan':     ['wpscan (gem install wpscan)'],
    'default_creds':      ['nuclei'],
    'takeover_detection': ['nuclei', 'subfinder'],
    'github_secrets':     ['trufflehog'],
    'cloud_exposure':     ['cloud-enum (pip install cloud-enum, optional)'],
    'google_dork':        ['googlesearch-python (pip install googlesearch-python)'],
}
