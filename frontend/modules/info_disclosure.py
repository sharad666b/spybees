"""Information Disclosure Detection Module"""
import requests
from typing import Dict, List
from urllib.parse import urljoin, urlparse

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Run information disclosure checks

    Args:
        target: Target URL
        engine: Scanner engine instance
        logger: Logger instance
        config: Module configuration

    Returns:
        List of findings
    """
    findings = []

    logger.info(f"Checking for information disclosure at {target}")

    # Check for exposed files and directories
    findings.extend(_check_exposed_files(target, logger))

    # Check for .git exposure
    findings.extend(_check_git_exposure(target, engine, logger))

    # Check robots.txt and sitemap
    findings.extend(_check_robots_sitemap(target, logger))

    # Check directory listing
    findings.extend(_check_directory_listing(target, logger))

    # Check for backup files
    findings.extend(_check_backup_files(target, logger))

    return findings


def _check_exposed_files(target: str, logger: WebBoxLogger) -> List[Dict]:
    """Check for common exposed sensitive files"""
    findings = []

    # Common sensitive files
    sensitive_files = [
        '.env',
        '.env.local',
        '.env.production',
        '.env.development',
        'config.php',
        'configuration.php',
        'wp-config.php',
        'web.config',
        'app.config',
        'database.yml',
        'credentials.json',
        'secrets.json',
        'config.json',
        'settings.py',
        '.htaccess',
        '.htpasswd',
        'phpinfo.php',
        'info.php',
        'test.php',
        'server-status',
        'server-info',
        '.DS_Store',
        'composer.json',
        'package.json',
        'package-lock.json',
        'yarn.lock',
        'Gemfile',
        'Gemfile.lock',
        'requirements.txt',
        'Pipfile',
        'README.md',
        'CHANGELOG.md',
        '.gitignore',
        '.dockerignore',
        'Dockerfile',
        'docker-compose.yml',
        '.gitlab-ci.yml',
        '.travis.yml',
        'Jenkinsfile'
    ]

    for file in sensitive_files:
        url = urljoin(target, file)
        try:
            response = requests.get(url, timeout=5, verify=False, allow_redirects=False)

            if response.status_code == 200:
                logger.finding(
                    severity=_get_file_severity(file),
                    title=f"Exposed Sensitive File: {file}",
                    description=f"Accessible file found at: {url}\nStatus: {response.status_code}"
                )
                findings.append({
                    'type': 'exposed_file',
                    'file': file,
                    'url': url,
                    'status_code': response.status_code,
                    'severity': _get_file_severity(file)
                })

        except requests.exceptions.RequestException:
            pass

    return findings


def _get_file_severity(filename: str) -> str:
    """Determine severity based on filename"""
    critical_files = ['.env', 'config.php', 'wp-config.php', 'credentials.json', 'secrets.json', 'database.yml']
    high_files = ['web.config', 'app.config', 'phpinfo.php', '.htpasswd']
    medium_files = ['composer.json', 'package.json', 'Dockerfile', 'docker-compose.yml']

    if any(f in filename for f in critical_files):
        return 'critical'
    elif any(f in filename for f in high_files):
        return 'high'
    elif any(f in filename for f in medium_files):
        return 'medium'
    else:
        return 'low'


def _check_git_exposure(target: str, engine: ScannerEngine, logger: WebBoxLogger) -> List[Dict]:
    """Check for exposed .git directory"""
    findings = []

    git_url = urljoin(target, '.git/')
    try:
        response = requests.get(git_url, timeout=5, verify=False)

        if response.status_code in [200, 301, 403]:
            # .git directory exists
            logger.finding(
                severity='critical',
                title="Exposed .git Directory",
                description=f"Git repository exposed at: {git_url}\nStatus: {response.status_code}\n"
                           "This may allow downloading the entire source code!"
            )
            findings.append({
                'type': 'git_exposure',
                'url': git_url,
                'status_code': response.status_code,
                'severity': 'critical'
            })

            # Try to access .git/config
            git_config_url = urljoin(target, '.git/config')
            config_response = requests.get(git_config_url, timeout=5, verify=False)

            if config_response.status_code == 200:
                logger.finding(
                    severity='critical',
                    title="Exposed .git/config File",
                    description=f"Git configuration accessible at: {git_config_url}"
                )
                findings.append({
                    'type': 'git_config_exposure',
                    'url': git_config_url,
                    'severity': 'critical'
                })

    except requests.exceptions.RequestException:
        pass

    # Check for .svn exposure
    svn_url = urljoin(target, '.svn/')
    try:
        response = requests.get(svn_url, timeout=5, verify=False)

        if response.status_code in [200, 301, 403]:
            logger.finding(
                severity='high',
                title="Exposed .svn Directory",
                description=f"SVN repository exposed at: {svn_url}"
            )
            findings.append({
                'type': 'svn_exposure',
                'url': svn_url,
                'severity': 'high'
            })

    except requests.exceptions.RequestException:
        pass

    return findings


def _check_robots_sitemap(target: str, logger: WebBoxLogger) -> List[Dict]:
    """Check robots.txt and sitemap.xml"""
    findings = []

    # Check robots.txt
    robots_url = urljoin(target, 'robots.txt')
    try:
        response = requests.get(robots_url, timeout=5, verify=False)

        if response.status_code == 200:
            content = response.text
            disallowed_paths = [line.split(': ')[1].strip()
                              for line in content.split('\n')
                              if line.lower().startswith('disallow:')]

            if disallowed_paths:
                logger.finding(
                    severity='info',
                    title="robots.txt Found with Disallowed Paths",
                    description=f"robots.txt accessible at: {robots_url}\n"
                               f"Disallowed paths: {', '.join(disallowed_paths[:5])}"
                )
                findings.append({
                    'type': 'robots_txt',
                    'url': robots_url,
                    'disallowed_paths': disallowed_paths,
                    'severity': 'info'
                })

    except requests.exceptions.RequestException:
        pass

    # Check sitemap.xml
    sitemap_url = urljoin(target, 'sitemap.xml')
    try:
        response = requests.get(sitemap_url, timeout=5, verify=False)

        if response.status_code == 200:
            logger.finding(
                severity='info',
                title="sitemap.xml Found",
                description=f"Sitemap accessible at: {sitemap_url}"
            )
            findings.append({
                'type': 'sitemap',
                'url': sitemap_url,
                'severity': 'info'
            })

    except requests.exceptions.RequestException:
        pass

    return findings


def _check_directory_listing(target: str, logger: WebBoxLogger) -> List[Dict]:
    """Check for directory listing"""
    findings = []

    # Common directories to check
    directories = [
        'admin/',
        'backup/',
        'backups/',
        'uploads/',
        'upload/',
        'files/',
        'images/',
        'img/',
        'assets/',
        'static/',
        'temp/',
        'tmp/',
        'logs/',
        'log/',
        'data/',
        'db/',
        'database/',
        'test/',
        'tests/',
        'dev/',
        'staging/'
    ]

    for directory in directories:
        url = urljoin(target, directory)
        try:
            response = requests.get(url, timeout=5, verify=False)

            # Check for directory listing indicators
            if response.status_code == 200:
                content_lower = response.text.lower()
                indicators = ['index of', 'directory listing', 'parent directory', '<title>index of']

                if any(indicator in content_lower for indicator in indicators):
                    logger.finding(
                        severity='medium',
                        title=f"Directory Listing Enabled: /{directory}",
                        description=f"Directory listing found at: {url}"
                    )
                    findings.append({
                        'type': 'directory_listing',
                        'directory': directory,
                        'url': url,
                        'severity': 'medium'
                    })

        except requests.exceptions.RequestException:
            pass

    return findings


def _check_backup_files(target: str, logger: WebBoxLogger) -> List[Dict]:
    """Check for backup files"""
    findings = []

    # Get base URL components
    parsed = urlparse(target)
    base_path = parsed.path.rstrip('/')

    # Common backup extensions
    backup_extensions = ['.bak', '.backup', '.old', '.orig', '.save', '.swp', '.tmp', '~']

    # Try backup versions of index files
    index_files = ['index.php', 'index.html', 'index.asp', 'index.aspx', 'index.jsp']

    for index_file in index_files:
        for ext in backup_extensions:
            backup_file = index_file + ext
            url = urljoin(target, backup_file)

            try:
                response = requests.get(url, timeout=5, verify=False)

                if response.status_code == 200:
                    logger.finding(
                        severity='high',
                        title=f"Backup File Found: {backup_file}",
                        description=f"Accessible backup file: {url}\nMay contain source code or sensitive data"
                    )
                    findings.append({
                        'type': 'backup_file',
                        'file': backup_file,
                        'url': url,
                        'severity': 'high'
                    })

            except requests.exceptions.RequestException:
                pass

    return findings
