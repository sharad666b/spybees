"""
github_secrets.py — GitHub secret leak detection (100% free / OSINT)
Tools: trufflehog (local + public repo scanning) + GitHub public search API (unauthenticated)
No paid API key required — uses GitHub public search with rate-limit handling.
"""
import json
import os
import re
import subprocess
import tempfile
import time
from typing import Dict, List, Set
from urllib.parse import urlparse

import requests

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'github_secrets'

GITHUB_API = 'https://api.github.com'
HEADERS = {
    'User-Agent': 'WebBox-Security-Scanner/1.0',
    'Accept': 'application/vnd.github.v3+json',
}

SECRET_PATTERNS = {
    'AWS Access Key':   r'AKIA[0-9A-Z]{16}',
    'GitHub Token':     r'gh[ps]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}',
    'Private Key':      r'-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY',
    'Google API Key':   r'AIza[0-9A-Za-z\-_]{35}',
    'Slack Token':      r'xox[baprs]-[0-9]+-[0-9]+-[A-Za-z0-9]+',
    'Stripe Key':       r'(?:r|s)k_(?:live|test)_[A-Za-z0-9]{24}',
    'Generic Secret':   r'(?i)(?:secret|password|token|api_key)\s*[=:]\s*["\'][^"\']{10,}["\']',
}


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """
    Search GitHub public repositories for leaked secrets related to the target domain.
    Uses trufflehog for deep scanning and GitHub API for discovery.
    """
    findings: List[Dict] = []
    parsed = urlparse(target if '://' in target else 'https://' + target)
    domain = re.sub(r'^www\.', '', parsed.hostname or target)
    org    = domain.split('.')[0]

    logger.info(f'[github_secrets] Searching for leaks related to: {domain}')

    github_token = config.get('github_token') or os.getenv('GITHUB_TOKEN', '')
    if github_token:
        HEADERS['Authorization'] = f'token {github_token}'
        logger.info('[github_secrets] GitHub token found — higher rate limits')
    else:
        logger.info('[github_secrets] No GitHub token — using public API (60 req/hour limit)')

    # ── 1. Search GitHub for repos mentioning the domain ──────
    repos = _search_github_repos(domain, org, logger)

    # ── 2. Scan each repo with trufflehog ─────────────────────
    for repo_url in repos[:10]:  # cap at 10 repos
        findings.extend(_scan_repo_trufflehog(repo_url, domain, logger))

    # ── 3. Search GitHub Code for secrets ─────────────────────
    findings.extend(_search_github_code(domain, logger))

    # ── 4. Check for .env / config files in public repos ──────
    findings.extend(_search_exposed_configs(domain, org, logger))

    logger.info(f'[github_secrets] Complete — {len(findings)} finding(s)')
    return findings


# ── GitHub repo search ────────────────────────────────────────

def _search_github_repos(domain: str, org: str, logger: WebBoxLogger) -> List[str]:
    repos: List[str] = []
    queries = [
        f'"{domain}" in:readme,description',
        f'org:{org}',
        f'"{org}" language:python language:javascript language:go',
    ]
    for query in queries:
        try:
            resp = requests.get(
                f'{GITHUB_API}/search/repositories',
                params={'q': query, 'per_page': 10, 'sort': 'updated'},
                headers=HEADERS, timeout=10
            )
            if resp.status_code == 200:
                for item in resp.json().get('items', []):
                    clone_url = item.get('clone_url', '')
                    if clone_url and clone_url not in repos:
                        repos.append(clone_url)
            elif resp.status_code == 403:
                logger.warning('[github_secrets] GitHub rate limit hit — slowing down')
                time.sleep(10)
            time.sleep(2)  # rate limit courtesy
        except Exception as e:
            logger.warning(f'[github_secrets] Repo search error: {e}')
    logger.info(f'[github_secrets] Found {len(repos)} repo(s) to scan')
    return repos


# ── trufflehog scanning ───────────────────────────────────────

def _scan_repo_trufflehog(repo_url: str, domain: str,
                           logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    out_file = None
    logger.info(f'[github_secrets] Scanning {repo_url} with trufflehog')
    try:
        out_file = tempfile.mktemp(suffix='.json')
        result = subprocess.run(
            ['trufflehog', 'git', repo_url,
             '--json', '--no-update', '--only-verified',
             '--max-depth', '50'],
            capture_output=True, text=True, timeout=120
        )
        for line in (result.stdout + result.stderr).splitlines():
            line = line.strip()
            if not line or not line.startswith('{'):
                continue
            try:
                hit = json.loads(line)
                det_type  = hit.get('DetectorType', 'Secret')
                det_name  = hit.get('DetectorName', det_type)
                raw       = hit.get('Raw', '')[:80]
                source    = hit.get('SourceMetadata', {})
                file_path = source.get('Data', {}).get('Git', {}).get('file', 'unknown')
                commit    = source.get('Data', {}).get('Git', {}).get('commit', '')[:8]

                logger.finding('critical',
                               f'[trufflehog] Verified secret leaked: {det_name}',
                               f'Repo: {repo_url} | File: {file_path} | '
                               f'Commit: {commit} | Type: {det_name}')
                findings.append({
                    'module': MODULE_NAME, 'type': 'verified_secret',
                    'target': repo_url, 'detector': det_name,
                    'file': file_path, 'commit': commit,
                    'raw_truncated': raw, 'severity': 'critical',
                })
            except json.JSONDecodeError:
                pass
    except FileNotFoundError:
        logger.warning('[github_secrets] trufflehog not found — install: pip install trufflehog  OR  go install github.com/trufflesecurity/trufflehog/v3@latest')
    except subprocess.TimeoutExpired:
        logger.warning(f'[github_secrets] trufflehog timed out on {repo_url}')
    except Exception as e:
        logger.warning(f'[github_secrets] trufflehog error: {e}')
    finally:
        if out_file and os.path.exists(out_file):
            os.unlink(out_file)
    return findings


# ── GitHub Code search ────────────────────────────────────────

def _search_github_code(domain: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    queries = [
        f'"{domain}" password',
        f'"{domain}" api_key',
        f'"{domain}" secret',
        f'"{domain}" DB_PASSWORD',
    ]
    for query in queries:
        try:
            resp = requests.get(
                f'{GITHUB_API}/search/code',
                params={'q': query, 'per_page': 5},
                headers=HEADERS, timeout=10
            )
            if resp.status_code == 200:
                items = resp.json().get('items', [])
                for item in items:
                    html_url   = item.get('html_url', '')
                    repo_name  = item.get('repository', {}).get('full_name', '')
                    file_name  = item.get('name', '')

                    # Fetch raw file content and scan with regex
                    raw_url = item.get('git_url', '').replace('api.github.com/repos', 'raw.githubusercontent.com').replace('/git/blobs/', '/')
                    raw_content = ''
                    try:
                        r2 = requests.get(html_url.replace('github.com', 'raw.githubusercontent.com').replace('/blob/', '/'),
                                          headers=HEADERS, timeout=8)
                        if r2.status_code == 200:
                            raw_content = r2.text
                    except Exception:
                        pass

                    for secret_name, pattern in SECRET_PATTERNS.items():
                        matches = re.findall(pattern, raw_content)
                        if matches:
                            logger.finding('critical',
                                           f'Secret in public GitHub repo: {secret_name}',
                                           f'Repo: {repo_name} | File: {file_name} | '
                                           f'URL: {html_url} | Pattern: {secret_name}')
                            findings.append({
                                'module': MODULE_NAME, 'type': 'github_code_secret',
                                'target': html_url, 'repo': repo_name,
                                'file': file_name, 'secret_type': secret_name,
                                'severity': 'critical',
                            })

                    # Even without secret, flag the exposure
                    if items and not findings:
                        logger.finding('medium',
                                       f'Domain referenced in public GitHub code: {repo_name}',
                                       f'Query: {query} | File: {html_url}')
                        findings.append({
                            'module': MODULE_NAME, 'type': 'github_code_reference',
                            'target': html_url, 'repo': repo_name,
                            'file': file_name, 'query': query,
                            'severity': 'medium',
                        })
                        break  # one finding per query is enough without secrets

            elif resp.status_code == 422:
                pass  # Only authenticated requests can use code search
            elif resp.status_code == 403:
                logger.warning('[github_secrets] Rate limit — sleeping 10s')
                time.sleep(10)
            time.sleep(2)
        except Exception as e:
            logger.warning(f'[github_secrets] Code search error: {e}')
    return findings


# ── .env / config file search ─────────────────────────────────

def _search_exposed_configs(domain: str, org: str,
                             logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    queries = [
        f'org:{org} filename:.env',
        f'org:{org} filename:config.php DB_PASSWORD',
        f'"{domain}" filename:.env DB_',
        f'"{domain}" filename:docker-compose.yml password',
    ]
    for query in queries:
        try:
            resp = requests.get(
                f'{GITHUB_API}/search/code',
                params={'q': query, 'per_page': 3},
                headers=HEADERS, timeout=10
            )
            if resp.status_code == 200:
                for item in resp.json().get('items', []):
                    html_url  = item.get('html_url', '')
                    repo_name = item.get('repository', {}).get('full_name', '')
                    file_name = item.get('name', '')
                    logger.finding('high',
                                   f'Config/env file in public GitHub: {file_name}',
                                   f'Repo: {repo_name} | File: {file_name} | URL: {html_url}')
                    findings.append({
                        'module': MODULE_NAME, 'type': 'config_exposure',
                        'target': html_url, 'repo': repo_name,
                        'file': file_name, 'severity': 'high',
                    })
            time.sleep(2)
        except Exception:
            pass
    return findings
