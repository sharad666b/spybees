"""
cloud_exposure.py — Cloud storage bucket exposure detection
Tools: cloud_enum + direct HTTP probing (S3, GCS, Azure Blob) — 100% free
"""
import json
import os
import re
import subprocess
import tempfile
from itertools import product
from typing import Dict, List, Set
from urllib.parse import urlparse

import requests

from core.logger import WebBoxLogger
from core.scanner_engine import ScannerEngine

MODULE_NAME = 'cloud_exposure'

# Common bucket name permutations
BUCKET_MUTATIONS = [
    '{name}', '{name}-backup', '{name}-bak', '{name}-dev', '{name}-staging',
    '{name}-prod', '{name}-test', '{name}-data', '{name}-assets', '{name}-static',
    '{name}-files', '{name}-uploads', '{name}-media', '{name}-images', '{name}-logs',
    '{name}-public', '{name}-private', '{name}-internal', '{name}-archive',
    '{name}-store', '{name}-storage', '{name}-bucket', '{name}-s3',
    'dev-{name}', 'staging-{name}', 'prod-{name}', 'backup-{name}',
    '{name}backup', '{name}dev', '{name}prod', '{name}data',
]

# S3 bucket URL formats
S3_FORMATS = [
    'https://{bucket}.s3.amazonaws.com',
    'https://s3.amazonaws.com/{bucket}',
    'https://{bucket}.s3.{region}.amazonaws.com',
]

# GCS bucket URL formats
GCS_FORMATS = [
    'https://storage.googleapis.com/{bucket}',
    'https://{bucket}.storage.googleapis.com',
]

# Azure Blob Storage
AZURE_FORMATS = [
    'https://{bucket}.blob.core.windows.net',
    'https://{bucket}.blob.core.windows.net/$web',
]

# DigitalOcean Spaces
DO_FORMATS = [
    'https://{bucket}.nyc3.digitaloceanspaces.com',
    'https://{bucket}.ams3.digitaloceanspaces.com',
    'https://{bucket}.sgp1.digitaloceanspaces.com',
]

S3_REGIONS = ['us-east-1', 'us-east-2', 'us-west-2', 'eu-west-1', 'ap-southeast-1']


def run(target: str, engine: ScannerEngine, logger: WebBoxLogger, config: Dict) -> List[Dict]:
    """Probe for exposed cloud storage buckets across AWS, GCS, Azure, DigitalOcean."""
    findings: List[Dict] = []
    parsed = urlparse(target if '://' in target else 'https://' + target)
    domain = re.sub(r'^www\.', '', parsed.hostname or target)
    name   = domain.split('.')[0]

    logger.info(f'[cloud_exposure] Scanning for exposed cloud buckets: {name}')

    # Generate bucket name candidates
    candidates: Set[str] = set()
    for template in BUCKET_MUTATIONS:
        candidates.add(template.format(name=name))
        candidates.add(template.format(name=domain.replace('.', '-')))

    logger.info(f'[cloud_exposure] Testing {len(candidates)} bucket name candidates')

    # ── 1. cloud_enum (if installed) ──────────────────────────
    findings.extend(_run_cloud_enum(name, logger))

    # ── 2. Direct S3 probing ───────────────────────────────────
    for bucket in candidates:
        findings.extend(_probe_s3(bucket, logger))

    # ── 3. GCS probing ────────────────────────────────────────
    for bucket in candidates:
        findings.extend(_probe_gcs(bucket, logger))

    # ── 4. Azure Blob probing ─────────────────────────────────
    for bucket in candidates:
        findings.extend(_probe_azure(bucket, logger))

    # ── 5. DigitalOcean Spaces probing ────────────────────────
    for bucket in candidates:
        findings.extend(_probe_do_spaces(bucket, logger))

    # Deduplicate by target URL
    seen: Set[str] = set()
    deduped = []
    for f in findings:
        key = f.get('target', '') + f.get('type', '')
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    logger.info(f'[cloud_exposure] Complete — {len(deduped)} finding(s)')
    return deduped


# ── cloud_enum ────────────────────────────────────────────────

def _run_cloud_enum(name: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    out_file = None
    try:
        out_file = tempfile.mktemp(suffix='.txt')
        subprocess.run(
            ['cloud_enum', '-k', name, '-l', out_file, '--disable-gcp', '--disable-azure'],
            capture_output=True, timeout=120
        )
        # Also run without AWS disable to get GCP + Azure
        subprocess.run(
            ['cloud_enum', '-k', name, '-l', out_file + '2', '--disable-aws'],
            capture_output=True, timeout=120
        )
        for fn in (out_file, out_file + '2'):
            if os.path.exists(fn):
                with open(fn) as f:
                    for line in f:
                        line = line.strip()
                        if 'OPEN' in line or 'PUBLIC' in line:
                            logger.finding('critical',
                                           f'[cloud_enum] Exposed bucket: {line}',
                                           f'cloud_enum detected: {line}')
                            findings.append({
                                'module': MODULE_NAME, 'type': 'cloud_enum_hit',
                                'target': line, 'severity': 'critical',
                            })
                os.unlink(fn)
    except FileNotFoundError:
        logger.warning('[cloud_exposure] cloud_enum not found — install: pip install cloud-enum')
    except subprocess.TimeoutExpired:
        logger.warning('[cloud_exposure] cloud_enum timed out')
    except Exception as e:
        logger.warning(f'[cloud_exposure] cloud_enum error: {e}')
    return findings


# ── S3 probing ────────────────────────────────────────────────

def _probe_s3(bucket: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    # Primary URL (no region)
    urls = [f'https://{bucket}.s3.amazonaws.com',
            f'https://s3.amazonaws.com/{bucket}']
    for url in urls:
        result = _check_bucket_url(url, bucket, 's3', logger)
        if result:
            findings.append(result)
            return findings  # found, no need to try more
    return findings


# ── GCS probing ───────────────────────────────────────────────

def _probe_gcs(bucket: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    url = f'https://storage.googleapis.com/{bucket}'
    result = _check_bucket_url(url, bucket, 'gcs', logger)
    if result:
        findings.append(result)
    return findings


# ── Azure Blob probing ────────────────────────────────────────

def _probe_azure(bucket: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    url = f'https://{bucket}.blob.core.windows.net/$web'
    result = _check_bucket_url(url, bucket, 'azure', logger)
    if result:
        findings.append(result)
    return findings


# ── DigitalOcean Spaces ───────────────────────────────────────

def _probe_do_spaces(bucket: str, logger: WebBoxLogger) -> List[Dict]:
    findings: List[Dict] = []
    for region in ('nyc3', 'ams3', 'sgp1'):
        url = f'https://{bucket}.{region}.digitaloceanspaces.com'
        result = _check_bucket_url(url, bucket, 'do_spaces', logger)
        if result:
            findings.append(result)
            break
    return findings


# Cloud-specific response headers — their presence proves we're talking to a
# real cloud storage service, not a CDN soft-404.
_CLOUD_HEADERS = (
    'x-amz-request-id', 'x-amz-id-2',        # AWS S3
    'x-goog-request-id', 'x-guploader-uploadid',  # GCS
    'x-ms-request-id', 'x-ms-version',        # Azure Blob
    'x-do-request-id',                         # DigitalOcean Spaces
)

# XML/JSON body markers that confirm cloud storage responses
_CLOUD_BODY_MARKERS = (
    'ListBucketResult', 'Contents', '<Key>', 'EnumerationResults',
    'Blob', 'storage#objects',
    'AccessDenied', 'NoSuchBucket', 'NoSuchKey',
    'InvalidBucketName', 'AllAccessDisabled',
    'AuthorizationFailure', 'BlobAccessTierNotSupported',
)


def _is_cloud_response(resp) -> bool:
    """Return True if the response is genuinely from a cloud storage service."""
    # Cloud providers always set specific response headers
    for h in _CLOUD_HEADERS:
        if h in resp.headers:
            return True
    # Or their error/listing XML appears in the body
    body = resp.text[:1000]
    return any(m in body for m in _CLOUD_BODY_MARKERS)


# ── Generic bucket checker ────────────────────────────────────

def _check_bucket_url(url: str, bucket: str, provider: str,
                      logger: WebBoxLogger) -> Dict:
    try:
        resp = requests.get(url, timeout=6, verify=True,
                            headers={'User-Agent': 'WebBox/1.0'})
        status = resp.status_code
        body   = resp.text[:1000]

        # Open / listable bucket
        if status == 200:
            is_listable = any(x in body for x in
                              ('ListBucketResult', 'Contents', '<Key>', 'EnumerationResults',
                               'Blob', 'storage#objects'))
            if is_listable:
                logger.finding('critical',
                               f'Listable {provider.upper()} bucket: {bucket}',
                               f'URL: {url} | Bucket contents are publicly enumerable')
                return {
                    'module': MODULE_NAME, 'type': 'bucket_listable',
                    'target': url, 'bucket': bucket, 'provider': provider,
                    'severity': 'critical',
                }

            # Non-listable 200 — only report if we can confirm it's actually
            # a cloud endpoint (not a CDN soft-404 returning 200 for all paths)
            if not _is_cloud_response(resp):
                return None  # CDN/SPA soft-404 — skip

            body_size = len(resp.content)
            if body_size < 101:
                return None  # empty response — skip

            logger.finding('high',
                           f'Public {provider.upper()} bucket accessible: {bucket}',
                           f'URL: {url} | HTTP 200 — publicly accessible | Size: {body_size} bytes')
            return {
                'module': MODULE_NAME, 'type': 'bucket_public',
                'target': url, 'bucket': bucket, 'provider': provider,
                'severity': 'high',
            }

        # Bucket exists but access denied — only report if cloud headers/body confirm
        elif status == 403:
            if 'NoSuchBucket' in body or 'NoSuchKey' in body:
                return None  # bucket doesn't exist
            if not _is_cloud_response(resp):
                return None  # generic CDN 403 — not a real cloud bucket
            logger.finding('info',
                           f'{provider.upper()} bucket exists (private): {bucket}',
                           f'URL: {url} | HTTP 403 — bucket confirmed but access denied')
            return {
                'module': MODULE_NAME, 'type': 'bucket_exists_private',
                'target': url, 'bucket': bucket, 'provider': provider,
                'severity': 'info',
            }

    except (requests.exceptions.ConnectionError,
            requests.exceptions.Timeout):
        pass
    except Exception:
        pass
    return None
