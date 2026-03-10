"""
Baseline Store — HexaVault VAPT Platform
==========================================
Thread-safe singleton that caches baseline HTTP responses per target host.

Used by EvidenceVerifier and ReVerifier so multiple modules / threads probing
the same host do NOT each send a redundant "random-path" fingerprint request.

Baseline fingerprint fields
---------------------------
status_code  : int   — HTTP status of the random nonexistent path
content_length : int — Response body length (bytes)
text_hash    : str   — MD5 of the first 2 048 bytes of the response body

If the server always returns status 200 with the same body for unknown URLs
it is a "soft-404" host.  Callers use _is_soft_404() (below) to decide
whether a discovered URL should be considered real or a soft-404 artifact.

Usage::

    from core.baseline_store import BaselineStore

    session = requests.Session()
    baseline = BaselineStore.get_or_create('https://example.com', session)
    # baseline == {'status_code': 200, 'content_length': 1234, 'text_hash': 'abcd1234'}

    if BaselineStore.is_soft_404(response, baseline):
        ...  # this URL matches the server's generic error page — skip it
"""

import hashlib
import secrets
import threading
from typing import Dict, Optional
from urllib.parse import urlparse

import requests

# ── Module-level store ─────────────────────────────────────────────────────────
_store: Dict[str, Dict] = {}      # netloc → baseline dict
_lock  = threading.Lock()

# How much of the response body to hash (2 KB is enough for fingerprinting)
_HASH_BYTES = 2048

# Tolerance for soft-404 detection: ±12 % of baseline content length
_SOFT_404_TOLERANCE = 0.12

# Timeout for the baseline probe request (seconds)
_PROBE_TIMEOUT = 10


class BaselineStore:
    """
    Static helper — all methods are class-level; no instantiation needed.
    """

    # ── Public API ─────────────────────────────────────────────────────────────

    @classmethod
    def get_or_create(
        cls,
        target: str,
        session: Optional[requests.Session] = None,
    ) -> Dict:
        """
        Return the cached baseline for *target*, creating it if necessary.

        Parameters
        ----------
        target  : Full URL or bare hostname / netloc.
        session : Optional requests.Session to reuse.  A temporary one is
                  created if not provided (SSL verification disabled).

        Returns
        -------
        dict with keys: status_code, content_length, text_hash
        Returns an empty dict on probe failure (caller must handle gracefully).
        """
        netloc = cls._netloc(target)
        if not netloc:
            return {}

        with _lock:
            if netloc in _store:
                return dict(_store[netloc])

        # Probe outside the lock (HTTP I/O must not block other threads)
        baseline = cls._probe(netloc, session)

        with _lock:
            # Re-check in case another thread raced us
            if netloc not in _store:
                _store[netloc] = baseline
            return dict(_store[netloc])

    @classmethod
    def is_soft_404(cls, response: requests.Response, baseline: Dict) -> bool:
        """
        Return True if *response* matches the baseline fingerprint closely
        enough to be classified as a soft-404 (generic error page).

        A response is a soft-404 if ALL of the following hold:
          1. Same HTTP status code as baseline.
          2. Content length within ±SOFT_404_TOLERANCE of baseline length.

        OR if the response body hash exactly matches the baseline hash.
        """
        if not baseline:
            return False

        base_status = baseline.get('status_code', 0)
        base_len    = baseline.get('content_length', 0)
        base_hash   = baseline.get('text_hash', '')

        resp_body  = response.text or ''
        resp_len   = len(resp_body.encode('utf-8', errors='replace'))
        resp_hash  = hashlib.md5(resp_body[:_HASH_BYTES].encode('utf-8', errors='replace')).hexdigest()
        resp_code  = response.status_code

        # Exact hash match → definitely the same generic page
        if resp_hash == base_hash and base_hash:
            return True

        # Same status + content length within tolerance
        if resp_code == base_status and base_len > 0:
            diff = abs(resp_len - base_len)
            if diff / base_len <= _SOFT_404_TOLERANCE:
                return True

        return False

    @classmethod
    def clear(cls, target: str) -> None:
        """Remove the cached baseline for *target* (useful in tests)."""
        netloc = cls._netloc(target)
        with _lock:
            _store.pop(netloc, None)

    @classmethod
    def clear_all(cls) -> None:
        """Wipe the entire in-memory store."""
        with _lock:
            _store.clear()

    # ── Internals ──────────────────────────────────────────────────────────────

    @staticmethod
    def _netloc(target: str) -> str:
        """Extract the netloc (host[:port]) from a URL or bare hostname."""
        if not target:
            return ''
        if '://' not in target:
            target = 'https://' + target
        return urlparse(target).netloc or ''

    @staticmethod
    def _probe(netloc: str, session: Optional[requests.Session]) -> Dict:
        """
        Send a GET request to a random nonexistent path on *netloc* and
        return a fingerprint dict.  Returns {} on any error.
        """
        rand_path = '/hv_bl_' + secrets.token_hex(10)
        url       = f'https://{netloc}{rand_path}'

        own_session = session is None
        if own_session:
            session = requests.Session()
            session.verify = False
            session.headers.update({'User-Agent': 'HexaVault-Baseline/1.0'})

        try:
            resp = session.get(url, timeout=_PROBE_TIMEOUT, allow_redirects=True)
            body = resp.text or ''
            body_bytes = body[:_HASH_BYTES].encode('utf-8', errors='replace')
            return {
                'status_code':    resp.status_code,
                'content_length': len(body.encode('utf-8', errors='replace')),
                'text_hash':      hashlib.md5(body_bytes).hexdigest(),
            }
        except Exception:
            return {}
        finally:
            if own_session:
                try:
                    session.close()
                except Exception:
                    pass
