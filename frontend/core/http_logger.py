"""
HTTP Request/Response Logger for HexaVault VAPT Platform
Transparently captures all HTTP traffic from scanning modules via
monkey-patching requests.Session.__init__ with threading.local context.
"""
import os
import json
import uuid
import time
import threading
import queue
from collections import deque
from datetime import datetime, timezone
from typing import Dict, List, Optional

# ── OWASP category map ────────────────────────────────────────────────────────
OWASP_MAP = {
    'security_headers':    'A05',
    'ssl_tls':             'A02',
    'cors_check':          'A05',
    'injection_tests':     'A03',
    'api_security':        'A01',
    'api_discovery':       'A05',
    'js_analysis':         'A06',
    'default_creds':       'A07',
    'idor_scan':           'A01',
    'owasp_scan':          'multi',
    'cloud_exposure':      'A05',
    'github_secrets':      'A02',
    'wordpress_scan':      'A06',
    'vulnerability_scan':  'A06',
    'exposure_scan':       'A05',
    'subdomain_discovery': 'RECON',
    'takeover_detection':  'RECON',
    'nmap_scan':           'RECON',
    'openvas_scan':        'RECON',
    'google_dork':         'RECON',
    'info_disclosure':     'A05',
    'recon':               'RECON',
    'directory_enum':      'A05',
}

# Sensitive headers to mask
_MASKED_HEADERS = {'authorization', 'cookie', 'set-cookie', 'x-api-key',
                   'x-auth-token', 'x-access-token', 'proxy-authorization'}

_MAX_BODY_BYTES  = 2048
_MAX_PER_SCAN    = 10_000
_FLUSH_INTERVAL  = 30   # seconds

# ── Per-thread context ────────────────────────────────────────────────────────
_ctx = threading.local()

# ── In-memory store: scan_id → deque of RequestRecord dicts ──────────────────
_records: Dict[str, deque] = {}
_records_lock = threading.Lock()

# ── Flush queue (background thread writes to disk) ────────────────────────────
_flush_queue: queue.Queue = queue.Queue()


def _flush_worker():
    """Background daemon that writes scan logs to disk."""
    while True:
        try:
            scan_id, records_snapshot = _flush_queue.get(timeout=60)
            if scan_id is None:
                continue
            _write_to_disk(scan_id, records_snapshot)
        except queue.Empty:
            pass
        except Exception:
            pass


_flush_thread = threading.Thread(target=_flush_worker, daemon=True)
_flush_thread.start()


# ── Periodic flush timer ──────────────────────────────────────────────────────
def _schedule_periodic_flush():
    def _periodic():
        while True:
            time.sleep(_FLUSH_INTERVAL)
            with _records_lock:
                snapshot = {sid: list(dq) for sid, dq in _records.items()}
            for sid, recs in snapshot.items():
                if recs:
                    _flush_queue.put((sid, recs))
    t = threading.Thread(target=_periodic, daemon=True)
    t.start()


_schedule_periodic_flush()


# ── Core helpers ──────────────────────────────────────────────────────────────

def _mask_headers(headers) -> dict:
    if not headers:
        return {}
    result = {}
    for k, v in dict(headers).items():
        if k.lower() in _MASKED_HEADERS:
            result[k] = '[MASKED]'
        else:
            result[k] = v
    return result


def _truncate_body(body, max_bytes: int = _MAX_BODY_BYTES) -> str:
    if not body:
        return ''
    if isinstance(body, bytes):
        try:
            body = body.decode('utf-8', errors='replace')
        except Exception:
            return '[binary]'
    body = str(body)
    if len(body) > max_bytes:
        return body[:max_bytes] + f'... [{len(body) - max_bytes} bytes truncated]'
    return body


def _build_record(response) -> dict:
    """Build a RequestRecord dict from a requests.Response object."""
    req = response.request
    scan_id     = getattr(_ctx, 'scan_id', '')
    module_name = getattr(_ctx, 'module_name', '')

    # Timing
    elapsed_ms = None
    if hasattr(response, 'elapsed') and response.elapsed is not None:
        elapsed_ms = round(response.elapsed.total_seconds() * 1000, 1)

    # Request body
    req_body = ''
    if req.body:
        req_body = _truncate_body(req.body)

    # Response body snippet
    resp_snippet = ''
    try:
        resp_snippet = _truncate_body(response.content)
    except Exception:
        pass

    # Params from URL
    from urllib.parse import urlparse, parse_qs
    parsed = urlparse(req.url)
    params = {k: v[0] if len(v) == 1 else v for k, v in parse_qs(parsed.query).items()}

    # Redirect location
    redirect_loc = None
    if 300 <= response.status_code < 400:
        redirect_loc = response.headers.get('Location') or response.headers.get('location')

    return {
        'id':                   uuid.uuid4().hex,
        'scan_id':              scan_id,
        'timestamp':            datetime.now(timezone.utc).isoformat(),
        'module':               module_name,
        'owasp_category':       OWASP_MAP.get(module_name, ''),
        'test_case':            getattr(_ctx, 'test_case', ''),
        'method':               req.method or '',
        'url':                  req.url or '',
        'request_headers':      _mask_headers(req.headers),
        'request_body':         req_body,
        'request_params':       params,
        'status_code':          response.status_code,
        'response_headers':     _mask_headers(dict(response.headers)),
        'response_size':        len(response.content) if response.content else 0,
        'content_length':       response.headers.get('Content-Length') or response.headers.get('content-length'),
        'response_time_ms':     elapsed_ms,
        'redirect_location':    redirect_loc,
        'response_body_snippet': resp_snippet,
    }


def _on_response(response, **kwargs):
    """requests event hook callback — called after each response."""
    try:
        scan_id = getattr(_ctx, 'scan_id', '')
        if not scan_id:
            return
        record = _build_record(response)
        with _records_lock:
            if scan_id not in _records:
                _records[scan_id] = deque(maxlen=_MAX_PER_SCAN)
            _records[scan_id].append(record)
    except Exception:
        pass  # never crash the scanner


# ── Monkey-patch management ───────────────────────────────────────────────────
_original_session_init = None
_patch_lock = threading.Lock()
_patch_refcount = 0


def install(scan_id: str, module_name: str):
    """
    Install the HTTP logging hook for the current thread.
    Monkey-patches requests.Session.__init__ so ALL sessions (including those
    created by requests.get/post convenience functions) get the hook.
    """
    global _original_session_init, _patch_refcount

    _ctx.scan_id     = scan_id
    _ctx.module_name = module_name
    _ctx.test_case   = ''

    with _patch_lock:
        import requests
        if _original_session_init is None:
            _original_session_init = requests.Session.__init__

            def _patched_init(self, *args, **kwargs):
                _original_session_init(self, *args, **kwargs)
                self.hooks['response'].append(_on_response)

            requests.Session.__init__ = _patched_init
            # Also patch requests.sessions.Session for completeness
            try:
                import requests.sessions
                requests.sessions.Session.__init__ = _patched_init
            except Exception:
                pass

        _patch_refcount += 1


def uninstall():
    """
    Remove the thread-local scan context.
    Restores the original Session.__init__ when all modules have uninstalled.
    """
    global _original_session_init, _patch_refcount

    _ctx.scan_id     = ''
    _ctx.module_name = ''
    _ctx.test_case   = ''

    with _patch_lock:
        _patch_refcount -= 1
        if _patch_refcount <= 0 and _original_session_init is not None:
            import requests
            requests.Session.__init__ = _original_session_init
            try:
                import requests.sessions
                requests.sessions.Session.__init__ = _original_session_init
            except Exception:
                pass
            _original_session_init = None
            _patch_refcount = 0


# ── Disk I/O ──────────────────────────────────────────────────────────────────

def _scan_logs_dir() -> str:
    """Return path to the scan_logs/ directory (sibling of reports/)."""
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, 'scan_logs')


def _write_to_disk(scan_id: str, records: list):
    """Write records list to scan_logs/{scan_id}/requests.json."""
    try:
        scan_dir = os.path.join(_scan_logs_dir(), scan_id)
        os.makedirs(scan_dir, exist_ok=True)
        path = os.path.join(scan_dir, 'requests.json')
        with open(path, 'w') as f:
            json.dump(records, f, indent=None, separators=(',', ':'))
    except Exception:
        pass


def flush_to_disk(scan_id: str):
    """Synchronously flush in-memory records for scan_id to disk."""
    with _records_lock:
        records = list(_records.get(scan_id, []))
    if records:
        _write_to_disk(scan_id, records)


def get_records(scan_id: str) -> List[dict]:
    """Return records from memory; fall back to disk if not in memory."""
    with _records_lock:
        if scan_id in _records:
            return list(_records[scan_id])

    # Try disk
    path = os.path.join(_scan_logs_dir(), scan_id, 'requests.json')
    if os.path.isfile(path):
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            pass
    return []


def get_all_scan_ids() -> List[str]:
    """Return list of scan IDs that have request logs (memory + disk)."""
    ids = set()
    with _records_lock:
        ids.update(_records.keys())
    log_dir = _scan_logs_dir()
    if os.path.isdir(log_dir):
        for entry in os.scandir(log_dir):
            if entry.is_dir() and os.path.isfile(os.path.join(entry.path, 'requests.json')):
                ids.add(entry.name)
    return sorted(ids, reverse=True)
