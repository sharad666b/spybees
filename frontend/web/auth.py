"""
Spybees authentication & role-based access control.

Self-contained module. app.py only calls auth.init_auth(app) once — no
existing route handler in app.py is modified. Enforcement happens via a
before_request gate (matched against a route -> (function, level) table)
plus a small after_request filter that scopes the audit-profiles list to
whatever profiles a role is allowed to see.

Storage: plain JSON files under config/ (same convention app.py already
uses for webhooks.json / schedules.json / audit_profiles.json under
scan_logs/), so no new dependency or database is introduced.
"""
import json
import re
import secrets
import threading
import time
from datetime import timedelta
from functools import wraps
from pathlib import Path

from flask import (
    Blueprint, request, session, redirect, url_for, render_template,
    jsonify, flash, g
)
from werkzeug.security import generate_password_hash, check_password_hash

_BASE_DIR   = Path(__file__).resolve().parent.parent          # .../frontend
_CONFIG_DIR = _BASE_DIR / 'config'
_USERS_FILE = _CONFIG_DIR / 'users.json'
_ROLES_FILE = _CONFIG_DIR / 'roles.json'
_AUDIT_PROFILES_FILE = _BASE_DIR / 'scan_logs' / 'audit_profiles.json'

_LOCK = threading.Lock()

LEVELS = ('read', 'write', 'execute')

# Gated functions, in the order they should appear in the nav / admin matrix.
FUNCTIONS = [
    ('dashboard',       'Dashboard'),
    ('new_scan',        'New Scan (launch / stop scans)'),
    ('reports',         'Reports'),
    ('visualizations',  'Visualizations'),
    ('app_logs',        'App Logs'),
    ('findings',        'Findings'),
    ('assets',          'Assets'),
    ('sanity_check',    'Sanity Check'),
    ('takeover',        'Takeover Detection'),
    ('dangling_dns',    'Dangling DNS Monitor'),
    ('ai',              'AI Assistant'),
    ('profiles',        'Profile Management'),
    ('quarterly_audit', 'Quarterly Audit'),
    ('tool_export',     'Tool Export'),
    ('settings',        'Settings'),
]
FUNCTION_KEYS = {k for k, _ in FUNCTIONS}

# Where each function's primary page lives — used to send a freshly-logged-in
# user somewhere they can actually see, instead of always the dashboard.
FUNCTION_LANDING = {
    'dashboard':       '/',
    'new_scan':        '/scan/new',
    'reports':         '/reports',
    'visualizations':  '/visualizations',
    'app_logs':        '/app-logs',
    'findings':        '/findings',
    'assets':          '/assets',
    'sanity_check':    '/sanity-check',
    'takeover':        '/takeover',
    'dangling_dns':    '/dangling-dns',
    'ai':              '/ai',
    'profiles':        '/profiles',
    'quarterly_audit': '/quarterly-audit',
    'tool_export':     '/tool-export',
    'settings':        '/settings',
}

ADMIN_ROLE_ID = 'admin'

# ---------------------------------------------------------------------------
# Route -> (function, level) table.
#
# level is either a fixed string ('read'/'write'/'execute') or a dict keyed
# by HTTP method for routes whose required level depends on the verb.
# Static (exact-path) matches are tried first, then the dynamic regex list,
# in order, first match wins.
# ---------------------------------------------------------------------------
STATIC_RULES = {
    '/':                              'dashboard:read',
    '/api/dashboard-stats':           'dashboard:read',
    '/api/system/metrics':            'dashboard:read',
    '/api/scans':                     'dashboard:read',
    '/api/file-history':              'dashboard:read',
    '/api/file-queue':                'dashboard:read',
    '/api/tools':                     'dashboard:read',

    '/scan/new':                      'new_scan:read',
    '/api/modules':                   'new_scan:read',
    '/api/scan/start':                'new_scan:execute',
    '/api/bulk-scan/start':           'new_scan:execute',
    '/api/bulk-scans':                'new_scan:read',
    '/api/scan/stop-all':             'new_scan:execute',
    '/api/scan/reset-stop':           'new_scan:execute',

    '/reports':                       'reports:read',

    '/visualizations':                'visualizations:read',
    '/api/visualizations':            'visualizations:read',

    '/app-logs':                      'app_logs:read',
    '/api/app-logs/scans':            'app_logs:read',
    '/api/app-logs':                  'app_logs:read',

    '/findings':                      'findings:read',
    '/api/findings':                  'findings:read',
    '/api/findings/export/burp':      'findings:read',
    '/api/nmap/open-ports':           'findings:read',
    '/api/js-analysis/findings':      'findings:read',

    '/assets':                        'assets:read',
    '/api/asset-inventory':           'assets:read',

    '/sanity-check':                  'sanity_check:read',
    '/api/sanity-check':              'sanity_check:write',

    '/takeover':                      'takeover:read',
    '/api/takeover/results':          'takeover:read',

    '/dangling-dns':                  'dangling_dns:read',
    '/api/dangling-dns':              'dangling_dns:read',
    '/api/dangling-dns/update':       'dangling_dns:write',

    '/ai':                            'ai:read',
    '/api/ai/status':                 'ai:read',
    '/api/ai/memory':                 'ai:read',
    '/api/ai/analyze-finding':        'ai:write',
    '/api/ai/summarize-scan':         'ai:write',
    '/api/ai/chat':                   'ai:write',

    '/settings':                      'settings:read',
    '/api/webhooks':                  {'GET': 'settings:read', 'POST': 'settings:write'},
    '/api/schedules':                 {'GET': 'settings:read', 'POST': 'settings:write'},

    '/tool-export':                   'tool_export:read',
    '/api/export/tools':              'tool_export:read',
    '/api/export/tools-by-targets':   'tool_export:read',
    '/api/export/all-tools-csv':      'tool_export:read',
    '/api/export/all-tools-xlsx':     'tool_export:read',

    '/profiles':                      'profiles:read',
    '/api/audit-profiles':            {'GET': 'profiles:read', 'POST': 'profiles:write'},
    '/api/admin/api-keys':            {'GET': 'settings:read', 'POST': 'settings:write'},

    '/quarterly-audit':               'quarterly_audit:read',
    '/api/audit-reports':             'quarterly_audit:read',
    '/api/export/quarterly-audit':    'quarterly_audit:write',
}

# (regex, function:level or {method: function:level}, profile_scoped)
# profile_scoped=True means the first regex group captures a profile_id that
# must additionally be checked against the caller's role.profile_access.
DYNAMIC_RULES = [
    (r'^/api/scan/[^/]+/findings/\d+/status$',      'findings:write',   False),
    (r'^/api/scan/[^/]+/findings$',                 'dashboard:read',   False),
    (r'^/api/scan/[^/]+/log$',                       'dashboard:read',   False),
    (r'^/api/scan/[^/]+/stop$',                      'new_scan:execute', False),
    (r'^/api/scan/[^/]+$',                            'dashboard:read',   False),

    (r'^/api/bulk-scan/[^/]+/status$',                'new_scan:read',    False),
    (r'^/api/bulk-scan/[^/]+/stop$',                  'new_scan:execute', False),
    (r'^/api/bulk-scan/[^/]+/resume$',                'new_scan:execute', False),
    (r'^/api/bulk-scan/[^/]+/add-targets$',           'new_scan:write',   False),
    (r'^/api/bulk-scan/[^/]+/delete$',                'new_scan:write',   False),

    (r'^/reports/.+$',                                'reports:read',     False),
    (r'^/api/reports/.+/download-csv/.+$',            'reports:read',     False),

    (r'^/api/visualizations/.+/findings$',            'visualizations:read', False),
    (r'^/api/visualizations/.+/export/[^/]+$',        'visualizations:read', False),

    (r'^/api/ai/scan-analysis/[^/]+$',                'ai:read',          False),
    (r'^/api/ai/attack-paths/[^/]+$',                 'ai:read',          False),
    (r'^/api/ai/memory/.+$',        {'GET': 'ai:read', 'DELETE': 'ai:write'}, False),

    (r'^/api/app-logs/export/[^/]+$',                 'app_logs:read',    False),

    (r'^/api/webhooks/[^/]+$',                        'settings:write',   False),
    (r'^/api/schedules/[^/]+$',                       'settings:write',   False),

    (r'^/api/export/tool-csv/[^/]+$',                 'tool_export:read', False),
    (r'^/api/export/tool-csv-by-targets/[^/]+$',      'tool_export:read', False),
    (r'^/api/export/tool-xlsx/[^/]+$',                'tool_export:read', False),

    (r'^/profiles/([^/]+)/export$',                   'profiles:read',    True),
    (r'^/api/audit-profiles/([^/]+)/close$',           'profiles:write',  True),
    (r'^/api/audit-profiles/([^/]+)/reopen$',          'profiles:write',  True),
    (r'^/api/audit-profiles/([^/]+)/summary$',         'profiles:read',   True),
    (r'^/api/audit-profiles/([^/]+)$',                 'profiles:write',  True),

    (r'^/api/audit-reports/download/.+$',              'quarterly_audit:read', False),
]
_DYNAMIC_RULES_COMPILED = [(re.compile(p), lvl, scoped) for p, lvl, scoped in DYNAMIC_RULES]

# Paths that never go through the gate at all (assets needed to even render
# the login page, plus the realtime transport).
_PUBLIC_PREFIXES = ('/static/', '/socket.io')
# === bughunter_addon public-paths v1 begin === #
_PUBLIC_PREFIXES = _PUBLIC_PREFIXES + (
    '/hunter/api/agent/',    # agent-facing bearer-authed endpoints
    '/hunter/public/',       # installer + agent tarball (no secrets served)
)
# === bughunter_addon public-paths v1 end === #
_PUBLIC_EXACT = {'/login', '/logout', '/favicon.ico', '/api/webhook/scan'}


# ---------------------------------------------------------------------------
# JSON storage helpers
# ---------------------------------------------------------------------------
def _load_json(path: Path, default):
    if not path.exists():
        return default
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


def _save_json(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + '.tmp')
    with open(tmp, 'w') as f:
        json.dump(data, f, indent=2)
    tmp.replace(path)


def _load_users():
    return _load_json(_USERS_FILE, [])


def _save_users(users):
    _save_json(_USERS_FILE, users)


def _load_roles():
    return _load_json(_ROLES_FILE, [])


def _save_roles(roles):
    _save_json(_ROLES_FILE, roles)


def _load_audit_profiles():
    return _load_json(_AUDIT_PROFILES_FILE, [])


# ---------------------------------------------------------------------------
# Seeding — creates the Administrator role + an initial admin account the
# first time the app runs with no users.json yet. Safe to call every boot.
# ---------------------------------------------------------------------------
def seed_defaults():
    with _LOCK:
        roles = _load_roles()
        if not any(r['id'] == ADMIN_ROLE_ID for r in roles):
            roles.append({
                'id': ADMIN_ROLE_ID,
                'name': 'Administrator',
                'is_admin': True,
                'permissions': {},
                'profile_access': ['all'],
            })
            _save_roles(roles)

        users = _load_users()
        if not users:
            initial_password = secrets.token_urlsafe(9)  # ~12 chars
            users.append({
                'id': 'u_admin',
                'username': 'admin',
                'password_hash': generate_password_hash(initial_password),
                'role_id': ADMIN_ROLE_ID,
                'active': True,
                'must_change_password': True,
            })
            _save_users(users)
            cred_note = _CONFIG_DIR / 'INITIAL_ADMIN_CREDENTIALS.txt'
            cred_note.write_text(
                f"Spybees initial admin login\nusername: admin\npassword: {initial_password}\n"
                f"(delete this file once you have logged in and changed the password)\n"
            )
            try:
                cred_note.chmod(0o600)
            except Exception:
                pass
            print(f"[auth] Created initial admin user 'admin' — password saved to {cred_note}")


# ---------------------------------------------------------------------------
# Lookups
# ---------------------------------------------------------------------------
def get_role(role_id):
    for r in _load_roles():
        if r['id'] == role_id:
            return r
    return None


def get_user_by_id(user_id):
    for u in _load_users():
        if u['id'] == user_id:
            return u
    return None


def get_user_by_username(username):
    username = (username or '').strip().lower()
    for u in _load_users():
        if u['username'].lower() == username:
            return u
    return None


def _current_user():
    if 'user_id' not in session:
        return None
    if not hasattr(g, '_spy_user_cache'):
        g._spy_user_cache = get_user_by_id(session['user_id'])
    return g._spy_user_cache


def has_permission(user, function_key, level):
    """True if user's role grants `level` on `function_key`. Admin always True."""
    if not user:
        return False
    role = get_role(user['role_id'])
    if not role:
        return False
    if role.get('is_admin'):
        return True
    perms = role.get('permissions', {}) or {}
    return bool(perms.get(function_key, {}).get(level))


def default_landing_page(user):
    """First page (in nav order) this user's role actually has read access to.
    Falls back to /account (always reachable) if the role grants nothing yet."""
    role = get_role(user['role_id']) if user else None
    if role and role.get('is_admin'):
        return '/'
    for key, _ in FUNCTIONS:
        if has_permission(user, key, 'read'):
            return FUNCTION_LANDING.get(key, '/')
    return '/account'


def can_access_profile(user, profile_id):
    role = get_role(user['role_id']) if user else None
    if not role:
        return False
    if role.get('is_admin'):
        return True
    access = role.get('profile_access', ['all'])
    return 'all' in access or profile_id in access


def _resolve_level(level_spec, method):
    """level_spec is 'func:level' or {method: 'func:level'}. Returns (func, level) or None."""
    if isinstance(level_spec, dict):
        entry = level_spec.get(method)
        if entry is None:
            return None
        level_spec = entry
    func, _, lvl = level_spec.partition(':')
    return func, lvl


def _match_route(path, method):
    """Returns (function_key, level, profile_id_or_None) or None if unmatched."""
    spec = STATIC_RULES.get(path)
    if spec is not None:
        resolved = _resolve_level(spec, method)
        if resolved:
            return resolved[0], resolved[1], None
        return None
    for regex, spec, scoped in _DYNAMIC_RULES_COMPILED:
        m = regex.match(path)
        if not m:
            continue
        resolved = _resolve_level(spec, method)
        if not resolved:
            return None
        profile_id = m.group(1) if scoped else None
        return resolved[0], resolved[1], profile_id
    return None


# ---------------------------------------------------------------------------
# Simple in-memory login-attempt throttle (per username)
# ---------------------------------------------------------------------------
_FAILS = {}  # username -> [count, locked_until_ts]
_FAIL_LOCK = threading.Lock()
_MAX_FAILS = 6
_LOCKOUT_SECONDS = 300


def _login_allowed(username):
    with _FAIL_LOCK:
        entry = _FAILS.get(username)
        if not entry:
            return True
        count, locked_until = entry
        if locked_until and time.time() < locked_until:
            return False
        return True


def _record_failure(username):
    with _FAIL_LOCK:
        count, _ = _FAILS.get(username, (0, 0))
        count += 1
        locked_until = time.time() + _LOCKOUT_SECONDS if count >= _MAX_FAILS else 0
        _FAILS[username] = (count, locked_until)


def _record_success(username):
    with _FAIL_LOCK:
        _FAILS.pop(username, None)


# ---------------------------------------------------------------------------
# Blueprint: login/logout + admin console APIs
# ---------------------------------------------------------------------------
bp = Blueprint('spy_auth', __name__, template_folder='templates')


@bp.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        existing = _current_user()
        if existing:
            return redirect(default_landing_page(existing))
        return render_template('login.html', error=None)

    username = (request.form.get('username') or '').strip()
    password = request.form.get('password') or ''

    if not _login_allowed(username.lower()):
        return render_template('login.html', error='Too many failed attempts. Try again in a few minutes.')

    user = get_user_by_username(username)
    if not user or not user.get('active', True) or not check_password_hash(user['password_hash'], password):
        _record_failure(username.lower())
        return render_template('login.html', error='Invalid username or password.')

    _record_success(username.lower())
    session.clear()
    session['user_id'] = user['id']
    # "Remember me" checked -> persistent cookie (PERMANENT_SESSION_LIFETIME).
    # Unchecked -> session cookie, cleared when the browser closes.
    session.permanent = bool(request.form.get('remember'))

    # A specific deep link (e.g. bounced from /findings) is honored as-is.
    # No specific target (or just "/") -> send them to the first page their
    # role can actually see, instead of always the dashboard.
    next_url = request.args.get('next')
    if not next_url or not next_url.startswith('/') or next_url in ('/', '/login'):
        next_url = default_landing_page(user)
    return redirect(next_url)


@bp.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('spy_auth.login'))


@bp.route('/account', methods=['GET', 'POST'])
def account():
    user = _current_user()
    if not user:
        return redirect(url_for('spy_auth.login'))
    error = None
    success = None
    if request.method == 'POST':
        current_pw = request.form.get('current_password') or ''
        new_pw = request.form.get('new_password') or ''
        confirm_pw = request.form.get('confirm_password') or ''
        if not check_password_hash(user['password_hash'], current_pw):
            error = 'Current password is incorrect.'
        elif len(new_pw) < 8:
            error = 'New password must be at least 8 characters.'
        elif new_pw != confirm_pw:
            error = 'New password and confirmation do not match.'
        else:
            with _LOCK:
                users = _load_users()
                for u in users:
                    if u['id'] == user['id']:
                        u['password_hash'] = generate_password_hash(new_pw)
                        u['must_change_password'] = False
                _save_users(users)
            success = 'Password updated.'
            user = get_user_by_id(user['id'])
    role = get_role(user['role_id'])
    return render_template('account.html', user=user, role=role, error=error, success=success)


def _require_admin():
    user = _current_user()
    if not user:
        return jsonify({'success': False, 'error': 'Not authenticated'}), 401
    role = get_role(user['role_id'])
    if not role or not role.get('is_admin'):
        return jsonify({'success': False, 'error': 'Admin access required'}), 403
    return None


@bp.route('/admin/access')
def admin_access_page():
    denied = _require_admin()
    if denied:
        return redirect(url_for('index'))
    roles = _load_roles()
    users = _load_users()
    profiles = _load_audit_profiles()
    return render_template('admin_access.html', roles=roles, users=users,
                            profiles=profiles, functions=FUNCTIONS, levels=LEVELS)


# ── Roles API ────────────────────────────────────────────────────────────
@bp.route('/api/admin/roles', methods=['GET', 'POST'])
def api_roles():
    denied = _require_admin()
    if denied:
        return denied
    if request.method == 'GET':
        return jsonify({'success': True, 'roles': _load_roles()})

    data = request.json or {}
    name = (data.get('name') or '').strip()
    if not name:
        return jsonify({'success': False, 'error': 'Role name is required'}), 400
    is_admin = bool(data.get('is_admin'))
    permissions = data.get('permissions') or {}
    profile_access = data.get('profile_access') or ['all']

    with _LOCK:
        roles = _load_roles()
        role_id = 'role_' + secrets.token_hex(6)
        roles.append({
            'id': role_id,
            'name': name,
            'is_admin': is_admin,
            'permissions': {} if is_admin else permissions,
            'profile_access': profile_access,
        })
        _save_roles(roles)
    return jsonify({'success': True, 'role_id': role_id})


@bp.route('/api/admin/roles/<role_id>', methods=['PATCH', 'DELETE'])
def api_role_detail(role_id):
    denied = _require_admin()
    if denied:
        return denied

    if role_id == ADMIN_ROLE_ID:
        return jsonify({'success': False, 'error': 'The built-in Administrator role cannot be modified or deleted'}), 400

    with _LOCK:
        roles = _load_roles()
        role = next((r for r in roles if r['id'] == role_id), None)
        if not role:
            return jsonify({'success': False, 'error': 'Role not found'}), 404

        if request.method == 'DELETE':
            if any(u['role_id'] == role_id for u in _load_users()):
                return jsonify({'success': False, 'error': 'Cannot delete a role that is still assigned to users'}), 400
            roles = [r for r in roles if r['id'] != role_id]
            _save_roles(roles)
            return jsonify({'success': True})

        data = request.json or {}
        if 'name' in data:
            role['name'] = (data['name'] or '').strip() or role['name']
        if 'is_admin' in data:
            role['is_admin'] = bool(data['is_admin'])
        if 'permissions' in data:
            role['permissions'] = data['permissions'] or {}
        if 'profile_access' in data:
            role['profile_access'] = data['profile_access'] or ['all']
        _save_roles(roles)
        return jsonify({'success': True, 'role': role})


# ── Users API ────────────────────────────────────────────────────────────
@bp.route('/api/admin/users', methods=['GET', 'POST'])
def api_users():
    denied = _require_admin()
    if denied:
        return denied
    if request.method == 'GET':
        users = [{k: v for k, v in u.items() if k != 'password_hash'} for u in _load_users()]
        return jsonify({'success': True, 'users': users})

    data = request.json or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    role_id = data.get('role_id') or ''
    if not username or not password or not role_id:
        return jsonify({'success': False, 'error': 'username, password and role_id are required'}), 400
    if len(password) < 8:
        return jsonify({'success': False, 'error': 'Password must be at least 8 characters'}), 400
    if not get_role(role_id):
        return jsonify({'success': False, 'error': 'Unknown role_id'}), 400

    with _LOCK:
        users = _load_users()
        if any(u['username'].lower() == username.lower() for u in users):
            return jsonify({'success': False, 'error': f'Username "{username}" already exists'}), 400
        user_id = 'u_' + secrets.token_hex(6)
        users.append({
            'id': user_id,
            'username': username,
            'password_hash': generate_password_hash(password),
            'role_id': role_id,
            'active': True,
            'must_change_password': True,
        })
        _save_users(users)
    return jsonify({'success': True, 'user_id': user_id})


@bp.route('/api/admin/users/<user_id>', methods=['PATCH', 'DELETE'])
def api_user_detail(user_id):
    denied = _require_admin()
    if denied:
        return denied
    current = _current_user()

    with _LOCK:
        users = _load_users()
        user = next((u for u in users if u['id'] == user_id), None)
        if not user:
            return jsonify({'success': False, 'error': 'User not found'}), 404

        if request.method == 'DELETE':
            if user_id == current['id']:
                return jsonify({'success': False, 'error': 'You cannot delete your own account'}), 400
            remaining_admins = [u for u in users if u['id'] != user_id and get_role(u['role_id']) and get_role(u['role_id']).get('is_admin') and u.get('active', True)]
            if get_role(user['role_id']) and get_role(user['role_id']).get('is_admin') and not remaining_admins:
                return jsonify({'success': False, 'error': 'Cannot delete the last active administrator'}), 400
            users = [u for u in users if u['id'] != user_id]
            _save_users(users)
            return jsonify({'success': True})

        data = request.json or {}
        if 'role_id' in data:
            if not get_role(data['role_id']):
                return jsonify({'success': False, 'error': 'Unknown role_id'}), 400
            user['role_id'] = data['role_id']
        if 'active' in data:
            if user_id == current['id'] and not data['active']:
                return jsonify({'success': False, 'error': 'You cannot deactivate your own account'}), 400
            user['active'] = bool(data['active'])
        if data.get('password'):
            if len(data['password']) < 8:
                return jsonify({'success': False, 'error': 'Password must be at least 8 characters'}), 400
            user['password_hash'] = generate_password_hash(data['password'])
            user['must_change_password'] = True
        _save_users(users)
        return jsonify({'success': True})


# ---------------------------------------------------------------------------
# Request gate
# ---------------------------------------------------------------------------
def _is_public(path):
    if path in _PUBLIC_EXACT:
        return True
    return any(path.startswith(p) for p in _PUBLIC_PREFIXES)


def _wants_json(path):
    return path.startswith('/api/')


def _gate():
    path = request.path
    method = request.method

    if method == 'OPTIONS' or _is_public(path):
        return None

    user = _current_user()

    if path.startswith('/admin/') or path.startswith('/api/admin/'):
        return None  # handled by _require_admin() inside each view

    # API key authentication (CI/CD, automation)
    if not user:
        raw_key = _api_key_from_request()
        if raw_key:
            key_record = verify_api_key(raw_key)
            if key_record:
                return None  # valid API key — full access to API routes
        if _wants_json(path):
            return jsonify({'success': False, 'error': 'Authentication required'}), 401
        return redirect(url_for('spy_auth.login', next=path))

    if not user.get('active', True):
        session.clear()
        if _wants_json(path):
            return jsonify({'success': False, 'error': 'Account disabled'}), 403
        return redirect(url_for('spy_auth.login'))

    role = get_role(user['role_id'])
    if role and role.get('is_admin'):
        return None  # full access

    match = _match_route(path, method)
    if match is None:
        return None  # unmapped route: any authenticated user may reach it

    function_key, level, profile_id = match
    if not has_permission(user, function_key, level):
        if _wants_json(path):
            return jsonify({'success': False, 'error': 'You do not have permission for this action'}), 403
        return render_template('access_denied.html'), 403

    if profile_id is not None and not can_access_profile(user, profile_id):
        if _wants_json(path):
            return jsonify({'success': False, 'error': 'You do not have access to this profile'}), 403
        return render_template('access_denied.html'), 403

    return None


def _filter_audit_profiles_response(response):
    """Scope the /api/audit-profiles list GET to the caller's profile_access."""
    if request.path != '/api/audit-profiles' or request.method != 'GET':
        return response
    user = _current_user()
    if not user:
        return response
    role = get_role(user['role_id'])
    if not role or role.get('is_admin'):
        return response
    access = role.get('profile_access', ['all'])
    if 'all' in access:
        return response
    if response.mimetype != 'application/json':
        return response
    try:
        payload = response.get_json()
    except Exception:
        return response
    if not isinstance(payload, dict) or 'profiles' not in payload:
        return response
    payload['profiles'] = [p for p in payload['profiles'] if p.get('id') in access]
    response.set_data(json.dumps(payload))
    return response


# ---------------------------------------------------------------------------
# Template context
# ---------------------------------------------------------------------------
def _template_context():
    user = _current_user()
    if not user:
        return {'spy_user': None, 'spy_can': lambda *a, **k: False, 'spy_is_admin': False}

    role = get_role(user['role_id'])
    is_admin = bool(role and role.get('is_admin'))

    def _can(function_key, level='read'):
        return has_permission(user, function_key, level)

    return {
        'spy_user': {'username': user['username'], 'role_name': role['name'] if role else '—'},
        'spy_can': _can,
        'spy_is_admin': is_admin,
    }


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------
def init_auth(app):
    # Applies only when "Remember me" was checked at login (session.permanent=True);
    # an unchecked login uses a plain session cookie that expires when the browser closes.
    app.config.setdefault('PERMANENT_SESSION_LIFETIME', timedelta(days=30))
    app.config.setdefault('SESSION_COOKIE_HTTPONLY', True)
    app.config.setdefault('SESSION_COOKIE_SAMESITE', 'Lax')
    app.config.setdefault('WTF_CSRF_TIME_LIMIT', None)
    seed_defaults()
    _seed_api_keys()
    app.register_blueprint(bp)
    app.before_request(_gate)
    app.after_request(_add_security_headers)
    app.after_request(_filter_audit_profiles_response)
    app.context_processor(_template_context)


def _add_security_headers(response):
    """Attach security headers to every response."""
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'geolocation=(), microphone=(), camera=()')
    return response


# ---------------------------------------------------------------------------
# API Key management  (CI/CD + automation use)
# ---------------------------------------------------------------------------
_API_KEYS_FILE = _CONFIG_DIR / 'api_keys.json'


def _load_api_keys():
    return _load_json(_API_KEYS_FILE, [])


def _save_api_keys(keys):
    _save_json(_API_KEYS_FILE, keys)


def _seed_api_keys():
    """No-op seed — api_keys.json is created empty on first run."""
    if not _API_KEYS_FILE.exists():
        _save_api_keys([])


def verify_api_key(raw_key: str):
    """Return the api_key record if raw_key is valid and active, else None."""
    for entry in _load_api_keys():
        if entry.get('active') and entry.get('key') == raw_key:
            return entry
    return None


def _api_key_from_request():
    """Extract API key from X-API-Key header or ?api_key= query param."""
    return (
        request.headers.get('X-API-Key')
        or request.headers.get('Authorization', '').removeprefix('Bearer ').strip()
        or request.args.get('api_key', '')
    )


@bp.route('/api/admin/api-keys', methods=['GET', 'POST'])
def api_keys():
    denied = _require_admin()
    if denied:
        return denied
    if request.method == 'GET':
        keys = [{k: v for k, v in e.items() if k != 'key'} for e in _load_api_keys()]
        return jsonify({'success': True, 'api_keys': keys})

    data = request.json or {}
    label = (data.get('label') or '').strip()
    if not label:
        return jsonify({'success': False, 'error': 'label is required'}), 400
    raw_key = 'sb_' + secrets.token_hex(24)
    with _LOCK:
        keys = _load_api_keys()
        keys.append({
            'id': 'ak_' + secrets.token_hex(6),
            'label': label,
            'key': raw_key,
            'active': True,
            'created': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        })
        _save_api_keys(keys)
    return jsonify({'success': True, 'key': raw_key,
                    'note': 'Store this key securely — it will not be shown again.'})


@bp.route('/api/admin/api-keys/<key_id>', methods=['DELETE'])
def api_key_delete(key_id):
    denied = _require_admin()
    if denied:
        return denied
    with _LOCK:
        keys = _load_api_keys()
        keys = [k for k in keys if k['id'] != key_id]
        _save_api_keys(keys)
    return jsonify({'success': True})
