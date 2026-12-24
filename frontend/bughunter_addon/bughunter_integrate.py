#!/usr/bin/env python3
"""Idempotent integration of BugHunter into the Spybees dashboard.

Edits exactly two files:
    frontend/web/app.py           — registers the Flask Blueprint
    frontend/web/templates/base.html — adds a sidebar link under Profile Management

Both edits are wrapped in `bughunter_addon` markers so uninstall is trivial.
If an edit's anchor can't be found, the script aborts WITHOUT modifying that
file — Spybees stays exactly as it was.

Usage:
    python3 bughunter_integrate.py install
    python3 bughunter_integrate.py uninstall
    python3 bughunter_integrate.py status
"""
from __future__ import annotations

import pathlib
import re
import shutil
import sys

FRONTEND = pathlib.Path("/Users/macops/AuditvaptAuto/HexaVault/frontend")
APP_PY = FRONTEND / "web" / "app.py"
BASE_HTML = FRONTEND / "web" / "templates" / "base.html"
PROFILES_HTML = FRONTEND / "web" / "templates" / "audit_profiles.html"
DASHBOARD_HTML = FRONTEND / "web" / "templates" / "dashboard.html"

APP_BEGIN = "# === bughunter_addon begin (auto-inserted; safe to remove with the add-on) ==="
APP_END   = "# === bughunter_addon end ==="
APP_SNIPPET = f"""
{APP_BEGIN}
try:
    from bughunter_addon.web import register_bughunter
    register_bughunter(app)
except Exception as _bh_err:
    import sys as _bh_sys
    print(f"[bughunter] add-on NOT loaded: {{_bh_err}}", file=_bh_sys.stderr)
{APP_END}
""".rstrip() + "\n"

NAV_BEGIN = "{# === bughunter_addon nav v5 begin === #}"
NAV_END   = "{# === bughunter_addon nav v5 end === #}"
# v3 adds a collapsible submenu with all Hunting sub-tabs. Click "Hunting"
# → the chevron toggles. Auto-expanded when the user is already on /hunter.
NAV_SNIPPET = f"""        {NAV_BEGIN}
        {{% if spy_can('ai') %}}
        <a href="/hunter"
           onclick="var p=this.parentNode; if(window.location.pathname.startsWith('/hunter')){{event.preventDefault();p.querySelector('.bh-submenu').classList.toggle('bh-open');var c=this.querySelector('.bh-caret');if(c)c.style.transform=p.querySelector('.bh-submenu').classList.contains('bh-open')?'rotate(180deg)':'rotate(0deg)';}}"
           class="{{% if request.path.startswith('/hunter') %}}active{{% endif %}}"
           style="display:flex;align-items:center;justify-content:space-between;">
            <span style="display:inline-flex;align-items:center;gap:12px;"><i class="bi bi-crosshair"></i> Hunting</span>
            <i class="bi bi-chevron-down bh-caret" style="font-size:10px;opacity:.6;transition:transform .15s;{{% if request.path.startswith('/hunter') %}}transform:rotate(180deg);{{% endif %}}"></i>
        </a>
        <div class="bh-submenu {{% if request.path.startswith('/hunter') %}}bh-open{{% endif %}}"
             style="display:none;margin:2px 0 6px 10px;border-left:1px solid rgba(255,255,255,.08);padding-left:4px;">
            <a href="/hunter#overview" style="padding:7px 16px;font-size:13px;color:rgba(255,255,255,.55);display:flex;align-items:center;gap:10px;text-decoration:none;border-radius:0 6px 6px 0;margin:1px 8px 1px 0;"><i class="bi bi-house-door" style="font-size:13px;width:16px;text-align:center;"></i> Overview</a>
            <a href="/hunter#health" style="padding:7px 16px;font-size:13px;color:rgba(255,255,255,.55);display:flex;align-items:center;gap:10px;text-decoration:none;border-radius:0 6px 6px 0;margin:1px 8px 1px 0;"><i class="bi bi-heart-pulse" style="font-size:13px;width:16px;text-align:center;"></i> Health</a>
            <a href="/hunter#stats" style="padding:7px 16px;font-size:13px;color:rgba(255,255,255,.55);display:flex;align-items:center;gap:10px;text-decoration:none;border-radius:0 6px 6px 0;margin:1px 8px 1px 0;"><i class="bi bi-bar-chart" style="font-size:13px;width:16px;text-align:center;"></i> Stats</a>
            <a href="/hunter#analyze" style="padding:7px 16px;font-size:13px;color:rgba(255,255,255,.55);display:flex;align-items:center;gap:10px;text-decoration:none;border-radius:0 6px 6px 0;margin:1px 8px 1px 0;"><i class="bi bi-cpu" style="font-size:13px;width:16px;text-align:center;"></i> AI Analyze</a>
            <a href="/hunter#triage" style="padding:7px 16px;font-size:13px;color:rgba(255,255,255,.55);display:flex;align-items:center;gap:10px;text-decoration:none;border-radius:0 6px 6px 0;margin:1px 8px 1px 0;"><i class="bi bi-clipboard2-pulse" style="font-size:13px;width:16px;text-align:center;"></i> Triage</a>
            <a href="/hunter#chat" style="padding:7px 16px;font-size:13px;color:rgba(255,255,255,.55);display:flex;align-items:center;gap:10px;text-decoration:none;border-radius:0 6px 6px 0;margin:1px 8px 1px 0;"><i class="bi bi-chat-dots" style="font-size:13px;width:16px;text-align:center;"></i> Chat</a>
            <a href="/hunter#history" style="padding:7px 16px;font-size:13px;color:rgba(255,255,255,.55);display:flex;align-items:center;gap:10px;text-decoration:none;border-radius:0 6px 6px 0;margin:1px 8px 1px 0;"><i class="bi bi-clock-history" style="font-size:13px;width:16px;text-align:center;"></i> History</a>
            <a href="/hunter#timeline" style="padding:7px 16px;font-size:13px;color:rgba(255,255,255,.55);display:flex;align-items:center;gap:10px;text-decoration:none;border-radius:0 6px 6px 0;margin:1px 8px 1px 0;"><i class="bi bi-collection" style="font-size:13px;width:16px;text-align:center;"></i> All Issues</a>
            <a href="/hunter#settings" style="padding:7px 16px;font-size:13px;color:rgba(255,255,255,.55);display:flex;align-items:center;gap:10px;text-decoration:none;border-radius:0 6px 6px 0;margin:1px 8px 1px 0;"><i class="bi bi-gear" style="font-size:13px;width:16px;text-align:center;"></i> Settings</a>
        </div>
        <style>.wb-sidebar .bh-submenu.bh-open{{display:block !important;}} .wb-sidebar .bh-submenu a:hover{{background:var(--sidebar-hover) !important;color:#fff !important;}}</style>
        {{% endif %}}
        {NAV_END}
"""
# Legacy markers — kept so `uninstall` can still clean up v1/v2/v3 installs.
_NAV_BEGIN_LEGACY = "{# === bughunter_addon nav begin === #}"
_NAV_END_LEGACY   = "{# === bughunter_addon nav end === #}"
_NAV_BEGIN_V2 = "{# === bughunter_addon nav v2 begin === #}"
_NAV_END_V2   = "{# === bughunter_addon nav v2 end === #}"
_NAV_BEGIN_V3 = "{# === bughunter_addon nav v3 begin === #}"
_NAV_END_V3   = "{# === bughunter_addon nav v3 end === #}"
_NAV_BEGIN_V4 = "{# === bughunter_addon nav v4 begin === #}"
_NAV_END_V4   = "{# === bughunter_addon nav v4 end === #}"


# ── helpers ───────────────────────────────────────────────────────────────

def _read(p: pathlib.Path) -> str:
    return p.read_text(encoding="utf-8")


def _write(p: pathlib.Path, content: str) -> None:
    p.write_text(content, encoding="utf-8")


def _backup_once(p: pathlib.Path, suffix: str = ".pre-bughunter-backup") -> pathlib.Path:
    """Backup once and only once. Never overwrites an existing backup."""
    bk = p.with_name(p.name + suffix)
    if not bk.exists():
        shutil.copy2(p, bk)
    return bk


def _has_marker(text: str, begin: str) -> bool:
    return begin in text


# ── app.py edit ───────────────────────────────────────────────────────────

APP_ANCHOR_RE = re.compile(r"^(\s*auth\.init_auth\(app\)\s*)$", re.MULTILINE)


def _edit_app_py(install: bool) -> str:
    """Returns one of: 'added' | 'already-present' | 'removed' | 'not-present' | 'anchor-missing'."""
    text = _read(APP_PY)
    has = _has_marker(text, APP_BEGIN)

    if install:
        if has:
            return "already-present"
        if not APP_ANCHOR_RE.search(text):
            return "anchor-missing"
        _backup_once(APP_PY)
        new = APP_ANCHOR_RE.sub(r"\1\n" + APP_SNIPPET.rstrip("\n"), text, count=1)
        _write(APP_PY, new)
        return "added"
    else:
        if not has:
            return "not-present"
        _backup_once(APP_PY)
        pattern = re.compile(
            r"\n?" + re.escape(APP_BEGIN) + r".*?" + re.escape(APP_END) + r"\n?",
            re.DOTALL,
        )
        new, n = pattern.subn("", text, count=1)
        if n == 0:
            return "not-present"
        _write(APP_PY, new)
        return "removed"


# ── base.html edit ────────────────────────────────────────────────────────
# Anchor: the exact `{% endif %}` that closes the Profile Management block.
# We identify it by looking for the Profile Management <a> tag and matching
# the next `{% endif %}` on its own line.

PROFILES_BLOCK_RE = re.compile(
    r"(\{%\s*if\s+spy_can\('profiles'\)\s*%\}"      # opening
    r".*?</a>\s*"                                   # body must include </a>
    r"\{%\s*endif\s*%\})",                           # outer closing endif
    re.DOTALL,
)


# ── audit_profiles.html edit (Brief AI button per profile card) ──────────
# Anchor: the exact `<a href="/findings?audit_profile_id=${p.id}">…Findings</a>`
# block that the JS template renders. We insert our button AFTER it.

PCARD_BEGIN = "<!-- === bughunter_addon profile-btn v4 begin === -->"
PCARD_END   = "<!-- === bughunter_addon profile-btn v4 end === -->"
PCARD_SNIPPET = f"""
                {PCARD_BEGIN}
                <a href="/hunter?profile_id=${{p.id}}&autorun=1#analyze" class="pcw-btn"
                   title="Run Hunter brief on this profile (Foundation-Sec-8B)">
                    <i class="bi bi-magic"></i> Brief AI
                </a>
                {PCARD_END}"""
_PCARD_BEGIN_V2 = "<!-- === bughunter_addon profile-btn v2 begin === -->"
_PCARD_END_V2   = "<!-- === bughunter_addon profile-btn v2 end === -->"
_PCARD_BEGIN_V3 = "<!-- === bughunter_addon profile-btn v3 begin === -->"
_PCARD_END_V3   = "<!-- === bughunter_addon profile-btn v3 end === -->"

# Legacy marker names — kept so `uninstall` can still clean up old installs.
_PCARD_BEGIN_LEGACY = "<!-- === bughunter_addon profile-btn begin === -->"
_PCARD_END_LEGACY   = "<!-- === bughunter_addon profile-btn end === -->"

PCARD_ANCHOR_RE = re.compile(
    r'(<a\s+href="/findings\?audit_profile_id=\$\{p\.id\}"[^>]*>'
    r'\s*<i[^>]*></i>\s*Findings\s*</a>)',
    re.IGNORECASE,
)


def _edit_profiles_html(install: bool) -> str:
    if not PROFILES_HTML.exists():
        return "file-missing"
    text = _read(PROFILES_HTML)
    has = _has_marker(text, PCARD_BEGIN)
    has_legacy = _has_marker(text, _PCARD_BEGIN_LEGACY)

    if install:
        # Scrub any legacy block first so we never end up with two buttons.
        if has_legacy:
            _backup_once(PROFILES_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(_PCARD_BEGIN_LEGACY) + r".*?"
                + re.escape(_PCARD_END_LEGACY) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            _write(PROFILES_HTML, text)
        # Also scrub v2 block (previous "Run BugHunter brief" label).
        if _has_marker(text, _PCARD_BEGIN_V2):
            _backup_once(PROFILES_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(_PCARD_BEGIN_V2) + r".*?"
                + re.escape(_PCARD_END_V2) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            _write(PROFILES_HTML, text)
        # Also scrub v3 block (used /bughunter URL; v4 uses /hunter).
        if _has_marker(text, _PCARD_BEGIN_V3):
            _backup_once(PROFILES_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(_PCARD_BEGIN_V3) + r".*?"
                + re.escape(_PCARD_END_V3) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            _write(PROFILES_HTML, text)
        if has:
            return "already-present"
        if not PCARD_ANCHOR_RE.search(text):
            return "anchor-missing"
        _backup_once(PROFILES_HTML)
        new = PCARD_ANCHOR_RE.sub(r"\1" + PCARD_SNIPPET, text, count=1)
        _write(PROFILES_HTML, new)
        return "added"
    else:
        removed = False
        if has:
            _backup_once(PROFILES_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(PCARD_BEGIN) + r".*?"
                + re.escape(PCARD_END) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            removed = True
        if has_legacy:
            _backup_once(PROFILES_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(_PCARD_BEGIN_LEGACY) + r".*?"
                + re.escape(_PCARD_END_LEGACY) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            removed = True
        if removed:
            _write(PROFILES_HTML, text)
            return "removed"
        return "not-present"


# ── dashboard.html edit (BH button in Recent Scans actions) ──────────────
# Anchor: the existing AI button in the Recent Scans row. We insert a new
# `<a>` BH button right after it, preserving the AI button.

DASH_BEGIN = "<!-- === bughunter_addon dash-btn v3 begin === -->"
DASH_END   = "<!-- === bughunter_addon dash-btn v3 end === -->"
DASH_SNIPPET = f"""
                            {DASH_BEGIN}
                            <a href="/hunter?target={{{{ scan.report_dir|basename }}}}&autorun=1#triage"
                               class="btn-wb btn-wb-sm btn-wb-outline"
                               title="Deep triage with on-prem Foundation-Sec-8B"
                               style="border-color:rgba(124,58,237,.5);color:#a78bfa;">
                                <i class="bi bi-crosshair"></i> Hunt
                            </a>
                            {DASH_END}"""
_DASH_BEGIN_LEGACY = "<!-- === bughunter_addon dash-btn begin === -->"
_DASH_END_LEGACY   = "<!-- === bughunter_addon dash-btn end === -->"
_DASH_BEGIN_V2 = "<!-- === bughunter_addon dash-btn v2 begin === -->"
_DASH_END_V2   = "<!-- === bughunter_addon dash-btn v2 end === -->"

DASH_ANCHOR_RE = re.compile(
    r'(<button\s+class="btn-wb\s+btn-wb-sm\s+btn-wb-outline"\s*'
    r'id="ai-btn-\{\{\s*scan\.id\s*\}\}"'
    r'.*?</button>)',
    re.DOTALL,
)


def _edit_dashboard_html(install: bool) -> str:
    if not DASHBOARD_HTML.exists():
        return "file-missing"
    text = _read(DASHBOARD_HTML)
    has = _has_marker(text, DASH_BEGIN)
    has_legacy = _has_marker(text, _DASH_BEGIN_LEGACY)

    if install:
        # Scrub legacy "BH" button if present (v1 → v2 rename to "Hunt")
        if has_legacy:
            _backup_once(DASHBOARD_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(_DASH_BEGIN_LEGACY) + r".*?"
                + re.escape(_DASH_END_LEGACY) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            _write(DASHBOARD_HTML, text)
        # Scrub v2 if present (v2 used /bughunter URL; v3 uses /hunter)
        if _has_marker(text, _DASH_BEGIN_V2):
            _backup_once(DASHBOARD_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(_DASH_BEGIN_V2) + r".*?"
                + re.escape(_DASH_END_V2) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            _write(DASHBOARD_HTML, text)
        if has:
            return "already-present"
        if not DASH_ANCHOR_RE.search(text):
            return "anchor-missing"
        _backup_once(DASHBOARD_HTML)
        new = DASH_ANCHOR_RE.sub(r"\1" + DASH_SNIPPET, text, count=1)
        _write(DASHBOARD_HTML, new)
        return "added"
    else:
        removed = False
        if has:
            _backup_once(DASHBOARD_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(DASH_BEGIN) + r".*?" + re.escape(DASH_END) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            removed = True
        if has_legacy:
            _backup_once(DASHBOARD_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(_DASH_BEGIN_LEGACY) + r".*?"
                + re.escape(_DASH_END_LEGACY) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            removed = True
        if removed:
            _write(DASHBOARD_HTML, text)
            return "removed"
        return "not-present"


def _edit_base_html(install: bool) -> str:
    text = _read(BASE_HTML)
    has = _has_marker(text, NAV_BEGIN)
    has_legacy = _has_marker(text, _NAV_BEGIN_LEGACY)

    if install:
        # Scrub legacy "Bug Hunter" nav if present (v1 → v2 → v3 history)
        if has_legacy:
            _backup_once(BASE_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(_NAV_BEGIN_LEGACY) + r".*?"
                + re.escape(_NAV_END_LEGACY) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            _write(BASE_HTML, text)
        # Scrub v2 if present
        if _has_marker(text, _NAV_BEGIN_V2):
            _backup_once(BASE_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(_NAV_BEGIN_V2) + r".*?"
                + re.escape(_NAV_END_V2) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            _write(BASE_HTML, text)
        # Scrub v3 if present (v3 used /bughunter URLs; v4+ uses /hunter)
        if _has_marker(text, _NAV_BEGIN_V3):
            _backup_once(BASE_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(_NAV_BEGIN_V3) + r".*?"
                + re.escape(_NAV_END_V3) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            _write(BASE_HTML, text)
        # Scrub v4 if present (v4 didn't include History sub-item; v5 does)
        if _has_marker(text, _NAV_BEGIN_V4):
            _backup_once(BASE_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(_NAV_BEGIN_V4) + r".*?"
                + re.escape(_NAV_END_V4) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            _write(BASE_HTML, text)
        if has:
            return "already-present"
        m = PROFILES_BLOCK_RE.search(text)
        if not m:
            return "anchor-missing"
        _backup_once(BASE_HTML)
        start, end = m.span()
        new = text[:end] + "\n" + NAV_SNIPPET + text[end:]
        _write(BASE_HTML, new)
        return "added"
    else:
        removed = False
        if has:
            _backup_once(BASE_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(NAV_BEGIN) + r".*?" + re.escape(NAV_END) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            removed = True
        if has_legacy:
            _backup_once(BASE_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(_NAV_BEGIN_LEGACY) + r".*?"
                + re.escape(_NAV_END_LEGACY) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            removed = True
        if _has_marker(text, _NAV_BEGIN_V2):
            _backup_once(BASE_HTML)
            text = re.sub(
                r"\n?\s*" + re.escape(_NAV_BEGIN_V2) + r".*?"
                + re.escape(_NAV_END_V2) + r"\n?",
                "", text, count=1, flags=re.DOTALL,
            )
            removed = True
        if removed:
            _write(BASE_HTML, text)
            return "removed"
        return "not-present"


# ── commands ──────────────────────────────────────────────────────────────

def cmd_status() -> int:
    text_app  = _read(APP_PY)         if APP_PY.exists()         else ""
    text_html = _read(BASE_HTML)      if BASE_HTML.exists()      else ""
    text_prof = _read(PROFILES_HTML)  if PROFILES_HTML.exists()  else ""
    text_dash = _read(DASHBOARD_HTML) if DASHBOARD_HTML.exists() else ""
    def _y(b): return "YES" if b else "NO "
    print(f"app.py            bughunter hook   : {_y(_has_marker(text_app, APP_BEGIN))}")
    print(f"base.html         sidebar nav      : {_y(_has_marker(text_html, NAV_BEGIN))}")
    print(f"audit_profiles    Brief AI btn (v2): {_y(_has_marker(text_prof, PCARD_BEGIN))}")
    print(f"audit_profiles    Brief AI btn (v1): {_y(_has_marker(text_prof, _PCARD_BEGIN_LEGACY))}")
    print(f"dashboard.html    BH triage btn    : {_y(_has_marker(text_dash, DASH_BEGIN))}")
    return 0


def cmd_install() -> int:
    for p in (APP_PY, BASE_HTML):
        if not p.exists():
            print(f"ERROR: expected file not found: {p}", file=sys.stderr)
            return 2

    r1 = _edit_app_py(True)
    r2 = _edit_base_html(True)
    r3 = _edit_profiles_html(True)
    r4 = _edit_dashboard_html(True)
    print(f"app.py           : {r1}")
    print(f"base.html        : {r2}")
    print(f"audit_profiles   : {r3}")
    print(f"dashboard.html   : {r4}")

    if r1 == "anchor-missing" or r2 == "anchor-missing":
        print(
            "ERROR: could not find the expected anchor in app.py or base.html. "
            "Nothing written for that file. Check Spybees hasn't diverged.",
            file=sys.stderr,
        )
        return 3
    for name, r in (("audit_profiles", r3), ("dashboard", r4)):
        if r == "anchor-missing":
            print(
                f"WARNING: {name}.html anchor missing. "
                "Core add-on still installed; this optional button will not appear.",
                file=sys.stderr,
            )
    return 0


def cmd_uninstall() -> int:
    r1 = _edit_app_py(False)
    r2 = _edit_base_html(False)
    r3 = _edit_profiles_html(False)
    r4 = _edit_dashboard_html(False)
    print(f"app.py           : {r1}")
    print(f"base.html        : {r2}")
    print(f"audit_profiles   : {r3}")
    print(f"dashboard.html   : {r4}")
    return 0


def cmd_reinstall() -> int:
    """Full uninstall then install — for forcing updates to existing marker
    blocks when the snippet inside has changed."""
    cmd_uninstall()
    return cmd_install()


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in ("install", "uninstall", "status", "reinstall"):
        print(__doc__)
        return 1
    return {
        "install":   cmd_install,
        "uninstall": cmd_uninstall,
        "status":    cmd_status,
        "reinstall": cmd_reinstall,
    }[sys.argv[1]]()


if __name__ == "__main__":
    sys.exit(main())
