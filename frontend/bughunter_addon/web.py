"""BugHunter Flask Blueprint — embedded in the Spybees dashboard.

Exposes a single page at `/bughunter` and JSON API under `/bughunter/api/*`.
All routes inherit authentication from Spybees' global `before_request` hook
(set up by `auth.init_auth(app)`), so unauthenticated users are redirected to
`/login` just like every other Spybees route.

This module imports nothing from Spybees itself — it talks only to the
`bughunter_addon` package (local LLM client + Spybees-report reader). If its
import or route registration fails, the wrapper in `app.py` catches the
exception and Spybees keeps running without BugHunter.
"""
from __future__ import annotations

import datetime as _dt
import re
import time
import traceback
from typing import Any, Optional
from urllib.parse import urlparse as _urlparse


def _urlparse_wrapper(u: str) -> str:
    """Return base URL (scheme + host) for a full URL — or empty if unparseable."""
    try:
        p = _urlparse(u if u.startswith(("http://", "https://")) else "https://" + u)
        if p.scheme and p.netloc:
            return f"{p.scheme}://{p.netloc}"
    except Exception:
        pass
    return ""

from flask import Blueprint, jsonify, make_response, render_template, request

from . import analyzer, authn, backfill, findings_db, hunter, llm, orchestrator, prompts, probes, scan_launcher, skills, verifier
# Optional modules — graceful import failure so Hunter still boots if deps
# aren't installed (e.g. Playwright pending `pip install` on the Mac).
try:
    from . import browser as _browser_mod
except Exception as _e:
    _browser_mod = None
try:
    from . import coverage as _coverage_mod
except Exception as _e:
    _coverage_mod = None
try:
    from . import injections as _injections_mod
except Exception as _e:
    _injections_mod = None
# Phase M→R→O→P→N→T → autonomous workflow modules
try:
    from . import rbac as _rbac_mod
except Exception: _rbac_mod = None
try:
    from . import business_logic as _bl_mod
except Exception: _bl_mod = None
try:
    from . import attack_paths as _attack_paths_mod
except Exception: _attack_paths_mod = None
try:
    from . import checkpoint as _checkpoint_mod
except Exception: _checkpoint_mod = None
try:
    from . import benchmark as _benchmark_mod
except Exception: _benchmark_mod = None
try:
    from . import skill_schema as _skill_schema_mod
except Exception: _skill_schema_mod = None
try:
    from . import vapt_report as _vapt_report_mod
except Exception: _vapt_report_mod = None
try:
    from . import excel_export as _excel_mod
except Exception: _excel_mod = None
try:
    from . import autovapt as _autovapt_mod
except Exception: _autovapt_mod = None
# Distributed-VAPT (client-side Playwright agent)
try:
    from . import agent_registry as _agent_registry_mod
except Exception: _agent_registry_mod = None
from .config import (
    BUGHUNTER_REPORTS_DIR,
    DEFAULT_MAX_REPORTS,
    DEFAULT_MIN_SEVERITY,
    SEVERITY_ORDER,
)
from .ingest import iter_reports, collect_summary, list_profiles


bp = Blueprint(
    "bughunter",
    __name__,
    url_prefix="/hunter",
    template_folder="templates",
)


# ── Page ─────────────────────────────────────────────────────────────────

@bp.route("/", methods=["GET"])
def index():
    return render_template("bughunter/index.html")


# ── API ──────────────────────────────────────────────────────────────────

def _bad(msg: str, code: int = 400):
    return jsonify({"ok": False, "error": msg}), code


def _ok(payload: dict[str, Any]):
    return jsonify({"ok": True, **payload})


# ── Skills library + persona (settings tab + chat commands) ─────────────

@bp.route("/api/skills", methods=["GET"])
def api_skills_list():
    """List every category + available levels + currently active + effort."""
    try:
        return _ok({
            "categories": skills.list_categories(),
            "active": skills.active_skills(),
            "effort": skills.effort_level(),
            "efforts": list(skills.VALID_EFFORTS),
        })
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/skills/effort", methods=["POST"])
def api_skill_set_effort():
    data = request.get_json(silent=True) or {}
    level = (data.get("level") or "").strip()
    try:
        current = skills.set_effort(level)
        return _ok({"effort": current})
    except ValueError as e:
        return _bad(str(e), 400)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/skills/<category>/<level>", methods=["GET"])
def api_skill_read(category, level):
    if not re.fullmatch(r"[a-z0-9_]+", category or ""):
        return _bad("invalid category", 400)
    if not re.fullmatch(r"[a-z]+", level or ""):
        return _bad("invalid level", 400)
    md = skills.get_skill_markdown(category, level)
    if md is None:
        return _bad("not found", 404)
    return _ok({"category": category, "level": level, "markdown": md})


@bp.route("/api/skills/<category>/<level>", methods=["PUT"])
def api_skill_write(category, level):
    data = request.get_json(silent=True) or {}
    markdown = data.get("markdown", "")
    try:
        result = skills.write_skill_markdown(category, level, markdown)
        return _ok(result)
    except ValueError as e:
        return _bad(str(e), 400)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/skills/categories", methods=["POST"])
def api_skill_create_category():
    data = request.get_json(silent=True) or {}
    cat = (data.get("category") or "").strip().lower()
    try:
        result = skills.create_category(
            cat,
            low=data.get("low") or "",
            medium=data.get("medium") or "",
            high=data.get("high") or "",
        )
        return _ok(result)
    except ValueError as e:
        return _bad(str(e), 400)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/skills/categories/<category>", methods=["DELETE"])
def api_skill_delete_category(category):
    try:
        result = skills.delete_category(category)
        return _ok(result)
    except ValueError as e:
        return _bad(str(e), 400)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/skills/activate", methods=["POST"])
def api_skill_activate():
    data = request.get_json(silent=True) or {}
    category = (data.get("category") or "").strip()
    level = (data.get("level") or "").strip() or None
    try:
        if level:
            skills.set_effort(level)
        current = skills.add_skill(category)
        return _ok({"active": current, "effort": skills.effort_level()})
    except ValueError as e:
        return _bad(str(e), 400)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/skills/deactivate", methods=["POST"])
def api_skill_deactivate():
    data = request.get_json(silent=True) or {}
    category = (data.get("category") or "").strip()
    try:
        current = skills.remove_skill(category)
        return _ok({"active": current})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/skills/clear", methods=["POST"])
def api_skills_clear():
    try:
        skills.clear_all_skills()
        return _ok({"active": {}})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


# Chat intents: add/remove/list skills AND set effort
_SKILL_CMD_RE = re.compile(
    r"^\s*(?P<verb>add|set|activate|enable|use|remove|deactivate|disable|clear|list|show)"
    r"\s+skill[s]?"
    r"(?:\s+(?P<target>.+))?\s*$",
    re.IGNORECASE,
)
_EFFORT_CMD_RE = re.compile(
    r"^\s*(?:set\s+)?(?:effort|level|depth|thinking)\s+"
    r"(?P<lvl>low|medium|med|high|fast|balanced|deep)\s*$",
    re.IGNORECASE,
)


# Inline tag detector — pull `#skill web_app`, `#persona api`, `#effort high`
# out of a longer prompt so users can set skills AND ask in ONE message.
# Both `#` and `@` are accepted as the tag sigil.
_INLINE_SKILL_RE = re.compile(
    r"[#@](?:skill|persona)s?\s+([a-z0-9_]+)",
    re.IGNORECASE,
)
_INLINE_EFFORT_RE = re.compile(
    r"[#@](?:effort|level|thinking|depth)\s+(low|medium|med|high|fast|balanced|deep)",
    re.IGNORECASE,
)
_INLINE_CLEAR_RE = re.compile(
    r"[#@]clear(?:\s+(?:skills?|personas?))?\b",
    re.IGNORECASE,
)


def _extract_inline_skill_tags(msg: str) -> tuple[str, dict]:
    """Pull inline #skill / #persona / #effort / #clear tags out of the
    message and apply them. Returns (stripped_message, applied_dict)."""
    if not msg or ("#" not in msg and "@" not in msg):
        return msg, {}
    applied: dict = {"skills_added": [], "effort": None, "cleared": False}

    # 1. Clear request first (so order doesn't matter)
    if _INLINE_CLEAR_RE.search(msg):
        skills.clear_all_skills()
        applied["cleared"] = True

    # 2. Effort
    em = _INLINE_EFFORT_RE.search(msg)
    if em:
        raw = em.group(1).lower()
        mapping = {"med": "medium", "fast": "low", "balanced": "medium", "deep": "high"}
        lvl = mapping.get(raw, raw)
        try:
            skills.set_effort(lvl)
            applied["effort"] = lvl
        except ValueError:
            pass

    # 3. Skills — potentially multiple
    for m in _INLINE_SKILL_RE.finditer(msg):
        cat = m.group(1).lower()
        try:
            skills.add_skill(cat)
            applied["skills_added"].append(cat)
        except ValueError:
            pass

    # 4. Strip the tags from the message so the LLM only sees the actual question
    stripped = _INLINE_SKILL_RE.sub("", msg)
    stripped = _INLINE_EFFORT_RE.sub("", stripped)
    stripped = _INLINE_CLEAR_RE.sub("", stripped)
    stripped = re.sub(r"\s+", " ", stripped).strip()
    return stripped, applied


def _handle_skill_command(msg: str) -> Optional[dict]:
    """Parse and apply a skill / effort command."""

    # ── effort shortcut: "set effort high" / "effort medium" / "thinking low" ─
    em = _EFFORT_CMD_RE.match(msg or "")
    if em:
        raw = em.group("lvl").lower()
        mapping = {"med": "medium", "fast": "low", "balanced": "medium", "deep": "high"}
        lvl = mapping.get(raw, raw)
        try:
            skills.set_effort(lvl)
        except ValueError as e:
            return {"answer": f"❌ {e}", "scope": "effort_err"}
        active = skills.active_skills() or ["(none)"]
        return {
            "answer": f"✅ Effort set to **{lvl.upper()}**.\n\n"
                      f"Active personas: `{', '.join(active)}`\n\n"
                      f"All LLM calls now use this effort. Low = faster + "
                      f"shorter, high = deeper + longer.",
            "scope": "effort_set",
        }

    m = _SKILL_CMD_RE.match(msg or "")
    if not m:
        return None
    verb = m.group("verb").lower()
    rest = (m.group("target") or "").strip()

    if verb in ("list", "show"):
        active = skills.active_skills()
        effort = skills.effort_level()
        cats = skills.list_categories()
        body = f"**Effort:** `{effort}`  (LOW=3yr fast · MEDIUM=6yr balanced · HIGH=10yr deep)\n\n"
        if active:
            body += f"**Active personas ({len(active)}):** " + \
                    ", ".join(f"`{c}`" for c in active) + "\n\n"
        else:
            body += "**No personas active.** Hunter uses its default system prompt.\n\n"
        body += "**Available personas:**\n"
        for c in cats:
            body += f"- `{c['category']}`\n"
        body += "\nCommands:\n"
        body += "- `add skill <category>` — activate a persona\n"
        body += "- `remove skill <category>` — deactivate\n"
        body += "- `set effort low|medium|high` — change thinking depth\n"
        body += "- `clear skills` — remove all personas"
        return {"answer": body, "scope": "skills_list"}

    if verb == "clear":
        skills.clear_all_skills()
        return {"answer": "✅ All personas cleared. Hunter uses the default prompt.",
                "scope": "skills_clear"}

    if verb in ("remove", "deactivate", "disable"):
        cat = rest.split()[0] if rest else ""
        if not cat:
            return {"answer": "Which persona to remove? e.g. `remove skill web_app`",
                    "scope": "skills_err"}
        active = skills.remove_skill(cat)
        return {"answer": f"✅ Removed `{cat}`.\n\nActive now: " +
                          (", ".join(f"`{c}`" for c in active) if active else "none"),
                "scope": "skills_remove"}

    # activate / add / set / enable / use
    parts = rest.split()
    if not parts:
        return {"answer": "Usage: `add skill <category>` "
                           "(e.g. `add skill web_app`). Also: `set effort high`.",
                "scope": "skills_err"}
    cat = parts[0]
    # Back-compat: `add skill X medium` — treat 2nd token as effort
    try:
        if len(parts) >= 2:
            skills.set_effort(parts[1])
        active = skills.add_skill(cat)
    except ValueError as e:
        return {"answer": f"❌ {e}", "scope": "skills_err"}
    return {"answer": f"✅ Activated `{cat}`.\n\n"
                      f"Active personas: " + ", ".join(f"`{c}`" for c in active) +
                      f"\nEffort: `{skills.effort_level()}`",
            "scope": "skills_add"}


# ── Settings — configurable LLM endpoint/model ──────────────────────────
import json
import json as _json
import os as _os
from . import config as _cfg


# ── Chat history browsing ───────────────────────────────────────────────

@bp.route("/api/chat/history", methods=["GET"])
def api_chat_history():
    """List saved chat log files (newest first) with metadata."""
    try:
        chats_dir = BUGHUNTER_REPORTS_DIR / "chats"
        if not chats_dir.is_dir():
            return _ok({"files": []})
        files = []
        for name in sorted(_os.listdir(chats_dir), reverse=True):
            if not name.endswith("_chats.md"):
                continue
            p = chats_dir / name
            try:
                stat = p.stat()
                files.append({
                    "name": name,
                    "path": str(p),
                    "size": stat.st_size,
                    "modified": _dt.datetime.fromtimestamp(stat.st_mtime).isoformat(timespec="seconds"),
                })
            except OSError:
                continue
        return _ok({"files": files, "dir": str(chats_dir)})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/chat/history/<path:name>", methods=["GET"])
def api_chat_history_file(name):
    """Return the raw markdown content of one saved chat log."""
    # Security: only allow files that literally match our naming pattern.
    if not re.fullmatch(r"\d{8}_chats\.md", name):
        return _bad("invalid chat file name", 400)
    chats_dir = BUGHUNTER_REPORTS_DIR / "chats"
    p = chats_dir / name
    if not p.is_file():
        return _bad("not found", 404)
    try:
        return _ok({"name": name, "content": p.read_text(encoding="utf-8")})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/settings", methods=["GET"])
def api_settings_get():
    try:
        try:
            data = _json.loads(_cfg.SETTINGS_FILE.read_text(encoding="utf-8"))
        except Exception:
            data = {}
        return _ok({
            "settings": data,
            "effective": {
                "llm_url":   _cfg.current_llm_url(),
                "llm_model": _cfg.current_llm_model(),
            },
            "defaults": {
                "llm_url":   _cfg._DEFAULT_LLM_URL,
                "llm_model": _cfg._DEFAULT_LLM_MODEL,
            },
            "settings_file": str(_cfg.SETTINGS_FILE),
        })
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/settings", methods=["POST"])
def api_settings_set():
    data = request.get_json(silent=True) or {}
    url = (data.get("llm_url") or "").strip()
    model = (data.get("llm_model") or "").strip()
    allowed_keys = {"llm_url", "llm_model"}
    if any(k for k in data.keys() if k not in allowed_keys):
        return _bad(f"only these keys may be set: {sorted(allowed_keys)}")
    try:
        try:
            current = _json.loads(_cfg.SETTINGS_FILE.read_text(encoding="utf-8"))
        except Exception:
            current = {}
        if "llm_url" in data:
            if url and not url.startswith(("http://", "https://")):
                return _bad("llm_url must start with http:// or https://")
            if url:
                current["llm_url"] = url
            else:
                current.pop("llm_url", None)
        if "llm_model" in data:
            if model:
                current["llm_model"] = model
            else:
                current.pop("llm_model", None)
        _cfg.SETTINGS_FILE.write_text(_json.dumps(current, indent=2), encoding="utf-8")
        return _ok({"settings": current, "effective": {
            "llm_url":   _cfg.current_llm_url(),
            "llm_model": _cfg.current_llm_model(),
        }})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


# ── Epic C: findings database ──────────────────────────────────────────

@bp.route("/api/findings/stats", methods=["GET"])
def api_findings_stats():
    try:
        findings_db.init_db()
        return _ok(findings_db.db_stats())
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/findings", methods=["GET"])
def api_findings_list():
    try:
        findings_db.init_db()
        items = findings_db.list_findings(
            target=request.args.get("target") or None,
            module=request.args.get("module") or None,
            severity=request.args.get("severity") or None,
            state=request.args.get("state") or None,
            profile_id=request.args.get("profile_id") or None,
            limit=int(request.args.get("limit", 100)),
            offset=int(request.args.get("offset", 0)),
            order=request.args.get("order", "last_seen"),
        )
        return _ok({"findings": items, "count": len(items)})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/findings/<fingerprint>", methods=["GET"])
def api_findings_detail(fingerprint):
    if not re.fullmatch(r"[0-9a-f]{16}", fingerprint or ""):
        return _bad("invalid fingerprint format", 400)
    try:
        findings_db.init_db()
        f = findings_db.get_finding(fingerprint)
        if not f:
            return _bad("finding not found", 404)
        obs = findings_db.get_observations(fingerprint)
        return _ok({"finding": f, "observations": obs})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/findings/<fingerprint>/verify", methods=["POST"])
def api_findings_verify_one(fingerprint):
    if not re.fullmatch(r"[0-9a-f]{16}", fingerprint or ""):
        return _bad("invalid fingerprint format", 400)
    try:
        findings_db.init_db()
        r = verifier.verify_by_fingerprint(fingerprint)
        if "error" in r:
            return _bad(r["error"], 404)
        return _ok(r)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/findings/verify-batch", methods=["POST"])
def api_findings_verify_batch():
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip() or None
    severity = (data.get("severity") or "").strip() or None
    try:
        limit = int(data.get("limit", 200))
    except (TypeError, ValueError):
        return _bad("limit must be an integer")
    try:
        r = verifier.verify_batch(target=target, severity=severity, limit=limit)
        return _ok({"result": r})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/findings/compute-states", methods=["POST"])
def api_findings_compute_states():
    """Epic D: label every finding as new/recurring/resolved/regression based
    on its observation history vs the latest scan of its target. Run once
    after any big ingest (backfill) or after a new scan triages."""
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip() or None
    try:
        findings_db.init_db()
        if target:
            r = findings_db.compute_states_for_target(target)
        else:
            r = findings_db.compute_states_all_targets()
        return _ok({"result": r})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/findings/backfill", methods=["POST"])
def api_findings_backfill():
    data = request.get_json(silent=True) or {}
    try:
        limit = int(data.get("limit", 0)) or None
    except (TypeError, ValueError):
        return _bad("limit must be an integer")
    target = (data.get("target") or "").strip() or None
    try:
        result = backfill.backfill_all(limit=limit, target_filter=target)
        return _ok({"result": result})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


# ── Epic A: chat-triggered Spybees scans ────────────────────────────────

# Recognise an explicit scan request in the chat message. Must be an
# imperative like "scan X" / "run a scan on X" / "start scan X". We keep
# this narrow so a casual "scan these findings" never triggers a real scan.
# ── Meta-help: answer "what is tab X?" / "how do I scan?" / etc. ─────────
#
# The user often asks the chat to explain the tool itself. The Chat prompt
# is strict about not inventing scan data — but it'll happily answer meta
# questions as long as we feed it the reference text. We detect those
# questions and inject a canned "about this tool" context block.

HUNTING_HELP_CONTEXT = """ABOUT THE HUNTING ADD-ON (on top of Spybees / HexaVault)

Hunting is an AI-assisted security add-on that lives inside Spybees. It
reads your Spybees scan reports and uses the on-prem Foundation-Sec-8B
LLM to prioritise, explain and triage the findings. It also triggers
Spybees scans and does fast single-URL probes.

TABS AND THEIR PURPOSE
──────────────────────
Overview   — Home screen. Live stat cards (reports, critical, high,
             true-positives), a severity donut chart, and the top-targets
             bar chart. The right place to start every morning.

Health     — Is the AI brain reachable? Shows status of the Ollama
             endpoint at 192.168.0.95:11435 and whether the model is
             loaded. Check here when chat/analyze is slow or failing.

Stats      — Fast number-crunching, no AI call. "How many critical in Q3?"
             "Which module produced the most findings?" Runs locally on
             the Spybees reports in a fraction of a second.

AI Analyze — Big-picture AI brief: "across ALL my targets, where should
             I focus this week?" The model reads your findings and
             produces a ranked priority list. Takes 15-40 seconds.

Triage     — Zoom-in AI brief for ONE site: "what matters on
             example.com?" Pulls the latest Spybees report for that
             target and asks the LLM to rank its findings.

Chat       — Free-form AI security assistant. Also where you:
               scan <target> [profile]  → start a Spybees scan
               probe <url>              → ~30s active probe
               stop                     → abort the current scan
               watch scan_YYYYMMDD_HHMMSS → attach to an existing scan
             Multiple parallel chat sessions supported.

All Issues — Master catalog of every unique issue ever found across all
             Spybees scans, with duplicates merged. Shows how many times
             each issue has been detected and when. CSV export supported.
             Click any row for its full history.

Settings   — Override the LLM endpoint URL or model name at runtime.
             No restart needed.

OUTPUT STYLE PILLS (Chat + Triage)
──────────────────────────────────
Default           — concise 5-point triage brief
Pentester handoff — URL/tool/PoC/confirms-when/remediation per finding
Executive         — 3 plain-English paragraphs for leadership
Detailed          — OWASP-indexed deep technical breakdown
Tool-wise         — grouped by Spybees scan module
Do All            — all four styles in one answer

SCAN PROFILES AVAILABLE FROM CHAT
─────────────────────────────────
quick (4 modules, 5 min)        standard (12 modules, 30 min)
deep (all 29 modules, 2 hr)     owasp (9 modules, 1 hr)
osint (6 passive modules)       api (8 modules)
autopentest (21 modules + exploitation, 3 hr)
dangling_dns (2 modules)

CROSS-QUARTER MEMORY
────────────────────
The "All Issues" tab's database remembers findings across quarters.
Click "Load historical scans into database" once to ingest existing
Spybees reports. After that, each new scan shows which issues are new
vs. recurring vs. fixed."""


# Meta-question detector — keep narrow so generic security questions still
# go through the normal LLM path.
_META_QUESTION_RE = re.compile(
    r"""
    (
        \bwhat (?:['’]s|\s+is|\s+are|\s+does|\s+do)\s+
            (?:the\s+)?
            (overview|health|stats|triage|chat|settings|timeline|all\s+issues|analyz[es]r?|
             hunting|bughunter|bug\s*hunter|spybees|audit\s+profile|output\s+style|
             pentester\s+handoff|executive|detailed|tool-?wise|do\s+all|
             scan|probe|watch|stop|backfill|load\s+historical|findings?\s+database|fingerprints?)\b
        |
        \bhow\s+(?:do\s+i|to|can\s+i)\s+
            (?:use\s+)?
            (?:the\s+)?
            (triage|chat|analy[sz]e|scan|probe|hunting|all\s+issues|timeline|watch|stop|backfill|
             pentester|executive|detailed|tool-?wise|do\s+all|settings|profile|export)
        |
        \bexplain\s+(?:the\s+)?(?:purpose\s+of\s+)?
            (overview|health|stats|triage|chat|settings|timeline|all\s+issues|analyz[es]r?|
             hunting|bughunter|spybees|audit\s+profile|output\s+style|
             pentester\s+handoff|executive|detailed|tool-?wise|do\s+all|
             scan|probe|findings?\s+database|fingerprints?|backfill)
        |
        \bpurpose\s+of\s+
            (overview|health|stats|triage|chat|settings|timeline|all\s+issues)
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)


def _is_hunting_meta_question(msg: str) -> bool:
    return bool(_META_QUESTION_RE.search(msg or ""))


# Destructive chat commands — delete / remove / purge / clear / drop.
# Always require explicit 2-step confirmation: first attempt returns
# scope + count, second attempt (prefixed with "yes " / "confirm ") executes.

_DESTRUCTIVE_VERB_RE = re.compile(
    r"^\s*(yes\s+|confirm\s+)?"
    r"(?P<verb>delete|remove|purge|clear|drop|wipe|erase)\s+"
    r"(?P<what>.+?)\s*$",
    re.IGNORECASE,
)


def _extract_destructive_command(msg: str) -> Optional[dict]:
    """Detect 'delete X' / 'purge X' / 'clear X' / 'yes delete X' commands."""
    m = _DESTRUCTIVE_VERB_RE.match(msg or "")
    if not m:
        return None
    confirmed = bool(m.group(1))
    verb = m.group("verb").lower()
    what = m.group("what").strip()
    # Noise filter: "remove the bug" / "purge my sins" style — keep narrow.
    if not re.search(
        r"\b(findings?|scan|scans|report|reports|target|domain|host|"
        r"chat|history|session|database|db|data|everything|all|"
        r"older than|before|from)\b",
        what, re.IGNORECASE,
    ):
        return None
    return {"verb": verb, "what": what, "confirmed": confirmed}


def _execute_destructive(verb: str, what: str) -> dict:
    """Actually perform the delete after confirmation. Returns summary."""
    lower = what.lower()

    # ── findings / database wipes ─────────────────────────────────────
    if re.search(r"\bfindings?\s+(?:for|on|of)\s+(\S+)", lower):
        tgt_m = re.search(r"\bfindings?\s+(?:for|on|of)\s+(\S+)", what, re.IGNORECASE)
        tgt = tgt_m.group(1).rstrip(".,;)'\"")
        return findings_db.delete_findings_for_target(tgt)

    if re.search(r"\ball\s+findings?\b", lower):
        return findings_db.delete_all_findings()

    # ── chat history ─────────────────────────────────────────────────
    if "chat" in lower and ("history" in lower or "log" in lower or "all" in lower):
        return _delete_chat_history()

    # ── observations older than N days / dates ───────────────────────
    older_m = re.search(r"(?:older than|before)\s+(\d{4}-\d{2}-\d{2})", lower)
    if older_m:
        return findings_db.delete_observations_before(older_m.group(1))

    return {"error": f"don't know how to {verb} '{what}' — only findings / "
                       f"chat history / observations are deletable from chat."}


def _delete_chat_history() -> dict:
    """Wipe saved chat log markdown files under bughunter_reports/chats/."""
    import os as _os
    chats_dir = BUGHUNTER_REPORTS_DIR / "chats"
    if not chats_dir.is_dir():
        return {"deleted_files": 0}
    removed = 0
    for name in _os.listdir(chats_dir):
        if name.endswith("_chats.md"):
            try:
                (chats_dir / name).unlink()
                removed += 1
            except Exception:
                pass
    return {"deleted_files": removed}


def _preview_destructive(verb: str, what: str) -> dict:
    """Preview (don't actually delete): tell the user what WOULD be removed."""
    lower = what.lower()

    if re.search(r"\bfindings?\s+(?:for|on|of)\s+(\S+)", lower):
        tgt_m = re.search(r"\bfindings?\s+(?:for|on|of)\s+(\S+)", what, re.IGNORECASE)
        tgt = tgt_m.group(1).rstrip(".,;)'\"")
        return findings_db.count_findings_for_target(tgt)

    if re.search(r"\ball\s+findings?\b", lower):
        return findings_db.count_all_findings()

    if "chat" in lower and ("history" in lower or "log" in lower or "all" in lower):
        import os as _os
        chats_dir = BUGHUNTER_REPORTS_DIR / "chats"
        count = sum(
            1 for name in (_os.listdir(chats_dir) if chats_dir.is_dir() else [])
            if name.endswith("_chats.md")
        )
        return {"chat_log_files": count}

    older_m = re.search(r"(?:older than|before)\s+(\d{4}-\d{2}-\d{2})", lower)
    if older_m:
        return findings_db.count_observations_before(older_m.group(1))

    return {}


# Export commands — "export findings" / "export CSV for X"
_EXPORT_CMD_RE = re.compile(
    r"^\s*(?:please\s+)?export\s+"
    r"(?P<what>findings?|csv|data|report|all)"
    r"(?:\s+(?:for|of|on)\s+(?P<target>\S+))?",
    re.IGNORECASE,
)


def _extract_export_command(msg: str) -> Optional[dict]:
    m = _EXPORT_CMD_RE.match(msg or "")
    if not m:
        return None
    return {
        "what": m.group("what").lower(),
        "target": (m.group("target") or "").strip().rstrip(".,;)'\"") or None,
    }


# Autonomous `autopentest <target>` — Epic F orchestrator. Chains probe +
# hunt + verifier + state + report generation in one 3-5 min flow.
_AUTOPENTEST_CMD_RE = re.compile(
    r"^\s*(?:please\s+)?"
    r"(?:autopentest|auto-pentest|pentest|audit|full\s*audit|run\s+autopentest|run\s+audit)"
    r"(?:\s+(?:on|for|against|of))?\s+"
    r"(?P<target>https?://\S+|[a-z0-9][a-z0-9.\-]+\.[a-z]{2,}\S*)"
    r"(?:\s+(?P<depth>deep|full|quick|fast|everything|complete))?"
    r"\s*$",
    re.IGNORECASE,
)


# ── Authenticated-pentest command ──────────────────────────────────────
# Chat syntax (flexible — match the natural phrasings a human would type):
#   "login to https://app.example.com with user=admin pass=hunter123 and pentest"
#   "login https://app.example.com username:admin password:hunter123"
#   "authpentest https://app.example.com user admin pass hunter123"
#   "auth https://app.example.com admin:hunter123 deep"
# Returns {target, username, password, deep} or None.
_AUTH_PENTEST_RE = re.compile(
    r"(?:authpentest|auth-?pentest|login(?:[-\s]+and[-\s]+(?:pentest|vapt|scan))?|auth)"
    r"[^\n]*?(?P<target>https?://\S+|[a-z0-9][a-z0-9.\-]+\.[a-z]{2,}(?:/\S*)?)"
    r"[^\n]*?"
    r"(?:(?:user(?:name)?|email|login)\s*[:=\s]+(?P<user>\S+))"
    r"[^\n]*?"
    r"(?:(?:pass(?:word)?|pwd)\s*[:=\s]+(?P<pwd>\S+))",
    re.IGNORECASE | re.DOTALL,
)
# Alternate shorthand: "login <URL> <user>:<pass>"
_AUTH_SHORT_RE = re.compile(
    r"^\s*(?:authpentest|login|auth)\s+"
    r"(?P<target>https?://\S+|[a-z0-9][a-z0-9.\-]+\.[a-z]{2,}(?:/\S*)?)\s+"
    r"(?P<user>[^\s:]+):(?P<pwd>\S+)",
    re.IGNORECASE,
)


def _extract_auth_pentest_command(msg: str) -> Optional[dict]:
    """Parse credentials + target out of a chat message. Returns None if the
    message isn't an auth-pentest command."""
    # Try the structured regex first
    m = _AUTH_PENTEST_RE.search(msg or "")
    if not m:
        m = _AUTH_SHORT_RE.search(msg or "")
    if not m:
        return None
    tgt = m.group("target").rstrip(".,;)'\"")
    host = re.sub(r"^https?://", "", tgt, flags=re.IGNORECASE).split("/")[0].split(":")[0]
    if "." not in host or len(host) < 4:
        return None
    # Depth flag
    deep = bool(re.search(r"\b(deep|full|thorough|exhaustive)\b", msg, re.IGNORECASE))
    return {
        "target": tgt,
        "username": m.group("user").strip(),
        "password": m.group("pwd").strip().rstrip(".,;)'\""),
        "deep": deep,
    }


def _extract_autopentest_command(msg: str) -> Optional[dict]:
    m = _AUTOPENTEST_CMD_RE.match(msg or "")
    if not m:
        return None
    tgt = m.group("target").rstrip(".,;)'\"")
    host = re.sub(r"^https?://", "", tgt, flags=re.IGNORECASE).split("/")[0].split(":")[0]
    if "." not in host or len(host) < 4:
        return None
    depth = (m.group("depth") or "fast").lower()
    # Normalise aliases: deep / full / everything / complete → "deep";
    # quick / fast → "fast".
    deep = depth in ("deep", "full", "everything", "complete")
    return {"target": tgt, "deep": deep}


# Autonomous `hunt <url>` command — the big one. Discovers endpoints,
# probes each with the user's auth, dedupes, returns a consolidated list.
_HUNT_CMD_RE = re.compile(
    r"^\s*(?:please\s+)?(?:hunt|autohunt|full\s*hunt|vapt|autovapt)"
    r"(?:\s+(?:on|for|against|of))?\s+"
    r"(?P<target>https?://\S+|[a-z0-9][a-z0-9.\-]+\.[a-z]{2,}\S*)",
    re.IGNORECASE,
)


def _extract_hunt_command(msg: str) -> Optional[str]:
    m = _HUNT_CMD_RE.match(msg or "")
    if not m:
        return None
    tgt = m.group("target").rstrip(".,;)'\"")
    host = re.sub(r"^https?://", "", tgt, flags=re.IGNORECASE).split("/")[0].split(":")[0]
    if "." not in host or len(host) < 4:
        return None
    return tgt


# Detect "probe X", "test X", "check headers X" style commands — Epic B
# synchronous active-probing of ONE URL. Narrow so general chat isn't hijacked.
_PROBE_CMD_RE = re.compile(
    r"^\s*(?:please\s+)?"
    r"(?:probe|test|check|hit|inspect)"
    r"(?:\s+(?:the\s+)?(?:url|endpoint|target|headers))?"
    r"(?:\s+(?:on|for|against|of))?\s+"
    r"(?P<target>https?://\S+|[a-z0-9][a-z0-9.\-]+\.[a-z]{2,}\S*)",
    re.IGNORECASE,
)


def _extract_probe_command(msg: str) -> Optional[str]:
    """If message is a 'probe <url>' command, return the URL. Else None."""
    m = _PROBE_CMD_RE.match(msg or "")
    if not m:
        return None
    tgt = m.group("target").rstrip(".,;)'\"")
    host = re.sub(r"^https?://", "", tgt, flags=re.IGNORECASE).split("/")[0].split(":")[0]
    if "." not in host or len(host) < 4:
        return None
    return tgt


# Pull pasted "Authorization: Bearer <jwt>" headers out of the message body.
_AUTH_HEADER_RE = re.compile(
    r"^Authorization\s*:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE
)
_COOKIE_HEADER_RE = re.compile(
    r"^Cookie\s*:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE
)


def _extract_headers_from_message(msg: str) -> dict:
    """Pull Authorization / Cookie headers if the user pasted them with the probe."""
    headers: dict = {}
    m = _AUTH_HEADER_RE.search(msg)
    if m:
        headers["Authorization"] = m.group(1).strip()
    m = _COOKIE_HEADER_RE.search(msg)
    if m:
        headers["Cookie"] = m.group(1).strip()
    return headers


_SCAN_CMD_RE = re.compile(
    r"^\s*(?:please\s+)?"
    r"(?:scan|run\s+(?:a\s+)?scan|start\s+(?:a\s+)?scan|kick\s*off\s+(?:a\s+)?scan)"
    r"(?:\s+(?:on|for|against|of))?\s+"
    r"(?P<target>\S+)"
    r"(?:\s+(?:with\s+|using\s+|--profile=|profile=)?"
    r"(?P<profile>quick|standard|deep|owasp|osint|api|autopentest|dangling_dns|custom))?"
    r"(?P<force>\s+force)?"
    r"\s*$",
    re.IGNORECASE,
)

# Keep in sync with config/scan_profiles.yaml on the Mac.
SPYBEES_PROFILES = {
    "quick":        {"modules": 4,  "timeout_min": 5,   "desc": "security headers, info disclosure, SSL/TLS, CORS"},
    "standard":     {"modules": 12, "timeout_min": 30,  "desc": "balanced — adds dir enum, JS, API, vuln scan, subdomains, WordPress, dorks"},
    "deep":         {"modules": 29, "timeout_min": 120, "desc": "everything, aggressive, with sqlmap + OpenVAS + IDOR"},
    "owasp":        {"modules": 9,  "timeout_min": 60,  "desc": "OWASP Top 10 focus — injection + IDOR + auth + API"},
    "osint":        {"modules": 6,  "timeout_min": 30,  "desc": "passive — subdomains, takeovers, github secrets, cloud, dorks"},
    "api":          {"modules": 8,  "timeout_min": 30,  "desc": "API security — headers, CORS, injection, IDOR, API discovery"},
    "autopentest":  {"modules": 21, "timeout_min": 180, "desc": "full auto pentest + exploitation + professional report"},
    "dangling_dns": {"modules": 2,  "timeout_min": 30,  "desc": "dangling-DNS / subdomain takeover monitor"},
    "custom":       {"modules": 3,  "timeout_min": 20,  "desc": "user-configurable in scan_profiles.yaml"},
}


def _extract_scan_command(msg: str) -> Optional[dict]:
    """If the message is a scan command, return {target, profile, force}. Else None."""
    m = _SCAN_CMD_RE.match(msg or "")
    if not m:
        return None
    tgt = m.group("target").rstrip(".,;)'\"")
    host = re.sub(r"^https?://", "", tgt, flags=re.IGNORECASE).split("/")[0].split(":")[0]
    if "." not in host or len(host) < 4:
        return None
    profile = (m.group("profile") or "standard").lower()
    force = bool(m.group("force"))
    return {"target": tgt, "profile": profile, "force": force}


def _reachability_check(target: str, timeout: float = 6.0) -> dict:
    """Pre-flight: can we even reach the target? Tries HTTPS first then HTTP.
    Returns {reachable: bool, method: 'https|http|none', status, elapsed_ms, error}."""
    import requests as _rq
    url = target
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    for scheme in ("https://", "http://"):
        attempt = scheme + re.sub(r"^https?://", "", url, flags=re.IGNORECASE)
        t0 = time.time()
        try:
            r = _rq.head(attempt, timeout=timeout, allow_redirects=True, verify=False)
            if r.status_code < 600:
                return {
                    "reachable": True,
                    "method": "https" if scheme == "https://" else "http",
                    "status": r.status_code,
                    "final_url": r.url,
                    "elapsed_ms": int((time.time() - t0) * 1000),
                }
        except _rq.exceptions.SSLError as e:
            # SSL errors on HTTPS → try HTTP next
            continue
        except Exception as e:
            # Connection refused / timeout on HTTPS → try HTTP next
            last_err = f"{type(e).__name__}: {e}"
            continue
    return {
        "reachable": False,
        "method": "none",
        "error": f"both HTTPS and HTTP timed out or refused within {timeout}s",
    }


@bp.route("/api/scan/precheck", methods=["POST"])
def api_bh_scan_precheck():
    """Quick HEAD probe to confirm the target is reachable before starting a
    multi-minute Spybees scan."""
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    if not target:
        return _bad("target is required")
    return _ok({"reachability": _reachability_check(target)})


@bp.route("/api/scan/start", methods=["POST"])
def api_bh_scan_start():
    """Thin wrapper around Spybees /api/scan/start. Chat UI calls this when
    it detects a scan-intent message."""
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    profile = (data.get("profile") or "standard").strip()
    audit_profile_id = (data.get("audit_profile_id") or "").strip() or None
    skip_precheck = bool(data.get("skip_precheck"))
    if not target:
        return _bad("target is required")

    # Reachability pre-check — save the user 5 min of timeout dance when the
    # target is unreachable. User can override with skip_precheck for
    # already-known-unreachable targets they want to scan anyway.
    if not skip_precheck:
        reach = _reachability_check(target)
        if not reach.get("reachable"):
            return _ok({
                "unreachable": True,
                "reachability": reach,
                "message": (
                    f"Could not reach **{target}** from the Mac within 6 seconds. "
                    f"This target is probably on an internal network, behind a VPN, "
                    f"or offline. If you still want to scan it (maybe Spybees' modules "
                    f"use a different route), reply with `scan {target} {profile} force`."
                ),
            })

    cookie = request.headers.get("Cookie", "")
    try:
        started = scan_launcher.start_scan(
            target,
            profile=profile,
            audit_profile_id=audit_profile_id,
            cookie=cookie,
        )
        return _ok({
            "scan_id": started.scan_id,
            "target":  started.target,
            "profile": started.profile,
            "message": started.message,
        })
    except scan_launcher.SpybeesScanError as e:
        return _bad(str(e), 502)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/scan/watch/<scan_id>", methods=["GET"])
def api_bh_scan_watch(scan_id):
    """One-shot status probe for a scan. Front-end polls this every ~5s."""
    if not re.fullmatch(r"scan_\d{8}_\d{6}(?:_\d+)?", scan_id):
        return _bad("invalid scan_id format", 400)
    cookie = request.headers.get("Cookie", "")
    try:
        info = scan_launcher.get_scan_status(scan_id, cookie=cookie)
    except scan_launcher.SpybeesScanError as e:
        return _bad(str(e), 502)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)
    return _ok({
        "scan_id":       info.get("id") or scan_id,
        "target":        info.get("target"),
        "status":        info.get("status"),
        "findings_count": info.get("findings_count", 0),
        "report_dir":    info.get("report_dir"),
        "profile":       info.get("profile"),
        "start_time":    info.get("start_time"),
        "end_time":      info.get("end_time"),
        "modules_run":   info.get("modules_run"),
    })


@bp.route("/api/scan/stop/<scan_id>", methods=["POST"])
def api_bh_scan_stop(scan_id):
    if not re.fullmatch(r"scan_\d{8}_\d{6}(?:_\d+)?", scan_id):
        return _bad("invalid scan_id format", 400)
    cookie = request.headers.get("Cookie", "")
    ok = scan_launcher.stop_scan(scan_id, cookie=cookie)
    return _ok({"stopped": ok})



# ── Portal Deep-Dive skill route ────────────────────────────────────────────
# POST /api/portal-deepdive/start
# Body: {"target": "https://...", "seed_emails": [...], "wordlist": [...]}
# Runs synchronously (typically 30-90s).  Findings are persisted to the
# findings DB and returned in the response — they appear on the dashboard
# immediately after the call completes, independent of chat history.

@bp.route("/api/portal-deepdive/start", methods=["POST"])
def api_portal_deepdive_start():
    """Trigger the SPA admin portal deep-dive scan.

    Runs JS bundle analysis, user enumeration, credential spray, post-auth
    API sweep, and CORS check.  All confirmed findings are written to the
    findings database so they appear on the dashboard and survive chat clears.
    """
    try:
        from . import portal_deepdive as _pd
    except ImportError as e:
        return _bad(f"portal_deepdive module not available: {e}", 500)

    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    if not target:
        return _bad("target URL is required")

    seed_emails = data.get("seed_emails") or []
    wordlist    = data.get("wordlist") or None   # None → use DEFAULT_WORDLIST

    try:
        findings = _pd.run_portal_deepdive(
            base_url=target,
            wordlist=wordlist,
            seed_emails=seed_emails,
            persist=True,       # always save to DB
        )
        by_sev = {}
        for f in findings:
            s = f.get("severity", "info").upper()
            by_sev[s] = by_sev.get(s, 0) + 1

        return _ok({
            "target":         target,
            "total_findings": len(findings),
            "by_severity":    by_sev,
            "findings":       findings,
            "dashboard_note": (
                "Findings persisted to database. "
                "Open the Findings tab to view them — they will remain "
                "after chat is cleared."
            ),
        })
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/profiles", methods=["GET"])
def api_profiles():
    """List distinct Spybees audit profiles seen in recent reports."""
    try:
        max_scan = int(request.args.get("max_scan", 5000))
    except ValueError:
        return _bad("max_scan must be an integer")
    try:
        return _ok({"profiles": list_profiles(max_scan=max_scan)})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/health", methods=["GET"])
def api_health():
    try:
        return _ok({"result": analyzer.health()})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/vapt-status", methods=["GET"])
def api_vapt_status():
    """Honest spec-coverage dashboard for the autonomous VAPT engine.

    Returns, for each of the 20 capability areas in the spec, whether it is
    EXISTING / PARTIAL / MISSING in the current build. The UI should
    display this verbatim — the spec explicitly forbids us from claiming
    completeness we don't have.
    """
    playwright_ok = bool(_browser_mod) and _browser_mod.is_available()
    modules_loaded = {
        "authn": bool(getattr(authn, "SPEC_STATUS", None)),
        "browser": bool(_browser_mod),
        "coverage": bool(_coverage_mod),
    }
    matrix = {
        "A_auth_form_login": "EXISTING",
        "B_auth_json_jwt": "EXISTING",
        "C_auth_csrf_preservation": "PARTIAL",
        "D_auth_session_expiry_refresh": "EXISTING" if hasattr(authn, "AuthVault") else "MISSING",
        "E_auth_multi_role": "EXISTING" if hasattr(authn, "AuthVault") else "MISSING",
        "F_browser_playwright": "EXISTING" if playwright_ok else ("INSTALLED_BUT_NO_PLAYWRIGHT" if _browser_mod else "MISSING"),
        "G_browser_state_aware_crawl": "EXISTING" if playwright_ok else "MISSING",
        "H_browser_destructive_guards": "EXISTING" if _browser_mod else "MISSING",
        "I_api_endpoint_enum": "EXISTING",
        "J_api_browser_network_capture": "EXISTING" if playwright_ok else "MISSING",
        "K_security_12_probes": "EXISTING",
        "L_security_active_payloads": "EXISTING" if _injections_mod else "MISSING",
        "M_security_bola_idor_rbac_multirole": "EXISTING" if _rbac_mod else "PARTIAL",
        "N_security_business_logic": "EXISTING" if _bl_mod else "MISSING",
        "O_verification_engine": "EXISTING" if _injections_mod else "PARTIAL",
        "P_attack_path_correlation": "EXISTING" if _attack_paths_mod else "MISSING",
        "R_orchestration_checkpointing": "EXISTING" if _checkpoint_mod else "MISSING",
        "T_benchmarking_regression": "EXISTING" if _benchmark_mod else "MISSING",
        "SPEC_SEC_8_skills_structured": "EXISTING" if _skill_schema_mod else "MISSING",
        "SPEC_SEC_9_excel_export": "EXISTING" if (_excel_mod and _excel_mod.is_available()) else "INSTALLED_NO_OPENPYXL" if _excel_mod else "MISSING",
        "SPEC_SEC_15_vapt_report": "EXISTING" if _vapt_report_mod else "MISSING",
        "SPEC_SEC_1_autovapt_workflow": "EXISTING" if _autovapt_mod else "MISSING",
        "M_security_bola_idor_rbac_multirole": "PARTIAL" if hasattr(authn, "AuthVault") else "MISSING",
        "N_security_business_logic": "MISSING",
        "O_verification_engine": "PARTIAL",
        "P_attack_path_correlation": "MISSING",
        "Q_coverage_tracking": "EXISTING" if _coverage_mod else "MISSING",
        "R_orchestration_checkpointing": "MISSING",
        "S_reporting_vapt_sections": "PARTIAL",
        "T_benchmarking_regression": "MISSING",
    }
    counts = {"EXISTING": 0, "PARTIAL": 0, "MISSING": 0, "INSTALLED_BUT_NO_PLAYWRIGHT": 0}
    for v in matrix.values():
        counts[v] = counts.get(v, 0) + 1
    return _ok({
        "spec_version": "autonomous-vapt-v1",
        "modules_loaded": modules_loaded,
        "playwright_installed": playwright_ok,
        "playwright_install_hint": (
            _browser_mod.install_instructions() if _browser_mod and not playwright_ok else None
        ),
        "capability_matrix": matrix,
        "counts": counts,
        "honest_coverage_note": (
            "This status is the honest implementation state. "
            "EXISTING = code shipped and importable. "
            "PARTIAL = scaffolding exists but spec sections are not fully covered. "
            "MISSING = not yet built. "
            "Do NOT present this tool as a fully autonomous VAPT engine "
            f"until all 20 capabilities are EXISTING (current: {counts['EXISTING']}/20)."
        ),
    })


@bp.route("/api/stats", methods=["GET"])
def api_stats():
    target = request.args.get("target") or None
    profile_id = request.args.get("profile_id") or None
    profile_label = request.args.get("profile_label") or None
    try:
        limit = int(request.args.get("limit", DEFAULT_MAX_REPORTS))
    except ValueError:
        return _bad("limit must be an integer")
    min_sev = request.args.get("min_severity", DEFAULT_MIN_SEVERITY)
    if min_sev not in ("info", "low", "medium", "high", "critical"):
        return _bad("min_severity must be one of info|low|medium|high|critical")

    try:
        reports = list(
            iter_reports(
                target_filter=target,
                limit=limit,
                min_severity=min_sev,
                profile_id=profile_id,
                profile_label=profile_label,
            )
        )
        summary = collect_summary(reports)
        return _ok(
            {
                "reports_considered": len(reports),
                "filter": target,
                "profile_id": profile_id,
                "profile_label": profile_label,
                "min_severity": min_sev,
                "summary": summary,
            }
        )
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.get_json(silent=True) or {}
    target = data.get("target") or None
    profile_id = data.get("profile_id") or None
    profile_label = data.get("profile_label") or None
    try:
        limit = int(data.get("limit", DEFAULT_MAX_REPORTS))
    except (TypeError, ValueError):
        return _bad("limit must be an integer")
    min_sev = data.get("min_severity", DEFAULT_MIN_SEVERITY)
    if min_sev not in ("info", "low", "medium", "high", "critical"):
        return _bad("min_severity must be one of info|low|medium|high|critical")

    try:
        result = analyzer.analyze_portfolio(
            target_filter=target,
            limit=limit,
            min_severity=min_sev,
            profile_id=profile_id,
            profile_label=profile_label,
        )
        try:
            label = profile_label or profile_id or target or "portfolio"
            md_path = analyzer.write_markdown(result, label)
            result["saved_to"] = str(md_path)
        except Exception:
            # Best-effort only — don't fail the API if we can't persist the file.
            pass
        return _ok({"result": result})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/triage", methods=["POST"])
def api_triage():
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    analysis_mode = (data.get("analysis_mode") or "default").strip()
    if analysis_mode not in prompts.ANALYSIS_MODES:
        return _bad(f"analysis_mode must be one of {prompts.ANALYSIS_MODES}")
    if not target:
        return _bad("target is required")
    try:
        result = analyzer.triage_report(target, analysis_mode=analysis_mode)
        if "error" not in result:
            try:
                label = f"{target}_{analysis_mode}" if analysis_mode != "default" else target
                md_path = analyzer.write_markdown(result, label)
                result["saved_to"] = str(md_path)
            except Exception:
                pass
        return _ok({"result": result})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


# Detects a URL, bare hostname, or IPv4 in a chat message.
# Keeps it conservative — won't match plain English words.
_TARGET_IN_MSG_RE = re.compile(
    r"\b(?:https?://)?"                                   # optional scheme
    r"(?:"
        r"(?:[a-z0-9][a-z0-9-]{0,62}\.){1,5}[a-z]{2,24}"  # dotted hostname
        r"|"
        r"(?:\d{1,3}\.){3}\d{1,3}"                        # IPv4
    r")"
    r"(?::\d{2,5})?"                                      # optional port
    r"(?:/\S*)?",                                         # optional path
    re.IGNORECASE,
)


def _extract_target_hint(message: str) -> Optional[str]:
    """Pick the most likely target hostname / IP mentioned in `message`."""
    best = None
    for m in _TARGET_IN_MSG_RE.finditer(message):
        hit = m.group(0).strip().rstrip(".,;)")
        # Strip scheme + path → bare host for substring lookup
        host = re.sub(r"^https?://", "", hit, flags=re.IGNORECASE)
        host = host.split("/")[0].split(":")[0]
        if "." not in host or len(host) < 4:
            continue
        # Prefer the longest / most specific hit
        if best is None or len(host) > len(best):
            best = host
    return best


# ─────────────────────────────────────────────────────────────────────
# Smart chat: when user asks a broad question (e.g. "find dir listing
# exposures", "which targets have SSRF?"), search the Spybees corpus
# for findings matching their intent and inject them as LLM context.
# ─────────────────────────────────────────────────────────────────────

# Spybees module names we expect to see in reports.
_SPYBEES_MODULES = (
    "api_discovery", "api_security", "cloud_exposure", "cors_check",
    "dangling_dns_monitor", "default_creds", "directory_enum",
    "exploit_engine", "exposure_scan", "github_secrets", "google_dork",
    "idor_scan", "info_disclosure", "injection_tests", "js_analysis",
    "nikto_scan", "nmap_scan", "nuclei_scan", "openvas_scan", "owasp_scan",
    "recon", "security_headers", "ssl_tls", "subdomain_discovery",
    "takeover_detection", "vulnerability_scan", "wordpress_scan",
)

# Natural-language → module hint mapping.
# Each tuple: (set of keyword phrases, module name)
_MODULE_SYNONYMS = (
    ({"dir", "directory", "folder", "path listing", "dir listing",
      "directory listing", "exposed dir", "exposed path", "exposed folder"}, "directory_enum"),
    ({"port", "open port", "nmap", "network scan"}, "nmap_scan"),
    ({"nikto"}, "nikto_scan"),
    ({"nuclei"}, "nuclei_scan"),
    ({"owasp"}, "owasp_scan"),
    ({"header", "hsts", "csp", "security header", "x-frame", "x-xss"}, "security_headers"),
    ({"ssl", "tls", "certificate", "cipher"}, "ssl_tls"),
    ({"subdomain", "subdomains"}, "subdomain_discovery"),
    ({"takeover", "subdomain takeover"}, "takeover_detection"),
    ({"wordpress", "wp ", "wp-"}, "wordpress_scan"),
    ({"default cred", "default password", "weak password"}, "default_creds"),
    ({"exposure", "exposed secret", "exposed file"}, "exposure_scan"),
    ({"github", "repo"}, "github_secrets"),
    ({"google dork", "dork"}, "google_dork"),
    ({"idor"}, "idor_scan"),
    ({"info disclosure", "information disclosure", "leak"}, "info_disclosure"),
    ({"injection", "sqli", "sql injection", "xss", "command injection", "ssti"}, "injection_tests"),
    ({"js ", "javascript"}, "js_analysis"),
    ({"api "}, "api_discovery"),
    ({"cors"}, "cors_check"),
    ({"cloud", "s3 bucket", "gcs bucket", "aws", "azure"}, "cloud_exposure"),
    ({"dangling dns", "dangling"}, "dangling_dns_monitor"),
)

# Natural-language vuln mentions (used to boost title matching).
_TITLE_KEYWORDS = (
    "ssrf", "xss", "sqli", "idor", "rce", "csrf", "lfi", "rfi",
    "metadata", "takeover", "exposure", "disclosure", "default",
    "wordpress", "nginx", "apache", "version", "config",
)


def _extract_search_intent(msg: str) -> dict:
    """Parse the user's message into a structured search intent.

    Returns a dict with:
      • modules: set[str]              Spybees module filters
      • title_terms: list[str]         substrings to match against finding.title
      • severities: set[str]           {'critical','high', ...}
      • want_true_positive: bool
    """
    lower = msg.lower()
    modules: set = set()
    for terms, module in _MODULE_SYNONYMS:
        if any(t in lower for t in terms):
            modules.add(module)
    # Exact module names mentioned
    for m in _SPYBEES_MODULES:
        if m in lower or m.replace("_", " ") in lower:
            modules.add(m)

    title_terms: list = [kw for kw in _TITLE_KEYWORDS if kw in lower]

    severities: set = set()
    for s in ("critical", "high", "medium", "low", "info"):
        if s in lower:
            severities.add(s)

    want_tp = any(
        p in lower for p in ("true positive", "verified", "real bug",
                              "real exposed", "actual", "confirmed")
    )

    return {
        "modules": modules,
        "title_terms": title_terms,
        "severities": severities,
        "want_true_positive": want_tp,
    }


def _chat_context_from_corpus(
    intent: dict,
    *,
    profile_id: Optional[str] = None,
    profile_label: Optional[str] = None,
    scan_limit: int = 400,
    max_findings: int = 12,
) -> str:
    """Walk recent Spybees reports looking for findings that match `intent`,
    aggregated across targets. Returns an injectable context block, or ""
    if nothing matched (so the LLM can ask for a target instead of hallucinating).
    """
    modules = intent.get("modules") or set()
    title_terms = intent.get("title_terms") or []
    severities = intent.get("severities") or set()
    want_tp = intent.get("want_true_positive", False)

    matches: list = []  # list of (target, report_dir, finding)
    seen_targets: set = set()

    for r in iter_reports(
        limit=scan_limit,
        min_severity="info",
        profile_id=profile_id,
        profile_label=profile_label,
    ):
        for f in r.findings:
            if modules and f.module not in modules:
                continue
            if severities and f.severity not in severities:
                continue
            if title_terms:
                tl = (f.title or "").lower()
                if not any(t in tl for t in title_terms):
                    continue
            if want_tp and f.validation_status != "true_positive":
                continue
            matches.append((r.target, r.report_dir_name, f))
            seen_targets.add(r.target)
        if len(matches) >= max_findings * 3:
            # Enough candidates — rank and cut below.
            break

    if not matches:
        return ""

    # Rank: critical/high first, then by confidence desc.
    SEV_W = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    matches.sort(
        key=lambda tpl: (SEV_W.get(tpl[2].severity, 0), tpl[2].confidence_score),
        reverse=True,
    )
    top = matches[:max_findings]

    scope_desc = []
    if profile_label: scope_desc.append(f"profile={profile_label}")
    if modules:       scope_desc.append("modules=" + ",".join(sorted(modules)))
    if severities:    scope_desc.append("severities=" + ",".join(sorted(severities)))
    if title_terms:   scope_desc.append("title~=" + ",".join(title_terms))
    if want_tp:       scope_desc.append("true_positive_only=yes")
    scope = "; ".join(scope_desc) or "all recent reports"

    lines = [
        f"Spybees corpus search — {len(matches)} matching findings across "
        f"{len(seen_targets)} targets (scope: {scope}); "
        f"showing top {len(top)} by severity:"
    ]
    for i, (tgt, rd, f) in enumerate(top, 1):
        desc = (f.description or "").replace("\n", " ")[:180]
        lines.append(
            f"{i}. target={tgt} report={rd}\n"
            f"   [{f.severity}] module={f.module} "
            f"status={f.validation_status} verified={f.verified} "
            f"confidence={f.confidence_score}\n"
            f"   title: {f.title[:140]}\n"
            f"   desc:  {desc}"
        )
    return "\n".join(lines)


def _persist_chat_turn(
    *,
    user_msg: str,
    answer: str,
    analysis_mode: str,
    context_scope: str,
    context_target: Optional[str],
    context_findings: int,
    duration_sec: float,
    eval_tokens: int,
    profile_id: Optional[str],
) -> Optional[str]:
    """Append one chat exchange to today's chat log in bughunter_reports/chats/.

    Returns the path written to, or None if persistence failed (non-fatal).
    """
    try:
        chats_dir = BUGHUNTER_REPORTS_DIR / "chats"
        chats_dir.mkdir(parents=True, exist_ok=True)
        today = _dt.date.today().strftime("%Y%m%d")
        path = chats_dir / f"{today}_chats.md"
        now = _dt.datetime.now().strftime("%H:%M:%S")

        header = (
            f"## {now}  ·  mode=`{analysis_mode}`  "
            f"·  scope=`{context_scope}`"
            + (f"  ·  target=`{context_target}`" if context_target else "")
            + (f"  ·  profile=`{profile_id}`" if profile_id else "")
            + f"  ·  {context_findings} findings injected"
            + f"  ·  {duration_sec:.1f}s / {eval_tokens} tokens"
        )
        body = (
            f"\n{header}\n\n"
            f"**You:**\n```\n{user_msg.strip()}\n```\n\n"
            f"**BugHunter:**\n\n{answer.strip()}\n\n"
            f"---\n"
        )
        with path.open("a", encoding="utf-8") as fh:
            fh.write(body)
        return str(path)
    except Exception:
        return None


def _chat_context_from_findings_db(target: str, max_findings: int = 15) -> str:
    """Pull deduplicated findings for `target` from the findings DB.

    Faster than scanning report.json files AND includes Hunter's
    autopentest/hunt findings that aren't in Spybees' reports folder.
    Returns empty string if the DB has nothing for this target.
    """
    try:
        findings_db.init_db()
        host = re.sub(r"^https?://", "", target, flags=re.IGNORECASE).split("/")[0].split(":")[0]
        rows = findings_db.list_findings(
            target=host, limit=max_findings, order="severity",
        )
    except Exception:
        return ""
    if not rows:
        return ""
    lines = [
        f"Real Hunter findings for `{host}` from the master findings database "
        f"(deduplicated across all scans; showing top {len(rows)} by severity):"
    ]
    for i, f in enumerate(rows, 1):
        state = f.get("state") or "new"
        verdict = f.get("hunting_verdict") or "unverified"
        desc = (f.get("description") or "").replace("\n", " ")[:220]
        lines.append(
            f"{i}. [{f.get('severity','info')}] module={f.get('module','?')} "
            f"state={state} verifier={verdict} "
            f"confidence={f.get('confidence_score',0)}%  observed={f.get('observation_count',0)}×\n"
            f"   title: {(f.get('title','') or '')[:140]}\n"
            f"   desc:  {desc}"
        )
    return "\n".join(lines)


def _chat_context_for_target(target: str, max_findings: int = 10) -> str:
    """Build a compact findings-context block for the given target substring.

    Prefers the most recent report THAT HAS findings. If all recent reports
    are empty, falls back to the most recent empty one so we can tell the
    LLM "Spybees found nothing on this target" (rather than refusing).

    Returns an empty string if the target doesn't appear in reports/ at all.
    """
    # Scan up to the 10 most recent matching reports; take the first with
    # non-empty findings, else fall back to the first (newest) seen.
    first_seen = None
    for r in iter_reports(target_filter=target, limit=10, min_severity="info"):
        if first_seen is None:
            first_seen = r
        if r.findings:
            first_seen = r
            break
    if first_seen is None:
        return ""
    r = first_seen
    if not r.findings:
        return (
            f"The most recent Spybees report for '{target}' is "
            f"`{r.report_dir_name}` and it contains 0 findings. "
            f"This usually means either the target is clean OR the scan "
            f"was shallow — tell the user to check the Reports tab for "
            f"scan depth / module coverage."
        )
    ranked = sorted(
        r.findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 0), f.confidence_score),
        reverse=True,
    )[:max_findings]
    lines = [
        f"Real Spybees findings for `{r.target}` "
        f"(report {r.report_dir_name}, {len(r.findings)} total; "
        f"showing top {len(ranked)} by severity):"
    ]
    for i, f in enumerate(ranked, 1):
        desc = (f.description or "").replace("\n", " ")[:220]
        lines.append(
            f"{i}. [{f.severity}] module={f.module} "
            f"status={f.validation_status} verified={f.verified} "
            f"confidence={f.confidence_score}\n"
            f"   title: {f.title[:140]}\n"
            f"   desc:  {desc}"
        )
    return "\n".join(lines)


# ── Async chat job queue ─────────────────────────────────────────────────
# The chat path can take 60-180s (LLM call + probe + context build). Holding
# the HTTP connection that long causes TCP drops at any middlebox between
# Chrome and Werkzeug (especially under concurrent scan + socket.io load),
# producing an opaque `TypeError: Failed to fetch` on the client. Instead:
#   1. POST /api/chat → spawn worker thread, return {job_id} in <100ms
#   2. GET  /api/chat/poll/<job_id> → returns status; final payload when done
# Client polls every ~2s. Every request is short — no long-held connections.
import threading as _threading
import uuid as _uuid

_CHAT_JOBS: dict[str, dict] = {}
_CHAT_JOBS_LOCK = _threading.Lock()
_CHAT_JOBS_MAX = 200  # LRU cap so the dict can't grow unbounded


def _chat_job_put(job_id: str, state: dict) -> None:
    with _CHAT_JOBS_LOCK:
        _CHAT_JOBS[job_id] = state
        # Evict oldest entries once we exceed cap (insertion order preserved).
        while len(_CHAT_JOBS) > _CHAT_JOBS_MAX:
            _CHAT_JOBS.pop(next(iter(_CHAT_JOBS)))


def _chat_job_get(job_id: str) -> Optional[dict]:
    with _CHAT_JOBS_LOCK:
        return _CHAT_JOBS.get(job_id)


@bp.route("/api/chat", methods=["POST"])
def api_chat():
    """Submit a chat message for async processing.

    Returns IMMEDIATELY with a job_id. Client polls /api/chat/poll/<job_id>
    for the result. This keeps every HTTP request short (<100ms), avoiding
    the TCP-drop problem that affected the old synchronous path.
    """
    data = request.get_json(silent=True) or {}
    # Capture request-bound data NOW (before the thread) — flask.request is
    # per-request-context-local and will be gone once we return. The
    # autopentest branch uses the Cookie header to authenticate downstream
    # Spybees scan launches.
    data["_cookie_header"] = request.headers.get("Cookie", "")
    # Issue 4: capture the Spybees session user_id at request time so the
    # background chat worker (no Flask request context) can still route
    # agent-aware chat commands correctly.
    try:
        from flask import session as _sess
        data["_session_user_id"] = _sess.get("user_id")
    except Exception:
        data["_session_user_id"] = None
    job_id = _uuid.uuid4().hex[:16]
    _chat_job_put(job_id, {"status": "queued", "submitted_at": time.time()})
    worker = _threading.Thread(
        target=_chat_worker,
        args=(job_id, data),
        name=f"chat-{job_id}",
        daemon=True,
    )
    worker.start()
    return _ok({"job_id": job_id, "status": "queued"})


@bp.route("/api/chat/poll/<job_id>", methods=["GET"])
def api_chat_poll(job_id: str):
    """Return the current state of a submitted chat job.

    While pending: returns `{ok, job_id, status: queued|running}`.
    Once done: returns the ORIGINAL payload the sync chat used to send
    directly, so the client's existing handler code works unchanged.
    """
    state = _chat_job_get(job_id)
    if not state:
        return _bad(f"unknown job_id {job_id} (expired or invalid)", 404)
    status = state.get("status", "unknown")
    if status in ("queued", "running"):
        return _ok({"job_id": job_id, "status": status,
                    "elapsed_sec": round(time.time() - state.get("started_at", state.get("submitted_at", time.time())), 2)})
    # done or error — return the stored payload with its http code so the
    # client sees exactly what the sync endpoint used to return.
    code = state.get("http_code", 200)
    payload = state.get("payload", {"ok": False, "error": "no payload"})
    return jsonify(payload), code


def _chat_worker(job_id: str, data: dict) -> None:
    """Background worker — runs the actual chat logic off the request thread.

    On exit, stores the final result in _CHAT_JOBS[job_id] where the poll
    endpoint can pick it up. `_chat_impl` returns `(http_code, payload_dict)`.
    """
    try:
        _chat_job_put(job_id, {"status": "running", "started_at": time.time()})
        code, payload = _chat_impl(data)
        _chat_job_put(job_id, {
            "status": "done",
            "completed_at": time.time(),
            "http_code": code,
            "payload": payload,
        })
    except Exception as e:
        _chat_job_put(job_id, {
            "status": "error",
            "completed_at": time.time(),
            "http_code": 500,
            "payload": {"ok": False, "error": f"{type(e).__name__}: {e}"},
            "traceback": traceback.format_exc(),
        })


def _chat_impl(data: dict) -> tuple:
    """The real chat logic, moved out of the Flask view so the background
    worker can call it. Returns `(http_code, payload_dict)` — the poll
    endpoint re-jsonifies with the right status.

    Local `_ok` / `_bad` shadow the module-level helpers so every existing
    `return _ok(...)` / `return _bad(...)` in the body works unchanged, but
    now returns a plain tuple instead of a Flask Response (which requires
    an active request context we don't have in a worker thread).
    """
    def _ok(payload):            # noqa: E306 — local shadow
        return (200, {"ok": True, **payload})
    def _bad(msg, code=400):     # noqa: E306 — local shadow
        return (code, {"ok": False, "error": msg})

    msg = (data.get("message") or "").strip()
    analysis_mode = (data.get("analysis_mode") or "default").strip()
    if analysis_mode not in prompts.ANALYSIS_MODES:
        return _bad(f"analysis_mode must be one of {prompts.ANALYSIS_MODES}")
    if not msg:
        return _bad("message is required")
    # Tag the message so prompt_free_chat() picks up the mode.
    if analysis_mode and analysis_mode != "default":
        msg = f"[MODE:{analysis_mode}] {msg}"

    # Profile scope sent from the UI (BH.profile.id). Honor it when searching.
    profile_id = (data.get("profile_id") or "").strip() or None

    # ── Inline skill tags: user can set skills + ask in ONE message ──
    #    `check findings for X #skill web_app #skill api #effort high`
    try:
        stripped_msg, applied_tags = _extract_inline_skill_tags(msg)
    except Exception:
        stripped_msg, applied_tags = msg, {}
    tag_prefix = ""
    if applied_tags.get("cleared") or applied_tags.get("effort") or applied_tags.get("skills_added"):
        parts = []
        if applied_tags.get("cleared"):   parts.append("cleared previous personas")
        if applied_tags.get("effort"):    parts.append(f"effort set to `{applied_tags['effort']}`")
        if applied_tags.get("skills_added"):
            parts.append("added personas: " + ", ".join(f"`{s}`" for s in applied_tags["skills_added"]))
        tag_prefix = "_(Applied: " + " · ".join(parts) + ")_\n\n"
        # If the user ONLY sent tags and no actual question, stop here.
        if not stripped_msg:
            active = skills.active_skills()
            effort = skills.effort_level()
            return _ok({
                "answer": tag_prefix.rstrip() +
                          f"\n\nActive personas: {', '.join(f'`{c}`' for c in active) or 'none'}\n"
                          f"Effort: `{effort}`",
                "reasoning": "", "duration_sec": 0.0,
                "prompt_tokens": 0, "eval_tokens": 0,
                "context_target": None, "context_findings": 0,
                "context_scope": "skills_inline",
            })
        msg = stripped_msg

    # ── Skill commands: add/remove/list skills ──
    skill_result = _handle_skill_command(msg)
    if skill_result:
        return _ok({
            "answer": skill_result["answer"], "reasoning": "",
            "duration_sec": 0.0, "prompt_tokens": 0, "eval_tokens": 0,
            "context_target": None, "context_findings": 0,
            "context_scope": skill_result["scope"],
        })

    # ── Destructive intent: delete / remove / purge / clear / wipe / erase ──
    destructive = _extract_destructive_command(msg)
    if destructive:
        verb = destructive["verb"]
        what = destructive["what"]
        if not destructive["confirmed"]:
            # Preview — tell the user what WOULD happen; make them confirm.
            preview = _preview_destructive(verb, what)
            if not preview:
                answer = (
                    f"I don't know how to {verb} `{what}` from chat. "
                    "Deletable through chat today: findings for a domain, "
                    "all findings, chat history, observations older than a date."
                )
            else:
                summary = ", ".join(f"{v} {k}" for k, v in preview.items() if isinstance(v, int))
                answer = (
                    f"⚠️ **Confirm {verb}** — this will affect: **{summary}**. "
                    f"Reply with exactly:\n\n"
                    f"`yes {verb} {what}`\n\n"
                    "…to proceed. Reply with anything else to cancel. "
                    "Deletions are permanent."
                )
            saved_to = _persist_chat_turn(
                user_msg=msg, answer=answer, analysis_mode=analysis_mode,
                context_scope="confirm_destructive", context_target=None,
                context_findings=0, duration_sec=0.0, eval_tokens=0,
                profile_id=profile_id,
            )
            return _ok({
                "answer": answer, "reasoning": "",
                "duration_sec": 0.0, "prompt_tokens": 0, "eval_tokens": 0,
                "context_target": None, "context_findings": 0,
                "context_scope": "confirm_destructive",
                "saved_to": saved_to,
            })
        # Confirmed — go.
        try:
            result = _execute_destructive(verb, what)
        except Exception as e:
            return _bad(f"{type(e).__name__}: {e}", 500)
        if "error" in result:
            return _ok({"answer": f"❌ {result['error']}", "reasoning": "",
                        "duration_sec": 0.0, "prompt_tokens": 0, "eval_tokens": 0,
                        "context_target": None, "context_findings": 0,
                        "context_scope": "destructive_rejected"})
        summary = ", ".join(f"{v} {k}" for k, v in result.items() if isinstance(v, int))
        answer = f"✅ {verb.capitalize()}d — **{summary}**."
        saved_to = _persist_chat_turn(
            user_msg=msg, answer=answer, analysis_mode=analysis_mode,
            context_scope="destructive_done", context_target=None,
            context_findings=0, duration_sec=0.0, eval_tokens=0,
            profile_id=profile_id,
        )
        return _ok({
            "answer": answer, "reasoning": "",
            "duration_sec": 0.0, "prompt_tokens": 0, "eval_tokens": 0,
            "context_target": None, "context_findings": 0,
            "context_scope": "destructive_done",
            "saved_to": saved_to,
        })

    # ── Export intent: build a download link for chat ──
    export_cmd = _extract_export_command(msg)
    if export_cmd:
        q = ""
        if export_cmd["target"]:
            q += f"target={export_cmd['target']}&"
        q += "limit=100000"
        answer = (
            f"📁 **Export ready** — click the link below to download a CSV "
            f"of {'all' if not export_cmd['target'] else export_cmd['target']} "
            f"findings:\n\n"
            f"[Download findings CSV](/bughunter/api/findings?{q})\n\n"
            "(Or use the **Export CSV** button on the All Issues tab for a "
            "friendlier spreadsheet format.)"
        )
        return _ok({
            "answer": answer, "reasoning": "",
            "duration_sec": 0.0, "prompt_tokens": 0, "eval_tokens": 0,
            "context_target": export_cmd["target"], "context_findings": 0,
            "context_scope": "export",
        })

    # ── AUTO-VAPT: end-to-end autonomous workflow ────────────────────
    # Syntax:
    #   autovapt https://x.com user=alice pass=p1
    #   autovapt https://x.com admin=alice:p1 user=bob:p2 deep
    _AUTOVAPT_RE = re.compile(
        r"^\s*(?:autovapt|auto[-\s]*vapt|full[-\s]*pentest\s+auto)"
        r"\s+(?P<target>https?://\S+|[a-z0-9][a-z0-9.\-]+\.[a-z]{2,}(?:/\S*)?)",
        re.IGNORECASE,
    )
    _av = _AUTOVAPT_RE.search(msg or "")
    if _av and _autovapt_mod:
        target = _av.group("target").rstrip(".,;)'\"")
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        # Pull role=user:pass tokens from the message
        accounts = []
        for m in re.finditer(r"(\w+)\s*=\s*([^\s:]+):(\S+)", msg):
            accounts.append((m.group(1), m.group(2),
                              m.group(3).rstrip(".,;'\"")))
        # Simple user=X pass=Y fallback
        if not accounts:
            u = re.search(r"\buser(?:name)?\s*[:=]\s*(\S+)", msg, re.IGNORECASE)
            p = re.search(r"\bpass(?:word)?\s*[:=]\s*(\S+)", msg, re.IGNORECASE)
            if u and p:
                accounts.append(("user", u.group(1),
                                  p.group(1).rstrip(".,;'\"")))
        is_deep = bool(re.search(r"\b(deep|full|thorough)\b", msg, re.IGNORECASE))

        # ── Issue 4: PREFER the user's online local agent ───────────
        # If the Spybees user has a live paired agent AND the message is
        # from a dashboard-authed user, dispatch the autovapt as an agent
        # job instead of running backend-side Playwright. This means the
        # browser work happens on the user's own machine.
        # IMPORTANT: this runs in a background worker thread via the
        # async chat queue, so flask.session is NOT available. The
        # user_id was captured at request time into data["_session_user_id"].
        chat_uid = data.get("_session_user_id")
        if chat_uid and _agent_registry_mod and accounts:
            try:
                user_agents = _agent_registry_mod.list_agents_for_user(chat_uid)
            except Exception:
                user_agents = []
            online = [a for a in user_agents if a.get("status") == "online"]
            if online:
                # Use the most recently seen online agent
                chosen = sorted(online, key=lambda a: a.get("last_seen_at", ""),
                                  reverse=True)[0]
                agent_id = chosen["agent_id"]
                # Use the first account for the browser login step
                _, auth_user, auth_pwd = accounts[0]
                creds = {"username": auth_user, "password": auth_pwd}
                try:
                    with _agent_registry_mod._read_conn() as _c:   # Phase A Step 12: chat enc_key read
                        row = _c.execute(
                            "SELECT enc_key FROM agents WHERE agent_id = ?",
                            (agent_id,),
                        ).fetchone()
                    envelope = _agent_registry_mod.encrypt_creds(
                        row["enc_key"], creds,
                    )
                    # Tier A4: chat `headed` keyword → opens visible Chrome
                    # on the user's agent machine
                    want_headed = bool(re.search(r"\b(headed|visible|show[-_\s]?browser)\b",
                                                   msg, re.IGNORECASE))
                    job = _agent_registry_mod.enqueue_job(
                        user_id=chat_uid, agent_id=agent_id,
                        job_type="autovapt", target=target,
                        config={"max_pages": 25 if is_deep else 15,
                                 "headless": not want_headed,
                                 "deep": is_deep},
                        creds_envelope=envelope,
                    )
                except Exception as e:
                    return _bad(f"agent dispatch failed: {type(e).__name__}: {e}",
                                 500)
                answer = (
                    f"🚀 **autovapt dispatched to your local agent**\n"
                    f"- Target: `{target}`\n"
                    f"- Agent: `{chosen.get('display_name') or agent_id}` "
                    f"({chosen.get('platform','?')})\n"
                    f"- Job ID: `{job['job_id']}`\n\n"
                    f"The browser-side crawl runs on your machine (Playwright). "
                    f"When complete, the backend runs injection + verify + "
                    f"correlate + report + Excel using existing Hunter modules — "
                    f"no duplicate VAPT engine.\n\n"
                    f"Watch progress at **Hunting → Agents → Your recent scan "
                    f"jobs** or query `/hunter/api/agents/jobs/{job['job_id']}`."
                )
                saved_to = _persist_chat_turn(
                    user_msg=f"[autovapt→agent] {target}", answer=answer,
                    analysis_mode=analysis_mode,
                    context_scope="autovapt_agent",
                    context_target=target, context_findings=0,
                    duration_sec=0.0, eval_tokens=0, profile_id=profile_id,
                )
                return _ok({
                    "answer": answer, "reasoning": "",
                    "duration_sec": 0.0, "prompt_tokens": 0, "eval_tokens": 0,
                    "context_target": target, "context_findings": 0,
                    "context_scope": "autovapt_agent",
                    "agent_job": {
                        "job_id": job["job_id"], "agent_id": agent_id,
                        "status": job["status"],
                    },
                    "saved_to": saved_to,
                })
            elif user_agents:
                # Paired but none online — be explicit, don't silently fall back
                return _ok({
                    "answer": (
                        f"ℹ️ **You have {len(user_agents)} agent(s) paired but "
                        f"none are online right now.**\n\n"
                        f"- Start your agent: `hunter-agent run`\n"
                        f"- Or add `backend-only` to the message to force "
                        f"backend-side Playwright (uses the Mac browser).\n\n"
                        f"Falling back to BACKEND-side execution is **disabled** "
                        f"by default so target credentials stay on your "
                        f"machine. Override with `backend-only` if needed."
                    ),
                    "reasoning": "", "duration_sec": 0.0,
                    "prompt_tokens": 0, "eval_tokens": 0,
                    "context_target": target, "context_findings": 0,
                    "context_scope": "autovapt_no_agent",
                })

        # Legacy backend-side autovapt — only when (a) no agent paired, OR
        # (b) user explicitly says `backend-only`, OR (c) no creds provided
        backend_only = bool(re.search(r"\bbackend[-_\s]*only\b", msg,
                                        re.IGNORECASE))
        if not backend_only and _agent_registry_mod and chat_uid and accounts:
            # Earlier branch didn't trigger means no agents at all — give
            # user clear guidance rather than silently falling back
            return _ok({
                "answer": (
                    f"ℹ️ **No local agent paired to your account yet.**\n\n"
                    f"The autovapt workflow prefers running Playwright on "
                    f"your own Windows/Linux/macOS machine so target "
                    f"credentials never touch the backend.\n\n"
                    f"**Next step:** go to **Hunting → Agents → Generate "
                    f"pairing code**, install the agent, then re-send this "
                    f"chat message.\n\n"
                    f"If you really want to run on the Mac backend anyway, "
                    f"add the keyword `backend-only` to your message. "
                    f"Example: `autovapt {target} user=X pass=*** backend-only`."
                ),
                "reasoning": "", "duration_sec": 0.0,
                "prompt_tokens": 0, "eval_tokens": 0,
                "context_target": target, "context_findings": 0,
                "context_scope": "autovapt_no_agent",
            })

        cfg = _autovapt_mod.AutoVaptConfig(
            deep=is_deep,
            rbac_enabled=len(accounts) >= 2,
        )
        try:
            r = _autovapt_mod.run_autovapt(target, accounts, config=cfg)
        except Exception as e:
            return _bad(f"autovapt crashed: {type(e).__name__}: {e}", 500)
        answer = (
            f"🛡️ **Autonomous VAPT complete** on `{target}` "
            f"({int(r.ended_at - r.started_at)}s)\n"
            f"- Scan ID: `{r.scan_id}`\n"
            f"- Auth status: {r.auth_status}\n"
            f"- Phases completed: `{', '.join(r.phases_completed) or 'none'}`\n"
            f"- Phases skipped: `{', '.join(r.phases_skipped) or 'none'}`\n"
            f"- Phases failed: `{', '.join(r.phases_failed) or 'none'}`\n"
            f"- Pages discovered: **{r.pages_discovered}**\n"
            f"- APIs discovered: **{r.apis_discovered}**\n"
            f"- Findings persisted: **{r.findings_persisted}**\n"
            f"- Attack-paths detected: **{r.attack_paths_found}**\n\n"
        )
        if r.report_paths:
            answer += "### Reports\n"
            for kind, p in r.report_paths.items():
                answer += f"- `{kind}`: `{p}`\n"
        if r.excel_path:
            answer += f"\n### Excel export\n- `{r.excel_path}`\n"
        if r.errors:
            answer += f"\n### Errors\n" + "\n".join(f"- {e}" for e in r.errors[:6])
        saved_to = _persist_chat_turn(
            user_msg=f"[autovapt] {target}", answer=answer,
            analysis_mode=analysis_mode, context_scope="autovapt",
            context_target=target, context_findings=r.findings_persisted,
            duration_sec=r.ended_at - r.started_at, eval_tokens=0,
            profile_id=profile_id,
        )
        return _ok({
            "answer": answer, "reasoning": "",
            "duration_sec": round(r.ended_at - r.started_at, 2),
            "prompt_tokens": 0, "eval_tokens": 0,
            "context_target": target,
            "context_findings": r.findings_persisted,
            "context_scope": "autovapt",
            "autovapt_result": {
                "scan_id": r.scan_id,
                "phases_completed": r.phases_completed,
                "phases_failed": r.phases_failed,
                "findings": r.findings_persisted,
                "report_paths": r.report_paths,
                "excel_path": r.excel_path,
            },
            "saved_to": saved_to,
        })

    # ── EXCEL EXPORT: `export excel [for target]` ────────────────────
    _EXCEL_RE = re.compile(
        r"^\s*(?:export\s+excel|xlsx|excel\s+export)"
        r"(?:\s+(?:for|of)?\s+(?P<target>\S+))?",
        re.IGNORECASE,
    )
    _ex = _EXCEL_RE.search(msg or "")
    if _ex and _excel_mod:
        if not _excel_mod.is_available():
            return _ok({
                "answer": _excel_mod.install_instructions(),
                "reasoning": "", "duration_sec": 0.0,
                "prompt_tokens": 0, "eval_tokens": 0,
                "context_target": None, "context_findings": 0,
                "context_scope": "excel_unavailable",
            })
        t = _ex.group("target")
        try:
            path = _excel_mod.export_all_findings(target=t)
            return _ok({
                "answer": f"📊 **Excel export written** → `{path}`\n\n"
                           f"Sheets: All Findings, Severity Rollup, Scan History, "
                           f"Coverage, Attack Paths. Download from the Mac via:\n"
                           f"```bash\nscp administrator@10.0.8.96:{path} ./\n```",
                "reasoning": "", "duration_sec": 0.0,
                "prompt_tokens": 0, "eval_tokens": 0,
                "context_target": t, "context_findings": 0,
                "context_scope": "excel_export",
                "excel_path": path,
            })
        except Exception as e:
            return _bad(f"excel export failed: {type(e).__name__}: {e}", 500)

    # ── ATTACK PATHS: `attack paths for target` ──────────────────────
    _AP_RE = re.compile(
        r"^\s*(?:attack[-\s]*paths?|chain\s+analysis|correlate)"
        r"(?:\s+for\s+(?P<target>\S+))?",
        re.IGNORECASE,
    )
    _ap = _AP_RE.search(msg or "")
    if _ap and _attack_paths_mod:
        t = _ap.group("target") or _extract_target_hint(msg)
        if not t:
            return _bad("attack-paths needs a target — "
                        "`attack paths for stagecustom.ae1stcry.com`")
        try:
            paths = _attack_paths_mod.correlate(t)
            md = _attack_paths_mod.render_markdown(paths, t)
            return _ok({
                "answer": md, "reasoning": "",
                "duration_sec": 0.0, "prompt_tokens": 0, "eval_tokens": 0,
                "context_target": t, "context_findings": len(paths),
                "context_scope": "attack_paths",
                "paths": [{"title": p.title, "severity": p.severity,
                            "impact_score": p.impact_score}
                           for p in paths],
            })
        except Exception as e:
            return _bad(f"attack-path analysis failed: {e}", 500)

    # ── Active-injection: payload-based SQLi/XSS/SSRF/etc testing ─────
    # Syntax:
    #   "inject <URL>"
    #   "inject <URL> user=X pass=Y" (optional auth)
    #   "inject <URL> only=sqli,xss"
    #   "payload-scan <URL> deep"
    _INJECT_CMD_RE = re.compile(
        r"^\s*(?:inject|payload[-_\s]*scan|active[-_\s]*test|active[-_\s]*scan)"
        r"\s+(?P<target>https?://\S+|[a-z0-9][a-z0-9.\-]+\.[a-z]{2,}(?:/\S*)?)",
        re.IGNORECASE,
    )
    m_inj = _INJECT_CMD_RE.search(msg or "")
    if m_inj:
        if not _injections_mod:
            return _ok({
                "answer": ("❌ **injections module failed to import** — check "
                           "the Spybees stderr log for the Python error."),
                "reasoning": "", "duration_sec": 0.0,
                "prompt_tokens": 0, "eval_tokens": 0,
                "context_target": None, "context_findings": 0,
                "context_scope": "injection_unavailable",
            })
        target = m_inj.group("target").rstrip(".,;)'\"")
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        # Optional auth from the same message
        extra_headers = _extract_headers_from_message(msg)
        auth_user_match = re.search(
            r"(?:user(?:name)?)\s*[:=]\s*(\S+)", msg, re.IGNORECASE)
        auth_pass_match = re.search(
            r"(?:pass(?:word)?|pwd)\s*[:=]\s*(\S+)", msg, re.IGNORECASE)
        auth_role = ""
        if auth_user_match and auth_pass_match:
            try:
                lr = authn.login(
                    target, auth_user_match.group(1),
                    auth_pass_match.group(1).rstrip(".,;'\""),
                    extra_headers=extra_headers,
                )
                if lr.success and lr.session:
                    extra_headers.update(lr.session.as_headers())
                    auth_role = f"form:{auth_user_match.group(1)}"
            except Exception as e:
                extra_headers["X-Hunter-Login-Error"] = str(e)[:60]
        # Intensity
        is_deep = bool(re.search(r"\b(deep|full|thorough)\b", msg, re.IGNORECASE))
        # Which classes?
        only_match = re.search(r"\bonly\s*[:=]?\s*([a-z_,\s]+)", msg, re.IGNORECASE)
        enabled = frozenset()
        if only_match:
            parts = [p.strip().lower() for p in re.split(r"[,\s]+", only_match.group(1)) if p.strip()]
            enabled = frozenset(parts)
        cfg = _injections_mod.InjectionConfig(
            intensity="deep" if is_deep else "balanced",
            max_payloads_per_param=8 if is_deep else 5,
            max_params_per_endpoint=25 if is_deep else 15,
            total_timeout_sec=600 if is_deep else 240,
            enabled_classes=enabled,
        )
        # Build endpoints list — if URL has query string we test that one;
        # otherwise we test the single URL with just path params.
        endpoints = [{
            "method": "GET", "url": target,
            "content_type": "", "body": None,
        }]
        # Also discover endpoints via existing hunter if the user asked `deep`
        if is_deep:
            try:
                h_result = hunter.hunt(
                    target, extra_headers=extra_headers, max_endpoints=20,
                )
                for ep in h_result.endpoints[:20]:
                    endpoints.append({
                        "method": ep.method or "GET",
                        "url": ep.url,
                        "content_type": "",
                        "body": None,
                    })
            except Exception:
                pass

        try:
            scan = _injections_mod.run_injection_scan(
                endpoints, auth_headers=extra_headers,
                auth_role=auth_role, config=cfg,
            )
        except Exception as e:
            return _bad(f"injection scan crashed: {type(e).__name__}: {e}", 500)

        # Persist findings into the DB
        from .findings_db import init_db, upsert_finding, record_observation, _conn as _db_conn
        import datetime as _dt
        try:
            init_db()
            report_dir_name = f"injection_scan_{int(time.time())}"
            with _db_conn() as c:
                observed_at = _dt.datetime.utcnow().isoformat()
                for f in scan["findings"]:
                    f["target"] = target
                    fp = upsert_finding(c, f, observed_at)
                    record_observation(
                        c,
                        fingerprint=fp,
                        report_dir=report_dir_name,
                        scan_id=None,
                        audit_profile_id=None,
                        audit_profile_label="hunter_injection",
                        observed_at=observed_at,
                        source="hunter_chat_inject",
                    )
        except Exception as e:
            scan["persist_error"] = f"{type(e).__name__}: {e}"

        # Format the chat answer
        by_sev: dict[str, int] = {}
        for f in scan["findings"]:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        sev_line = " · ".join(
            f"{v} {k}" for k, v in sorted(
                by_sev.items(),
                key=lambda kv: {"critical":0,"high":1,"medium":2,"low":3,"info":4}.get(kv[0], 9)
            )
        ) or "no findings"
        top = scan["findings"][:10]
        top_lines = "\n".join(
            f"{i+1}. **[{f['severity']}]** {f['title']} — "
            f"confidence `{json.loads(f['description']).get('confidence','?')}`, "
            f"CVSS {f.get('cvss_score', 'n/a')}"
            for i, f in enumerate(top)
        )
        answer = (
            f"🧨 **Active injection scan complete** ({scan['duration_sec']}s)\n"
            f"- Endpoints tested: **{scan['endpoints_tested']}**\n"
            f"- Payload classes run: SQLi, NoSQLi, XSS, SSTI, Command, Path "
            f"traversal, SSRF, XXE, LDAP, Open-redirect\n"
            f"- Auth: {'✅ `' + auth_role + '`' if auth_role else '❌ unauthenticated'}\n"
            f"- Intensity: **{cfg.intensity}** ({cfg.max_payloads_per_param} "
            f"payloads × {cfg.max_params_per_endpoint} params)\n\n"
            f"### Findings: {sev_line}\n\n"
            f"{top_lines if top else '_No vulnerabilities found with the payloads sent._'}"
        )
        if scan.get("persist_error"):
            answer += f"\n\n⚠️ DB persist warning: {scan['persist_error']}"
        answer += (
            "\n\n_All findings have been saved to the DB. View in **All Issues** "
            "tab filtered by target. Each finding carries request/response "
            "evidence + confidence level._"
        )
        saved_to = _persist_chat_turn(
            user_msg=f"[inject] {target} auth={bool(auth_role)}",
            answer=answer, analysis_mode=analysis_mode,
            context_scope="injection", context_target=target,
            context_findings=len(scan["findings"]),
            duration_sec=scan["duration_sec"], eval_tokens=0,
            profile_id=profile_id,
        )
        return _ok({
            "answer": answer, "reasoning": "",
            "duration_sec": round(scan["duration_sec"], 2),
            "prompt_tokens": 0, "eval_tokens": 0,
            "context_target": target,
            "context_findings": len(scan["findings"]),
            "context_scope": "injection",
            "injection_result": scan,
            "saved_to": saved_to,
        })

    # ── Browser-crawl: Playwright-driven authenticated crawl ──────────
    # Syntax: "browsercrawl <URL> user=X pass=Y" or
    #         "crawl <URL> with user:X pass:Y"
    # This runs Playwright instead of the requests-based authn flow,
    # capturing the full authenticated API surface via browser network tap.
    _BROWSER_CRAWL_RE = re.compile(
        r"^\s*(?:browser\s*crawl|browsercrawl|crawl|spider|explore|autoexplore)"
        r"[^\n]*?(?P<target>https?://\S+|[a-z0-9][a-z0-9.\-]+\.[a-z]{2,}(?:/\S*)?)"
        r"[^\n]*?"
        r"(?:(?:user(?:name)?|email|login)\s*[:=\s]+(?P<user>\S+))"
        r"[^\n]*?"
        r"(?:(?:pass(?:word)?|pwd)\s*[:=\s]+(?P<pwd>\S+))",
        re.IGNORECASE | re.DOTALL,
    )
    m = _BROWSER_CRAWL_RE.search(msg or "")
    if m:
        if not _browser_mod or not _browser_mod.is_available():
            return _ok({
                "answer": (
                    "❌ **Browser crawl requires Playwright**, which is not "
                    "available on this Mac.\n\n" +
                    (_browser_mod.install_instructions() if _browser_mod else
                     "The browser module itself failed to import — check the daemon logs.")
                ),
                "reasoning": "", "duration_sec": 0.0,
                "prompt_tokens": 0, "eval_tokens": 0,
                "context_target": None, "context_findings": 0,
                "context_scope": "browser_unavailable",
            })
        target = m.group("target").rstrip(".,;)'\"")
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        username = m.group("user").strip()
        password = m.group("pwd").strip().rstrip(".,;)'\"")
        try:
            # Short timeout crawl — keep chat-responsive. User can bump
            # via "deep" keyword.
            is_deep = bool(re.search(r"\b(deep|full|thorough)\b", msg, re.IGNORECASE))
            cfg = _browser_mod.CrawlConfig(
                max_pages=40 if is_deep else 15,
                max_depth=3 if is_deep else 2,
                total_timeout_sec=600 if is_deep else 180,
                headless=True,
            )
            result = _browser_mod.crawl_with_auth_sync(
                target, username, password, config=cfg,
            )
        except Exception as e:
            return _bad(f"browser crawl crashed: {type(e).__name__}: {e}", 500)

        # Format the result as a chat answer
        if not result.login_success:
            answer = (
                f"❌ **Playwright login failed on `{target}`.**\n\n"
                f"Evidence:\n"
                + "\n".join(f"- {e}" for e in result.login_evidence[:6])
                + f"\n\nTried crawl anyway? No — login is prerequisite. "
                f"Errors during attempt: {len(result.errors)}."
            )
        else:
            api_preview = "\n".join(
                f"- `{e['method']} {e['path_pattern']}` "
                f"(obs={e['observed_count']}, status={e['sample_response_status']})"
                for e in result.api_endpoints[:15]
            )
            page_preview = "\n".join(
                f"- {p.url} ({p.forms_count} forms, {p.buttons_count} buttons, "
                f"{p.links_count} links)"
                for p in result.target_pages[:10]
            )
            answer = (
                f"🔑 **Authenticated via Playwright ({result.duration_sec}s)**\n"
                f"- Session cookies: `{', '.join(result.session_cookies.keys()) or '(none)'}`\n"
                f"- Pages visited: **{result.pages_visited}** (queued: {result.pages_queued})\n"
                f"- Authenticated APIs discovered: **{len(result.api_endpoints)}**\n"
                f"- Network calls captured: **{len(result.captured_requests)}**\n"
                f"- Destructive buttons skipped: **{len(result.destructive_skipped)}**\n\n"
                f"### Top 15 authenticated API endpoints\n{api_preview or '_(none captured)_'}\n\n"
                f"### First 10 pages discovered\n{page_preview or '_(none)_'}\n\n"
                f"_Phase 2 crawl complete. Next: use these endpoints as input to a "
                f"full autopentest — type `autopentest {target}` to chain._"
            )
        saved_to = _persist_chat_turn(
            user_msg=f"[browsercrawl] {target} user={username}",
            answer=answer, analysis_mode=analysis_mode,
            context_scope="browsercrawl", context_target=target,
            context_findings=len(result.api_endpoints),
            duration_sec=result.duration_sec, eval_tokens=0,
            profile_id=profile_id,
        )
        return _ok({
            "answer": answer, "reasoning": "",
            "duration_sec": round(result.duration_sec, 2),
            "prompt_tokens": 0, "eval_tokens": 0,
            "context_target": target,
            "context_findings": len(result.api_endpoints),
            "context_scope": "browsercrawl",
            "browsercrawl_result": result.to_dict(),
            "saved_to": saved_to,
        })

    # ── Auth-pentest: login + autopentest in one command ─────────────
    auth_cmd = _extract_auth_pentest_command(msg)
    if auth_cmd:
        tgt = auth_cmd["target"]
        if not tgt.startswith(("http://", "https://")):
            tgt = "https://" + tgt
        username = auth_cmd["username"]
        password = auth_cmd["password"]
        extra_headers = _extract_headers_from_message(msg)
        # Step 1 — try to log in and get an authenticated session
        try:
            lr = authn.login(tgt, username, password, extra_headers=extra_headers)
        except Exception as e:
            return _bad(f"login attempt crashed: {type(e).__name__}: {e}", 500)
        if not lr.success:
            attempts_md = "\n".join(
                f"  - {a.get('url')}  [{a.get('method')}]  status="
                f"{a.get('status', '?')} · {a.get('note', '')}"
                for a in lr.attempts
            )
            fail_msg = (
                f"❌ **Login failed on `{tgt}` with user `{username}`.**\n\n"
                f"Tried {len(lr.attempts)} login flows:\n```\n{attempts_md}\n```\n\n"
                f"Reasons this might fail:\n"
                f"• Credentials are wrong — double-check username/password\n"
                f"• Login isn't at a standard path — pass an explicit URL:\n"
                f"  `login https://app/custom-login user={username} pass=***`\n"
                f"• Site uses JS-rendered login (React/Vue SPA) — Hunter's phase-1 "
                f"login handler can't drive a headless browser yet (phase-2 feature)\n"
                f"• Site needs MFA/CAPTCHA — not supported yet\n\n"
                f"Falling back to unauthenticated autopentest on the public surface."
            )
            # Still run autopentest on the public parts so the response isn't empty
            try:
                ap = orchestrator.run_autopentest(tgt, extra_headers=extra_headers)
                answer = fail_msg + "\n\n" + orchestrator.format_autopentest_chat(ap)
            except Exception:
                answer = fail_msg
            saved_to = _persist_chat_turn(
                user_msg=f"[login+pentest] {tgt} user={username}",
                answer=answer, analysis_mode=analysis_mode,
                context_scope="auth_pentest_failed", context_target=tgt,
                context_findings=0, duration_sec=0.0, eval_tokens=0,
                profile_id=profile_id,
            )
            return _ok({
                "answer": answer, "reasoning": "",
                "duration_sec": 0.0, "prompt_tokens": 0, "eval_tokens": 0,
                "context_target": tgt, "context_findings": 0,
                "context_scope": "auth_pentest_failed",
                "login_attempts": lr.attempts,
                "saved_to": saved_to,
            })
        # Step 2 — login succeeded; run autopentest with the auth session
        sess = lr.session
        auth_headers = sess.as_headers()
        # Merge any user-supplied extra headers on top (e.g. CSRF)
        if extra_headers:
            auth_headers.update(extra_headers)
        try:
            ap = orchestrator.run_autopentest(tgt, extra_headers=auth_headers)
        except Exception as e:
            return _bad(
                f"login succeeded but autopentest crashed: "
                f"{type(e).__name__}: {e}", 500)

        # Step 3 — optionally kick off Spybees' deep scan with the cookies
        deep_scan_trigger = None
        if auth_cmd.get("deep"):
            try:
                host = tgt.replace("https://", "").replace("http://", "").split("/")[0]
                started = scan_launcher.start_scan(
                    host, profile="deep",
                    cookie=auth_headers.get("Cookie", "") or
                           data.get("_cookie_header", ""),
                )
                deep_scan_trigger = {
                    "target": host, "profile": "deep",
                    "scan_id": started.scan_id,
                }
            except Exception as e:
                ap.errors.append(f"deep scan trigger failed: {e}")

        cookie_summary = ", ".join(sess.cookies.keys()) or "(none)"
        header_line = f"Authorization: {sess.auth_header[:40]}..." if sess.auth_header else "(no bearer)"
        answer = (
            f"🔑 **Authenticated as `{sess.username}` via {sess.method} login "
            f"on `{sess.login_url}`** ({sess.duration_sec}s).\n"
            f"- Session cookies carried forward: `{cookie_summary}`\n"
            f"- Auth header: `{header_line}`\n\n"
            + orchestrator.format_autopentest_chat(ap)
        )
        if deep_scan_trigger:
            answer += (
                f"\n\n### Deep scan ALSO started (background, authenticated)\n"
                f"Spybees `deep` profile (29 tools, ~2 hr) now running on "
                f"`{deep_scan_trigger['target']}` as scan "
                f"`{deep_scan_trigger['scan_id']}` with the logged-in session. "
                f"Hunter will auto-triage when it completes."
            )
        saved_to = _persist_chat_turn(
            user_msg=f"[login+pentest] {tgt} user={username}",
            answer=answer, analysis_mode=analysis_mode,
            context_scope="auth_pentest", context_target=ap.target,
            context_findings=ap.findings_total,
            duration_sec=ap.duration_sec + sess.duration_sec,
            eval_tokens=0, profile_id=profile_id,
        )
        payload = {
            "answer": answer, "reasoning": "",
            "duration_sec": round(ap.duration_sec + sess.duration_sec, 2),
            "prompt_tokens": 0, "eval_tokens": 0,
            "context_target": ap.target, "context_findings": ap.findings_total,
            "context_scope": "auth_pentest",
            "auth_session": sess.to_dict(),
            "autopentest_report": ap.to_dict(),
            "saved_to": saved_to,
        }
        if deep_scan_trigger:
            payload["scan_trigger"] = deep_scan_trigger
        return _ok(payload)

    # ── Autopentest: the full orchestrated audit flow ──
    autopen_cmd = _extract_autopentest_command(msg)

    # ── AUTO-ESCALATION ─────────────────────────────────────────────────
    # If the user hasn't typed "autopentest" explicitly, but their persona
    # settings say "test aggressively" (api/owasp personas + high effort),
    # AND the message mentions a URL + vuln-testing intent — upgrade to a
    # full autopentest automatically. This is what the user set the persona
    # dropdown for; they shouldn't also have to remember the verb.
    #
    # The historical probe regex requires rigid phrasings ("check <URL>");
    # this escalation catches natural language like
    # "Check for vulnerabilities on <URL>".
    if not autopen_cmd:
        try:
            _AGGRESSIVE_PERSONAS = {"api", "owasp_top10", "web_app", "cloud"}
            active_personas = set(skills.active_skills())
            persona_match = bool(active_personas & _AGGRESSIVE_PERSONAS)
            effort_high = skills.effort_level() == "high"
            tgt_for_escalation = _extract_target_hint(msg)
            has_url = bool(tgt_for_escalation)
            has_intent = bool(_VULN_INTENT_RE.search(msg))
            if persona_match and effort_high and has_url and has_intent:
                # Synthesize an autopentest command on the user's behalf.
                # Default to NON-deep (the 1-5 min flow); the user can still
                # say "deep" to opt into the 2-hr full scan.
                wants_deep = bool(re.search(r"\b(deep|full|thorough|exhaustive)\b", msg, re.IGNORECASE))
                autopen_cmd = {"target": tgt_for_escalation, "deep": wants_deep,
                               "auto_escalated": True}
        except Exception:
            pass

    if autopen_cmd:
        extra_headers = _extract_headers_from_message(msg)
        try:
            tgt = autopen_cmd["target"]
            if not tgt.startswith(("http://", "https://")):
                tgt = "https://" + tgt
            # Pre-flight reachability check — if this Mac can't reach the
            # target, there's nothing the orchestrator can do, and the LLM
            # will hallucinate if we fall through. Return honest error now.
            reach = _reachability_check(tgt, timeout=6.0)
            if not reach.get("reachable"):
                err_msg = (
                    f"❌ **Target unreachable** — this Mac cannot reach "
                    f"`{tgt}` ({reach.get('error') or 'timeout'}).\n\n"
                    "This usually means:\n"
                    "• Corporate firewall blocks outbound to public labs "
                    "(testphp.vulnweb.com, demo.testfire.net, etc.).\n"
                    "• DNS resolution failing for the hostname.\n"
                    "• Target is down or behind a VPN the Mac is not on.\n\n"
                    "**Try a target the Mac can reach** — your internal stage "
                    "hosts work (e.g. `stagecustom.ae1stcry.com`, "
                    "`stagepayment.fcappservices.in`). Verify first with:\n"
                    f"```\nssh administrator@10.0.8.96 \"curl -sSI --max-time 5 {tgt} | head -3\"\n```"
                )
                saved_to = _persist_chat_turn(
                    user_msg=msg, answer=err_msg, analysis_mode=analysis_mode,
                    context_scope="unreachable", context_target=tgt,
                    context_findings=0, duration_sec=reach.get("elapsed_ms", 0)/1000.0,
                    eval_tokens=0, profile_id=profile_id,
                )
                return _ok({
                    "answer": err_msg, "reasoning": "",
                    "duration_sec": round(reach.get("elapsed_ms", 0)/1000.0, 2),
                    "prompt_tokens": 0, "eval_tokens": 0,
                    "context_target": tgt, "context_findings": 0,
                    "context_scope": "unreachable",
                    "saved_to": saved_to,
                })
            ap = orchestrator.run_autopentest(tgt, extra_headers=extra_headers)
        except Exception as e:
            return _bad(f"autopentest failed: {type(e).__name__}: {e}", 500)

        # If the user asked for `deep`, ALSO kick off Spybees' deep scan
        # (29 tools, ~2 hr). The fast report is returned now; the deep scan
        # runs in the background and the chat UI will auto-attach a poller.
        deep_scan_trigger = None
        if autopen_cmd.get("deep"):
            try:
                host = autopen_cmd["target"].replace("https://", "").replace("http://", "").split("/")[0]
                started = scan_launcher.start_scan(
                    host, profile="deep",
                    cookie=data.get("_cookie_header", ""),
                )
                deep_scan_trigger = {
                    "target": host, "profile": "deep",
                    "scan_id": started.scan_id,
                }
            except Exception as e:
                ap.errors.append(f"deep scan trigger failed: {e}")

        answer = orchestrator.format_autopentest_chat(ap)
        if autopen_cmd.get("auto_escalated"):
            answer = (
                "_Auto-escalated to autopentest because your persona is set to "
                "**" + ", ".join(sorted(skills.active_skills())) + "** at effort "
                "**" + skills.effort_level() + "**. Add `deep` to the message to "
                "also kick off Spybees' 29-module deep scan (~2 hr)._\n\n"
            ) + answer
        if deep_scan_trigger:
            answer += (
                f"\n\n### Deep scan ALSO started (background)\n"
                f"Spybees `deep` profile (29 tools, ~2 hr) now running on "
                f"`{deep_scan_trigger['target']}` as scan "
                f"`{deep_scan_trigger['scan_id']}`. Hunter will auto-triage "
                f"when it completes."
            )
        saved_to = _persist_chat_turn(
            user_msg=msg, answer=answer, analysis_mode=analysis_mode,
            context_scope="autopentest", context_target=ap.target,
            context_findings=ap.findings_total, duration_sec=ap.duration_sec,
            eval_tokens=0, profile_id=profile_id,
        )
        payload = {
            "answer": answer, "reasoning": "",
            "duration_sec": round(ap.duration_sec, 2),
            "prompt_tokens": 0, "eval_tokens": 0,
            "context_target": ap.target, "context_findings": ap.findings_total,
            "context_scope": "autopentest",
            "autopentest_report": ap.to_dict(),
            "saved_to": saved_to,
        }
        if deep_scan_trigger:
            # The browser UI already knows how to attach to a scan_id and
            # poll — hand it the trigger so it hooks up automatically.
            payload["scan_trigger"] = deep_scan_trigger
        return _ok(payload)

    # ── Hunt-intent: autonomous authenticated API hunter ──
    hunt_target = _extract_hunt_command(msg)
    if hunt_target:
        extra_headers = _extract_headers_from_message(msg)
        try:
            # Normalise to a base URL — strip path for discovery
            parsed = _urlparse_wrapper(hunt_target)
            seed_url = parsed if parsed else hunt_target
            if not seed_url.startswith(("http://", "https://")):
                seed_url = "https://" + seed_url
            report = hunter.hunt(seed_url, extra_headers=extra_headers)
        except Exception as e:
            return _bad(f"hunt failed: {type(e).__name__}: {e}", 500)
        context = hunter.format_hunt_context(report)
        try:
            resp = llm.generate(
                prompts.prompt_free_chat(msg, context=context),
                system=prompts.system_prompt_with_skills(),
                num_predict=1800,
                temperature=0.3,
            )
            answer = resp.final
            duration = resp.duration_sec
            eval_tokens = resp.eval_tokens
            prompt_tokens = resp.prompt_tokens
        except llm.LLMError as e:
            answer = (
                f"Hunt completed ({report.unique_findings} findings on "
                f"{report.endpoints_reachable}/{report.endpoints_discovered} endpoints "
                f"in {report.duration_sec}s) but the LLM failed to summarise: {e}"
            )
            duration = 0.0
            eval_tokens = 0
            prompt_tokens = 0
        saved_to = _persist_chat_turn(
            user_msg=msg,
            answer=answer,
            analysis_mode=analysis_mode,
            context_scope="hunt",
            context_target=report.seed_url,
            context_findings=report.unique_findings,
            duration_sec=duration,
            eval_tokens=eval_tokens,
            profile_id=profile_id,
        )
        return _ok({
            "answer": answer,
            "reasoning": "",
            "duration_sec": round(duration, 2),
            "prompt_tokens": prompt_tokens,
            "eval_tokens": eval_tokens,
            "context_target": report.seed_url,
            "context_findings": report.unique_findings,
            "context_scope": "hunt",
            "hunt_report": report.to_dict(),
            "saved_to": saved_to,
        })

    # ── Probe-intent detection (Epic B): synchronous active probing of ONE URL ──
    probe_target = _extract_probe_command(msg)
    if probe_target:
        extra_headers = _extract_headers_from_message(msg)
        try:
            pr = probes.run_probes(probe_target, extra_headers=extra_headers)
        except Exception as e:
            return _bad(f"probe failed: {type(e).__name__}: {e}", 500)
        context = probes.format_probe_context(pr)
        t0 = pr.started_at
        # Feed the probe output into the LLM for a human brief
        try:
            resp = llm.generate(
                prompts.prompt_free_chat(msg, context=context),
                system=prompts.system_prompt_with_skills(),
                num_predict=1800,
                temperature=0.3,
            )
            answer = resp.final
            duration = resp.duration_sec
            eval_tokens = resp.eval_tokens
            prompt_tokens = resp.prompt_tokens
        except llm.LLMError as e:
            answer = (
                f"Probe completed ({len(pr.findings)} findings in "
                f"{pr.duration_sec}s) but the LLM failed to summarise: {e}"
            )
            duration = 0.0
            eval_tokens = 0
            prompt_tokens = 0
        saved_to = _persist_chat_turn(
            user_msg=msg,
            answer=answer,
            analysis_mode=analysis_mode,
            context_scope="probe",
            context_target=pr.target,
            context_findings=len(pr.findings),
            duration_sec=duration,
            eval_tokens=eval_tokens,
            profile_id=profile_id,
        )
        return _ok({
            "answer": answer,
            "reasoning": "",
            "duration_sec": round(duration, 2),
            "prompt_tokens": prompt_tokens,
            "eval_tokens": eval_tokens,
            "context_target": pr.target,
            "context_findings": len(pr.findings),
            "context_scope": "probe",
            "probe_result": pr.to_dict(),
            "saved_to": saved_to,
        })

    # ── Scan-trigger intent detection — handed off to the browser to launch ──
    scan_cmd = _extract_scan_command(msg)
    if scan_cmd:
        tgt = scan_cmd["target"]
        prof = scan_cmd["profile"]
        force = scan_cmd.get("force", False)
        pinfo = SPYBEES_PROFILES.get(prof, {})
        details = ""
        if pinfo:
            details = (
                f" Profile: `{prof}` — {pinfo.get('modules', '?')} modules, "
                f"~{pinfo.get('timeout_min', '?')} min timeout. "
                f"({pinfo.get('desc', '')})"
            )
        return _ok({
            "answer": (
                f"Starting a Spybees scan on **{tgt}**.{details} "
                f"{'(skipping reachability check) ' if force else ''}"
                "I'll analyze the results in this chat as soon as the scan finishes."
            ),
            "reasoning": "",
            "duration_sec": 0.0,
            "prompt_tokens": 0,
            "eval_tokens": 0,
            "context_target": None,
            "context_findings": 0,
            "context_scope": "scan_trigger",
            "scan_trigger": {
                "target": tgt,
                "profile": prof,
                "profile_id": profile_id,
                "force": force,
            },
        })

    # ── Smart context, three strategies ──
    #   0. target mentioned + vuln-testing intent → run a LIVE probe NOW
    #      (so we're not just reciting historical findings — we actually test)
    #   1. target mentioned → pull that target's historical findings as backup
    #   2. no target but a search intent (module/vuln keyword) → search corpus
    target_hint = _extract_target_hint(msg)
    context = ""
    context_target: Optional[str] = None
    context_findings = 0
    context_scope = "none"

    # Detect vulnerability-testing intent — the user wants a LIVE check, not
    # a summary of old scans. Matches phrases like "check for vulnerabilities",
    # "scan for OWASP", "test for bugs", "find issues", "audit", "pentest".
    _VULN_INTENT_RE = re.compile(
        r"\b(?:vulnerab|vuln|owasp|pentest|exploit|bug|issue|insecur|"
        r"security\s+(?:test|check|scan|audit)|test\s+for|check\s+for|"
        r"scan\s+for|audit|probe|assess)", re.IGNORECASE)

    live_probe_context = ""
    if target_hint and _VULN_INTENT_RE.search(msg):
        try:
            extra_headers = _extract_headers_from_message(msg)
            # Normalise to a full URL — probes needs scheme
            probe_target = target_hint
            if not probe_target.startswith(("http://", "https://")):
                probe_target = "https://" + probe_target
            pr = probes.run_probes(probe_target, extra_headers=extra_headers)
            live_probe_context = probes.format_probe_context(pr)
            if live_probe_context:
                context_target = pr.final_url or pr.target
                context_scope = "live_probe"
                context_findings = len(pr.findings)
        except Exception as e:
            live_probe_context = (
                f"BugHunter attempted a LIVE probe on `{target_hint}` but it "
                f"failed: {type(e).__name__}: {e}. Falling back to historical "
                f"scan data if available."
            )

    if target_hint:
        try:
            # Prefer the findings DB — it's faster AND covers Hunter's own
            # autopentest/probe/hunt findings that never got written as a
            # Spybees report.json.
            hist_context = _chat_context_from_findings_db(target_hint)
            if not hist_context:
                hist_context = _chat_context_for_target(target_hint)
            if hist_context:
                if live_probe_context:
                    # Live probe is primary, historical is supplementary.
                    context = (
                        "=== LIVE ACTIVE PROBE RESULTS (just now) ===\n"
                        f"{live_probe_context}\n\n"
                        "=== HISTORICAL FINDINGS (from past scans — for context) ===\n"
                        f"{hist_context}"
                    )
                else:
                    context = hist_context
                if not context_target:
                    context_target = target_hint
                if context_scope == "none":
                    context_scope = "target"
                if not context_findings:
                    context_findings = sum(
                        1 for ln in context.splitlines()
                        if re.match(r"^\d+\.\s", ln)
                    )
            elif live_probe_context:
                context = (
                    "=== LIVE ACTIVE PROBE RESULTS (just now) ===\n"
                    f"{live_probe_context}\n\n"
                    "=== HISTORICAL FINDINGS ===\n"
                    "(none — this target has no prior scan history in the DB)"
                )
        except Exception:
            context = live_probe_context or ""

    if not context:
        try:
            intent = _extract_search_intent(msg)
            if intent["modules"] or intent["title_terms"] or intent["severities"] or profile_id:
                context = _chat_context_from_corpus(intent, profile_id=profile_id)
                if context:
                    context_scope = "corpus"
                    context_findings = sum(
                        1 for ln in context.splitlines()
                        if re.match(r"^\d+\.\starget=", ln)
                    )
        except Exception:
            context = ""

    # Meta-help: user asking about the tool itself — inject reference text.
    if not context and _is_hunting_meta_question(msg):
        context = HUNTING_HELP_CONTEXT
        context_scope = "help"
        context_target = "(hunting features)"

    try:
        npred = 3200 if analysis_mode == "do_all" else 1800
        # Listing queries ("show/list findings") need more output budget so
        # the LLM can emit every row. Rough rule: ~60 tokens per finding row,
        # min 1800, cap at 6000.
        if re.search(r"\b(show|list|display|enumerate|dump|all)\s+(findings|bugs|issues|vuln)", msg, re.IGNORECASE):
            npred = max(npred, min(6000, 400 + context_findings * 70))
        resp = llm.generate(
            prompts.prompt_free_chat(msg, context=context),
            system=prompts.system_prompt_with_skills(),
            num_predict=npred,
            temperature=0.3,
        )
        saved_to = _persist_chat_turn(
            user_msg=msg,
            answer=resp.final,
            analysis_mode=analysis_mode,
            context_scope=context_scope,
            context_target=context_target,
            context_findings=context_findings,
            duration_sec=resp.duration_sec,
            eval_tokens=resp.eval_tokens,
            profile_id=profile_id,
        )
        final_answer = (tag_prefix + resp.final) if tag_prefix else resp.final
        return _ok(
            {
                "answer": final_answer,
                "reasoning": resp.reasoning,
                "duration_sec": round(resp.duration_sec, 2),
                "prompt_tokens": resp.prompt_tokens,
                "eval_tokens": resp.eval_tokens,
                "context_target": context_target,
                "context_findings": context_findings,
                "context_scope": context_scope,
                "saved_to": saved_to,
                "applied_tags": applied_tags or None,
            }
        )
    except llm.LLMTruncated as e:
        return _bad(f"LLM ran out of context: {e}", 503)
    except llm.LLMUnreachable as e:
        return _bad(f"LLM unreachable: {e}", 503)
    except llm.LLMError as e:
        return _bad(f"LLM error: {e}", 502)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}\n{traceback.format_exc()}", 500)


# ─── Client-side Playwright agent API ────────────────────────────────────
# All routes here support the local hunter-agent that runs on user
# Windows/Linux/macOS workstations. Communication is HTTPS long-poll for
# proxy-friendly behaviour.

def _current_user_id() -> Optional[str]:
    """Return the Spybees-authenticated user_id, or None if not logged in.

    SECURITY CONTRACT (per spec Q6):
      * Reads ONLY from the Flask session — key `user_id` (same key
        Spybees' own auth.py uses: see auth.py:_current_user()).
      * NEVER accepts user identity from a header. No X-Spybees-User trust.
      * Returns None if the session lacks the key; callers must 401.
    """
    try:
        from flask import session as _sess
        uid = _sess.get("user_id")
        return str(uid) if uid else None
    except Exception:
        return None


def _require_dashboard_user():
    """Call at the top of every user-facing agent route. Returns the user_id
    on success; otherwise returns a Flask (response, code) tuple for the
    caller to `return` directly."""
    uid = _current_user_id()
    if not uid:
        return None, _bad("authentication required", 401)
    return uid, None


def _validate_agent_auth() -> Optional[dict]:
    """Decode & validate the per-agent Bearer token for AGENT-FACING
    endpoints (e.g. /api/agent/poll). Returns {agent_id, user_id, enc_key}
    on success, or None to 401.

    Never logs or echoes the token itself."""
    if not _agent_registry_mod:
        return None
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:].strip()
    if not token:
        return None
    return _agent_registry_mod.validate_token(token)


# ── User-facing: list/pair/manage agents ────────────────────────────────

@bp.route("/api/agents", methods=["GET"])
def api_agents_list():
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    uid, err = _require_dashboard_user()
    if err: return err
    try:
        return _ok({"agents": _agent_registry_mod.list_agents_for_user(uid)})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/agents/pairing-code", methods=["POST"])
def api_agents_pairing_code():
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    uid, err = _require_dashboard_user()
    if err: return err
    data = request.get_json(silent=True) or {}
    try:
        return _ok(_agent_registry_mod.generate_pairing_code(
            user_id=uid,
            display_name=(data.get("display_name") or "")[:60],
            ttl_sec=int(data.get("ttl_sec") or 600),
        ))
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/agents/<agent_id>/revoke", methods=["POST"])
def api_agents_revoke(agent_id: str):
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    uid, err = _require_dashboard_user()
    if err: return err
    try:
        if _agent_registry_mod.revoke(agent_id, uid):
            return _ok({"agent_id": agent_id, "revoked": True})
        return _bad("not found or already revoked", 404)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/agents/<agent_id>/dispatch", methods=["POST"])
def api_agents_dispatch(agent_id: str):
    """Send a job to an agent. Target creds are encrypted here with the
    agent's enc_key — backend never logs or persists plaintext creds."""
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    uid, err = _require_dashboard_user()
    if err: return err
    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    job_type = (data.get("job_type") or "browser_crawl").strip()
    config = data.get("config") or {}
    creds = data.get("creds") or {}   # {username, password, extra_headers}
    if not target or not job_type:
        return _bad("target and job_type are required")
    try:
        # Ownership check: only this user's agents are visible
        agents = _agent_registry_mod.list_agents_for_user(uid)
        the_agent = next((a for a in agents if a["agent_id"] == agent_id), None)
        if not the_agent:
            return _bad("agent not found or not owned by current user", 404)
        with _agent_registry_mod._read_conn() as c:   # Phase A Step 12: POST /jobs enc_key read
            row = c.execute(
                "SELECT enc_key FROM agents WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
        envelope = (
            _agent_registry_mod.encrypt_creds(row["enc_key"], creds)
            if creds else ""
        )
        job = _agent_registry_mod.enqueue_job(
            user_id=uid, agent_id=agent_id,
            job_type=job_type, target=target, config=config,
            creds_envelope=envelope,
        )
        # NOTE: deliberately NOT logging target creds or envelope here.
        return _ok(job)
    except ValueError as e:
        return _bad(str(e), 403)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/agents/jobs", methods=["GET"])
def api_agents_jobs():
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    uid, err = _require_dashboard_user()
    if err: return err
    try:
        return _ok({"jobs": _agent_registry_mod.list_user_jobs(
            uid, limit=int(request.args.get("limit", 50)))})
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


@bp.route("/api/agents/jobs/<job_id>", methods=["GET"])
def api_agents_job_detail(job_id: str):
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    uid, err = _require_dashboard_user()
    if err: return err
    try:
        j = _agent_registry_mod.get_job(job_id, uid)
        if not j:
            return _bad("job not found", 404)
        return _ok(j)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)


# ── Agent-facing: pair / poll / progress / findings / complete ──────────

# ── Issue 1 — Scan Details page backend (3 routes) ─────────────────────
#
# `/full`    bundles the agent_jobs row + scan-scoped findings (via
#            list_findings_for_scan — historical leak impossible) +
#            severity rollup + the agent_job_findings observations +
#            web-servable URLs for the report + excel artifacts. Historical
#            findings are DELIBERATELY NOT included — a separate button in
#            the UI can request them from the existing dashboard query.
#
# `/report/<kind>` streams one of the markdown files written by vapt_report
#            whose absolute path lives in result_summary.report_paths. The
#            `kind` argument is ONLY used as a dictionary key into that
#            dict — never as a filesystem path component — so path traversal
#            is structurally impossible.
#
# `/excel`   streams the xlsx from result_summary.excel_path (also an
#            absolute path chosen by trusted code, not user input).
#
# All three enforce `_require_dashboard_user()` + ownership via the
# `agent_jobs.user_id` column. No agent-token auth is accepted here.

# Whitelist of report kinds. Maps the URL `<kind>` to the key in
# result_summary.report_paths. Any `kind` not in this map → 404.
_REPORT_KIND_MAP = {
    "executive":     "executive",
    "vapt_report":   "vapt_report",
    "pentester":     "pentester",
    "technical":     "technical",
    "summary":       "summary_json",
}


def _resolve_scan_artifacts(job_row: dict, job_id: str) -> dict:
    """Return web URLs for the artifacts this scan produced.

    Only keys whose underlying file EXISTS on disk are returned — operators
    see a clear absence rather than a dead link.

    job_8e42 fix — runner.py's _handle_autovapt stores the backend summary
    (report_paths + excel_path) nested under `server_side`, not at the top
    of result_summary. Read server_side first, then fall back to top-level
    so a future shape change (or the test fixtures below) keeps working.
    """
    res = (job_row.get("result_summary") or {}) if isinstance(
        job_row.get("result_summary"), dict) else {}
    ss = (res.get("server_side") or {}) if isinstance(res, dict) else {}
    report_paths = (ss.get("report_paths") if isinstance(ss, dict) else None) \
                   or (res.get("report_paths") if isinstance(res, dict) else None) \
                   or {}
    out: dict = {}
    for ukind, dkey in _REPORT_KIND_MAP.items():
        p = report_paths.get(dkey) or ""
        if p and _pathlib_pub.Path(p).is_file():
            out[f"report_{ukind}"] = (
                f"/hunter/api/agents/jobs/{job_id}/report/{ukind}")
    xl = (ss.get("excel_path") if isinstance(ss, dict) else "") \
         or (res.get("excel_path") if isinstance(res, dict) else "") \
         or ""
    if xl and _pathlib_pub.Path(xl).is_file():
        out["excel"] = f"/hunter/api/agents/jobs/{job_id}/excel"
    return out


@bp.route("/api/agents/jobs/<job_id>/full", methods=["GET"])
def api_agents_job_detail_full(job_id: str):
    """Bundler for the Scan Details page. Scan-scoped — never leaks
    historical findings. Enforces dashboard-user + job ownership."""
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    uid, err = _require_dashboard_user()
    if err: return err
    try:
        job = _agent_registry_mod.get_job(job_id, uid)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)
    if not job:
        return _bad("job not found or not owned by current user", 404)

    scan_id = f"agent_{job_id}"
    target = (job.get("target") or "").strip()

    findings_in_scan: list = []
    severity_rollup: dict = {"critical": 0, "high": 0, "medium": 0,
                              "low": 0, "info": 0}
    try:
        from .findings_db import (
            list_findings_for_scan as _lffs,
            count_findings_for_scan as _cffs,
        )
        findings_in_scan = _lffs(scan_id, target=target, limit=500) or []
        severity_rollup = _cffs(scan_id) or severity_rollup
    except Exception as e:
        # Non-fatal — operator sees empty lists with an explicit error
        return _bad(f"findings_db error: {type(e).__name__}: {e}", 500)

    observations: list = []
    try:
        with _agent_registry_mod._read_conn() as c:   # Phase A Step 12: GET /jobs/<id>/findings read
            rows = c.execute(
                "SELECT rowid, finding_json FROM agent_job_findings "
                "WHERE job_id = ? ORDER BY rowid",
                (job_id,),
            ).fetchall()
        for r in rows:
            try:
                d = json.loads(r["finding_json"])
                d["_rowid"] = r["rowid"]
                observations.append(d)
            except Exception:
                # Skip malformed observation rows rather than 500
                continue
    except Exception as e:
        # Non-fatal — return what we have with an "observations_error" note
        pass

    artifacts = _resolve_scan_artifacts(job, job_id)

    return _ok({
        "job":              job,
        "findings_in_scan": findings_in_scan,
        "severity_rollup":  severity_rollup,
        "observations":     observations,
        "artifacts":        artifacts,
    })


@bp.route("/api/agents/jobs/<job_id>/report/<kind>", methods=["GET"])
def api_agents_job_report(job_id: str, kind: str):
    """Serve one of a strict whitelist of report .md files."""
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    uid, err = _require_dashboard_user()
    if err: return err
    if kind not in _REPORT_KIND_MAP:
        return _bad(f"unknown report kind '{kind}'", 404)
    try:
        job = _agent_registry_mod.get_job(job_id, uid)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)
    if not job:
        return _bad("job not found or not owned by current user", 404)

    # job_8e42 fix — same server_side / top-level fallback pattern as
    # _resolve_scan_artifacts above.
    res = (job.get("result_summary") or {}) if isinstance(
        job.get("result_summary"), dict) else {}
    ss = (res.get("server_side") or {}) if isinstance(res, dict) else {}
    report_paths = (ss.get("report_paths") if isinstance(ss, dict) else None) \
                   or (res.get("report_paths") if isinstance(res, dict) else None) \
                   or {}
    disk_path = report_paths.get(_REPORT_KIND_MAP[kind]) or ""
    if not disk_path:
        return _bad(f"report '{kind}' not produced by this scan", 404)
    p = _pathlib_pub.Path(disk_path)
    if not p.is_file():
        return _bad(f"report file missing on disk: {disk_path}", 404)

    from flask import Response
    try:
        body = p.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        return _bad(f"read failed: {type(e).__name__}: {e}", 500)
    mime = ("application/json" if kind == "summary"
            else "text/markdown; charset=utf-8")
    return Response(
        body, mimetype=mime,
        headers={"Content-Disposition":
                   f"inline; filename=\"{job_id}_{kind}.md\""},
    )


@bp.route("/api/agents/jobs/<job_id>/excel", methods=["GET"])
def api_agents_job_excel(job_id: str):
    """Stream the xlsx this scan produced."""
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    uid, err = _require_dashboard_user()
    if err: return err
    try:
        job = _agent_registry_mod.get_job(job_id, uid)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)
    if not job:
        return _bad("job not found or not owned by current user", 404)

    # job_8e42 fix — same server_side / top-level fallback pattern.
    res = (job.get("result_summary") or {}) if isinstance(
        job.get("result_summary"), dict) else {}
    ss = (res.get("server_side") or {}) if isinstance(res, dict) else {}
    xl = (ss.get("excel_path") if isinstance(ss, dict) else "") \
         or (res.get("excel_path") if isinstance(res, dict) else "") \
         or ""
    if not xl:
        return _bad("excel not produced by this scan", 404)
    p = _pathlib_pub.Path(xl)
    if not p.is_file():
        return _bad(f"excel file missing on disk: {xl}", 404)
    from flask import Response
    return Response(
        p.read_bytes(),
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition":
                   f"attachment; filename=\"scan_{job_id}.xlsx\""},
    )


# ── Public download routes (Fix D: installer + agent tarball) ──────────
# These paths live under /hunter/public/ — whitelisted in Spybees' auth.py
# `_PUBLIC_PREFIXES` so curl / Invoke-WebRequest can fetch without a login.
#
# Served content is strictly:
#   * install-agent.sh      (the Linux/macOS install script)
#   * install-agent.ps1     (the Windows install script)
#   * hunter_agent.tar.gz   (freshly packaged agent source for remote fetch)
# These files contain NO SECRETS and NO per-user data.

import pathlib as _pathlib_pub
import tarfile as _tarfile_pub
import io as _io_pub

_AGENT_SOURCE_DIR = _pathlib_pub.Path(__file__).resolve().parent.parent / "hunter_agent"


def _agent_source_exists() -> bool:
    return _AGENT_SOURCE_DIR.is_dir() and (_AGENT_SOURCE_DIR / "__init__.py").is_file()


@bp.route("/public/install-agent.sh", methods=["GET"])
def public_install_sh():
    if not _agent_source_exists():
        return _bad("agent source not installed on backend", 404)
    p = _AGENT_SOURCE_DIR / "install.sh"
    if not p.is_file():
        return _bad("install.sh not found", 404)
    from flask import Response
    return Response(p.read_text(encoding="utf-8"),
                     mimetype="text/x-shellscript",
                     headers={"Content-Disposition":
                               "inline; filename=install-agent.sh"})


@bp.route("/public/install-agent.ps1", methods=["GET"])
def public_install_ps1():
    if not _agent_source_exists():
        return _bad("agent source not installed on backend", 404)
    p = _AGENT_SOURCE_DIR / "install.ps1"
    if not p.is_file():
        return _bad("install.ps1 not found", 404)
    from flask import Response
    return Response(p.read_text(encoding="utf-8"),
                     mimetype="text/plain",
                     headers={"Content-Disposition":
                               "inline; filename=install-agent.ps1"})


@bp.route("/public/hunter_agent.tar.gz", methods=["GET"])
def public_hunter_agent_tarball():
    """Package the agent source on-the-fly. No secrets inside."""
    if not _agent_source_exists():
        return _bad("agent source not installed on backend", 404)
    buf = _io_pub.BytesIO()
    with _tarfile_pub.open(fileobj=buf, mode="w:gz") as tar:
        tar.add(str(_AGENT_SOURCE_DIR), arcname="hunter_agent",
                 filter=lambda ti: None if ti.name.endswith(
                     ("/__pycache__", ".pyc")) else ti)
    buf.seek(0)
    from flask import Response
    return Response(buf.getvalue(),
                     mimetype="application/gzip",
                     headers={"Content-Disposition":
                               "attachment; filename=hunter_agent.tar.gz"})


@bp.route("/api/schema-diagnostic", methods=["GET"])
def api_schema_diagnostic():
    """Returns the live state of Hunter's DB schema. No secrets. Used to
    confirm the Issue 1 database-initialization fix after each deploy.
    Requires dashboard login (user-facing)."""
    uid, err = _require_dashboard_user()
    if err: return err
    out = {"db_paths": {}, "tables": {}}
    try:
        from . import findings_db as _fdb
        out["db_paths"]["findings_db"] = str(_fdb.DB_PATH)
        with _fdb._read_conn() as c:   # Phase A Step 9: READ-only health probe
            rows = c.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "ORDER BY name"
            ).fetchall()
            out["tables"]["findings_db"] = [r[0] for r in rows]
    except Exception as e:
        out["tables"]["findings_db"] = f"ERROR: {type(e).__name__}: {e}"
    if _agent_registry_mod:
        try:
            out["db_paths"]["agent_registry"] = str(_agent_registry_mod.DB_PATH)
            with _agent_registry_mod._read_conn() as c:   # Phase A Step 12: /api/health agent_registry probe
                rows = c.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                    "ORDER BY name"
                ).fetchall()
                out["tables"]["agent_registry"] = [r[0] for r in rows]
        except Exception as e:
            out["tables"]["agent_registry"] = f"ERROR: {type(e).__name__}: {e}"
    required_agent_tables = {"agents", "agent_pairings", "agent_jobs",
                              "agent_job_findings"}
    have = set(out["tables"].get("agent_registry") or [])
    missing = sorted(required_agent_tables - have)
    out["agent_tables_ok"] = not missing
    out["agent_tables_missing"] = missing
    return _ok(out)


@bp.route("/public/agent-version", methods=["GET"])
def public_agent_version():
    """Trivial health probe for agent-install scripts to confirm backend ok."""
    if not _agent_source_exists():
        return _bad("agent source not installed on backend", 404)
    try:
        init_text = (_AGENT_SOURCE_DIR / "__init__.py").read_text(encoding="utf-8")
        m = re.search(r'__version__\s*=\s*"([^"]+)"', init_text)
        ver = m.group(1) if m else "unknown"
    except Exception:
        ver = "unknown"
    return _ok({"agent_version": ver,
                 "backend_scheme": "http",
                 "production_ready": False,
                 "notice": (
                     "HTTP transport only — INTERNAL LAN/VPN TESTING ONLY. "
                     "Do NOT deploy to external users or production until "
                     "TLS is configured end-to-end.")})


@bp.route("/api/agent/claim", methods=["POST"])
def api_agent_claim():
    """Agent trades a pairing code for a durable token. Public endpoint
    (requires the pairing code to prove authorization)."""
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    data = request.get_json(silent=True) or {}
    code = (data.get("code") or "").strip()
    if not code:
        return _bad("code required")
    try:
        creds = _agent_registry_mod.claim_pairing(
            code=code,
            platform=(data.get("platform") or "unknown")[:40],
            platform_version=(data.get("platform_version") or "")[:40],
            agent_version=(data.get("agent_version") or "0.0.0")[:20],
            display_name=(data.get("display_name") or "")[:60],
        )
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)
    if not creds:
        return _bad("invalid or expired pairing code", 403)
    return _ok(creds)


@bp.route("/api/agent/poll", methods=["GET"])
def api_agent_poll():
    """Agent long-polls for work. Blocks up to 25s or returns on job."""
    ident = _validate_agent_auth()
    if not ident:
        return _bad("invalid agent token", 401)
    _agent_registry_mod.heartbeat(ident["agent_id"])
    # Simple poll — check once, return. Long-poll upgrade is a future
    # perf optimization (requires Werkzeug to not hog a thread).
    try:
        job = _agent_registry_mod.claim_next_job(ident["agent_id"])
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)
    if not job:
        return _ok({"job": None, "sleep_sec": 10})
    return _ok({"job": job})


@bp.route("/api/agent/progress", methods=["POST"])
def api_agent_progress():
    ident = _validate_agent_auth()
    if not ident:
        return _bad("invalid agent token", 401)
    data = request.get_json(silent=True) or {}
    job_id = (data.get("job_id") or "").strip()
    pct = float(data.get("pct") or 0.0)
    note = (data.get("note") or "")[:400]
    if not job_id:
        return _bad("job_id required")
    try:
        ok_ = _agent_registry_mod.report_progress(ident["agent_id"],
                                                    job_id, pct, note)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)
    return _ok({"recorded": ok_})


@bp.route("/api/agent/findings", methods=["POST"])
def api_agent_findings():
    ident = _validate_agent_auth()
    if not ident:
        return _bad("invalid agent token", 401)
    data = request.get_json(silent=True) or {}
    job_id = (data.get("job_id") or "").strip()
    findings = data.get("findings") or []
    if not job_id or not isinstance(findings, list):
        return _bad("job_id + findings list required")
    try:
        n = _agent_registry_mod.ingest_finding_batch(
            ident["agent_id"], ident["user_id"], job_id, findings)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)
    return _ok({"ingested": n})


# ── Live Pentester View (Phase A) — event ingest + retrieval ──────────

@bp.route("/api/agent/event", methods=["POST"])
def api_agent_event_single():
    """Agent emits ONE event. Bearer-auth + job-ownership checked.

    Payload: {job_id, kind, ts, data, source?}  source defaults to "agent".
    Agents cannot post source="backend" — the record_event wrapper enforces.
    """
    ident = _validate_agent_auth()
    if not ident:
        return _bad("invalid agent token", 401)
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    data = request.get_json(silent=True) or {}
    job_id = (data.get("job_id") or "").strip()
    kind   = (data.get("kind")   or "").strip()
    if not job_id or not kind:
        return _bad("job_id + kind required")
    # Confirm job belongs to this agent
    try:
        agent_jobs = _agent_registry_mod.list_user_jobs(ident["user_id"], limit=50)
    except Exception as e:
        return _bad(f"job lookup failed: {e}", 500)
    if not any(j["job_id"] == job_id for j in agent_jobs):
        return _bad("job not owned by this agent", 403)
    # Force source="agent" regardless of what agent sent
    try:
        res = _agent_registry_mod.record_event(
            agent_id=ident["agent_id"], user_id=ident["user_id"],
            job_id=job_id, kind=kind,
            ts=(data.get("ts") or "").strip(),
            source="agent", data=data.get("data") or {},
        )
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)
    return _ok(res)


@bp.route("/api/agent/event-batch", methods=["POST"])
def api_agent_event_batch():
    """Agent emits N events. Hard cap 50 events/batch (enforced by
    record_event_batch). Each event's source is forced to "agent"."""
    ident = _validate_agent_auth()
    if not ident:
        return _bad("invalid agent token", 401)
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    data = request.get_json(silent=True) or {}
    job_id = (data.get("job_id") or "").strip()
    events = data.get("events") or []
    if not job_id or not isinstance(events, list):
        return _bad("job_id + events list required")
    try:
        agent_jobs = _agent_registry_mod.list_user_jobs(ident["user_id"], limit=50)
    except Exception as e:
        return _bad(f"job lookup failed: {e}", 500)
    if not any(j["job_id"] == job_id for j in agent_jobs):
        return _bad("job not owned by this agent", 403)
    # Force source="agent" on every event
    safe_events = []
    for e in events[:50]:
        if not isinstance(e, dict): continue
        ev = dict(e)
        ev["source"] = "agent"
        safe_events.append(ev)
    try:
        res = _agent_registry_mod.record_event_batch(
            agent_id=ident["agent_id"], user_id=ident["user_id"],
            job_id=job_id, events=safe_events,
        )
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)
    return _ok(res)


@bp.route("/api/agents/jobs/<job_id>/events", methods=["GET"])
def api_agents_job_events(job_id: str):
    """Dashboard retrieves events for a job owned by the current user.

    Query params:
      since_seq=N  — return events with seq > N  (default 0)
      limit=M      — max rows                     (default 500, cap 2000)
      kind=foo     — optional filter              (exact match)
    """
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    uid, err = _require_dashboard_user()
    if err: return err
    try:
        since_seq = int(request.args.get("since_seq", "0"))
    except ValueError:
        since_seq = 0
    try:
        limit = min(2000, max(1, int(request.args.get("limit", "500"))))
    except ValueError:
        limit = 500
    kind_filter = (request.args.get("kind") or "").strip() or None
    try:
        events = _agent_registry_mod.list_events_for_job(
            job_id=job_id, user_id=uid,
            since_seq=since_seq, limit=limit, kind_filter=kind_filter,
        )
        latest = _agent_registry_mod.latest_event_seq_for_job(
            job_id=job_id, user_id=uid)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)
    return _ok({
        "events":     events,
        "count":      len(events),
        "latest_seq": latest,
        "since_seq":  since_seq,
    })


# ── Live Pentester View Phase B — screenshot storage + serving ────────
#
# Files on disk under bughunter_reports/screencasts/<job_id>/frame_<N>.jpg
# with a sidecar index.json. Ring buffer: 200 frames OR 200 MB, whichever
# hits first. Oldest-first eviction. Access to /latest.jpg + /<seq>.jpg
# requires dashboard user session + job ownership.

_SCREENCAST_ROOT = (_pathlib_pub.Path(__file__).resolve().parent.parent
                    / "bughunter_reports" / "screencasts")
_SCREENCAST_MAX_FRAMES = 200
_SCREENCAST_MAX_BYTES  = 200 * 1024 * 1024    # 200 MB per job
_SCREENCAST_LOCK = __import__("threading").Lock()


def _screencast_dir(job_id: str) -> _pathlib_pub.Path:
    # Sanitise job_id; only [A-Za-z0-9_-] allowed to avoid path traversal
    import re as _re_sc
    if not _re_sc.match(r"^[A-Za-z0-9_\-]{3,80}$", job_id):
        raise ValueError(f"illegal job_id {job_id!r}")
    d = _SCREENCAST_ROOT / job_id
    d.mkdir(parents=True, exist_ok=True)
    return d


def _screencast_index_path(job_id: str) -> _pathlib_pub.Path:
    return _screencast_dir(job_id) / "index.json"


def _read_screencast_index(job_id: str) -> list:
    """coverage2_fixes P1-4 — this helper previously used bare `json`
    which is NOT imported at module scope (module uses `import json as
    _json` on line 391). That NameError was the actual root cause of
    the 4× HTTP 500 screenshot failures observed on job_d5511e05…:
    the except: swallowed the first NameError, _write_screencast_index
    then raised its own NameError which propagated to Flask → 500.
    Using `_json` here fixes both read and write paths.
    """
    p = _screencast_index_path(job_id)
    if not p.is_file():
        return []
    try:
        return _json.loads(p.read_text(encoding="utf-8")) or []
    except Exception:
        return []


def _write_screencast_index(job_id: str, idx: list) -> None:
    """coverage2_fixes P1-4 — atomic write via tmpfile + rename.

    Rename is atomic on POSIX for files on the same filesystem. If the
    process crashes between write and rename, the live index.json is
    unchanged (no partial file visible to the frame-serve path). The
    tmp file name is <path>.json.tmp — never served.

    Uses `_json` (the correctly-imported alias) — see root-cause note
    on `_read_screencast_index` above.
    """
    p = _screencast_index_path(job_id)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(_json.dumps(idx), encoding="utf-8")
    tmp.replace(p)


def _evict_screencast_if_needed(job_id: str, idx: list) -> int:
    """Delete oldest frames while over limits. Returns number evicted."""
    evicted = 0
    d = _screencast_dir(job_id)
    total_bytes = sum(int(e.get("bytes", 0) or 0) for e in idx)
    while (len(idx) > _SCREENCAST_MAX_FRAMES
           or total_bytes > _SCREENCAST_MAX_BYTES) and idx:
        oldest = idx.pop(0)
        try:
            (d / oldest["filename"]).unlink(missing_ok=True)
        except Exception:
            pass
        total_bytes -= int(oldest.get("bytes", 0) or 0)
        evicted += 1
    return evicted


@bp.route("/api/agent/screenshot", methods=["POST"])
def api_agent_screenshot():
    """Agent uploads one frame. Multipart: file=image, form job_id/label/url/seq_hint.

    Returns {ok, data: {seq, stored_as, evicted}}.
    Agent auth + job ownership enforced.
    """
    ident = _validate_agent_auth()
    if not ident:
        return _bad("invalid agent token", 401)
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    job_id = (request.form.get("job_id") or "").strip()
    if not job_id:
        return _bad("job_id required")
    try:
        agent_jobs = _agent_registry_mod.list_user_jobs(ident["user_id"], limit=50)
    except Exception as e:
        return _bad(f"job lookup failed: {e}", 500)
    if not any(j["job_id"] == job_id for j in agent_jobs):
        return _bad("job not owned by this agent", 403)

    f = request.files.get("image")
    if not f:
        return _bad("image file required")
    # Hard size cap — 10 MB per frame
    raw = f.read(10 * 1024 * 1024 + 1)
    if len(raw) > 10 * 1024 * 1024:
        return _bad("image exceeds 10 MB cap", 413)
    if len(raw) < 100:
        return _bad("image too small (corrupt?)", 400)
    # JPEG magic bytes sanity — FF D8 FF
    if raw[:3] != b"\xff\xd8\xff":
        return _bad("image must be JPEG", 400)

    label              = (request.form.get("label") or "")[:120]
    url_at_shot        = (request.form.get("url_at_shot") or "")[:1024]
    redactions_applied = int(request.form.get("redactions_applied") or 0)
    try:
        seq_hint = int(request.form.get("seq_hint") or 0)
    except Exception:
        seq_hint = 0

    # coverage2_fixes P1-4 — wrap the write path. Any exception after
    # we've written frame bytes to disk must trigger orphan cleanup so
    # the on-disk state stays consistent with index.json. Auth and
    # job-ownership checks above are unchanged.
    with _SCREENCAST_LOCK:
        frame_written_path = None
        try:
            idx = _read_screencast_index(job_id)
            # Server assigns authoritative seq (monotonic across the whole job)
            next_seq = (max((e.get("seq") or 0) for e in idx) + 1) if idx else 1
            filename = f"frame_{next_seq:06d}.jpg"
            frame_path = _screencast_dir(job_id) / filename
            frame_path.write_bytes(raw)
            frame_written_path = frame_path
            import datetime as _dt_sc
            idx.append({
                "seq":                 next_seq,
                "seq_hint":            seq_hint,
                "label":               label,
                "url_at_shot":         url_at_shot,
                "redactions_applied":  redactions_applied,
                "filename":            filename,
                "bytes":               len(raw),
                "ts":                  _dt_sc.datetime.utcnow().isoformat(),
            })
            evicted = _evict_screencast_if_needed(job_id, idx)
            _write_screencast_index(job_id, idx)   # now atomic
        except Exception as _sc_err:
            # Orphan cleanup: delete the frame we wrote if we failed
            # before index.json was committed. Keep the lock held
            # until cleanup completes so no other request sees the
            # orphan.
            if frame_written_path is not None:
                try:
                    frame_written_path.unlink(missing_ok=True)
                except Exception:
                    pass
            return _bad(
                f"screenshot store failed: {type(_sc_err).__name__}: "
                f"{str(_sc_err)[:200]}", 500)

    return _ok({"seq": next_seq, "stored_as": filename, "evicted": evicted})


def _serve_screencast_frame(job_id: str, uid: str, which) -> Optional[tuple]:
    """Returns (bytes, filename, seq) or None if not found. Ownership
    already enforced by caller."""
    import re as _re_sc
    if not _re_sc.match(r"^[A-Za-z0-9_\-]{3,80}$", job_id):
        return None
    idx = _read_screencast_index(job_id)
    if not idx:
        return None
    if which == "latest":
        pick = idx[-1]
    else:
        pick = next((e for e in idx if int(e.get("seq") or -1) == int(which)), None)
        if pick is None: return None
    disk = _screencast_dir(job_id) / pick["filename"]
    if not disk.is_file():
        return None
    return disk.read_bytes(), pick["filename"], int(pick["seq"])


@bp.route("/api/agents/jobs/<job_id>/screenshots/latest.jpg", methods=["GET"])
def api_agents_job_screenshot_latest(job_id: str):
    uid, err = _require_dashboard_user()
    if err: return err
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    job = _agent_registry_mod.get_job(job_id, uid)
    if not job:
        return _bad("job not found or not owned by current user", 404)
    hit = _serve_screencast_frame(job_id, uid, "latest")
    if not hit:
        return _bad("no screenshots yet for this job", 404)
    body, fname, seq = hit
    from flask import Response
    return Response(body, mimetype="image/jpeg",
                     headers={"Content-Disposition":
                                 f"inline; filename=\"{fname}\"",
                              "X-Frame-Seq": str(seq),
                              "Cache-Control": "no-store"})


@bp.route("/api/agents/jobs/<job_id>/screenshots/<int:seq>.jpg", methods=["GET"])
def api_agents_job_screenshot_by_seq(job_id: str, seq: int):
    uid, err = _require_dashboard_user()
    if err: return err
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    job = _agent_registry_mod.get_job(job_id, uid)
    if not job:
        return _bad("job not found or not owned by current user", 404)
    hit = _serve_screencast_frame(job_id, uid, seq)
    if not hit:
        return _bad("no such frame", 404)
    body, fname, s = hit
    from flask import Response
    return Response(body, mimetype="image/jpeg",
                     headers={"Content-Disposition":
                                 f"inline; filename=\"{fname}\"",
                              "X-Frame-Seq": str(s)})


# ── Phase D — SSE stream for live events ──────────────────────────────
#
# Flask's streaming response + a simple poll-under-the-hood loop that
# emits each new event as an SSE message. Clients supply Last-Event-ID
# header (standard) OR ?since_seq=N to resume after reconnect. The
# stream times out at 10 minutes (longer than a typical scan) so
# proxies don't buffer forever; the dashboard reconnects on close.
#
# Why polling under the hood: Flask's dev server is single-threaded by
# default and the event producer is the autovapt-analyze handler on
# another request. Instead of plumbing a pub-sub we just poll the DB
# every 1 s inside the generator — simple and reliable.

@bp.route("/api/agents/jobs/<job_id>/events/stream", methods=["GET"])
def api_agents_job_events_stream(job_id: str):
    """Server-Sent Events stream of job events. Supports resume via
    `Last-Event-ID` header OR `?since_seq=N` query param."""
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    uid, err = _require_dashboard_user()
    if err: return err
    # Ownership gate — fail fast before holding a connection open.
    try:
        row = _agent_registry_mod.get_job(job_id, uid)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)
    if not row:
        return _bad("job not found or not owned by current user", 404)

    # Resume point: prefer Last-Event-ID, then ?since_seq, then 0.
    last_id = request.headers.get("Last-Event-ID", "")
    try:
        since_seq = int(last_id) if last_id else int(
            request.args.get("since_seq", "0"))
    except ValueError:
        since_seq = 0

    import time as _time_sse
    from flask import Response as _FlaskResp, stream_with_context as _swc

    def _gen(seq_floor: int):
        # 10-minute connection budget — plenty for a 5-min scan with slack.
        # Dashboard will reconnect at the EventSource layer.
        _max_poll_iters = 600
        _poll_interval  = 1.0
        _heartbeat_every = 15     # emit a comment line every 15s to keep proxy alive
        _last_heartbeat = _time_sse.time()
        _cur_seq = seq_floor

        # Fix 4 (Dec-02 SSE-stuck-at-connecting bug): flush response
        # headers IMMEDIATELY by yielding an initial comment line + a
        # "stream_opened" event. Without this, the generator may sleep
        # up to 15 s before the first yield (when an already-terminal
        # job has no new events + heartbeat timer hasn't elapsed), and
        # the browser EventSource sits in CONNECTING state the entire
        # time. Yielding bytes on connect forces Flask to send headers
        # and EventSource transitions to OPEN.
        yield ": stream_opened\n\n"
        try:
            _job_at_open = _agent_registry_mod.get_job(job_id, uid)
            _status_at_open = (_job_at_open or {}).get("status", "")
        except Exception:
            _job_at_open = None
            _status_at_open = ""
        yield (f"event: stream_opened\n"
               f"data: {json.dumps({'since_seq': seq_floor, 'job_status': _status_at_open})}\n\n")

        # Fix 4 extension: if the job is ALREADY in a terminal state at
        # connect time (dashboard opened post-scan), drain all remaining
        # events once, emit job_terminal, and close. Zero point polling.
        _TERMINAL = ("complete", "completed", "completed_with_gaps",
                      "partially_completed", "failed",
                      "authentication_failed", "cancelled")
        if _status_at_open in _TERMINAL:
            try:
                drain = _agent_registry_mod.list_events_for_job(
                    job_id=job_id, user_id=uid,
                    since_seq=_cur_seq, limit=2000)
            except Exception as e:
                drain = []
                yield f"event: error\ndata: {json.dumps({'error': str(e)[:200]})}\n\n"
            for ev in drain:
                _cur_seq = max(_cur_seq, int(ev.get("seq", 0)))
                payload = json.dumps(ev, default=str)
                yield f"id: {ev['seq']}\nevent: {ev.get('kind', 'event')}\ndata: {payload}\n\n"
            yield (f"event: job_terminal\n"
                   f"data: {json.dumps({'status': _status_at_open, 'latest_seq': _cur_seq})}\n\n")
            return

        for _ in range(_max_poll_iters):
            try:
                events = _agent_registry_mod.list_events_for_job(
                    job_id=job_id, user_id=uid,
                    since_seq=_cur_seq, limit=200)
            except Exception as e:
                yield f"event: error\ndata: {json.dumps({'error': str(e)[:200]})}\n\n"
                return
            for ev in events:
                _cur_seq = max(_cur_seq, int(ev.get("seq", 0)))
                payload = json.dumps(ev, default=str)
                yield f"id: {ev['seq']}\nevent: {ev.get('kind', 'event')}\ndata: {payload}\n\n"
            # Heartbeat to keep proxies from closing the connection
            if _time_sse.time() - _last_heartbeat > _heartbeat_every:
                yield f": heartbeat seq={_cur_seq}\n\n"
                _last_heartbeat = _time_sse.time()
            # Terminal status check — break the loop if job is done
            try:
                job = _agent_registry_mod.get_job(job_id, uid)
                status = (job or {}).get("status", "")
                if status in ("complete", "completed", "completed_with_gaps",
                              "partially_completed", "failed",
                              "authentication_failed", "cancelled"):
                    # Drain any last events
                    final_events = _agent_registry_mod.list_events_for_job(
                        job_id=job_id, user_id=uid,
                        since_seq=_cur_seq, limit=200)
                    for ev in final_events:
                        payload = json.dumps(ev, default=str)
                        yield f"id: {ev['seq']}\nevent: {ev.get('kind', 'event')}\ndata: {payload}\n\n"
                    yield f"event: job_terminal\ndata: {json.dumps({'status': status, 'latest_seq': _cur_seq})}\n\n"
                    return
            except Exception:
                pass
            _time_sse.sleep(_poll_interval)

    resp = _FlaskResp(_swc(_gen(since_seq)),
                       mimetype="text/event-stream")
    resp.headers["Cache-Control"]      = "no-store"
    resp.headers["X-Accel-Buffering"]  = "no"   # nginx: disable buffering
    resp.headers["Connection"]         = "keep-alive"
    return resp


@bp.route("/api/agents/jobs/<job_id>/screenshots/index.json", methods=["GET"])
def api_agents_job_screenshot_index(job_id: str):
    uid, err = _require_dashboard_user()
    if err: return err
    if not _agent_registry_mod:
        return _bad("agent_registry not loaded", 503)
    job = _agent_registry_mod.get_job(job_id, uid)
    if not job:
        return _bad("job not found or not owned by current user", 404)
    import re as _re_sc
    if not _re_sc.match(r"^[A-Za-z0-9_\-]{3,80}$", job_id):
        return _bad("bad job_id", 400)
    idx = _read_screencast_index(job_id)
    return _ok({"frames": idx, "count": len(idx)})


# ── Live Pentester View Phase C — backend event emitter ───────────────
#
# Backend-side events have source="backend" and travel through the SAME
# agent_job_events table. Ownership is derived from the autovapt-analyze
# request's authenticated agent. The emitter applies redact_container as
# defence in depth before storage, using the forwarded auth-header set
# that is already in scope in api_agent_autovapt_analyze.
#
# Call signature: emit_backend_event(kind, data, *, agent_id, user_id, job_id,
#                                       redact_vals=None)
#
# The function is BEST EFFORT — a telemetry failure must not abort an
# injection sweep. We log the error and continue.

def _emit_backend_event(
    kind: str, data: dict, *,
    agent_id: str, user_id: str, job_id: str,
    redact_vals=None,
):
    """Store one backend-source event. Never raises; swallows telemetry
    failures. Pre-redacts data using the current auth-header value-set."""
    try:
        if not _agent_registry_mod:
            return
        from . import redact as _rd
        safe = _rd.redact_container(data or {}, redact_vals or set())
        import datetime as _dt_bv
        _agent_registry_mod.record_event(
            agent_id=agent_id, user_id=user_id, job_id=job_id,
            kind=str(kind)[:60],
            ts=_dt_bv.datetime.utcnow().isoformat(),
            source="backend", data=safe,
        )
    except Exception:
        # Telemetry never aborts the VAPT run
        pass


@bp.route("/api/agent/autovapt-analyze", methods=["POST"])
def api_agent_autovapt_analyze():
    """Server-side VAPT phases triggered by the agent after local browser crawl.

    Issue 3 — the agent sends the captured endpoints + pages + cookie-name
    inventory here. The BACKEND runs existing modules (no duplicate engine):

        1. injection sweep on every endpoint        (injections.run_injection_scan)
        2. attack-path correlation                   (attack_paths.correlate)
        3. professional VAPT report (markdown × 4)   (vapt_report.generate)
        4. Excel export                              (excel_export.export_all_findings)

    Everything is persisted into the existing findings_db + reports dirs.
    RBAC/BOLA + business-logic are SKIPPED here because they need multi-role
    credentials; those must come through the dashboard autovapt flow with
    additional credential sets (not yet piped through the agent protocol).

    Returns a JSON summary the agent includes in its complete_job() call.
    """
    ident = _validate_agent_auth()
    if not ident:
        return _bad("invalid agent token", 401)
    if not _injections_mod or not _agent_registry_mod:
        return _bad("backend modules unavailable", 503)

    data = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    job_id = (data.get("job_id") or "").strip()
    endpoints = data.get("endpoints") or []
    if not target or not job_id:
        return _bad("job_id and target required")

    # ── Band 1.1 — rebuild the authenticated session the agent captured ──
    # The agent forwards `session_bundle` = {cookies[], local_storage{},
    # session_storage{}, storage_origin}. We assemble a Cookie request header
    # scoped to the target host so the injection phase replays requests as
    # the logged-in user. localStorage/sessionStorage cannot be re-attached
    # from the backend (they're client-side only), but we persist them in the
    # job summary so operators see what the agent captured.
    from urllib.parse import urlparse as _urlparse_sb
    _session_bundle = data.get("session_bundle") or {}
    _target_host = (_urlparse_sb(target).hostname or "").lower()
    _cookie_pairs: list = []
    for _c in (_session_bundle.get("cookies") or []):
        try:
            _name = (_c.get("name") or "").strip()
            _val  = _c.get("value", "")
            _dom  = (_c.get("domain") or "").lstrip(".").lower()
            if not _name:
                continue
            # Only forward cookies whose domain matches the target host (or a
            # parent domain of it). Prevents leaking cookies from other sites
            # that might have shared the Playwright context.
            if _dom and _target_host and not (
                    _target_host == _dom or _target_host.endswith("." + _dom)):
                continue
            _cookie_pairs.append(f"{_name}={_val}")
        except Exception:
            continue
    _agent_auth_headers: dict = {}
    if _cookie_pairs:
        _agent_auth_headers["Cookie"] = "; ".join(_cookie_pairs)

    # ── Issue 2 — forward request_auth_headers from the agent's authenticated
    #    traffic capture. Strict whitelist, header-NAMES-only visibility in the
    #    summary so values never appear in the dashboard, DB, or reports.
    _SAFE_FORWARD_HEADER_NAMES = {
        "authorization", "x-api-key", "x-auth-token",
        "x-csrf-token", "x-xsrf-token",
    }
    _forwarded_header_names: list = []
    _req_headers = (_session_bundle.get("request_auth_headers") or {})
    if isinstance(_req_headers, dict):
        for _hname, _hval in _req_headers.items():
            if not isinstance(_hname, str) or not isinstance(_hval, str) or not _hval:
                continue
            if _hname.lower() in _SAFE_FORWARD_HEADER_NAMES:
                # Preserve the agent's canonical casing (Authorization,
                # X-API-Key, …). Overwrites any pre-existing value (there
                # shouldn't be one — Cookie is set separately above).
                _agent_auth_headers[_hname] = _hval
                _forwarded_header_names.append(_hname)
    _forwarded_header_names.sort()

    # ── Build the redaction value-set from everything we'll forward. Any
    #    finding evidence that incidentally contains one of these strings
    #    will be scrubbed before DB persistence and before report generation.
    from .redact import build_redaction_values as _build_redact, redact_text as _redact_text, \
        redact_finding as _redact_finding, redact_container as _redact_container
    _redact_vals = _build_redact({**_agent_auth_headers})

    # Confirm the job belongs to this agent (prevents cross-user mischief)
    try:
        agent_jobs = _agent_registry_mod.list_user_jobs(ident["user_id"], limit=50)
    except Exception as e:
        return _bad(f"job lookup failed: {e}", 500)
    if not any(j["job_id"] == job_id for j in agent_jobs):
        return _bad("job not owned by this agent", 403)

    # ── Honest execution accounting (Priority 2) ─────────────────────
    #   For each phase we track:
    #     applicable          — does this phase have anything to work with?
    #     endpoints_considered, params_testable
    #     payloads_generated, requests_sent, responses_analyzed
    #     findings_detected, findings_verified
    #     skipped, reason, errors, duration_sec
    #   A handler that returns without raising does NOT count as "executed".
    t0 = time.time()
    login_outcome = (data.get("login_outcome") or "UNKNOWN").upper()
    authenticated = bool(data.get("authenticated_coverage", False))
    # coverage2_fixes P0-3 — distinguish strong|weak|anonymous for
    # reports. Agent sets browser.auth_tier; fall back to inferring
    # from login_outcome for backward compatibility with older agents.
    _browser_bag = (data.get("browser") or {}) if isinstance(data, dict) else {}
    auth_tier = (_browser_bag.get("auth_tier") or "").lower()
    if auth_tier not in ("strong", "weak", "anonymous"):
        if login_outcome == "AUTHENTICATED":
            auth_tier = "strong"
        elif login_outcome == "AUTHENTICATED_WEAK_EVIDENCE":
            auth_tier = "weak"
        else:
            auth_tier = "anonymous"
    strong_signals = list(_browser_bag.get("login_strong_signals") or [])
    weak_signals   = list(_browser_bag.get("login_weak_signals") or [])

    accounting: dict = {
        "injection": _new_phase_account(),
        "verification": _new_phase_account(),   # Tier A3
        "correlation": _new_phase_account(),
        "report": _new_phase_account(),
        "excel": _new_phase_account(),
        "rbac": _new_phase_account(),        # NOT YET supported from agent
        "business_logic": _new_phase_account(),
    }
    summary = {
        "job_id": job_id,
        "target": target,
        "login_outcome": login_outcome,
        "authenticated_coverage": authenticated,
        # coverage2_fixes P0-3 — per-tier auth evidence for reports.
        "auth_tier":           auth_tier,          # strong|weak|anonymous
        "auth_strong_signals": strong_signals,
        "auth_weak_signals":   weak_signals,
        # Band 1.1 + Issue 2 — the operator can see at a glance whether
        # injection ran authenticated or anonymous, and how much session
        # material was forwarded. Secret VALUES are NEVER echoed here —
        # only counts, cookie names, storage keys and HEADER NAMES.
        "session_forwarding": {
            "cookies_forwarded":        len(_cookie_pairs),
            "cookie_names":             sorted(
                [p.split("=", 1)[0] for p in _cookie_pairs]),
            "local_storage_keys":       sorted(list(
                (_session_bundle.get("local_storage") or {}).keys())),
            "session_storage_keys":     sorted(list(
                (_session_bundle.get("session_storage") or {}).keys())),
            "storage_origin":           _session_bundle.get(
                "storage_origin", ""),
            "forwarded_header_names":   _forwarded_header_names,
            "injection_auth_mode":      (
                "authenticated"
                if (_cookie_pairs or _forwarded_header_names)
                else "anonymous"),
        },
        "phases_executed": [],          # phase ran AND produced measurable work
        "phases_skipped": [],           # phase skipped WITH reason
        "phases_failed": [],            # phase raised exception
        "accounting": accounting,
        "findings_persisted": 0,
        "attack_paths": 0,
        "report_paths": {},
        "excel_path": "",
        "endpoints_scanned": 0,
        "errors": [],
        "substantive_work": False,      # set below based on measurable effort
        "job_outcome": "PENDING",       # final status; set below
    }

    report_dir_name = f"agent_autovapt_{job_id}"

    # ── Band 1.4 — stamp started_at/finished_at on each phase so the
    #    dashboard can render a real timeline. Helper is defined inline
    #    to avoid shuffling module-level symbols.
    # ── Phase C — also emit phase_started / phase_completed backend
    #    events so the dashboard's Live Pentester View keeps updating
    #    AFTER browser close (verifies acceptance criterion #11).
    import datetime as _dt_phase
    def _phase_begin(_p: dict, phase_name: str = "") -> float:
        _p["started_at"] = _dt_phase.datetime.utcnow().isoformat()
        if phase_name:
            _emit_backend_event("phase_started",
                {"phase": phase_name, "started_at": _p["started_at"]},
                agent_id=ident["agent_id"], user_id=ident["user_id"],
                job_id=job_id, redact_vals=_redact_vals)
        return time.time()
    def _phase_end(_p: dict, t_start: float, phase_name: str = "") -> None:
        _p["finished_at"] = _dt_phase.datetime.utcnow().isoformat()
        _p["duration_sec"] = round(time.time() - t_start, 2)
        if phase_name:
            _emit_backend_event("phase_completed",
                {"phase": phase_name, "finished_at": _p["finished_at"],
                 "duration_sec": _p["duration_sec"],
                 "outcome": "executed" if _p.get("executed") else
                            ("skipped" if _p.get("skipped") else "pending"),
                 "requests_sent": _p.get("requests_sent", 0),
                 "findings_detected": _p.get("findings_detected", 0)},
                agent_id=ident["agent_id"], user_id=ident["user_id"],
                job_id=job_id, redact_vals=_redact_vals)

    # ── Phase 1 — injection sweep (with real accounting) ─────────────
    _p = accounting["injection"]
    _t_phase = _phase_begin(_p, "injection")
    try:
        inj_endpoints: list = []
        _ep_seen: set = set()

        def _add_ep(method: str, url: str, body=None, content_type="",
                    source: str = "xhr") -> bool:
            key = f"{(method or 'GET').upper()} {url}"
            if key in _ep_seen:
                return False
            _ep_seen.add(key)
            inj_endpoints.append({
                "method": (method or "GET").upper(),
                "url": url, "body": body,
                "content_type": content_type,
                "_source": source,
            })
            return True

        # Source 1 — XHR/fetch endpoints the agent captured.
        #
        # Band 1.5b — the handoff now carries `body_sample` + `content_type`
        # for POST/PUT/PATCH/DELETE XHR endpoints. Parse JSON-shaped bodies
        # into dicts (so _params_from_json can enumerate their field names
        # AND InjectionTester._send uses `json=` kwarg with the right
        # Content-Type). Form-encoded strings pass through as strings so the
        # Tier A content-type preservation still works.
        import json as _json_bc_be
        for e in endpoints[:60]:
            _body = e.get("body_sample")
            _ct   = (e.get("content_type") or "").lower()
            if isinstance(_body, str) and _body and ("json" in _ct
                    or _body.lstrip().startswith(("{", "["))):
                try:
                    _body = _json_bc_be.loads(_body)
                except Exception:
                    pass  # leave as string if JSON parse fails
            _add_ep(e.get("method", "GET"),
                     e.get("url") or target, _body, _ct, "xhr")

        # Source 2 (Tier A1) — router-discovered routes
        router_routes = data.get("router_routes") or []
        from urllib.parse import urljoin as _urljoin
        for rt in router_routes[:60]:
            if not isinstance(rt, str) or not rt.startswith("/"):
                continue
            # Skip route-template markers (:id, *) — the agent already
            # normalised them, but be defensive
            if any(ch in rt for ch in (":", "*", "?")):
                continue
            abs_url = _urljoin(target, rt)
            _add_ep("GET", abs_url, None, "", "router")

        # Source 3 (Tier A1 + A2) — discovered forms as POST endpoints.
        #
        # Review-concern 1(B) defect: injections._send() forces Content-Type
        # application/json when body is a dict (requests library's `json=`
        # kwarg). Real form endpoints respond 415 to JSON, so the whole
        # sweep against form endpoints becomes effectively dead.
        #
        # Fix: convert the dict body_template to a urlencoded STRING here.
        # injections._params_from_form will still extract the exact same
        # field names, _apply_param will rebuild the string per payload,
        # and _send() will fall through to `data=` (correct form-urlencoded
        # transport). No change to injections.py required.
        from urllib.parse import urlencode as _urlencode
        from urllib.parse import urlparse as _urlparse_f
        forms_meta = data.get("forms_meta") or []
        # Fix 6 (Dec-02 405-storm incident): a form whose `action` resolves
        # to a path that's ALSO in the Vue router_routes list is a
        # frontend-only route — the backend returns the SPA bundle on GET
        # and 405 on POST. Fuzzing those paths with POST is pure noise.
        # Build a set of router-registered paths to short-circuit here.
        _router_paths: set = set()
        for _rt in (router_routes or []):
            if isinstance(_rt, str) and _rt.startswith("/"):
                _router_paths.add(_rt.rstrip("/") or "/")
        for fm in forms_meta[:60]:
            action = (fm.get("action") or "") or (fm.get("source_page_url") or target)
            method = (fm.get("method") or "POST").upper()
            abs_url = _urljoin(fm.get("source_page_url") or target, action)
            # Normalise the resolved path for the router-match check
            _resolved_path = (_urlparse_f(abs_url).path or "/").rstrip("/") or "/"
            # Fix 6: if this form POSTs to a frontend router path (or to
            # the bare target root), skip. Also reject empty-action forms
            # (which resolve to the current page URL — same problem).
            if method in ("POST", "PUT", "PATCH") and (
                    _resolved_path in _router_paths
                    or _resolved_path == "/" ):
                # Emit a backend event so the operator sees WHY it was skipped
                _emit_backend_event("form_endpoint_skipped",
                    {"url": abs_url, "method": method,
                     "reason": "form action resolves to a frontend router "
                               "path (POST to SPA route → 405). Not fuzzed."},
                    agent_id=ident["agent_id"], user_id=ident["user_id"],
                    job_id=job_id, redact_vals=_redact_vals)
                continue
            body_template = dict(fm.get("body_template") or {})
            # Harden against any residual sensitive value — defence in depth
            for sens in (fm.get("sensitive_fields") or []):
                if sens in body_template:
                    body_template[sens] = ""
            if not body_template:
                continue
            # urlencode the body so requests library sends it as
            # application/x-www-form-urlencoded (preserves our Content-Type)
            body_string = _urlencode(body_template, doseq=True)
            _add_ep(method, abs_url, body_string,
                     "application/x-www-form-urlencoded", "form")

        fallback_used = False
        if not inj_endpoints:
            inj_endpoints = [{"method": "GET", "url": target,
                               "body": None, "content_type": "",
                               "_source": "fallback_base_url"}]
            fallback_used = True
            _p["notes"].append("no endpoints/routes/forms captured — "
                                "fell back to base URL only")
        _p["notes"].append(
            f"endpoint sources: xhr={sum(1 for e in inj_endpoints if e.get('_source')=='xhr')}, "
            f"router={sum(1 for e in inj_endpoints if e.get('_source')=='router')}, "
            f"form={sum(1 for e in inj_endpoints if e.get('_source')=='form')}"
        )
        _p["endpoints_considered"] = len(inj_endpoints)
        summary["endpoints_scanned"] = len(inj_endpoints)
        # Count testable parameters BEFORE running the sweep so we can tell
        # whether a phase "ran with zero params".
        from .injections import _params_from_url, _params_from_json, \
            _params_from_form
        testable_param_count = 0
        for ep in inj_endpoints:
            p = _params_from_url(ep["url"])
            if isinstance(ep.get("body"), (dict, list)):
                p += _params_from_json(ep["body"])
            elif isinstance(ep.get("body"), str) and "=" in ep["body"]:
                p += _params_from_form(ep["body"])
            testable_param_count += len(p)
        _p["params_testable"] = testable_param_count
        if testable_param_count == 0:
            _p["skipped"] = True
            _p["reason"] = ("SKIPPED — no testable parameters discovered; "
                             "injection requires at least one query / form / "
                             "JSON parameter")
            summary["phases_skipped"].append("injection")
            _phase_end(_p, _t_phase)
        else:
            inj_cfg = _injections_mod.InjectionConfig(
                max_payloads_per_param=5,
                max_params_per_endpoint=15,
                total_timeout_sec=360,
            )
            # Phase C — thread a Live-Pentester emitter into the scanner.
            # Every test_selected / injection_attempt_response /
            # injection_attempt_failed / analysis_completed event lands
            # in agent_job_events with source="backend" so the dashboard
            # keeps rendering activity AFTER the browser closed.
            _emitter_ident = ident
            _emitter_job_id = job_id
            _emitter_redact = _redact_vals
            def _live_emitter(kind, data):
                _emit_backend_event(
                    kind, data,
                    agent_id=_emitter_ident["agent_id"],
                    user_id=_emitter_ident["user_id"],
                    job_id=_emitter_job_id,
                    redact_vals=_emitter_redact,
                )
            inj_result = _injections_mod.run_injection_scan(
                inj_endpoints, config=inj_cfg,
                auth_headers=_agent_auth_headers or None,
                auth_role=(
                    "agent_session" if _agent_auth_headers else ""),
                event_emitter=_live_emitter,
            )
            # Root-cause fix (job_f32290…): run_injection_scan now returns
            # `requests_sent` + `tests_run` at the TOP LEVEL (previously only
            # inside per_endpoint, so .get() always resolved to 0). We now
            # attribute these honestly:
            #   * payloads_generated = tests_run (number of payload attempts)
            #   * requests_sent      = requests_sent (actual HTTP calls)
            #   * responses_analyzed = requests_sent (each sent → analyzed)
            _p["payloads_generated"]  = inj_result.get("tests_run", 0)
            _p["requests_sent"]       = inj_result.get("requests_sent", 0)
            _p["responses_analyzed"]  = inj_result.get("requests_sent", 0)
            _p["findings_detected"]   = inj_result.get("findings_total", 0)

            # ── Issue 2 — 3-consecutive-401 auth-expired detector ──
            # If the forwarded Bearer token is rejected on 3 consecutive
            # endpoints we flag auth_expired so honest accounting knows
            # the scan stopped testing meaningfully. per_endpoint carries
            # a baseline status captured by injections._send() — we scan
            # it for a 401 streak.
            _consecutive_401 = 0
            _auth_expired = False
            for _row in (inj_result.get("per_endpoint") or []):
                # errors[] carries the per-attempt status strings
                _errs = _row.get("errors") or []
                if any("401" in str(e) for e in _errs):
                    _consecutive_401 += 1
                    if _consecutive_401 >= 3:
                        _auth_expired = True
                        break
                else:
                    _consecutive_401 = 0
            if _auth_expired and _forwarded_header_names:
                _p["notes"].append(
                    "AUTH_EXPIRED — forwarded Bearer/auth header was "
                    "rejected on 3 consecutive endpoints; scan may have "
                    "run as unauthenticated for subsequent endpoints")
                summary["auth_expired"] = True

            # Persist with the SCAN ID so reports stay scoped (Issue 5 fix).
            # Issue 2 — redact every finding BEFORE persistence so raw
            # tokens that may have landed in evidence/body_sample/etc.
            # never touch the DB.
            from .findings_db import init_db as _init, upsert_finding as _up, \
                record_observation as _rec, _conn as _dbc
            import datetime as _dt
            _init()
            with _dbc() as c:
                observed_at = _dt.datetime.utcnow().isoformat()
                for f in inj_result["findings"]:
                    f["target"] = target
                    f = _redact_finding(f, _redact_vals)
                    fp = _up(c, f, observed_at)
                    _rec(c, fingerprint=fp, report_dir=report_dir_name,
                         scan_id=f"agent_{job_id}",
                         audit_profile_id=None,
                         audit_profile_label=(f"agent_autovapt:"
                                               f"{ident['agent_id'][:16]}"),
                         observed_at=observed_at,
                         source="hunter_agent_autovapt")
                    summary["findings_persisted"] += 1

            _p["executed"] = True
            summary["phases_executed"].append("injection")
            _phase_end(_p, _t_phase)
    except Exception as e:
        _p["errors"].append(f"{type(e).__name__}: {e}")
        summary["phases_failed"].append("injection")
        summary["errors"].append(f"injection: {type(e).__name__}: {e}")
    finally:
        _phase_end(_p, _t_phase, "injection")

    # Phase C — phase_completed emitted by the inline _phase_end wrapper
    #           with phase_name="injection". _phase_end calls that preceded
    #           this block (inside the try/except) pass "" so they don't
    #           double-emit — the outer finally pass carries the name.

    # ── Phase 1b — Independent server-side verification (Tier A3) ────
    # Walks the findings persisted in THIS scan and re-tests each via
    # verifier.verify_by_fingerprint. A scanner's own confidence is
    # separate from this server-side re-check — we don't bump severity
    # to "confirmed" just because the scanner reported the bug.
    _p = accounting["verification"]
    _t_phase = _phase_begin(_p, "verification")
    try:
        from .findings_db import list_findings_for_scan as _lffs
        current_scan_findings = _lffs(f"agent_{job_id}",
                                        target=target, limit=500)
        _p["endpoints_considered"] = len(current_scan_findings)
        if not current_scan_findings:
            _p["skipped"] = True
            _p["reason"] = ("SKIPPED — no current-scan findings to verify "
                             "(injection phase produced none)")
            summary["phases_skipped"].append("verification")
        else:
            verdicts = {"true_positive": 0, "false_positive": 0,
                         "needs_manual": 0}
            for f in current_scan_findings:
                fp = f.get("fingerprint")
                if not fp:
                    continue
                try:
                    r = verifier.verify_by_fingerprint(fp)
                    v = (r.get("verdict") or "needs_manual")
                    verdicts[v] = verdicts.get(v, 0) + 1
                    _p["requests_sent"] += 1
                    _p["responses_analyzed"] += 1
                except Exception as _ve:
                    _p["errors"].append(
                        f"verify_by_fingerprint({fp[:12]}): "
                        f"{type(_ve).__name__}: {_ve}")
            _p["findings_verified"] = verdicts.get("true_positive", 0)
            _p["notes"].append(
                f"verdicts: true_positive={verdicts.get('true_positive',0)}, "
                f"false_positive={verdicts.get('false_positive',0)}, "
                f"needs_manual={verdicts.get('needs_manual',0)}"
            )
            # Mirror into summary so dashboard clients don't need to dig
            summary["verification_verdicts"] = verdicts
            _p["executed"] = True
            summary["phases_executed"].append("verification")
    except Exception as e:
        _p["errors"].append(f"{type(e).__name__}: {e}")
        summary["phases_failed"].append("verification")
        summary["errors"].append(f"verification: {type(e).__name__}: {e}")
    finally:
        _phase_end(_p, _t_phase, "verification")

    # ── Phase 2 — attack-path correlation ────────────────────────────
    _p = accounting["correlation"]
    _t_phase = _phase_begin(_p, "correlation")
    path_dicts: list = []
    if _attack_paths_mod:
        try:
            paths = _attack_paths_mod.correlate(target)
            path_dicts = [{
                "path_id": p.path_id, "title": p.title,
                "severity": p.severity, "impact_score": p.impact_score,
                "confidence": p.confidence, "findings": p.findings,
                "narrative": p.narrative, "remediation": p.remediation,
            } for p in paths]
            summary["attack_paths"] = len(paths)
            _p["findings_detected"] = len(paths)
            # Honest: correlation only produces meaningful output when there
            # are ≥2 findings to correlate from the CURRENT scan
            if summary["findings_persisted"] < 2:
                _p["skipped"] = True
                _p["reason"] = (f"SKIPPED — correlation needs ≥2 current-scan "
                                 f"findings; this scan produced "
                                 f"{summary['findings_persisted']}")
                summary["phases_skipped"].append("correlation")
            else:
                _p["executed"] = True
                summary["phases_executed"].append("correlation")
        except Exception as e:
            _p["errors"].append(f"{type(e).__name__}: {e}")
            summary["phases_failed"].append("correlation")
            summary["errors"].append(f"correlation: {type(e).__name__}: {e}")
    else:
        _p["skipped"] = True
        _p["reason"] = "attack_paths module not loaded"
        summary["phases_skipped"].append("correlation")
    _phase_end(_p, _t_phase, "correlation")

    # ── Phase 3 — scan-scoped VAPT report ────────────────────────────
    _p = accounting["report"]
    _t_phase = _phase_begin(_p, "report")
    if _vapt_report_mod:
        try:
            # Dec-02 coverage reporting — surface crawl_inventory coverage
            # gaps into the generated VAPT markdown. These come straight
            # from the agent's CrawlInventory (no silent truncation).
            _ci = (data.get("crawl_inventory") or {}) if isinstance(data, dict) else {}
            _coverage_incomplete = bool(_ci.get("coverage_incomplete"))
            _max_pages_reached   = bool(_ci.get("max_pages_reached"))
            _unvisited_count     = int(_ci.get("unvisited_routes_count") or 0)
            _unvisited_list      = _ci.get("unvisited") or []
            _discovered_count    = int(_ci.get("discovered_count") or 0)
            _visited_count       = int(_ci.get("visited_count") or 0)

            _coverage_lines = []
            if _coverage_incomplete:
                _coverage_lines.append(
                    f"COVERAGE INCOMPLETE — {_visited_count} of "
                    f"{_discovered_count} discovered routes visited "
                    f"({_unvisited_count} unvisited)."
                )
                if _max_pages_reached:
                    _coverage_lines.append(
                        "Crawl hit the max_pages cap. Re-run with a higher "
                        "max_pages value (dashboard supports 1..200) to extend "
                        "coverage, or run multiple scans with different seed "
                        "paths.")
                if _unvisited_list:
                    # Keep the FULL list available; report consumer may trim
                    # for display but raw data flows through.
                    _coverage_lines.append(
                        "Unvisited discovered routes (sample up to 50): "
                        + ", ".join(
                            (u.get("url") or "") for u in _unvisited_list[:50]
                            if isinstance(u, dict)
                        )
                    )
            else:
                _coverage_lines.append(
                    f"Crawl coverage complete — {_visited_count} of "
                    f"{_discovered_count} discovered routes visited."
                )

            _coverage_summary_dict = {
                "coverage_incomplete":    _coverage_incomplete,
                "max_pages_reached":      _max_pages_reached,
                "discovered_routes":      _discovered_count,
                "visited_routes":         _visited_count,
                "unvisited_routes_count": _unvisited_count,
                "unvisited_routes":       [
                    u.get("url") for u in _unvisited_list
                    if isinstance(u, dict) and u.get("url")
                ],
            }

            # coverage2_fixes P0-3 (report-level distinction) — the
            # ReportContext.auth_status string is what appears in the
            # generated VAPT markdown and the summary.json. Keep it
            # tier-aware so reports NEVER conflate weak with strong.
            _auth_status_text = {
                "strong":    "authenticated (strong evidence)",
                "weak":      "authenticated (weak evidence — no strong "
                             "session evidence)",
                "anonymous": f"NOT_AUTHENTICATED ({login_outcome})",
            }.get(auth_tier, f"NOT_AUTHENTICATED ({login_outcome})")
            ctx = _vapt_report_mod.ReportContext(
                scan_id=f"agent_{job_id}",
                target=target, started_at=t0, ended_at=time.time(),
                auth_status=_auth_status_text,
                tested_roles=[{"role": "agent", "username_masked": "***",
                                 "login_method": "playwright"}]
                              if authenticated else [],
                api_inventory=endpoints,
                discovered_params=accounting["injection"]["params_testable"],
                attack_paths=path_dicts,
                coverage_summary=_coverage_summary_dict,
                scan_limitations=[
                    f"Login outcome: {login_outcome}" if not authenticated
                    else "Login succeeded (per agent evidence log).",
                    "RBAC/BOLA + business-logic phases SKIPPED — agent "
                    "protocol does not yet carry multiple credential sets.",
                    f"Injection phase: {accounting['injection']['requests_sent']} "
                    f"requests sent across "
                    f"{accounting['injection']['params_testable']} params "
                    f"on {accounting['injection']['endpoints_considered']} endpoints.",
                    *_coverage_lines,
                ],
            )
            summary["report_paths"] = _vapt_report_mod.generate(ctx)
            # ── Correction 4a — 3rd-pass redaction of generated MD files ──
            # Findings are already redacted at DB upsert, but the generator
            # ALSO consumes raw api_inventory / endpoints which never passed
            # through the redactor. Final belt-and-braces pass: read every
            # generated file, apply redact_text (regex + exact-value set),
            # write back if content changed. Zero-cost when no tokens exist.
            if _redact_vals or True:  # always run regex pass even if vals empty
                import pathlib as _pl_r
                for _rk, _rp in (summary.get("report_paths") or {}).items():
                    try:
                        _pp = _pl_r.Path(_rp)
                        if not _pp.is_file():
                            continue
                        _orig = _pp.read_text(encoding="utf-8",
                                                errors="replace")
                        _scrubbed = _redact_text(_orig, _redact_vals)
                        if _scrubbed != _orig:
                            _pp.write_text(_scrubbed, encoding="utf-8")
                            _p["notes"].append(
                                f"redacted secrets from report '{_rk}'")
                    except Exception as _re:
                        _p["errors"].append(
                            f"report-redact({_rk}): {type(_re).__name__}: {_re}")
            _p["executed"] = True
            _p["notes"].append(f"wrote {len(summary['report_paths'])} files")
            summary["phases_executed"].append("report")
        except Exception as e:
            _p["errors"].append(f"{type(e).__name__}: {e}")
            summary["phases_failed"].append("report")
            summary["errors"].append(f"report: {type(e).__name__}: {e}")
    else:
        _p["skipped"] = True
        _p["reason"] = "vapt_report module not loaded"
        summary["phases_skipped"].append("report")
    _phase_end(_p, _t_phase, "report")

    # ── Phase 4 — Excel export ───────────────────────────────────────
    _p = accounting["excel"]
    _t_phase = _phase_begin(_p, "excel")
    if _excel_mod and _excel_mod.is_available():
        try:
            summary["excel_path"] = _excel_mod.export_all_findings(
                target=target, scan_id=f"agent_{job_id}",
                attack_paths=path_dicts,
            )
            _p["executed"] = True
            summary["phases_executed"].append("excel")
        except Exception as e:
            _p["errors"].append(f"{type(e).__name__}: {e}")
            summary["phases_failed"].append("excel")
            summary["errors"].append(f"excel: {type(e).__name__}: {e}")
    else:
        _p["skipped"] = True
        _p["reason"] = "openpyxl not installed on backend"
        summary["phases_skipped"].append("excel")
    _phase_end(_p, _t_phase, "excel")

    # ── Phases NOT supported via agent yet (honest placeholders) ────
    accounting["rbac"]["skipped"] = True
    accounting["rbac"]["reason"] = (
        "NOT SUPPORTED YET via agent dispatch — agent protocol carries one "
        "credential set. Multi-role would need secondary_credentials[]")
    summary["phases_skipped"].append("rbac")

    accounting["business_logic"]["skipped"] = True
    accounting["business_logic"]["reason"] = (
        "NOT SUPPORTED YET via agent dispatch — requires body-template schema "
        "per endpoint")
    summary["phases_skipped"].append("business_logic")

    # ── Band 1.4 — honest accounting pass ────────────────────────────
    # Downgrade any phase that was marked executed but did no measurable
    # work, build the phase_timeline, and set substantive_work honestly
    # (True iff ANY phase has evidence of real work — not just injection).
    _enforce_honest_accounting(summary)

    # ── Classify the job outcome ─────────────────────────────────────
    if login_outcome == "AUTHENTICATION_FAILED" or (
            not authenticated and login_outcome != "AUTHENTICATED"):
        summary["job_outcome"] = "AUTHENTICATION_FAILED"
    elif summary["phases_failed"]:
        summary["job_outcome"] = "COMPLETED_WITH_GAPS"
    elif not summary["substantive_work"]:
        # Every "executed" claim got downgraded — no real testing happened
        summary["job_outcome"] = "COMPLETED_WITH_GAPS"
    elif summary["phases_skipped"]:
        summary["job_outcome"] = "PARTIALLY_COMPLETED"
    else:
        summary["job_outcome"] = "COMPLETED"

    summary["duration_sec"] = round(time.time() - t0, 2)

    # ── Correction 4b — final scrub of every string in the summary ──
    # Covers errors[], notes[], reasons, any stack-trace that might have
    # captured an Authorization header in format("{type}: {e}"). Redaction
    # is idempotent and regex-based for unknown tokens, so repeat calls
    # are safe. Session_forwarding.forwarded_header_names already carries
    # NAMES only (not values), so this pass is a no-op on those fields.
    try:
        summary = _redact_container(summary, _redact_vals)
    except Exception:
        # Even if redaction raises, we return the summary — honest failure
        # on scrub is better than failing to return a response.
        pass

    return _ok(summary)


def _new_phase_account() -> dict:
    """Blank execution-accounting record. Matches spec §4.

    Band 1.4 additions:
      * started_at / finished_at — wall-clock timestamps for timeline
      * work_kind — which metric proves this phase did real work
        ("network"  → requests_sent > 0
         "db"       → findings_detected > 0 OR findings_verified > 0
         "artifact" → wrote a report/excel path)
    """
    return {
        "applicable": True,
        "executed": False,
        "skipped": False,
        "reason": "",
        "endpoints_considered": 0,
        "params_testable": 0,
        "payloads_generated": 0,
        "requests_sent": 0,
        "responses_analyzed": 0,
        "findings_detected": 0,
        "findings_verified": 0,
        "errors": [],
        "notes": [],
        "duration_sec": 0.0,
        "started_at": None,
        "finished_at": None,
        "work_kind": "",
    }


# ─── Band 1.4 — honest-accounting helpers ─────────────────────────────

# Classifies each phase by the kind of work that counts as "substantive".
# Used to downgrade `executed=True` claims that have no evidence to back them.
_PHASE_WORK_KIND = {
    "injection":      "network",   # must have sent HTTP requests
    "verification":   "network",   # must have re-fired at least one request
    "rbac":           "network",
    "business_logic": "network",
    "correlation":    "db",        # DB-only; findings_detected proves work
    "report":         "artifact",  # must have produced a report path
    "excel":          "artifact",  # must have produced an excel path
}


def _phase_did_substantive_work(name: str, p: dict,
                                 summary: dict) -> bool:
    """True iff this phase's accounting dict shows evidence of real work."""
    kind = _PHASE_WORK_KIND.get(name, "")
    if kind == "network":
        return int(p.get("requests_sent", 0) or 0) > 0
    if kind == "db":
        return (int(p.get("findings_detected", 0) or 0) > 0
                or int(p.get("findings_verified", 0) or 0) > 0)
    if kind == "artifact":
        # The report/excel phases don't live inside `_p` — the artifact path
        # lives on summary. We treat ANY non-empty path as substantive.
        if name == "report":
            return bool(summary.get("report_paths") or {})
        if name == "excel":
            return bool(summary.get("excel_path") or "")
    return False


def _enforce_honest_accounting(summary: dict) -> None:
    """Walk accounting and downgrade dishonest executed=True claims.

    If a phase was marked executed=True but has no evidence of substantive
    work (per `_PHASE_WORK_KIND`), demote it: executed=False, skipped=True,
    reason="DOWNGRADED — executed without measurable work". Also move it from
    phases_executed → phases_skipped so the dashboard shows the truth.

    Also populates:
      * summary["phase_timeline"] — [{phase, started_at, finished_at,
        duration_sec, outcome}]
      * summary["substantive_work"] — True iff ANY phase has evidence of
        substantive work (not the old AND-of-two-metrics formula).
    """
    accounting = summary.get("accounting") or {}
    timeline: list = []
    any_substantive = False

    for name, p in accounting.items():
        if not isinstance(p, dict):
            continue

        # Guardrail — downgrade executed=True claims that produced no proof.
        if p.get("executed") and not _phase_did_substantive_work(name, p,
                                                                   summary):
            prior_reason = p.get("reason") or ""
            p["executed"] = False
            p["skipped"] = True
            p["reason"] = ("DOWNGRADED — phase marked executed but produced "
                           "no measurable work " +
                           f"(work_kind={_PHASE_WORK_KIND.get(name, '?')}); "
                           + (f"prior_reason={prior_reason}" if prior_reason
                              else ""))
            # Keep phases_executed/skipped lists coherent with accounting.
            try:
                summary["phases_executed"].remove(name)
            except ValueError:
                pass
            if name not in summary["phases_skipped"]:
                summary["phases_skipped"].append(name)

        # Mark work_kind on the phase record so the dashboard knows what
        # evidence to look at.
        p["work_kind"] = _PHASE_WORK_KIND.get(name, "")

        # Build timeline entry regardless of outcome — operators want to see
        # every phase on the Gantt, including skipped ones.
        if p.get("executed"):
            outcome = "executed"
            any_substantive = True
        elif name in summary.get("phases_failed", []):
            outcome = "failed"
        elif p.get("skipped"):
            outcome = "skipped"
        else:
            outcome = "not_run"

        timeline.append({
            "phase":        name,
            "started_at":   p.get("started_at"),
            "finished_at":  p.get("finished_at"),
            "duration_sec": p.get("duration_sec", 0.0),
            "outcome":      outcome,
            "work_kind":    p.get("work_kind", ""),
            "reason":       p.get("reason", ""),
        })

    # Sort timeline by started_at so the dashboard renders in chronological
    # order. Phases that never started sort last.
    timeline.sort(key=lambda t: (t["started_at"] is None,
                                   t["started_at"] or ""))
    summary["phase_timeline"] = timeline
    summary["substantive_work"] = any_substantive


@bp.route("/api/agent/complete", methods=["POST"])
def api_agent_complete():
    ident = _validate_agent_auth()
    if not ident:
        return _bad("invalid agent token", 401)
    data = request.get_json(silent=True) or {}
    job_id = (data.get("job_id") or "").strip()
    summary = data.get("summary") or {}
    err = (data.get("error") or "")[:800]
    if not job_id:
        return _bad("job_id required")
    try:
        _agent_registry_mod.complete_job(ident["agent_id"], job_id, summary, err)
    except Exception as e:
        return _bad(f"{type(e).__name__}: {e}", 500)
    return _ok({"recorded": True})


# ── Entry point used by app.py ───────────────────────────────────────────

def register_bughunter(app) -> None:
    """Attach the Hunter blueprint to a Flask `app`.

    Safe to call multiple times (second registration is a no-op).
    Also registers a /bughunter → /hunter redirect so old bookmarks don't 404.
    """
    if "bughunter" in app.blueprints:
        return
    app.register_blueprint(bp)

    # ─── Startup schema initialization (Fix Issue 1) ────────────────────
    # Call init_db() for every module that keeps its own tables. The CREATE
    # TABLE IF NOT EXISTS pattern makes these idempotent + safe on
    # re-registration + safe on production DBs that already have data.
    # If any call raises we log + continue so a single schema hiccup does
    # not crash the whole Hunter startup.
    import sys as _sys
    try:
        from . import findings_db as _fdb_boot
        _fdb_boot.init_db()
        print("[bughunter] findings_db schema ready", file=_sys.stderr)
    except Exception as _e:
        print(f"[bughunter] findings_db init warning: {_e}", file=_sys.stderr)
    try:
        if _agent_registry_mod is not None:
            _agent_registry_mod.init_db()
            print("[bughunter] agent_registry schema ready", file=_sys.stderr)
    except Exception as _e:
        print(f"[bughunter] agent_registry init warning: {_e}", file=_sys.stderr)

    # Legacy redirect: anything that still points at /bughunter/* now goes
    # to the equivalent /hunter/* URL. Use 308 (Permanent Redirect) because
    # it preserves the HTTP method — 301 turns POSTs into GETs which breaks
    # all the cached-JS API calls (scan/start, chat, verify, etc.).
    from flask import redirect as _redirect, request as _request
    _ALL_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"]
    @app.route("/bughunter", defaults={"path": ""}, methods=_ALL_METHODS)
    @app.route("/bughunter/", defaults={"path": ""}, methods=_ALL_METHODS)
    @app.route("/bughunter/<path:path>", methods=_ALL_METHODS)
    def _bughunter_legacy_redirect(path):
        qs = ("?" + _request.query_string.decode()) if _request.query_string else ""
        return _redirect(f"/hunter/{path}{qs}", code=308)
