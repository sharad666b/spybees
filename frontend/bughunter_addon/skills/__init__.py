"""Skills library — Claude-UI style persona + effort control.

Mental model:
    * CATEGORY (web_app / api / wordpress / ...) = "model" (who the AI is)
    * EFFORT (low / medium / high)               = how deep the AI thinks

Picked separately. Multiple categories active at once; ONE global effort.

Effort maps to:
    - LLM `num_predict` output budget
    - sampling temperature
    - an instruction prefix ("be concise" vs "deeply reason through chains")
    - WHICH level-md gets loaded per category (same files, just different
      detail richness — low = basics, high = 0-day class)

Storage in `bughunter_settings.json`:
    {
      "active_skills": ["web_app", "api"],
      "effort_level": "medium"
    }

Legacy format {"active_skills": {"web_app": "medium"}} is auto-migrated on read.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

_SKILLS_DIR = Path(__file__).resolve().parent


def _settings_file() -> Path:
    from ..config import SETTINGS_FILE
    return SETTINGS_FILE


def list_categories() -> list[dict]:
    """Return every category + its available levels + metadata."""
    out: list[dict] = []
    for cat_dir in sorted(_SKILLS_DIR.iterdir()):
        if not cat_dir.is_dir() or cat_dir.name.startswith((".", "__")):
            continue
        cat = {"category": cat_dir.name, "levels": {}}
        for lvl_file in sorted(cat_dir.glob("*.md")):
            lvl = lvl_file.stem
            cat["levels"][lvl] = _parse_meta(lvl_file)
        if cat["levels"]:
            out.append(cat)
    return out


def _parse_meta(path: Path) -> dict:
    """Pull `---` YAML-ish frontmatter metadata (name, description, experience)."""
    meta = {"path": str(path)}
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        return meta
    m = re.match(r"^---\s*\n(.*?)\n---", text, re.DOTALL)
    if not m:
        return meta
    for line in m.group(1).splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip()
    # Read a 1-line description from the first content line if not in frontmatter
    body = text[m.end():].strip()
    if body and "description" not in meta:
        first_line = body.splitlines()[0].lstrip("# ").strip()
        meta["description"] = first_line
    return meta


def get_skill_markdown(category: str, level: str) -> Optional[str]:
    """Return the full markdown content of one skill, or None if not found."""
    p = _SKILLS_DIR / category / f"{level}.md"
    if not p.is_file():
        return None
    try:
        return p.read_text(encoding="utf-8")
    except Exception:
        return None


# ── active-skill + effort management (reads/writes bughunter_settings.json)

DEFAULT_EFFORT = "medium"
VALID_EFFORTS = ("low", "medium", "high")

# Effort → LLM generation parameters. Tunes output budget, temperature and
# an instruction suffix the LLM sees in the system prompt.
EFFORT_PROFILES = {
    "low": {
        "num_predict": 900,
        "temperature": 0.25,
        "instruction": (
            "EFFORT MODE: LOW. Give a quick, concise answer. "
            "One short paragraph or 3-5 bullet points max. "
            "Skip background and nuance — only the top signal."
        ),
    },
    "medium": {
        "num_predict": 1800,
        "temperature": 0.30,
        "instruction": (
            "EFFORT MODE: MEDIUM. Give a balanced, structured analysis. "
            "Group by severity or by attack class. Include evidence citations "
            "from the provided context. Up to ~300 words."
        ),
    },
    "high": {
        "num_predict": 3500,
        "temperature": 0.35,
        "instruction": (
            "EFFORT MODE: HIGH. Produce a deep, senior-pentester-grade "
            "analysis. For every real finding: "
            "(a) exploitability assessment, "
            "(b) how it chains with other findings, "
            "(c) concrete PoC command / test the human should run next, "
            "(d) remediation at code AND architecture levels. "
            "Reason through alternative hypotheses before committing. "
            "Up to ~700 words."
        ),
    },
}


def _load_settings() -> dict:
    try:
        return json.loads(_settings_file().read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_settings(data: dict) -> None:
    _settings_file().write_text(json.dumps(data, indent=2), encoding="utf-8")


def active_skills() -> list[str]:
    """Return list of active skill CATEGORIES (personas). Migrates legacy
    {category: level} map silently on read."""
    data = _load_settings()
    raw = data.get("active_skills")
    if isinstance(raw, list):
        return [c for c in raw if isinstance(c, str)]
    if isinstance(raw, dict):
        # Legacy migration: dict → list, pulling the effort from the most
        # commonly selected level.
        cats = list(raw.keys())
        levels = list(raw.values())
        if levels and "effort_level" not in data:
            # Pick the highest-ranking level seen as the effort
            rank = {"low": 1, "medium": 2, "high": 3}
            data["effort_level"] = max(levels, key=lambda l: rank.get(l, 0))
        data["active_skills"] = cats
        _save_settings(data)
        return cats
    return []


def effort_level() -> str:
    data = _load_settings()
    e = data.get("effort_level", DEFAULT_EFFORT)
    return e if e in VALID_EFFORTS else DEFAULT_EFFORT


def add_skill(category: str) -> list[str]:
    """Activate a category (persona). Validates. Returns updated list."""
    cats = {c["category"] for c in list_categories()}
    if category not in cats:
        raise ValueError(f"unknown skill category: {category}. "
                          f"available: {sorted(cats)}")
    active = active_skills()
    if category not in active:
        active.append(category)
        data = _load_settings()
        data["active_skills"] = active
        _save_settings(data)
    return active


def remove_skill(category: str) -> list[str]:
    active = [c for c in active_skills() if c != category]
    data = _load_settings()
    data["active_skills"] = active
    _save_settings(data)
    return active


def clear_all_skills() -> None:
    data = _load_settings()
    data["active_skills"] = []
    _save_settings(data)


# ── Editing: write / create / delete categories from the UI ─────────────

# Hard safety rails — category + level must match these patterns so a crafted
# POST can't write outside the skills folder.
_VALID_CATEGORY_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_VALID_LEVEL_RE = re.compile(r"^(low|medium|high)$")


def _validate_identifiers(category: str, level: Optional[str] = None) -> None:
    if not _VALID_CATEGORY_RE.match(category or ""):
        raise ValueError(
            f"invalid category name: '{category}'. Must be lowercase "
            "letters / digits / underscores, start with a letter, 2-40 chars."
        )
    if level is not None and not _VALID_LEVEL_RE.match(level):
        raise ValueError(
            f"invalid level: '{level}'. Must be one of: low, medium, high."
        )


def write_skill_markdown(category: str, level: str, markdown: str) -> dict:
    """Write / update the markdown of one skill file. Auto-creates the
    category folder if it doesn't exist."""
    _validate_identifiers(category, level)
    # Defensive upper bound — a skill file should never be >128 KB.
    if len(markdown) > 128 * 1024:
        raise ValueError("skill markdown too large (>128 KB)")
    cat_dir = _SKILLS_DIR / category
    cat_dir.mkdir(parents=True, exist_ok=True)
    path = cat_dir / f"{level}.md"
    # Confine writes to the skills directory. Resolved path MUST be a
    # descendant of _SKILLS_DIR.
    resolved = path.resolve()
    if _SKILLS_DIR.resolve() not in resolved.parents:
        raise ValueError("refusing to write outside skills directory")
    path.write_text(markdown, encoding="utf-8")
    return {"category": category, "level": level, "bytes": len(markdown)}


def create_category(
    category: str,
    low: str = "", medium: str = "", high: str = "",
) -> dict:
    """Create a new skill category with up to 3 level files pre-filled."""
    _validate_identifiers(category)
    cat_dir = _SKILLS_DIR / category
    if cat_dir.exists() and any(cat_dir.glob("*.md")):
        raise ValueError(f"category '{category}' already exists")
    cat_dir.mkdir(parents=True, exist_ok=True)
    written = {}
    for lvl, body in (("low", low), ("medium", medium), ("high", high)):
        if not body:
            body = (
                f"---\ncategory: {category.replace('_', ' ').title()}\n"
                f"level: {lvl}\nexperience: "
                f"{ {'low':3,'medium':6,'high':10}[lvl] } years\n---\n\n"
                f"You are a {category.replace('_', ' ')} pentester at {lvl} level.\n\n"
                "## Tools\n- (edit this — list tools you'd use)\n\n"
                "## Vulnerability classes you find\n- (edit this)\n\n"
                "## Methodology\n(edit this)\n"
            )
        write_skill_markdown(category, lvl, body)
        written[lvl] = len(body)
    return {"category": category, "levels": written}


def delete_category(category: str) -> dict:
    """Delete a whole category's folder. Also removes from active_skills."""
    _validate_identifiers(category)
    cat_dir = _SKILLS_DIR / category
    if not cat_dir.is_dir():
        raise ValueError(f"category '{category}' does not exist")
    resolved = cat_dir.resolve()
    if _SKILLS_DIR.resolve() not in resolved.parents:
        raise ValueError("refusing to delete outside skills directory")
    # Remove from active if currently selected
    data = _load_settings()
    active = data.get("active_skills", [])
    if isinstance(active, list) and category in active:
        data["active_skills"] = [c for c in active if c != category]
        _save_settings(data)
    # Delete .md files (keep directory structure simple — only our files)
    removed = 0
    for p in cat_dir.glob("*.md"):
        p.unlink()
        removed += 1
    try:
        cat_dir.rmdir()
    except OSError:
        pass  # directory not empty (someone added other files) — leave it
    return {"category": category, "files_deleted": removed}


def set_effort(level: str) -> str:
    if level not in VALID_EFFORTS:
        raise ValueError(f"unknown effort level '{level}'. "
                          f"available: {VALID_EFFORTS}")
    data = _load_settings()
    data["effort_level"] = level
    _save_settings(data)
    return level


# Back-compat: existing callers of `set_skill(cat, lvl)` still work, we
# interpret `lvl` as the global effort.
def set_skill(category: str, level: str) -> list[str]:
    set_effort(level)
    return add_skill(category)


# ── Prompt injection ────────────────────────────────────────────────────

def active_skills_prompt() -> str:
    """Build the persona + effort block to prepend to the system prompt.
    Returns empty string when nothing is active (so prompts stay cheap)."""
    skills = active_skills()
    effort = effort_level()
    if not skills:
        return ""
    chunks = [
        "═══════════════════════════════════════════════════════════════",
        f"PERSONA — You bring the following combined pentester expertise "
        f"at {effort.upper()} effort level:",
        "═══════════════════════════════════════════════════════════════",
    ]
    for cat in sorted(skills):
        md = get_skill_markdown(cat, effort)
        if not md:
            continue
        body = re.sub(r"^---.*?\n---\s*\n", "", md, flags=re.DOTALL)
        chunks.append(f"\n## {cat.replace('_', ' ')} — {effort} effort\n")
        chunks.append(body.strip())
    chunks.append(
        "\n═══════════════════════════════════════════════════════════════\n"
        "Apply ALL of the above expertise simultaneously. "
        + EFFORT_PROFILES[effort]["instruction"]
    )
    return "\n".join(chunks)


def effort_generation_params() -> dict:
    """Return the {num_predict, temperature} the LLM should use based on
    the current effort setting. Callers that respect this get better
    output quality and lower wasted tokens at low effort."""
    e = effort_level()
    p = EFFORT_PROFILES.get(e, EFFORT_PROFILES[DEFAULT_EFFORT])
    return {"num_predict": p["num_predict"], "temperature": p["temperature"]}
