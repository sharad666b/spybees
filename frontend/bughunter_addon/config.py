"""BugHunter configuration.

All paths are resolved relative to the Spybees frontend/ directory so the
add-on works whether invoked as `python -m bughunter_addon.bughunter ...`
or via the `bughunter` shell launcher. Nothing here writes into any existing
Spybees directory.

Settings precedence (highest first):
    1. runtime settings file `bughunter_settings.json` in frontend/
    2. environment variable
    3. hard-coded default
"""
import json
import os
from pathlib import Path

# ── Paths (defined early so settings loader can use them) ─────────────────
_THIS_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = _THIS_DIR.parent
SETTINGS_FILE = FRONTEND_DIR / "bughunter_settings.json"


def _load_settings() -> dict:
    try:
        return json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def runtime_setting(key: str, fallback: str) -> str:
    """Read `key` from the live settings file each time — allows the user to
    change LLM config via the Settings tab without restarting Spybees."""
    s = _load_settings()
    val = s.get(key)
    if isinstance(val, str) and val.strip():
        return val.strip()
    return fallback


# ── LLM ───────────────────────────────────────────────────────────────────
# Foundation-Sec-8B-Reasoning on the office GPU server.
# Defaults can be overridden at runtime via the Settings tab (writes
# bughunter_settings.json).
_DEFAULT_LLM_URL = os.environ.get("BUGHUNTER_LLM_URL", "http://192.168.0.95:11435")
_DEFAULT_LLM_MODEL = os.environ.get(
    "BUGHUNTER_LLM_MODEL",
    "hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF",
)
LLM_TIMEOUT_SECONDS = int(os.environ.get("BUGHUNTER_LLM_TIMEOUT", "600"))

# Ollama context size on the GPU server. Raised to 16 K on 2026-11-30.
LLM_NUM_CTX = int(os.environ.get("BUGHUNTER_LLM_NUM_CTX", "16384"))
# How many prompt tokens we feel safe sending. Keep headroom for reasoning + answer.
LLM_PROMPT_TOKEN_BUDGET = 12000


def current_llm_url() -> str:
    return runtime_setting("llm_url", _DEFAULT_LLM_URL)


def current_llm_model() -> str:
    return runtime_setting("llm_model", _DEFAULT_LLM_MODEL)


def current_llm_timeout() -> int:
    val = runtime_setting("llm_timeout", str(LLM_TIMEOUT_SECONDS))
    try:
        return int(val)
    except (ValueError, TypeError):
        return LLM_TIMEOUT_SECONDS


def current_llm_api_key() -> str:
    """Return API key for providers that need one (Anthropic, OpenAI).
    Reads bughunter_settings.json 'llm_api_key', then $BUGHUNTER_LLM_API_KEY,
    then $ANTHROPIC_API_KEY / $OPENAI_API_KEY. Empty string if unset.
    """
    val = runtime_setting("llm_api_key", "")
    if val:
        return val
    for env in ("BUGHUNTER_LLM_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
        v = os.environ.get(env, "").strip()
        if v:
            return v
    return ""


def current_llm_provider() -> str:
    """Return 'anthropic', 'openai', or 'ollama' based on model/url.

    Rule: if model name starts with 'claude' OR URL contains 'anthropic.com' →
    anthropic. If model starts with 'gpt-' OR URL contains 'openai.com' →
    openai. Else → ollama (default).
    """
    model = current_llm_model().lower()
    url = current_llm_url().lower()
    if model.startswith("claude") or "anthropic.com" in url:
        return "anthropic"
    if model.startswith("gpt-") or "openai.com" in url:
        return "openai"
    return "ollama"



# Back-compat aliases — any code that imports LLM_BASE_URL / LLM_MODEL still
# works, but should ideally call current_llm_url() / current_llm_model().
LLM_BASE_URL = _DEFAULT_LLM_URL
LLM_MODEL = _DEFAULT_LLM_MODEL

# ── Paths (cont.) ─────────────────────────────────────────────────────────
SPYBEES_REPORTS_DIR = FRONTEND_DIR / "reports"
SPYBEES_SCAN_LOGS_DIR = FRONTEND_DIR / "scan_logs"
SPYBEES_AUDIT_REPORTS_DIR = FRONTEND_DIR / "audit_reports"

# Our OWN output root (created on demand) — never writes under Spybees reports/.
BUGHUNTER_REPORTS_DIR = FRONTEND_DIR / "bughunter_reports"

# ── Analysis defaults ─────────────────────────────────────────────────────
DEFAULT_MIN_SEVERITY = "medium"
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_MAX_REPORTS = 200
DEFAULT_MAX_FINDINGS_PER_PROMPT = 25
