"""Provider-aware LLM dispatch for agent_loop / attack_planner.

Both modules used to call Ollama directly via /api/generate. This helper
detects the provider from config (anthropic / openai / ollama) and routes
to the right endpoint with the right body shape. Callers get a single
string back — reasoning stripped if `</think>` is present.

Why a separate module: agent_loop.py and attack_planner.py each had their
own private `_llm_call`. Consolidating here means one place to add a
provider, one place to fix bugs. llm.py keeps its richer `generate()` that
returns reasoning + tokens metadata; this module is just the "get me text
back" thin path used inside tight iteration loops.
"""
from __future__ import annotations

import logging
from typing import Optional

import requests

from . import config as _cfg

log = logging.getLogger("llm_dispatch")


class LLMDispatchError(RuntimeError):
    pass


def generate_text(
    prompt: str,
    system: str,
    num_predict: int = 2048,
    temperature: float = 0.2,
) -> str:
    """Return a single text response from whichever provider is configured.

    Strips `<think>…</think>` blocks for reasoning-model compatibility.
    Raises LLMDispatchError on network/API failures.
    """
    provider = _cfg.current_llm_provider()
    timeout = _cfg.current_llm_timeout()

    if provider == "anthropic":
        text = _call_anthropic(prompt, system, num_predict, temperature, timeout)
    elif provider == "openai":
        text = _call_openai(prompt, system, num_predict, temperature, timeout)
    else:
        text = _call_ollama(prompt, system, num_predict, temperature, timeout)

    # Strip reasoning block if the model emits one
    if "</think>" in text:
        text = text.split("</think>", 1)[-1].strip()
    return text


# ── Provider implementations ──────────────────────────────────────────────

def _call_ollama(prompt: str, system: str, num_predict: int, temperature: float, timeout: int) -> str:
    url = _cfg.current_llm_url()
    payload = {
        "model": _cfg.current_llm_model(),
        "prompt": prompt,
        "system": system,
        "stream": False,
        "options": {
            "num_predict": num_predict,
            "num_ctx": _cfg.LLM_NUM_CTX,
            "temperature": temperature,
        },
    }
    try:
        r = requests.post(f"{url}/api/generate", json=payload, timeout=timeout)
        r.raise_for_status()
        return r.json().get("response", "")
    except requests.RequestException as e:
        raise LLMDispatchError(f"ollama call failed: {e}") from e


def _call_anthropic(prompt: str, system: str, num_predict: int, temperature: float, timeout: int) -> str:
    api_key = _cfg.current_llm_api_key()
    if not api_key:
        raise LLMDispatchError(
            "Anthropic provider selected but no API key found. "
            "Set 'llm_api_key' in bughunter_settings.json or $ANTHROPIC_API_KEY."
        )
    url = _cfg.current_llm_url()
    if "anthropic.com" not in url:
        url = "https://api.anthropic.com"
    endpoint = f"{url.rstrip('/')}/v1/messages"
    model = _cfg.current_llm_model()
    # Normalise model name — users may set "claude-sonnet-4-6" but the API
    # expects full IDs. Pass through as-is; Anthropic resolves aliases.
    payload = {
        "model": model,
        "max_tokens": num_predict,
        "temperature": temperature,
        "system": system,
        "messages": [{"role": "user", "content": prompt}],
    }
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    try:
        r = requests.post(endpoint, json=payload, headers=headers, timeout=timeout)
        if r.status_code != 200:
            raise LLMDispatchError(f"anthropic HTTP {r.status_code}: {r.text[:300]}")
        data = r.json()
        # content is a list of {type, text} blocks; concatenate text blocks
        parts = [b.get("text", "") for b in data.get("content", []) if b.get("type") == "text"]
        return "".join(parts)
    except requests.RequestException as e:
        raise LLMDispatchError(f"anthropic call failed: {e}") from e


def _call_openai(prompt: str, system: str, num_predict: int, temperature: float, timeout: int) -> str:
    api_key = _cfg.current_llm_api_key()
    if not api_key:
        raise LLMDispatchError("OpenAI provider selected but no API key found.")
    url = _cfg.current_llm_url()
    if "openai.com" not in url:
        url = "https://api.openai.com"
    endpoint = f"{url.rstrip('/')}/v1/chat/completions"
    payload = {
        "model": _cfg.current_llm_model(),
        "temperature": temperature,
        "max_tokens": num_predict,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": prompt},
        ],
    }
    headers = {
        "authorization": f"Bearer {api_key}",
        "content-type": "application/json",
    }
    try:
        r = requests.post(endpoint, json=payload, headers=headers, timeout=timeout)
        if r.status_code != 200:
            raise LLMDispatchError(f"openai HTTP {r.status_code}: {r.text[:300]}")
        data = r.json()
        return data["choices"][0]["message"]["content"]
    except requests.RequestException as e:
        raise LLMDispatchError(f"openai call failed: {e}") from e
    except (KeyError, IndexError) as e:
        raise LLMDispatchError(f"openai response malformed: {e}") from e
