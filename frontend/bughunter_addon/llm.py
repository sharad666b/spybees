"""Foundation-Sec-8B Ollama client.

The model is a *reasoning* model. The response looks like:

    <reasoning tokens with no opening tag>
    </think>

    **Final answer here**

We split on `</think>` to isolate the final answer. If the model is cut off
before emitting `</think>`, we raise so the caller knows the reply is unusable.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Optional

import requests

from . import config as _cfg
from .config import LLM_TIMEOUT_SECONDS, LLM_NUM_CTX


# Public attributes that other modules may read. These are now resolved at
# call time from the runtime settings file, so a settings change takes effect
# on the next API call — no daemon restart needed.
def _get_url() -> str:   return _cfg.current_llm_url()
def _get_model() -> str: return _cfg.current_llm_model()

# Preserved as module-level names for back-compat with existing callers.
LLM_BASE_URL = _cfg.LLM_BASE_URL
LLM_MODEL = _cfg.LLM_MODEL


class LLMError(RuntimeError):
    """Base class for all LLM errors."""


class LLMUnreachable(LLMError):
    """Endpoint is not reachable at all."""


class LLMTruncated(LLMError):
    """Response was cut off before reasoning finished — unusable."""


@dataclass
class LLMResponse:
    final: str          # user-facing answer, reasoning stripped
    reasoning: str      # raw reasoning, kept for debugging / reports
    raw: str            # full response as returned by Ollama
    prompt_tokens: int  # from `prompt_eval_count` when available
    eval_tokens: int    # from `eval_count` when available
    duration_sec: float


# ── Public API ────────────────────────────────────────────────────────────

def is_reachable(timeout: float = 5.0) -> bool:
    try:
        r = requests.get(_get_url() + "/", timeout=timeout)
        return "Ollama" in r.text and r.status_code == 200
    except Exception:
        return False


def list_tags(timeout: float = 5.0) -> list[dict]:
    r = requests.get(_get_url() + "/api/tags", timeout=timeout)
    r.raise_for_status()
    return r.json().get("models", [])


def generate(
    prompt: str,
    *,
    system: Optional[str] = None,
    temperature: float = 0.2,
    num_predict: int = 1024,
    respect_effort: bool = True,
) -> LLMResponse:
    """Call Ollama `/api/generate` once, non-streaming, and split out the answer.

    Raises:
        LLMUnreachable: network / connection errors.
        LLMTruncated: model ran out of tokens before emitting `</think>`.
        LLMError: any other model error (non-2xx, bad JSON, ...).
    """
    # If the caller lets us, override temperature + num_predict from the
    # user's chosen effort level in Settings (low / medium / high).
    if respect_effort:
        try:
            from . import skills as _skills
            params = _skills.effort_generation_params()
            temperature = params.get("temperature", temperature)
            # Only RAISE num_predict toward the effort — never silently clip
            # a caller who asked for more (e.g. do_all mode needs 3200).
            if params.get("num_predict", 0) > num_predict:
                num_predict = params["num_predict"]
        except Exception:
            pass

    url = _get_url()
    payload = {
        "model": _get_model(),
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": temperature,
            "num_predict": num_predict,
            "num_ctx": LLM_NUM_CTX,
        },
    }
    if system:
        payload["system"] = system

    t0 = time.time()
    try:
        r = requests.post(
            url + "/api/generate",
            json=payload,
            timeout=LLM_TIMEOUT_SECONDS,
        )
    except requests.exceptions.ConnectionError as e:
        raise LLMUnreachable(f"cannot reach {url}: {e}") from e
    except requests.exceptions.Timeout as e:
        raise LLMError(f"LLM timed out after {LLM_TIMEOUT_SECONDS}s") from e

    if r.status_code != 200:
        raise LLMError(f"LLM returned HTTP {r.status_code}: {r.text[:300]}")

    try:
        data = r.json()
    except json.JSONDecodeError as e:
        raise LLMError(f"LLM returned non-JSON: {r.text[:300]}") from e

    raw = data.get("response", "")
    done_reason = data.get("done_reason", "")

    # Split reasoning from final answer. Foundation-Sec-8B-Reasoning emits
    # only the closing `</think>`, no opening tag.
    if "</think>" in raw:
        reasoning, final = raw.split("</think>", 1)
        reasoning = reasoning.strip()
        final = final.strip()
    else:
        # No </think> → model never finished reasoning. If done_reason is
        # "length", the context was exhausted.
        if done_reason == "length":
            raise LLMTruncated(
                "Model hit the 4096-token context limit while still reasoning. "
                "Shorten the prompt or raise OLLAMA_CONTEXT_LENGTH on the server."
            )
        # Model stopped cleanly but never emitted `</think>`. The output
        # therefore contains the model's planning text mixed with its answer.
        # Heuristic: split at the last "Output" / "Final answer" header the
        # model commonly inserts when it's in reasoning mode.
        _FALLBACK_MARKERS = (
            "\nOutput\n", "\nOutput:\n",
            "\nFinal answer\n", "\nFinal answer:\n",
            "\nFinal response\n", "\nResponse:\n",
            "\nAnswer:\n",
        )
        tail = raw
        for mk in _FALLBACK_MARKERS:
            if mk in raw:
                tail = raw.rsplit(mk, 1)[1]
                break
        reasoning = raw[: len(raw) - len(tail)].strip()
        final = tail.strip()

    return LLMResponse(
        final=final,
        reasoning=reasoning,
        raw=raw,
        prompt_tokens=int(data.get("prompt_eval_count", 0)),
        eval_tokens=int(data.get("eval_count", 0)),
        duration_sec=time.time() - t0,
    )
