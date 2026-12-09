"""The judge's model: one JSON completion over an OpenAI-compatible endpoint. Never raises.

ACE_LLM=local (default): a local server (LOCAL_LLM_URL, default http://127.0.0.1:8080/v1), no key, nothing leaves the machine.
ACE_LLM=openrouter: OPENROUTER_API_KEY, model OPENROUTER_MODEL.
ACE_LLM=gemini: GEMINI_API_KEY, model GEMINI_MODEL.
Settings come from the environment, then from a .env file at the project root (never committed).
"""
from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path

import httpx

log = logging.getLogger("ace_hub.llm")
TRANSPORT: httpx.BaseTransport | None = None  # tests replace it
ENV_FILE = Path(__file__).resolve().parents[2] / ".env"


@dataclass(frozen=True)
class JsonAnswer:
    data: dict | None  # the parsed JSON object, or None
    source: str  # "llm" or "fallback"
    reason: str  # for logs only


@dataclass(frozen=True)
class Provider:
    url: str
    model: str
    key: str
    effort: str
    response_format: bool


def _env_file() -> dict[str, str]:
    if not ENV_FILE.exists():
        return {}
    out = {}
    for line in ENV_FILE.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            name, value = line.split("=", 1)
            out[name.strip()] = value.strip().strip('"').strip("'")
    return out


def setting(name: str, default: str) -> str:
    value = os.environ.get(name)
    if value is None:
        value = _env_file().get(name)
    return default if value is None else value.strip()


def provider() -> Provider:
    kind = setting("ACE_LLM", "local").lower()
    if kind == "openrouter":
        return Provider("https://openrouter.ai/api/v1/chat/completions", setting("OPENROUTER_MODEL", "google/gemini-2.5-flash"),
                        setting("OPENROUTER_API_KEY", ""), "", True)
    if kind == "gemini":
        return Provider("https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", setting("GEMINI_MODEL", "gemini-3.5-flash"),
                        setting("GEMINI_API_KEY", ""), setting("GEMINI_REASONING_EFFORT", "low"), True)
    # A local MLX server runs speculative decoding, which refuses response_format: the schema goes in the prompt.
    return Provider(setting("LOCAL_LLM_URL", "http://127.0.0.1:8080/v1").rstrip("/") + "/chat/completions",
                    setting("LOCAL_LLM_MODEL", "inferencerlabs/Qwen3.8-Flash-Next-MLX-Q6s"), "local", "none", False)


def _json_object(text: str) -> dict:
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        return _cut_object(text)
    try:
        data = json.loads(match.group(0))
    except json.JSONDecodeError:
        return _cut_object(text)
    if not isinstance(data, dict):
        raise ValueError("not an object")
    return data


def _cut_object(text: str) -> dict:
    """A reply cut off by the token limit, usually inside its last string ("reason"): keep the fields already complete."""
    start = text.find("{")
    if start < 0:
        raise ValueError("no JSON object")
    body = text[start:].rstrip().rstrip("\\")
    for end in ('"}', "}", '"]}', "]}"):
        try:
            data = json.loads(body + end)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            return data
    raise ValueError("no JSON object")


def complete_json(role: str, system: str, user: str, schema: dict, max_tokens: int = 400) -> JsonAnswer:
    """One JSON completion for `role`. A malformed reply gets one more try; any other failure is a fallback."""
    prov = provider()
    if not prov.key:
        return JsonAnswer(None, "fallback", "no API key")
    body = {"model": prov.model, "temperature": 0, "max_tokens": max_tokens,
            "messages": [{"role": "system", "content": f"{system}\nJSON schema of your reply: {json.dumps(schema)}"},
                         {"role": "user", "content": user}]}
    if prov.effort:
        body["reasoning_effort"] = prov.effort
    if prov.response_format:
        body["response_format"] = {"type": "json_object"}
    timeout = float(setting("LLM_TIMEOUT_S", "15"))
    for attempt in range(2):
        try:
            with httpx.Client(transport=TRANSPORT, timeout=httpx.Timeout(timeout, connect=min(timeout, 3.0))) as client:
                r = client.post(prov.url, json=body, headers={"Authorization": f"Bearer {prov.key}"})
            r.raise_for_status()
            content = r.json()["choices"][0]["message"]["content"]
        except httpx.TimeoutException as error:  # a busy model: one more try, so the owner is not asked for nothing
            log.warning("%s: LLM call timed out (attempt %d)", role, attempt + 1)
            if attempt == 0:
                continue
            return JsonAnswer(None, "fallback", f"LLM call failed: {type(error).__name__}")
        except Exception as error:  # never log the body: it may echo a key
            log.warning("%s: LLM call failed: %s", role, type(error).__name__)
            return JsonAnswer(None, "fallback", f"LLM call failed: {type(error).__name__}")
        try:
            return JsonAnswer(_json_object(content or ""), "llm", "ok")
        except (ValueError, json.JSONDecodeError):
            continue
    return JsonAnswer(None, "fallback", "reply was not one JSON object")
