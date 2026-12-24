"""Fit SpiderFoot's chat calls to the providers behind the OpenAI-compatible path.

OpenAI, DeepSeek and Ollama all take the OpenAI chat shape, but their current
models no longer accept (or no longer do the same thing with) the same request.
Every caller on that path passes its request body through ``fit_request`` and
reads the reply with ``answer_text``. Claude has its own module, ``anthropic_chat``.

Provider facts this relies on (checked 2026-12-24):
  * DeepSeek models think before answering unless told not to, and the thinking
    counts towards ``max_tokens``: with a cap of 2048 a reply can come back with
    ``finish_reason: "length"`` and no text at all.
    https://api-docs.deepseek.com/guides/thinking_mode/
    https://github.com/deepseek-ai/DeepSeek-V3/issues/1610
  * OpenAI's current models reject ``max_tokens`` (``max_completion_tokens``
    replaces it, and older models accept that too), also think inside that
    limit, and may refuse a ``temperature`` other than the default.
    https://developers.openai.com/api/docs/guides/reasoning
  * Thinking models on Ollama share ``max_tokens`` between thinking and answer.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

# A limit, not a target: a short answer still costs only what it uses.
MIN_REASONING_TOKENS = 32768
# Local models have small context windows and slow hardware, so a lower floor.
MIN_OLLAMA_TOKENS = 8192

# OpenAI models from before reasoning: they keep the caller's limit (some cap output at 4-16k) and temperature.
_OPENAI_NO_REASONING = re.compile(r"^(ft:)?(gpt-3\.5|gpt-4|chatgpt-4o)", re.I)


class ProviderError(RuntimeError):
    """The provider refused the request or gave no usable reply; sending it again would not help."""


class EmptyAnswerError(ProviderError):
    """The provider answered, but without any text."""


def _host_is(api_base: str, domain: str) -> bool:
    host = (urlsplit(api_base).hostname or "").lower()
    return host == domain or host.endswith("." + domain)


def fit_request(body: dict[str, Any], api_base: str, provider: str = "openai", think: bool = True) -> dict[str, Any]:
    """Return a copy of ``body`` that the provider at ``api_base`` accepts and can answer in full.

    Args:
        body: an OpenAI-style chat completions request with ``model`` and ``max_tokens``.
        api_base: the provider's base or endpoint URL; empty means OpenAI itself when ``provider`` is ``openai``.
        provider: SpiderFoot's provider type (``openai``, ``ollama``, ...).
        think: False asks for a direct answer where the provider has a switch for it (DeepSeek).

    Endpoints that are not recognised (a gateway, vLLM, Azure) get the request unchanged: a limit above
    the model's own is an error on some of them.
    """
    body = dict(body)
    limit = int(body.get("max_tokens") or 0)

    if provider == "ollama":
        body["max_tokens"] = max(limit, MIN_OLLAMA_TOKENS)
    elif provider != "openai":
        pass
    elif _host_is(api_base, "deepseek.com"):
        if think:
            body["max_tokens"] = max(limit, MIN_REASONING_TOKENS)
        else:
            body["thinking"] = {"type": "disabled"}
    elif not api_base or _host_is(api_base, "openai.com"):
        body.pop("max_tokens", None)
        if not _OPENAI_NO_REASONING.match(str(body.get("model", ""))):
            limit = max(limit, MIN_REASONING_TOKENS)
            for name in ("temperature", "top_p", "frequency_penalty", "presence_penalty"):
                body.pop(name, None)
        if limit:
            body["max_completion_tokens"] = limit
    return body


def answer_text(data: dict[str, Any]) -> str:
    """The text of a chat completions reply.

    Raises:
        EmptyAnswerError: there is no text; the message says why, as far as the provider does.
    """
    choices = data.get("choices") or [{}]
    text = (choices[0].get("message") or {}).get("content") or ""
    if text.strip():
        return text
    reason = choices[0].get("finish_reason") or "not given"
    if reason == "length":
        used = (data.get("usage") or {}).get("completion_tokens")
        spent = f" ({used} tokens)" if used else ""
        raise EmptyAnswerError(
            f"The AI model reached its output limit{spent} before writing an answer, most likely while reasoning. "
            "Try again, or choose another model under AI Connections."
        )
    raise EmptyAnswerError(f"The AI model returned an empty answer (finish reason: {reason}).")
