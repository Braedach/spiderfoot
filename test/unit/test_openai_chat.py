"""Requests on the OpenAI-compatible path fit the provider, and empty answers are errors."""
from __future__ import annotations

import io
import json
from unittest.mock import patch

import pytest
from aiohttp import web

from spiderfoot.agents.base import AgentConfig, BaseAgent
from spiderfoot.ai import llm_settings, openai_chat
from spiderfoot.ai.llm_client import LLMClient, LLMConfig, LLMError, LLMProvider
from spiderfoot.ai.rag_pipeline import OpenAILLMBackend
from spiderfoot.services.reranker_service import LLMRerankerBackend

DEEPSEEK = "https://api.deepseek.com/v1"
ASK = [{"role": "user", "content": "q"}]


def _reply(text="answer", finish="stop", used=10):
    return {"model": "m", "choices": [{"message": {"content": text}, "finish_reason": finish}],
            "usage": {"completion_tokens": used, "total_tokens": used}}


def _body(model, max_tokens=1024):
    return {"model": model, "messages": ASK, "max_tokens": max_tokens, "temperature": 0.2, "top_p": 1.0}


@pytest.fixture(autouse=True)
def no_gui_settings(monkeypatch):
    monkeypatch.setattr(llm_settings, "resolve", lambda: None)


class TestFitRequest:
    def test_deepseek_gets_room_to_reason(self):
        sent = openai_chat.fit_request(_body("deepseek-flash"), DEEPSEEK)
        assert sent["max_tokens"] == openai_chat.MIN_REASONING_TOKENS
        assert openai_chat.fit_request(_body("deepseek-flash", 65536), DEEPSEEK)["max_tokens"] == 65536

    def test_deepseek_can_be_told_not_to_reason(self):
        sent = openai_chat.fit_request(_body("deepseek-flash", 256), DEEPSEEK, think=False)
        assert sent["thinking"] == {"type": "disabled"} and sent["max_tokens"] == 256

    @pytest.mark.parametrize("base", ["", "https://api.openai.com/v1", "https://eu.api.openai.com/v1"])
    def test_current_openai_models(self, base):
        sent = openai_chat.fit_request(_body("gpt-6-luna"), base)
        assert sent["max_completion_tokens"] == openai_chat.MIN_REASONING_TOKENS
        assert not {"max_tokens", "temperature", "top_p"} & set(sent)

    @pytest.mark.parametrize("model", ["gpt-4o-mini", "gpt-4.1", "gpt-3.5-turbo", "ft:gpt-4o-mini:acme::1"])
    def test_older_openai_models_keep_their_limit_and_temperature(self, model):
        sent = openai_chat.fit_request(_body(model), "")
        assert sent["max_completion_tokens"] == 1024 and sent["temperature"] == 0.2

    def test_ollama_gets_a_smaller_floor(self):
        sent = openai_chat.fit_request(_body("qwen3"), "http://ollama:11434", "ollama")
        assert sent["max_tokens"] == openai_chat.MIN_OLLAMA_TOKENS

    @pytest.mark.parametrize("base,provider", [
        ("http://gateway:4000", "openai"), ("https://notdeepseek.com/v1", "openai"), ("http://vllm:8000/v1", "vllm"),
        ("https://x.openai.azure.com", "azure"),
    ])
    def test_unknown_endpoints_are_left_alone(self, base, provider):
        body = _body("some-model")
        assert openai_chat.fit_request(body, base, provider) == body

    def test_the_callers_body_is_not_changed(self):
        body = _body("gpt-6-luna")
        openai_chat.fit_request(body, "")
        assert body == _body("gpt-6-luna")


class TestAnswerText:
    def test_text(self):
        assert openai_chat.answer_text(_reply("hi")) == "hi"

    @pytest.mark.parametrize("text", [None, "", "   "])
    def test_limit_spent_on_reasoning(self, text):
        with pytest.raises(openai_chat.EmptyAnswerError, match=r"output limit \(2048 tokens\).*reasoning"):
            openai_chat.answer_text(_reply(text, "length", 2048))

    @pytest.mark.parametrize("data", [{}, {"choices": []}, {"choices": [{"message": None}]}, _reply(None)])
    def test_other_empty_replies(self, data):
        with pytest.raises(openai_chat.EmptyAnswerError, match="empty answer"):
            openai_chat.answer_text(data)


def _urlopen(reply, sent):
    def fake(req, timeout=None):
        sent.append(json.loads(req.data))
        return io.BytesIO(json.dumps(reply).encode())
    return patch("urllib.request.urlopen", fake)


class TestCallers:
    def _client(self):
        return LLMClient(LLMConfig(api_base=DEEPSEEK, api_key="k", model="deepseek-flash",
                                   provider=LLMProvider.OPENAI, max_tokens=1024))

    def test_llm_client(self):
        sent = []
        with _urlopen(_reply(), sent):
            assert self._client().chat("q").content == "answer"
        assert sent[0]["max_tokens"] == openai_chat.MIN_REASONING_TOKENS

    def test_llm_client_empty_answer_is_an_error_and_not_repeated(self):
        sent = []
        with _urlopen(_reply("", "length", 9), sent), pytest.raises(LLMError, match="output limit"):
            self._client().chat("q")
        assert len(sent) == 1

    def test_rag_backend(self):
        sent = []
        with _urlopen(_reply("", "length"), sent):
            text, meta = OpenAILLMBackend("deepseek-flash", "k", DEEPSEEK).generate("s", "u")
        assert text.startswith("Error:") and "output limit" in meta["error"]
        assert sent[0]["max_tokens"] == openai_chat.MIN_REASONING_TOKENS

    def test_reranker_asks_deepseek_for_a_direct_answer(self, monkeypatch):
        monkeypatch.setattr(llm_settings, "resolve", lambda: llm_settings.EffectiveLLM(
            "openai", "deepseek-flash", "k", DEEPSEEK, "gui", "deepseek"))
        sent = []
        with _urlopen(_reply("[1, 9]"), sent):
            assert LLMRerankerBackend().score("q", ["a", "b"]) == [0.1, 0.9]
        assert sent[0]["thinking"] == {"type": "disabled"}


class _Agent(BaseAgent):
    event_types = []

    async def process_event(self, *a, **k):  # pragma: no cover - not used
        return None


@pytest.fixture
async def provider():
    """A local chat completions server; set ``.reply`` (status, body) and read ``.sent``."""
    class Server:
        reply = (200, _reply())
        sent: list = []
    server = Server()
    server.sent = []

    async def handle(request):
        server.sent.append(await request.json())
        return web.json_response(server.reply[1], status=server.reply[0])

    app = web.Application()
    app.router.add_post("/v1/chat/completions", handle)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    server.base = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/v1"
    yield server
    await runner.cleanup()


def _agent(base, **kw):
    return _Agent(AgentConfig(name="t", llm_endpoint=base, llm_api_key="k", llm_retry_base_seconds=0,
                              llm_retry_jitter_seconds=0, **kw))


class TestAgents:
    async def test_small_limit_is_raised(self, provider):
        agent = _agent(provider.base, llm_provider="ollama", llm_model="qwen3")
        assert await agent.call_llm(ASK, max_tokens=1024) == "answer"
        assert provider.sent[0]["max_tokens"] == openai_chat.MIN_OLLAMA_TOKENS
        await agent.close()

    async def test_empty_answer_is_an_error_and_not_repeated(self, provider):
        provider.reply = (200, _reply("", "length", 1024))
        agent = _agent(provider.base)
        with pytest.raises(openai_chat.EmptyAnswerError, match="output limit"):
            await agent.call_llm(ASK)
        assert len(provider.sent) == 1
        await agent.close()

    async def test_refused_request_shows_the_providers_message_once(self, provider):
        provider.reply = (400, {"error": {"message": "Model Not Exist"}})
        agent = _agent(provider.base)
        with pytest.raises(openai_chat.ProviderError, match="Model Not Exist"):
            await agent.call_llm(ASK)
        assert len(provider.sent) == 1
        await agent.close()

    async def test_refused_key_does_not_repeat_the_reply(self, provider):
        provider.reply = (401, {"error": {"message": "Incorrect API key: sk-abc***xyz"}})
        agent = _agent(provider.base)
        with pytest.raises(openai_chat.ProviderError, match="key was refused") as exc:
            await agent.call_llm(ASK)
        assert "sk-abc" not in str(exc.value)
        await agent.close()

    def test_blank_address_means_openai_only_when_a_key_is_set(self):
        assert _agent("")._chat_completion_urls() == ["https://api.openai.com/v1/chat/completions"]
        with pytest.raises(RuntimeError, match="AI Connections"):
            _Agent(AgentConfig(name="t"))._chat_completion_urls()
