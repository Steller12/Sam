import json
from types import SimpleNamespace

import anthropic
import httpx
import pytest

from sam_reviewer.config import load_config_text
from sam_reviewer.llm import make_provider
from sam_reviewer.llm.anthropic_provider import FALLBACK_BETA, AnthropicProvider
from sam_reviewer.llm.base import LLMError, LLMRefusal
from sam_reviewer.llm.openai_compatible import OpenAICompatibleProvider


class _Stream:
    def __init__(self, message):
        self.message = message

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get_final_message(self):
        return self.message


class FakeMessages:
    def __init__(self, message=None, error=None):
        self.message = message
        self.error = error
        self.kwargs = None

    def stream(self, **kwargs):
        self.kwargs = kwargs
        if self.error:
            raise self.error
        return _Stream(self.message)


def fake_client(message=None, error=None):
    plain = FakeMessages(message, error)
    beta = FakeMessages(message, error)
    return SimpleNamespace(messages=plain, beta=SimpleNamespace(messages=beta)), plain, beta


def msg(text, stop="end_turn"):
    return SimpleNamespace(
        stop_reason=stop,
        stop_details=SimpleNamespace(category="cyber") if stop == "refusal" else None,
        content=[SimpleNamespace(type="thinking", thinking=""), SimpleNamespace(type="text", text=text)],
    )


def test_json_request_uses_structured_output_and_fallbacks():
    client, plain, beta = fake_client(msg('{"ok": true}'))
    p = AnthropicProvider(client, "claude-opus-5-5", effort="high", max_tokens=1000)
    assert p.complete_json("sys", "user", {"type": "object"}) == {"ok": True}
    assert plain.kwargs is None
    kw = beta.kwargs
    assert kw["model"] == "claude-opus-5-5" and kw["max_tokens"] == 1000 and kw["system"] == "sys"
    assert kw["betas"] == [FALLBACK_BETA] and kw["fallbacks"] == "default"
    assert kw["output_config"] == {"effort": "high", "format": {"type": "json_schema", "schema": {"type": "object"}}}
    assert "thinking" not in kw and "temperature" not in kw


def test_no_fallbacks_on_bedrock_or_when_disabled():
    client, plain, beta = fake_client(msg("hi"))
    AnthropicProvider(client, "anthropic.claude-opus-5-5", platform="bedrock").complete_text("s", "u")
    assert beta.kwargs is None and plain.kwargs["model"] == "anthropic.claude-opus-5-5"
    client, plain, beta = fake_client(msg("hi"))
    AnthropicProvider(client, "claude-opus-5-5", fallbacks=False).complete_text("s", "u")
    assert beta.kwargs is None and "output_config" in plain.kwargs


def test_old_model_skips_effort():
    client, plain, _ = fake_client(msg("hi"))
    AnthropicProvider(client, "claude-haiku-4-5").complete_text("s", "u")
    assert "output_config" not in plain.kwargs


def test_refusal_and_truncation():
    client, *_ = fake_client(msg("", stop="refusal"))
    with pytest.raises(LLMRefusal, match="cyber"):
        AnthropicProvider(client, "claude-opus-5-5").complete_text("s", "u")
    client, *_ = fake_client(msg("{", stop="max_tokens"))
    with pytest.raises(LLMError, match="cut off"):
        AnthropicProvider(client, "claude-opus-5-5").complete_json("s", "u", {})
    client, *_ = fake_client(msg("not json"))
    with pytest.raises(LLMError, match="invalid JSON"):
        AnthropicProvider(client, "claude-opus-5-5").complete_json("s", "u", {})


def test_api_errors_are_mapped():
    req = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    err = anthropic.AuthenticationError("bad key", response=httpx.Response(401, request=req), body=None)
    client, *_ = fake_client(error=err)
    with pytest.raises(LLMError, match="rejected Sam.s credentials"):
        AnthropicProvider(client, "claude-opus-5-5").complete_text("s", "u")
    client, *_ = fake_client(error=anthropic.APIConnectionError(request=req))
    with pytest.raises(LLMError, match="network"):
        AnthropicProvider(client, "claude-opus-5-5").complete_text("s", "u")


def test_make_provider_builds_each_kind(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-real-key")
    p = make_provider(load_config_text(None))
    assert isinstance(p, AnthropicProvider) and p.use_fallbacks and p.model == "claude-opus-5-5"
    o = make_provider(load_config_text("model: {provider: openai_compatible, base_url: 'http://gw/v1', name: m}"))
    assert isinstance(o, OpenAICompatibleProvider) and o.base_url == "http://gw/v1"


def test_openai_compatible_requests():
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": '{"a": 1}'}}]})

    p = OpenAICompatibleProvider("http://gw/v1/", "m", "k", http=httpx.Client(transport=httpx.MockTransport(handler)))
    assert p.complete_json("s", "u", {"type": "object"}) == {"a": 1}
    assert seen["url"] == "http://gw/v1/chat/completions" and seen["auth"] == "Bearer k"
    assert seen["body"]["response_format"]["json_schema"]["strict"] is True
    assert seen["body"]["messages"][0] == {"role": "system", "content": "s"}


def test_openai_compatible_errors():
    p = OpenAICompatibleProvider("http://gw", "m", None, http=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))))
    with pytest.raises(LLMError, match="HTTP 500"):
        p.complete_text("s", "u")


def test_token_usage_is_added_up_across_requests():
    m = msg('{"ok": true}')
    m.usage = SimpleNamespace(input_tokens=1200, output_tokens=300, cache_read_input_tokens=0, cache_creation_input_tokens=None)
    client, _, _ = fake_client(m)
    p = AnthropicProvider(client, "claude-opus-5-5")
    p.complete_json("s", "u", {"type": "object"})
    p.complete_json("s", "u", {"type": "object"})
    assert p.usage["input_tokens"] == 2400 and p.usage["output_tokens"] == 600 and p.usage["requests"] == 2
