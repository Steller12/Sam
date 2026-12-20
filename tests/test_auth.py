"""Signing in without an API key: `ant auth login` locally, federation in GitHub Actions."""

import json

import httpx
import httpx2
import pytest

from sam_reviewer.llm import auth
from sam_reviewer.llm.anthropic_provider import AnthropicProvider
from sam_reviewer.llm.base import LLMError

FED = {
    "ANTHROPIC_FEDERATION_RULE_ID": "fdrl_test",
    "ANTHROPIC_ORGANIZATION_ID": "00000000-0000-0000-0000-000000000000",
    "ANTHROPIC_SERVICE_ACCOUNT_ID": "svac_test",
    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://runner.example/token?api-version=2.0",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "runner-request-token",
}


def test_federation_used_only_when_configured():
    assert auth.uses_github_federation(FED)
    assert not auth.uses_github_federation({**FED, "ANTHROPIC_API_KEY": "k"})
    assert not auth.uses_github_federation({**FED, "ANTHROPIC_IDENTITY_TOKEN_FILE": "/tmp/jwt"})
    assert not auth.uses_github_federation({k: v for k, v in FED.items() if k != "ANTHROPIC_ORGANIZATION_ID"})
    assert not auth.uses_github_federation({k: v for k, v in FED.items() if not k.startswith("ACTIONS_")})
    assert auth.client_kwargs({}) == {}
    assert "credentials" in auth.client_kwargs(FED)


def test_github_oidc_token_requests_anthropic_audience():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers["authorization"]
        return httpx.Response(200, json={"value": "gh.jwt.token"})

    http = httpx.Client(transport=httpx.MockTransport(handler))
    assert auth.github_oidc_token(FED, http=http) == "gh.jwt.token"
    assert "audience=https%3A%2F%2Fapi.anthropic.com" in seen["url"]
    assert seen["url"].startswith("https://runner.example/token?api-version=2.0&")
    assert seen["auth"] == "Bearer runner-request-token"


def test_missing_id_token_permission_is_explained():
    with pytest.raises(LLMError, match="id-token: write"):
        auth.github_oidc_token({})


def test_describe_never_prints_a_secret():
    assert auth.describe({"ANTHROPIC_API_KEY": "secret-value"}) == "API key (ANTHROPIC_API_KEY)"
    assert "secret-value" not in auth.describe({"ANTHROPIC_API_KEY": "secret-value"})
    assert auth.describe(FED) == "Workload Identity Federation (no key)"


def test_federation_end_to_end_with_the_sdk(monkeypatch):
    """The SDK exchanges GitHub's token for an Anthropic token, then calls Messages with it."""
    for var in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE", "ANTHROPIC_IDENTITY_TOKEN_FILE"):
        monkeypatch.delenv(var, raising=False)
    for k, v in FED.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(auth, "github_oidc_token", lambda env, **_: "gh.jwt.token")

    calls = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(request)
        if request.url.path.endswith("/v1/oauth/token"):
            payload = json.loads(request.content)
            assert payload["assertion"] == "gh.jwt.token"
            assert payload["federation_rule_id"] == "fdrl_test"
            return httpx2.Response(200, json={"access_token": "sk-ant-oat01-test", "token_type": "Bearer", "expires_in": 600})
        assert request.headers["authorization"] == "Bearer sk-ant-oat01-test"
        assert "x-api-key" not in request.headers
        body = (
            'event: message_start\ndata: {"type":"message_start","message":{"id":"m","type":"message","role":"assistant",'
            '"model":"claude-opus-5-5","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":0}}}\n\n'
            'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n'
            'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}\n\n'
            'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n'
            'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":1}}\n\n'
            'event: message_stop\ndata: {"type":"message_stop"}\n\n'
        )
        return httpx2.Response(200, headers={"content-type": "text/event-stream"}, content=body.encode())

    import anthropic
    import anthropic.lib.credentials as creds_mod

    transport = httpx2.MockTransport(handler)
    real_client, real_wif = anthropic.Anthropic, creds_mod.WorkloadIdentityCredentials

    # Keep both the token exchange and the Messages call off the network.
    monkeypatch.setattr(
        creds_mod, "WorkloadIdentityCredentials", lambda **kw: real_wif(http_client=httpx2.Client(transport=transport), **kw)
    )
    monkeypatch.setattr(anthropic, "Anthropic", lambda **kw: real_client(http_client=httpx2.Client(transport=transport), **kw))
    from sam_reviewer.config import load_config_text

    provider = AnthropicProvider.from_config(load_config_text(""))
    assert provider.complete_text("system", "user") == "hi"
    assert any(r.url.path.endswith("/v1/messages") for r in calls)


def test_no_credentials_gives_a_helpful_message(monkeypatch, tmp_path):
    for var in list(FED) + ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"]:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.delenv("ANTHROPIC_CONFIG_DIR", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    from sam_reviewer.config import load_config_text

    provider = AnthropicProvider.from_config(load_config_text(""))
    with pytest.raises(LLMError, match="ant auth login"):
        provider.complete_text("system", "user")
