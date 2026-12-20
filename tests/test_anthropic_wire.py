"""Run the real Anthropic SDK against a mocked HTTP endpoint to check the wire format."""

import json

import anthropic
import httpx2 as httpx

from sam_reviewer.llm.anthropic_provider import AnthropicProvider


def sse(events):
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def stream_body(text):
    return sse(
        [
            {
                "type": "message_start",
                "message": {
                    "id": "msg_1",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-opus-5-5",
                    "content": [],
                    "stop_reason": None,
                    "stop_sequence": None,
                    "usage": {"input_tokens": 10, "output_tokens": 0},
                },
            },
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}},
            {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 5}},
            {"type": "message_stop"},
        ]
    )


def test_sdk_request_shape():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["headers"] = dict(request.headers)
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=stream_body('{"comments": []}'))

    client = anthropic.Anthropic(api_key="test-not-a-real-key", http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    provider = AnthropicProvider(client, "claude-opus-5-5", effort="high", max_tokens=32000)
    assert provider.complete_json("system text", "user text", {"type": "object", "properties": {}, "additionalProperties": False}) == {"comments": []}

    body = seen["body"]
    assert seen["url"].endswith("/v1/messages?beta=true") or seen["url"].endswith("/v1/messages")
    assert "server-side-fallback-2026-07-01" in seen["headers"].get("anthropic-beta", "")
    assert body["model"] == "claude-opus-5-5" and body["stream"] is True
    assert body["fallbacks"] == "default"
    assert body["output_config"]["effort"] == "high"
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert body["system"] == "system text"
    assert body["messages"] == [{"role": "user", "content": "user text"}]
