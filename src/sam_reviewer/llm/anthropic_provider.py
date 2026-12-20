"""Claude through the Anthropic API (default) or Amazon Bedrock."""

from __future__ import annotations

import json
from typing import Any

from ..config import Config
from .base import LLMError, LLMRefusal

# Models that accept the server-side refusal fallback (`fallbacks: "default"`).
FALLBACK_MODELS = {
    "claude-fable-5-2",
    "claude-fable-5-1",
    "claude-opus-5-5",
    "claude-opus-5",
    "claude-sonnet-5-5",
}
FALLBACK_BETA = "server-side-fallback-2026-07-01"

# Older models reject `output_config.effort`.
_NO_EFFORT_PREFIXES = ("claude-haiku-4", "claude-sonnet-4-5", "claude-3")


def _supports_effort(model: str) -> bool:
    bare = model.split(".", 1)[-1] if model.startswith(("anthropic.", "global.anthropic.", "us.anthropic.")) else model
    return not bare.startswith(_NO_EFFORT_PREFIXES)


class AnthropicProvider:
    name = "anthropic"

    def __init__(
        self,
        client: Any,
        model: str,
        *,
        effort: str = "high",
        max_tokens: int = 32000,
        fallbacks: bool = True,
        platform: str = "anthropic",
    ) -> None:
        self.client = client
        self.model = model
        self.effort = effort
        self.max_tokens = max_tokens
        self.platform = platform
        # Server-side fallbacks exist on the Claude API only.
        self.use_fallbacks = fallbacks and platform == "anthropic" and model in FALLBACK_MODELS
        self.name = platform

    @classmethod
    def from_config(cls, config: Config) -> "AnthropicProvider":
        import anthropic

        m = config.model
        platform = m["provider"]
        if platform == "bedrock":
            kwargs: dict[str, Any] = {}
            if m.get("aws_region"):
                kwargs["aws_region"] = m["aws_region"]
            client = anthropic.AnthropicBedrockMantle(**kwargs)
            model = m["name"] if m["name"].startswith("anthropic.") else f"anthropic.{m['name']}"
        else:
            # Credentials come from ANTHROPIC_API_KEY (or an `ant auth login` profile).
            client = anthropic.Anthropic()
            model = m["name"]
        return cls(
            client,
            model,
            effort=m["effort"],
            max_tokens=m["max_output_tokens"],
            fallbacks=m["fallbacks"],
            platform=platform,
        )

    # ------------------------------------------------------------------
    def _request(self, system: str, user: str, schema: dict[str, Any] | None) -> str:
        import anthropic

        output_config: dict[str, Any] = {}
        if _supports_effort(self.model):
            output_config["effort"] = self.effort
        if schema is not None:
            output_config["format"] = {"type": "json_schema", "schema": schema}

        kwargs: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        if output_config:
            kwargs["output_config"] = output_config

        try:
            if self.use_fallbacks:
                stream_ctx = self.client.beta.messages.stream(
                    betas=[FALLBACK_BETA], fallbacks="default", **kwargs
                )
            else:
                stream_ctx = self.client.messages.stream(**kwargs)
            with stream_ctx as stream:
                message = stream.get_final_message()
        except anthropic.AuthenticationError as exc:
            raise LLMError(
                "The Anthropic API rejected the credentials. Check the ANTHROPIC_API_KEY secret."
            ) from exc
        except anthropic.PermissionDeniedError as exc:
            raise LLMError(f"The API key cannot use model {self.model}.") from exc
        except anthropic.NotFoundError as exc:
            raise LLMError(f"Model {self.model} was not found. Check model.name in .sam.yaml.") from exc
        except anthropic.RateLimitError as exc:
            raise LLMError("Still rate limited after retries. Try again later.") from exc
        except anthropic.APIStatusError as exc:
            raise LLMError(f"Model API error {exc.status_code}: {exc.message}") from exc
        except anthropic.APIConnectionError as exc:
            raise LLMError("Could not reach the model API (network error).") from exc

        if message.stop_reason == "refusal":
            details = getattr(message, "stop_details", None)
            category = getattr(details, "category", None) if details else None
            raise LLMRefusal(f"The model declined this request (category: {category or 'unspecified'}).")
        if message.stop_reason == "max_tokens":
            raise LLMError(
                "The model's answer was cut off. Raise model.max_output_tokens or lower reviews.batch_chars."
            )
        texts = [b.text for b in message.content if getattr(b, "type", None) == "text"]
        if not texts:
            raise LLMError("The model returned no text.")
        return "".join(texts)

    def complete_json(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        text = self._request(system, user, schema)
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise LLMError("The model returned invalid JSON.") from exc
        if not isinstance(data, dict):
            raise LLMError("The model returned JSON that is not an object.")
        return data

    def complete_text(self, system: str, user: str) -> str:
        return self._request(system, user, None).strip()
