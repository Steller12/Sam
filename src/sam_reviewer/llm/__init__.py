"""Model providers. `make_provider` picks one from the config."""

from __future__ import annotations

from ..config import Config
from .base import LLMError, LLMProvider, LLMRefusal


def make_provider(config: Config) -> LLMProvider:
    provider = config.model["provider"]
    if provider in ("anthropic", "bedrock"):
        from .anthropic_provider import AnthropicProvider

        return AnthropicProvider.from_config(config)
    if provider == "openai_compatible":
        from .openai_compatible import OpenAICompatibleProvider

        return OpenAICompatibleProvider.from_config(config)
    raise LLMError(f"Unknown model provider: {provider}")


__all__ = ["LLMError", "LLMProvider", "LLMRefusal", "make_provider"]
