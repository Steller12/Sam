"""The interface every model provider implements."""

from __future__ import annotations

from typing import Any, Protocol


class LLMError(RuntimeError):
    """The model call failed in a way the caller should report."""


class LLMRefusal(LLMError):
    """The model declined the request."""


class LLMProvider(Protocol):
    name: str

    def complete_json(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        """Return a JSON object that matches `schema`."""
        ...

    def complete_text(self, system: str, user: str) -> str:
        """Return free-form Markdown text."""
        ...
