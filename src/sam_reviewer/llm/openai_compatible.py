"""Any server that speaks the OpenAI chat completions protocol.

This lets a team point Sam at a model it already runs (Azure OpenAI, a local
Ollama or vLLM server, an internal gateway). Set in `.sam.yaml`:

    model:
      provider: openai_compatible
      base_url: https://my-gateway.example.com/v1
      name: my-model
      api_key_env: MY_GATEWAY_KEY
"""

from __future__ import annotations

import json
import os
from typing import Any

import httpx

from ..config import Config
from .base import LLMError


class OpenAICompatibleProvider:
    name = "openai_compatible"

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str | None,
        *,
        max_tokens: int = 32000,
        http: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.max_tokens = max_tokens
        self.http = http or httpx.Client(timeout=600)

    @classmethod
    def from_config(cls, config: Config) -> "OpenAICompatibleProvider":
        m = config.model
        env_name = m.get("api_key_env") or "OPENAI_API_KEY"
        return cls(m["base_url"], m["name"], os.environ.get(env_name), max_tokens=m["max_output_tokens"])

    def _post(self, payload: dict[str, Any]) -> str:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        try:
            resp = self.http.post(f"{self.base_url}/chat/completions", json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise LLMError(f"Could not reach {self.base_url}.") from exc
        if resp.status_code >= 400:
            raise LLMError(f"Model server returned HTTP {resp.status_code}.")
        try:
            choice = resp.json()["choices"][0]
        except (KeyError, IndexError, ValueError) as exc:
            raise LLMError("Model server returned an unexpected response.") from exc
        if choice.get("finish_reason") == "length":
            raise LLMError("The model's answer was cut off. Raise model.max_output_tokens.")
        content = (choice.get("message") or {}).get("content")
        if not content:
            raise LLMError("The model returned no text.")
        return content

    def complete_json(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "sam_output", "schema": schema, "strict": True},
            },
        }
        text = self._post(payload)
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise LLMError("The model returned invalid JSON.") from exc
        if not isinstance(data, dict):
            raise LLMError("The model returned JSON that is not an object.")
        return data

    def complete_text(self, system: str, user: str) -> str:
        payload = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        return self._post(payload).strip()
