"""Local model provider — OpenAI-compatible (vLLM / Ollama / llama.cpp-server)."""
from __future__ import annotations

import os
from typing import Any

from praetor.llm.base import ProviderError
from praetor.llm.providers.openai import OpenAIProvider
from praetor.llm.router import register


@register("local")
class LocalProvider(OpenAIProvider):
    name = "local"

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        client: Any = None,
        base_url: str | None = None,
    ) -> None:
        if client is not None:
            self.model = model
            self._client = client
            return
        try:
            import openai as _openai
        except ImportError as e:
            raise ProviderError("openai SDK not installed; pip install 'praetor[llm]'") from e
        self.model = model
        self._client = _openai.AsyncOpenAI(
            api_key=api_key or os.environ.get("LOCAL_LLM_API_KEY", "EMPTY"),
            base_url=base_url or os.environ.get("LOCAL_LLM_BASE_URL", "http://localhost:8000/v1"),
        )
