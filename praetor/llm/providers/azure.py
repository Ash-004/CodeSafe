"""Azure OpenAI provider — same API as OpenAI, different auth + endpoint."""
from __future__ import annotations

import os
from typing import Any

from praetor.llm.base import ProviderError
from praetor.llm.providers.openai import OpenAIProvider
from praetor.llm.router import register


@register("azure")
class AzureOpenAIProvider(OpenAIProvider):
    name = "azure"

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        client: Any = None,
        endpoint: str | None = None,
        api_version: str | None = None,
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
        self._client = _openai.AsyncAzureOpenAI(
            api_key=api_key or os.environ.get("AZURE_OPENAI_API_KEY"),
            azure_endpoint=endpoint or os.environ.get("AZURE_OPENAI_ENDPOINT", ""),
            api_version=api_version or os.environ.get("AZURE_OPENAI_API_VERSION", "2024-10-21"),
        )
