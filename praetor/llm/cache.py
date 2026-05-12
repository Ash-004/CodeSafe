"""Response-cache wrapper around an LLMProvider.

Key = sha256(provider:model:json(messages)).
Bypassable per-call with `use_cache=False`.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from pydantic import BaseModel

from praetor.core.cache import Cache
from praetor.llm.base import ChatMessage, LLMProvider, ToolDef


def cache_key(provider: str, model: str, messages: list[ChatMessage], extra: str = "") -> str:
    payload = json.dumps(
        {
            "provider": provider,
            "model": model,
            "messages": [m.model_dump() for m in messages],
            "extra": extra,
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class CachedProvider:
    """Wrap any LLMProvider with a SQLite response cache."""

    def __init__(self, inner: LLMProvider, cache: Cache, enabled: bool = True) -> None:
        self.inner = inner
        self.cache = cache
        self.enabled = enabled

    @property
    def name(self) -> str:
        return self.inner.name

    @property
    def model(self) -> str:
        return self.inner.model

    async def generate_text(
        self,
        messages: list[ChatMessage],
        use_cache: bool = True,
    ) -> str:
        if not (self.enabled and use_cache):
            return await self.inner.generate_text(messages)
        key = cache_key(self.inner.name, self.inner.model, messages, extra="text")
        hit = await self.cache.get_llm(key)
        if hit is not None:
            return hit["response"]
        text = await self.inner.generate_text(messages)
        await self.cache.put_llm(key, text, self.inner.name, self.inner.model)
        return text

    async def generate_json(
        self,
        messages: list[ChatMessage],
        schema: type[BaseModel],
        use_cache: bool = True,
    ) -> BaseModel:
        if not (self.enabled and use_cache):
            return await self.inner.generate_json(messages, schema)
        key = cache_key(self.inner.name, self.inner.model, messages, extra=f"json:{schema.__name__}")
        hit = await self.cache.get_llm(key)
        if hit is not None:
            return schema.model_validate_json(hit["response"])
        result = await self.inner.generate_json(messages, schema)
        await self.cache.put_llm(key, result.model_dump_json(), self.inner.name, self.inner.model)
        return result

    async def tool_loop(
        self,
        messages: list[ChatMessage],
        tools: list[ToolDef],
        tool_executor: Any,
        max_iters: int = 10,
        use_cache: bool = False,  # tool loops have side effects → off by default
    ) -> str:
        return await self.inner.tool_loop(messages, tools, tool_executor, max_iters)


__all__ = ["CachedProvider", "cache_key"]
