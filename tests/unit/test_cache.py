"""SQLite cache + cached-provider tests."""
from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from pydantic import BaseModel

from praetor.core.cache import Cache
from praetor.llm.base import ChatMessage
from praetor.llm.cache import CachedProvider, cache_key


class Echo(BaseModel):
    text: str


@pytest.mark.asyncio
async def test_spec_cache_roundtrip(tmp_db: Path) -> None:
    c = Cache(tmp_db)
    await c.open()
    try:
        assert await c.get_specs("g:a", "1.0", "CWE-89") is None
        await c.put_specs("g:a", "1.0", "CWE-89", [{"api": "x", "kind": "sink", "args": [0], "cwe": "CWE-89", "confidence": 0.9, "source": "mined"}])
        out = await c.get_specs("g:a", "1.0", "CWE-89")
        assert out is not None and out[0]["api"] == "x"
    finally:
        await c.close()


@pytest.mark.asyncio
async def test_llm_cache_roundtrip(tmp_db: Path) -> None:
    c = Cache(tmp_db)
    await c.open()
    try:
        assert await c.get_llm("k1") is None
        await c.put_llm("k1", "resp", "anthropic", "opus", tokens_in=10, tokens_out=20)
        hit = await c.get_llm("k1")
        assert hit is not None
        assert hit["response"] == "resp"
        assert hit["tokens_in"] == 10
        assert hit["tokens_out"] == 20
    finally:
        await c.close()


def test_cache_key_stable() -> None:
    msgs = [ChatMessage(role="user", content="hi")]
    k1 = cache_key("anthropic", "opus", msgs)
    k2 = cache_key("anthropic", "opus", msgs)
    assert k1 == k2
    k3 = cache_key("anthropic", "opus", msgs, extra="json:Foo")
    assert k1 != k3


@pytest.mark.asyncio
async def test_cached_provider_hits_cache_on_second_call(tmp_db: Path) -> None:
    inner: Any = MagicMock()
    inner.name = "anthropic"
    inner.model = "opus"
    inner.generate_text = AsyncMock(return_value="hello world")

    c = Cache(tmp_db)
    await c.open()
    try:
        cp = CachedProvider(inner, c)
        msgs = [ChatMessage(role="user", content="hi")]
        a = await cp.generate_text(msgs)
        b = await cp.generate_text(msgs)
        assert a == b == "hello world"
        inner.generate_text.assert_awaited_once()
    finally:
        await c.close()


@pytest.mark.asyncio
async def test_cached_provider_no_cache_bypass(tmp_db: Path) -> None:
    inner: Any = MagicMock()
    inner.name = "openai"
    inner.model = "gpt-4o"
    inner.generate_text = AsyncMock(side_effect=["a", "b"])

    c = Cache(tmp_db)
    await c.open()
    try:
        cp = CachedProvider(inner, c)
        msgs = [ChatMessage(role="user", content="hi")]
        first = await cp.generate_text(msgs, use_cache=False)
        second = await cp.generate_text(msgs, use_cache=False)
        assert first == "a"
        assert second == "b"
        assert inner.generate_text.await_count == 2
    finally:
        await c.close()


@pytest.mark.asyncio
async def test_cached_provider_generate_json_roundtrip(tmp_db: Path) -> None:
    inner: Any = MagicMock()
    inner.name = "openai"
    inner.model = "gpt-4o"
    inner.generate_json = AsyncMock(return_value=Echo(text="cached"))

    c = Cache(tmp_db)
    await c.open()
    try:
        cp = CachedProvider(inner, c)
        msgs = [ChatMessage(role="user", content="hi")]
        first = await cp.generate_json(msgs, Echo)
        second = await cp.generate_json(msgs, Echo)
        assert first.text == "cached"
        assert second.text == "cached"
        inner.generate_json.assert_awaited_once()
    finally:
        await c.close()
