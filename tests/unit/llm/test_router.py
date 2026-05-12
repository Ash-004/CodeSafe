"""Phase 1 router tests — verify all 6 providers swappable + parsing."""
from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from pydantic import BaseModel

from praetor.llm.base import ChatMessage, ToolDef
from praetor.llm.router import make_provider, parse_route, registered_providers


class Echo(BaseModel):
    text: str


def test_parse_route_ok() -> None:
    assert parse_route("anthropic:claude-opus-4-7") == ("anthropic", "claude-opus-4-7")
    assert parse_route("gemini:gemini-2.5-pro") == ("gemini", "gemini-2.5-pro")


def test_parse_route_bad() -> None:
    with pytest.raises(ValueError):
        parse_route("no-colon-here")
    with pytest.raises(ValueError):
        parse_route("anthropic:")
    with pytest.raises(ValueError):
        parse_route(":model")


def test_six_providers_registered() -> None:
    assert sorted(registered_providers()) == ["anthropic", "azure", "gemini", "local", "openai", "vertex"]


@pytest.mark.parametrize("provider", ["anthropic", "openai", "azure", "local", "gemini", "vertex"])
def test_each_provider_constructible_with_injected_client(provider: str) -> None:
    """Every provider accepts a client= kwarg → swappable in tests with no SDK call."""
    client = MagicMock()
    p = make_provider(f"{provider}:test-model", client=client)
    assert p.model == "test-model"
    assert p.name == provider
    assert p._client is client  # type: ignore[attr-defined]


@pytest.mark.asyncio
async def test_anthropic_generate_text_with_mock() -> None:
    client = MagicMock()
    msg_block = MagicMock()
    msg_block.type = "text"
    msg_block.text = "hello"
    resp = MagicMock()
    resp.content = [msg_block]
    client.messages.create = AsyncMock(return_value=resp)

    p = make_provider("anthropic:claude-opus-4-7", client=client)
    out = await p.generate_text([ChatMessage(role="user", content="hi")])
    assert out == "hello"
    client.messages.create.assert_awaited_once()


@pytest.mark.asyncio
async def test_openai_generate_json_with_mock() -> None:
    client = MagicMock()
    choice = MagicMock()
    choice.message.content = '{"text":"ok"}'
    resp = MagicMock()
    resp.choices = [choice]
    client.chat.completions.create = AsyncMock(return_value=resp)

    p = make_provider("openai:gpt-4o", client=client)
    out = await p.generate_json([ChatMessage(role="user", content="hi")], Echo)
    assert isinstance(out, Echo)
    assert out.text == "ok"


@pytest.mark.asyncio
async def test_anthropic_generate_json_extracts_tool_use() -> None:
    client = MagicMock()
    tool_block = MagicMock()
    tool_block.type = "tool_use"
    tool_block.input = {"text": "extracted"}
    resp = MagicMock()
    resp.content = [tool_block]
    client.messages.create = AsyncMock(return_value=resp)

    p = make_provider("anthropic:claude-opus-4-7", client=client)
    out = await p.generate_json([ChatMessage(role="user", content="hi")], Echo)
    assert isinstance(out, Echo)
    assert out.text == "extracted"


@pytest.mark.asyncio
async def test_anthropic_tool_loop_executes_tools() -> None:
    """tool_loop runs tool_executor once when stop_reason='tool_use', then exits on text."""
    client = MagicMock()

    use_block = MagicMock()
    use_block.type = "tool_use"
    use_block.id = "tu_1"
    use_block.name = "echo"
    use_block.input = {"x": 1}
    first = MagicMock()
    first.content = [use_block]
    first.stop_reason = "tool_use"

    text_block = MagicMock()
    text_block.type = "text"
    text_block.text = "done"
    second = MagicMock()
    second.content = [text_block]
    second.stop_reason = "end_turn"

    client.messages.create = AsyncMock(side_effect=[first, second])

    calls: list[Any] = []

    async def executor(name: str, args: dict) -> str:
        calls.append((name, args))
        return "tool output"

    p = make_provider("anthropic:claude-opus-4-7", client=client)
    out = await p.tool_loop(
        [ChatMessage(role="user", content="hi")],
        [ToolDef(name="echo", description="echo", input_schema={"type": "object"})],
        executor,
    )
    assert out == "done"
    assert calls == [("echo", {"x": 1})]
