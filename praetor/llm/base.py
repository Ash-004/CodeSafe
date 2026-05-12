"""LLM provider Protocol + shared types."""
from __future__ import annotations

from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel

Role = Literal["system", "user", "assistant", "tool"]


class ChatMessage(BaseModel):
    role: Role
    content: str
    name: str | None = None
    tool_call_id: str | None = None
    # Per-message provider hints. Only Anthropic acts on cache_control today
    # (e.g. {"type": "ephemeral"}); other providers silently ignore.
    cache_control: dict[str, Any] | None = None


class ToolDef(BaseModel):
    """Tool description handed to a tool_loop."""

    name: str
    description: str
    input_schema: dict[str, Any]


class ToolCall(BaseModel):
    id: str
    name: str
    arguments: dict[str, Any]


class ToolResult(BaseModel):
    tool_call_id: str
    content: str


class ProviderError(RuntimeError):
    """Generic provider failure."""


class RateLimitError(ProviderError):
    """HTTP 429 / provider-side rate limit."""


class AuthError(ProviderError):
    """HTTP 401/403 / bad credentials."""


@runtime_checkable
class LLMProvider(Protocol):
    """Every provider exposes these three methods."""

    name: str
    model: str

    async def generate_text(self, messages: list[ChatMessage]) -> str: ...

    async def generate_json(
        self,
        messages: list[ChatMessage],
        schema: type[BaseModel],
    ) -> BaseModel: ...

    async def tool_loop(
        self,
        messages: list[ChatMessage],
        tools: list[ToolDef],
        tool_executor: Any,
        max_iters: int = 10,
    ) -> str: ...


__all__ = [
    "ChatMessage",
    "ToolDef",
    "ToolCall",
    "ToolResult",
    "LLMProvider",
    "ProviderError",
    "RateLimitError",
    "AuthError",
    "Role",
]
