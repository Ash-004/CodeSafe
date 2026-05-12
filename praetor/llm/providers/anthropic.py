"""Anthropic provider — native tool_use blocks + prompt caching."""
from __future__ import annotations

import json
import os
from typing import Any

from pydantic import BaseModel

from praetor.llm.base import (
    AuthError,
    ChatMessage,
    LLMProvider,
    ProviderError,
    RateLimitError,
    ToolDef,
)
from praetor.llm.router import register


@register("anthropic")
class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        client: Any = None,
        max_tokens: int = 4096,
    ) -> None:
        self.model = model
        self.max_tokens = max_tokens
        if client is not None:
            self._client = client
            return
        try:
            import anthropic as _anthropic
        except ImportError as e:
            raise ProviderError("anthropic SDK not installed; pip install 'praetor[llm]'") from e
        self._client = _anthropic.AsyncAnthropic(
            api_key=api_key or os.environ.get("ANTHROPIC_API_KEY"),
        )

    @staticmethod
    def _split(
        messages: list[ChatMessage],
    ) -> tuple[str | list[dict[str, Any]] | None, list[dict[str, Any]]]:
        """Returns (system, chat).

        If any system message has cache_control set, system is rendered as a list of
        text blocks (Anthropic's prompt-cache form). Otherwise it's a flat string.
        Chat messages preserve cache_control on their content blocks.
        """
        system_parts: list[ChatMessage] = []
        chat: list[dict[str, Any]] = []
        for m in messages:
            if m.role == "system":
                system_parts.append(m)
            else:
                if m.cache_control:
                    chat.append({
                        "role": m.role,
                        "content": [{
                            "type": "text",
                            "text": m.content,
                            "cache_control": m.cache_control,
                        }],
                    })
                else:
                    chat.append({"role": m.role, "content": m.content})

        if not system_parts:
            return None, chat
        if any(s.cache_control for s in system_parts):
            system_blocks: list[dict[str, Any]] = []
            for s in system_parts:
                block: dict[str, Any] = {"type": "text", "text": s.content}
                if s.cache_control:
                    block["cache_control"] = s.cache_control
                system_blocks.append(block)
            return system_blocks, chat
        # No cache markers → simple string
        joined = "\n\n".join(s.content for s in system_parts)
        return joined, chat

    async def generate_text(self, messages: list[ChatMessage]) -> str:
        system, chat = self._split(messages)
        try:
            resp = await self._client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=system or "",
                messages=chat,
            )
        except Exception as e:  # noqa: BLE001
            raise self._classify(e) from e
        return _join_text(resp.content)

    async def generate_json(
        self,
        messages: list[ChatMessage],
        schema: type[BaseModel],
    ) -> BaseModel:
        # Anthropic structured-output trick: tool_use with the schema as the only tool.
        system, chat = self._split(messages)
        tool = {
            "name": "emit",
            "description": f"Emit a {schema.__name__} instance.",
            "input_schema": schema.model_json_schema(),
        }
        try:
            resp = await self._client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=system or "",
                messages=chat,
                tools=[tool],
                tool_choice={"type": "tool", "name": "emit"},
            )
        except Exception as e:  # noqa: BLE001
            raise self._classify(e) from e
        for block in resp.content:
            if getattr(block, "type", None) == "tool_use":
                return schema.model_validate(block.input)
        raise ProviderError("Anthropic response had no tool_use block")

    async def tool_loop(
        self,
        messages: list[ChatMessage],
        tools: list[ToolDef],
        tool_executor: Any,
        max_iters: int = 10,
    ) -> str:
        system, chat = self._split(messages)
        api_tools = [
            {"name": t.name, "description": t.description, "input_schema": t.input_schema}
            for t in tools
        ]
        for _ in range(max_iters):
            try:
                resp = await self._client.messages.create(
                    model=self.model,
                    max_tokens=self.max_tokens,
                    system=system or "",
                    messages=chat,
                    tools=api_tools,
                )
            except Exception as e:  # noqa: BLE001
                raise self._classify(e) from e
            if resp.stop_reason != "tool_use":
                return _join_text(resp.content)
            chat.append({"role": "assistant", "content": resp.content})
            tool_results: list[dict[str, Any]] = []
            for block in resp.content:
                if getattr(block, "type", None) == "tool_use":
                    out = await tool_executor(block.name, block.input)
                    tool_results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": block.id,
                            "content": out if isinstance(out, str) else json.dumps(out),
                        }
                    )
            chat.append({"role": "user", "content": tool_results})
        raise ProviderError(f"tool_loop exceeded max_iters={max_iters}")

    @staticmethod
    def _classify(exc: Exception) -> ProviderError:
        msg = str(exc)
        cls = type(exc).__name__
        if cls in {"RateLimitError"} or "rate" in msg.lower() and "limit" in msg.lower():
            return RateLimitError(msg)
        if cls in {"AuthenticationError", "PermissionDeniedError"} or "401" in msg or "403" in msg:
            return AuthError(msg)
        return ProviderError(msg)


def _join_text(content: Any) -> str:
    parts: list[str] = []
    for block in content:
        if getattr(block, "type", None) == "text":
            parts.append(block.text)
    return "".join(parts)
