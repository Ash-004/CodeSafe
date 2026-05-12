"""OpenAI provider — chat completions + JSON schema response_format."""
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


@register("openai")
class OpenAIProvider(LLMProvider):
    name = "openai"

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        client: Any = None,
        base_url: str | None = None,
    ) -> None:
        self.model = model
        if client is not None:
            self._client = client
            return
        try:
            import openai as _openai
        except ImportError as e:
            raise ProviderError("openai SDK not installed; pip install 'praetor[llm]'") from e
        self._client = _openai.AsyncOpenAI(
            api_key=api_key or os.environ.get("OPENAI_API_KEY"),
            base_url=base_url,
        )

    @staticmethod
    def _to_openai_msgs(messages: list[ChatMessage]) -> list[dict[str, Any]]:
        return [{"role": m.role, "content": m.content} for m in messages]

    async def generate_text(self, messages: list[ChatMessage]) -> str:
        try:
            resp = await self._client.chat.completions.create(
                model=self.model,
                messages=self._to_openai_msgs(messages),
            )
        except Exception as e:  # noqa: BLE001
            raise self._classify(e) from e
        return resp.choices[0].message.content or ""

    async def generate_json(
        self,
        messages: list[ChatMessage],
        schema: type[BaseModel],
    ) -> BaseModel:
        try:
            resp = await self._client.chat.completions.create(
                model=self.model,
                messages=self._to_openai_msgs(messages),
                response_format={
                    "type": "json_schema",
                    "json_schema": {
                        "name": schema.__name__,
                        "schema": schema.model_json_schema(),
                        "strict": True,
                    },
                },
            )
        except Exception as e:  # noqa: BLE001
            raise self._classify(e) from e
        return schema.model_validate_json(resp.choices[0].message.content or "{}")

    async def tool_loop(
        self,
        messages: list[ChatMessage],
        tools: list[ToolDef],
        tool_executor: Any,
        max_iters: int = 10,
    ) -> str:
        chat = self._to_openai_msgs(messages)
        api_tools = [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.input_schema,
                },
            }
            for t in tools
        ]
        for _ in range(max_iters):
            try:
                resp = await self._client.chat.completions.create(
                    model=self.model,
                    messages=chat,
                    tools=api_tools,
                )
            except Exception as e:  # noqa: BLE001
                raise self._classify(e) from e
            choice = resp.choices[0].message
            if not choice.tool_calls:
                return choice.content or ""
            chat.append({"role": "assistant", "content": choice.content, "tool_calls": choice.tool_calls})
            for call in choice.tool_calls:
                args = json.loads(call.function.arguments or "{}")
                out = await tool_executor(call.function.name, args)
                chat.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.id,
                        "content": out if isinstance(out, str) else json.dumps(out),
                    }
                )
        raise ProviderError(f"tool_loop exceeded max_iters={max_iters}")

    @staticmethod
    def _classify(exc: Exception) -> ProviderError:
        msg = str(exc)
        cls = type(exc).__name__
        if cls == "RateLimitError" or "429" in msg:
            return RateLimitError(msg)
        if cls in {"AuthenticationError", "PermissionDeniedError"} or "401" in msg or "403" in msg:
            return AuthError(msg)
        return ProviderError(msg)
