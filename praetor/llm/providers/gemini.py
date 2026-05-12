"""Google AI Studio (Gemini) provider via google-genai SDK."""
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


@register("gemini")
class GeminiProvider(LLMProvider):
    name = "gemini"

    def __init__(
        self,
        model: str,
        api_key: str | None = None,
        client: Any = None,
    ) -> None:
        self.model = model
        if client is not None:
            self._client = client
            return
        try:
            from google import genai
        except ImportError as e:
            raise ProviderError("google-genai SDK not installed; pip install 'praetor[llm]'") from e
        self._client = genai.Client(api_key=api_key or os.environ.get("GOOGLE_API_KEY"))

    @staticmethod
    def _to_contents(messages: list[ChatMessage]) -> tuple[str | None, list[dict[str, Any]]]:
        system: str | None = None
        contents: list[dict[str, Any]] = []
        for m in messages:
            if m.role == "system":
                system = m.content if system is None else f"{system}\n\n{m.content}"
                continue
            role = "user" if m.role == "user" else "model"
            contents.append({"role": role, "parts": [{"text": m.content}]})
        return system, contents

    async def generate_text(self, messages: list[ChatMessage]) -> str:
        system, contents = self._to_contents(messages)
        try:
            resp = await self._client.aio.models.generate_content(
                model=self.model,
                contents=contents,
                config={"system_instruction": system} if system else None,
            )
        except Exception as e:  # noqa: BLE001
            raise self._classify(e) from e
        return resp.text or ""

    async def generate_json(
        self,
        messages: list[ChatMessage],
        schema: type[BaseModel],
    ) -> BaseModel:
        system, contents = self._to_contents(messages)
        cfg: dict[str, Any] = {
            "response_mime_type": "application/json",
            "response_schema": schema.model_json_schema(),
        }
        if system:
            cfg["system_instruction"] = system
        try:
            resp = await self._client.aio.models.generate_content(
                model=self.model,
                contents=contents,
                config=cfg,
            )
        except Exception as e:  # noqa: BLE001
            raise self._classify(e) from e
        try:
            return schema.model_validate_json(resp.text or "{}")
        except Exception as e:  # noqa: BLE001
            raise ProviderError(f"schema validation failed: {e}; raw={resp.text!r}"[:500]) from e

    async def tool_loop(
        self,
        messages: list[ChatMessage],
        tools: list[ToolDef],
        tool_executor: Any,
        max_iters: int = 10,
    ) -> str:
        system, contents = self._to_contents(messages)
        function_declarations = [
            {
                "name": t.name,
                "description": t.description,
                "parameters": _clean_schema_for_gemini(t.input_schema),
            }
            for t in tools
        ]
        cfg: dict[str, Any] = {"tools": [{"function_declarations": function_declarations}]}
        if system:
            cfg["system_instruction"] = system
        for _ in range(max_iters):
            try:
                resp = await self._client.aio.models.generate_content(
                    model=self.model,
                    contents=contents,
                    config=cfg,
                )
            except Exception as e:  # noqa: BLE001
                raise self._classify(e) from e
            calls = []
            for cand in resp.candidates or []:
                for part in (cand.content.parts if cand.content else []) or []:
                    if getattr(part, "function_call", None):
                        calls.append(part.function_call)
            if not calls:
                return resp.text or ""
            contents.append({"role": "model", "parts": [{"function_call": {"name": c.name, "args": dict(c.args or {})}} for c in calls]})
            tool_responses = []
            for c in calls:
                out = await tool_executor(c.name, dict(c.args or {}))
                tool_responses.append(
                    {
                        "function_response": {
                            "name": c.name,
                            "response": {"content": out if isinstance(out, str) else json.dumps(out)},
                        }
                    }
                )
            contents.append({"role": "user", "parts": tool_responses})
        raise ProviderError(f"tool_loop exceeded max_iters={max_iters}")

    @staticmethod
    def _classify(exc: Exception) -> ProviderError:
        msg = str(exc)
        if "429" in msg or "RESOURCE_EXHAUSTED" in msg.upper():
            return RateLimitError(msg)
        if "401" in msg or "403" in msg or "PERMISSION_DENIED" in msg.upper():
            return AuthError(msg)
        return ProviderError(msg)


def _clean_schema_for_gemini(schema: dict[str, Any]) -> dict[str, Any]:
    """Convert standard JSON Schema → Gemini-accepted subset.

    - `"type": ["string", "null"]` → `"type": "string"` + `"nullable": True`
    - Drop fields Gemini doesn't recognise: `additionalProperties`, `$defs`, `$schema`, `definitions`.
    - Recurse into `properties`, `items`.
    """
    if not isinstance(schema, dict):
        return schema
    out: dict[str, Any] = {}
    for k, v in schema.items():
        if k in {"additionalProperties", "$defs", "$schema", "definitions", "$ref"}:
            continue
        if k == "type" and isinstance(v, list):
            non_null = [t for t in v if t != "null"]
            out["type"] = non_null[0] if non_null else "string"
            if "null" in v:
                out["nullable"] = True
            continue
        if k == "properties" and isinstance(v, dict):
            out["properties"] = {pk: _clean_schema_for_gemini(pv) for pk, pv in v.items()}
            continue
        if k == "items" and isinstance(v, dict):
            out["items"] = _clean_schema_for_gemini(v)
            continue
        out[k] = v
    return out
