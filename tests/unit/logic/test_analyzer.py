"""Phase 6 LogicAnalyzer tests with mocked tool_loop."""
from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import networkx as nx
import pytest

from praetor.core.models import Endpoint, Verdict
from praetor.llm.base import ProviderError
from praetor.logic.analyzer import LogicAnalyzer


def _g() -> nx.DiGraph:
    g = nx.DiGraph()
    g.add_node("com.x.A.handle()", kind="method", file="A.java", line=10, signature="handle()", annotations=())
    return g


def _ep(q: str = "com.x.A.handle()") -> Endpoint:
    return Endpoint(qualified_name=q, file="A.java", line=10, framework="spring", http_method="GET", path_template="/x")


@pytest.mark.asyncio
async def test_agent_records_verdict_via_finish_tool() -> None:
    inner: MagicMock = MagicMock()
    inner.name = "anthropic"
    inner.model = "opus"

    async def fake_tool_loop(messages: Any, tools: Any, executor: Any, max_iters: int = 10) -> str:
        # simulate the model calling `finish` once
        await executor("finish", {
            "is_exploitable": True,
            "confidence": 0.85,
            "severity": "HIGH",
            "reasoning": "IDOR — handler trusts userId from query without auth check",
            "attack_payload": "GET /users/2 with cookie of user 1",
        })
        return "done"

    inner.tool_loop = fake_tool_loop  # async function attribute
    a = LogicAnalyzer(inner, _g(), [_ep()], Path("/tmp"))
    result = await a.analyse_endpoint(_ep())
    assert result.verdict.is_exploitable
    assert result.verdict.confidence == 0.85
    assert result.verdict.severity == "HIGH"
    assert ("finish", {
        "is_exploitable": True, "confidence": 0.85, "severity": "HIGH",
        "reasoning": "IDOR — handler trusts userId from query without auth check",
        "attack_payload": "GET /users/2 with cookie of user 1",
    }) in result.tool_calls


@pytest.mark.asyncio
async def test_agent_falls_back_when_no_finish() -> None:
    inner: MagicMock = MagicMock()
    inner.name = "anthropic"
    inner.model = "opus"

    async def fake_tool_loop(messages: Any, tools: Any, executor: Any, max_iters: int = 10) -> str:
        # model calls a read tool but never finish
        await executor("get_code", {"node_id": "com.x.A.handle()"})
        return "I think the endpoint is fine."

    inner.tool_loop = fake_tool_loop
    a = LogicAnalyzer(inner, _g(), [_ep()], Path("/tmp"))
    result = await a.analyse_endpoint(_ep())
    assert result.verdict.is_exploitable is False
    assert result.verdict.confidence == 0.0
    assert "exhausted" in result.verdict.reasoning.lower()


@pytest.mark.asyncio
async def test_agent_handles_provider_error() -> None:
    inner: MagicMock = MagicMock()
    inner.name = "anthropic"
    inner.model = "opus"

    async def fake_tool_loop(messages: Any, tools: Any, executor: Any, max_iters: int = 10) -> str:
        raise ProviderError("rate limit")

    inner.tool_loop = fake_tool_loop
    a = LogicAnalyzer(inner, _g(), [_ep()], Path("/tmp"))
    result = await a.analyse_endpoint(_ep())
    assert result.verdict.is_exploitable is False
    assert result.verdict.confidence == 0.0


@pytest.mark.asyncio
async def test_analyse_all_runs_in_parallel() -> None:
    inner: MagicMock = MagicMock()
    inner.name = "anthropic"
    inner.model = "opus"
    seen: list[str] = []

    async def fake_tool_loop(messages: Any, tools: Any, executor: Any, max_iters: int = 10) -> str:
        seen.append(messages[1].content[:80])
        await executor("finish", {
            "is_exploitable": False, "confidence": 0.1, "severity": "INFO",
            "reasoning": "safe", "attack_payload": None,
        })
        return "ok"

    inner.tool_loop = fake_tool_loop
    eps = [_ep("com.x.A.h0()"), _ep("com.x.A.h1()"), _ep("com.x.A.h2()")]
    g = nx.DiGraph()
    for e in eps:
        g.add_node(e.qualified_name, kind="method", file="A.java", line=1, signature="x", annotations=())
    a = LogicAnalyzer(inner, g, eps, Path("/tmp"), concurrency=4)
    results = await a.analyse_all()
    assert len(results) == 3
    assert all(r.verdict.confidence == 0.1 for r in results)
