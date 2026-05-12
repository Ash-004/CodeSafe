"""Phase 3 miner tests — enumeration, batching, caching, end-to-end with mocks."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import networkx as nx
import pytest

from praetor.core.cache import Cache
from praetor.ir.java.pom import Dependency
from praetor.spec.cache import SpecCache
from praetor.spec.miner import (
    Miner,
    chunk,
    detect_project_packages,
    enumerate_external_apis,
    resolve_group_to_dep,
)
from praetor.spec.prompts import MinedAPI, SpecBatchResponse


def _g_with_internal_external() -> nx.DiGraph:
    g = nx.DiGraph()
    g.add_node("com.example.Foo.bar()", kind="method", file="F.java", line=1, signature="bar()", annotations=())
    g.add_node("com.example.Foo", kind="class", file="F.java", line=1, signature="Foo", annotations=())
    g.add_edge(
        "com.example.Foo.bar()",
        "com.example.Foo.helper()",  # internal call → has node
        kind="invoke", line=2,
    )
    g.add_node("com.example.Foo.helper()", kind="method", file="F.java", line=10, signature="helper()", annotations=())
    g.add_edge(
        "com.example.Foo.bar()",
        "java.sql.Statement.executeQuery(java.lang.String)",  # external — no node
        kind="invoke", line=3,
    )
    g.add_edge(
        "com.example.Foo.bar()",
        "javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)",
        kind="invoke", line=4,
    )
    return g


def test_detect_project_packages() -> None:
    g = _g_with_internal_external()
    pkgs = detect_project_packages(g, depth=2)
    assert "com.example" in pkgs


def test_enumerate_external_filters_internal_and_project() -> None:
    g = _g_with_internal_external()
    apis = enumerate_external_apis(g, project_packages={"com.example"})
    flat = sorted({a for v in apis.values() for a in v})
    assert "java.sql.Statement.executeQuery(java.lang.String)" in flat
    assert "javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)" in flat
    # internal call should be excluded
    assert "com.example.Foo.helper()" not in flat


def test_enumerate_groups_by_top3_pkg() -> None:
    g = _g_with_internal_external()
    apis = enumerate_external_apis(g, project_packages={"com.example"})
    groups = sorted(apis)
    assert "java.sql.Statement" in groups
    assert "javax.servlet.http" in groups


def test_resolve_group_to_dep() -> None:
    deps = [
        Dependency("org.springframework", "spring-web", "6.1.5"),
        Dependency("org.springframework.boot", "spring-boot-starter-web", "3.2.5"),
    ]
    d = resolve_group_to_dep("org.springframework.web.bind", deps)
    assert d is not None
    # boot wins because longer group prefix
    assert d.group == "org.springframework"


def test_resolve_group_no_match() -> None:
    deps = [Dependency("org.springframework", "spring-web", "6.1.5")]
    assert resolve_group_to_dep("javax.servlet.http", deps) is None


def test_chunk() -> None:
    assert chunk([1, 2, 3, 4, 5], 2) == [[1, 2], [3, 4], [5]]
    assert chunk([], 3) == []


@pytest.mark.asyncio
async def test_mine_batch_parses_response_and_filters_invented_apis(tmp_path: Path) -> None:
    inner: MagicMock = MagicMock()
    inner.name = "anthropic"
    inner.model = "claude-opus-4-7"
    inner.generate_json = AsyncMock(
        return_value=SpecBatchResponse(
            specs=[
                MinedAPI(api="java.sql.Statement.executeQuery(java.lang.String)", kind="sink", args=[0], confidence=0.95),
                MinedAPI(api="some.invented.api()", kind="sink", args=[0], confidence=0.5),  # not in batch
            ]
        )
    )
    c = Cache(tmp_path / "spec.db")
    await c.open()
    try:
        miner = Miner(inner, SpecCache(c), cwes=("CWE-89",))
        out = await miner.mine_batch("CWE-89", ["java.sql.Statement.executeQuery(java.lang.String)"])
        assert len(out) == 1  # invented one filtered
        assert out[0].api == "java.sql.Statement.executeQuery(java.lang.String)"
        assert out[0].cwe == "CWE-89"
    finally:
        await c.close()


@pytest.mark.asyncio
async def test_mine_group_caches_after_first_call(tmp_path: Path) -> None:
    inner: MagicMock = MagicMock()
    inner.name = "anthropic"
    inner.model = "claude-opus-4-7"
    inner.generate_json = AsyncMock(
        return_value=SpecBatchResponse(
            specs=[MinedAPI(api="java.sql.Statement.executeQuery(java.lang.String)", kind="sink", args=[0], confidence=0.95)]
        )
    )

    c = Cache(tmp_path / "spec.db")
    await c.open()
    try:
        sc = SpecCache(c)
        miner = Miner(inner, sc, cwes=("CWE-89",))
        first = await miner.mine_group("java.sql:jdk", "21", ["java.sql.Statement.executeQuery(java.lang.String)"])
        second = await miner.mine_group("java.sql:jdk", "21", ["java.sql.Statement.executeQuery(java.lang.String)"])
        assert first == second
        # provider only called once across two mine_group calls
        inner.generate_json.assert_awaited_once()
        hits, misses = await sc.hit_rate()
        assert hits == 1 and misses == 1
    finally:
        await c.close()


@pytest.mark.asyncio
async def test_mine_repo_end_to_end(tmp_path: Path) -> None:
    g = _g_with_internal_external()
    deps = [
        Dependency("javax.servlet", "servlet-api", "4.0.1"),
    ]
    inner: MagicMock = MagicMock()
    inner.name = "anthropic"
    inner.model = "claude-opus-4-7"

    async def fake_generate_json(messages, schema):
        # Inspect only the "Classify these APIs" section, not the few-shot examples
        # (the examples themselves mention executeQuery / getParameter).
        user = messages[1].content
        target_section = user.split("Classify these APIs", 1)[-1]
        if "executeQuery" in target_section:
            return SpecBatchResponse(
                specs=[MinedAPI(api="java.sql.Statement.executeQuery(java.lang.String)", kind="sink", args=[0], confidence=0.95)]
            )
        if "getParameter" in target_section:
            return SpecBatchResponse(
                specs=[MinedAPI(api="javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", kind="source", args=[], confidence=0.9)]
            )
        return SpecBatchResponse(specs=[])

    inner.generate_json = AsyncMock(side_effect=fake_generate_json)

    c = Cache(tmp_path / "spec.db")
    await c.open()
    try:
        sc = SpecCache(c)
        miner = Miner(inner, sc, cwes=("CWE-89",))
        result = await miner.mine_repo(g, deps, project_packages={"com.example"})
        # 2 groups (java.sql.Statement, javax.servlet.http) × 1 cwe
        groups = set(result)
        assert {"java.sql.Statement", "javax.servlet.http"}.issubset(groups)
        flat = [s for d in result.values() for ss in d.values() for s in ss]
        kinds = {s.kind for s in flat}
        assert {"sink", "source"} <= kinds
    finally:
        await c.close()


def test_unsupported_cwe_raises() -> None:
    with pytest.raises(KeyError):
        Miner(provider=MagicMock(), cache=MagicMock(), cwes=("CWE-9999",))
