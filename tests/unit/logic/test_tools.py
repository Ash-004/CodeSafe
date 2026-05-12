"""Phase 6 LogicTools tests."""
from __future__ import annotations

from pathlib import Path

import networkx as nx
import pytest

from praetor.core.models import Endpoint
from praetor.logic.tools import LogicTools, candidate_path_from_verdict, tool_defs


def _g() -> nx.DiGraph:
    g = nx.DiGraph()
    g.add_node(
        "com.x.A.handle()",
        kind="method", file="A.java", line=10, signature="handle()", annotations=("GetMapping",),
    )
    g.add_node(
        "com.x.A.runQuery()",
        kind="method", file="A.java", line=30, signature="runQuery()", annotations=(),
    )
    g.add_edge("com.x.A.handle()", "com.x.A.runQuery()", kind="invoke", line=11)
    g.add_edge("com.x.A.runQuery()", "java.sql.Statement.executeQuery(java.lang.String)", kind="invoke", line=31)
    return g


def _ep() -> Endpoint:
    return Endpoint(
        qualified_name="com.x.A.handle()",
        file="A.java",
        line=10,
        framework="spring",
        http_method="GET",
        path_template="/users/{id}",
    )


@pytest.mark.asyncio
async def test_tool_defs_count_and_names() -> None:
    defs = tool_defs()
    assert len(defs) == 6
    names = {t.name for t in defs}
    assert names == {"get_code", "get_callers", "get_callees", "lookup_endpoint", "get_dataflow", "finish"}


@pytest.mark.asyncio
async def test_get_code_reads_source(tmp_path: Path) -> None:
    src = tmp_path / "A.java"
    src.write_text("\n".join([f"line{i}" for i in range(1, 30)]))
    g = _g()
    g.nodes["com.x.A.handle()"]["file"] = "A.java"
    g.nodes["com.x.A.handle()"]["line"] = 10
    t = LogicTools(graph=g, endpoints=[_ep()], repo_root=tmp_path)
    out = await t.execute("get_code", {"node_id": "com.x.A.handle()"})
    assert "code" in out and "line10" in out["code"]
    assert " >10:" in out["code"]


@pytest.mark.asyncio
async def test_get_code_external_returns_error() -> None:
    t = LogicTools(graph=_g(), endpoints=[], repo_root=Path("/tmp"))
    out = await t.execute("get_code", {"node_id": "java.sql.Statement.executeQuery(java.lang.String)"})
    assert "error" in out


@pytest.mark.asyncio
async def test_get_callers_and_callees() -> None:
    t = LogicTools(graph=_g(), endpoints=[_ep()], repo_root=Path("/tmp"))
    callers = await t.execute("get_callers", {"node_id": "com.x.A.runQuery()"})
    assert callers["callers"] == ["com.x.A.handle()"]
    assert callers["endpoint_callers"][0]["qualified_name"] == "com.x.A.handle()"
    callees = await t.execute("get_callees", {"node_id": "com.x.A.handle()"})
    assert callees["callees"] == ["com.x.A.runQuery()"]


@pytest.mark.asyncio
async def test_lookup_endpoint_by_path_and_qname() -> None:
    t = LogicTools(graph=_g(), endpoints=[_ep()], repo_root=Path("/tmp"))
    out_path = await t.execute("lookup_endpoint", {"query": "/users/{id}"})
    assert out_path["endpoint"]["http_method"] == "GET"
    out_qname = await t.execute("lookup_endpoint", {"query": "com.x.A.handle()"})
    assert out_qname["endpoint"]["qualified_name"] == "com.x.A.handle()"
    out_miss = await t.execute("lookup_endpoint", {"query": "nonexistent"})
    assert out_miss["endpoint"] is None


@pytest.mark.asyncio
async def test_get_dataflow_reachable_and_not() -> None:
    t = LogicTools(graph=_g(), endpoints=[], repo_root=Path("/tmp"))
    # handle → runQuery → executeQuery (3 hops)
    out = await t.execute("get_dataflow", {"from_node": "com.x.A.handle()", "to_node": "java.sql.Statement.executeQuery(java.lang.String)"})
    assert out["reachable"] is True
    assert out["path"][0] == "com.x.A.handle()"
    # backwards = unreachable
    out = await t.execute("get_dataflow", {"from_node": "com.x.A.runQuery()", "to_node": "com.x.A.handle()"})
    assert out["reachable"] is False


@pytest.mark.asyncio
async def test_finish_captures_verdict() -> None:
    t = LogicTools(graph=_g(), endpoints=[], repo_root=Path("/tmp"))
    out = await t.execute("finish", {
        "is_exploitable": True,
        "confidence": 0.9,
        "severity": "HIGH",
        "reasoning": "missing ownership check",
        "attack_payload": "GET /users/2 with token of user1",
    })
    assert out["verdict_recorded"]
    assert t.verdict is not None
    assert t.verdict.is_exploitable
    assert t.verdict.confidence == 0.9
    assert t.verdict.severity == "HIGH"


@pytest.mark.asyncio
async def test_finish_clamps_invalid_severity() -> None:
    t = LogicTools(graph=_g(), endpoints=[], repo_root=Path("/tmp"))
    await t.execute("finish", {
        "is_exploitable": False, "confidence": 1.5, "severity": "URGENT",
        "reasoning": "x", "attack_payload": None,
    })
    assert t.verdict is not None
    assert t.verdict.severity == "INFO"
    assert t.verdict.confidence == 1.0  # clamped


@pytest.mark.asyncio
async def test_unknown_tool_returns_error() -> None:
    t = LogicTools(graph=_g(), endpoints=[], repo_root=Path("/tmp"))
    out = await t.execute("does_not_exist", {})
    assert "error" in out


def test_candidate_path_from_verdict() -> None:
    from praetor.core.models import Verdict
    v = Verdict(is_exploitable=True, confidence=0.9, severity="HIGH", reasoning="r", attack_payload="x", deep_mode_used=False)
    cp = candidate_path_from_verdict(_ep(), v, cwe="CWE-285")
    assert cp.cwe == "CWE-285"
    assert cp.source_node == "com.x.A.handle()"
    assert cp.nodes[0].kind == "sink"
