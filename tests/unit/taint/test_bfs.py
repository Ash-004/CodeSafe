"""BFS-fallback taint tests."""
from __future__ import annotations

import networkx as nx

from praetor.core.models import Spec
from praetor.taint.bfs import find_all, find_paths_for_cwe


def _add_method(g: nx.DiGraph, fqn: str, file: str = "X.java", line: int = 1) -> None:
    g.add_node(fqn, kind="method", file=file, line=line, signature=fqn, annotations=())


def _g_source_to_sink() -> nx.DiGraph:
    g = nx.DiGraph()
    _add_method(g, "com.x.A.handle()", line=10)
    _add_method(g, "com.x.A.runQuery()", line=30)
    g.add_edge(
        "com.x.A.handle()",
        "javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)",
        kind="invoke", line=11,
    )
    g.add_edge("com.x.A.handle()", "com.x.A.runQuery()", kind="invoke", line=12)
    g.add_edge(
        "com.x.A.runQuery()",
        "java.sql.Statement.executeQuery(java.lang.String)",
        kind="invoke", line=31,
    )
    return g


def _specs_sqli() -> list[Spec]:
    return [
        Spec(api="javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)",
             kind="source", args=[], cwe="CWE-89", confidence=0.9, source="mined"),
        Spec(api="java.sql.Statement.executeQuery(java.lang.String)",
             kind="sink", args=[0], cwe="CWE-89", confidence=0.95, source="mined"),
    ]


def test_finds_simple_path() -> None:
    g = _g_source_to_sink()
    paths = find_paths_for_cwe(g, _specs_sqli(), "CWE-89")
    assert len(paths) == 1
    assert paths[0].cwe == "CWE-89"
    assert paths[0].found_by == "bfs-fallback"
    assert paths[0].source_node == "com.x.A.handle()"
    assert "executeQuery" in paths[0].sink_node
    fqns = [n.qualified_name for n in paths[0].nodes]
    assert "com.x.A.handle()" in fqns
    assert "com.x.A.runQuery()" in fqns


def test_no_path_when_sanitizer_blocks() -> None:
    g = _g_source_to_sink()
    # add sanitizer call inside runQuery → BFS should refuse to traverse runQuery
    g.add_edge(
        "com.x.A.runQuery()",
        "org.owasp.encoder.Encode.forSql(java.lang.String)",
        kind="invoke", line=32,
    )
    specs = _specs_sqli() + [
        Spec(api="org.owasp.encoder.Encode.forSql(java.lang.String)",
             kind="sanitizer", args=[0], cwe="CWE-89", confidence=0.95, source="mined"),
    ]
    paths = find_paths_for_cwe(g, specs, "CWE-89")
    assert paths == []


def test_no_path_when_sink_unreachable() -> None:
    g = nx.DiGraph()
    _add_method(g, "com.x.A.handle()")
    _add_method(g, "com.x.A.unrelated()")
    g.add_edge("com.x.A.handle()",
               "javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)",
               kind="invoke", line=11)
    g.add_edge("com.x.A.unrelated()",
               "java.sql.Statement.executeQuery(java.lang.String)",
               kind="invoke", line=22)
    paths = find_paths_for_cwe(g, _specs_sqli(), "CWE-89")
    assert paths == []


def test_depth_limit_enforced() -> None:
    g = nx.DiGraph()
    _add_method(g, "src")
    g.add_edge("src",
               "javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)",
               kind="invoke", line=1)
    # build a long chain
    for i in range(20):
        _add_method(g, f"m{i}")
    g.add_edge("src", "m0", kind="invoke", line=1)
    for i in range(19):
        g.add_edge(f"m{i}", f"m{i+1}", kind="invoke", line=1)
    g.add_edge("m19",
               "java.sql.Statement.executeQuery(java.lang.String)",
               kind="invoke", line=1)
    paths = find_paths_for_cwe(g, _specs_sqli(), "CWE-89", max_depth=5)
    assert paths == []  # too deep


def test_no_paths_when_no_sources_or_sinks() -> None:
    g = _g_source_to_sink()
    only_source = [Spec(api="x", kind="source", args=[], cwe="CWE-89", confidence=0.9, source="mined")]
    assert find_paths_for_cwe(g, only_source, "CWE-89") == []


def test_find_all_iterates_cwes() -> None:
    g = _g_source_to_sink()
    out = find_all(g, {"CWE-89": _specs_sqli(), "CWE-22": []})
    assert out["CWE-89"]
    assert out["CWE-22"] == []
