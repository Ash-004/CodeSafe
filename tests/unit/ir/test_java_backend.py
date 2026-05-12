"""JavaBackend tests against tests/fixtures/tiny-spring."""
from __future__ import annotations

from pathlib import Path

import pytest

from praetor.ir.java.backend import JavaBackend
from praetor.ir.java.endpoints import detect_endpoints

FIXTURE = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "tiny-spring"


@pytest.fixture(scope="module")
def backend() -> JavaBackend:
    b = JavaBackend()
    if not b.jar_path.exists():
        pytest.skip(f"praetor-emit jar not built at {b.jar_path}")
    return b


def test_supports_detects_java_repo(backend: JavaBackend) -> None:
    assert backend.supports(FIXTURE)


def test_analyse_builds_graph(backend: JavaBackend) -> None:
    result = backend.analyse(FIXTURE)
    assert result.node_count >= 5  # 3 classes + at least 2 methods (HelloController has 3 + ctor)
    assert result.edge_count >= 1  # at least the greeter.greet invocation
    assert result.elapsed_ms > 0
    fqns = set(result.graph.nodes)
    assert "io.example.HelloController" in fqns
    assert "io.example.Greeter" in fqns
    assert "io.example.Application" in fqns


def test_invocation_edge_present(backend: JavaBackend) -> None:
    result = backend.analyse(FIXTURE)
    invokes = [
        (s, t) for s, t, e in result.graph.edges(data=True) if e.get("kind") == "invoke"
    ]
    assert any("greet" in t for _, t in invokes), f"no greeter.greet edge in {invokes}"


def test_detect_endpoints_finds_spring_routes(backend: JavaBackend) -> None:
    result = backend.analyse(FIXTURE)
    eps = detect_endpoints(result.graph)
    by_fw = {e.framework for e in eps}
    assert "spring" in by_fw
    assert "main" in by_fw
    spring_methods = sorted(e.http_method for e in eps if e.framework == "spring")
    assert spring_methods == ["GET", "POST"]
