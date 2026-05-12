"""Endpoint detection tests using a synthetic networkx graph."""
from __future__ import annotations

import networkx as nx

from praetor.ir.java.endpoints import detect_endpoints


def _g() -> nx.DiGraph:
    return nx.DiGraph()


def test_spring_simple_name_fallback() -> None:
    g = _g()
    g.add_node(
        "io.example.C.get()",
        kind="method",
        file="C.java",
        line=10,
        signature="get()",
        annotations=("GetMapping",),
    )
    eps = detect_endpoints(g)
    assert len(eps) == 1
    assert eps[0].framework == "spring"
    assert eps[0].http_method == "GET"


def test_spring_fully_qualified_annotation() -> None:
    g = _g()
    g.add_node(
        "io.example.C.post()",
        kind="method",
        file="C.java",
        line=20,
        signature="post()",
        annotations=("org.springframework.web.bind.annotation.PostMapping",),
    )
    eps = detect_endpoints(g)
    assert eps[0].http_method == "POST"


def test_jaxrs_jakarta() -> None:
    g = _g()
    g.add_node(
        "io.example.C.r()",
        kind="method",
        file="C.java",
        line=5,
        signature="r()",
        annotations=("jakarta.ws.rs.PUT",),
    )
    eps = detect_endpoints(g)
    assert eps[0].framework == "jaxrs"
    assert eps[0].http_method == "PUT"


def test_servlet_extends_chain() -> None:
    g = _g()
    g.add_node(
        "io.example.MyServlet",
        kind="class",
        file="S.java",
        line=1,
        signature="MyServlet",
        annotations=(),
    )
    g.add_node(
        "io.example.MyServlet.doGet(jakarta.servlet.http.HttpServletRequest,jakarta.servlet.http.HttpServletResponse)",
        kind="method",
        file="S.java",
        line=10,
        signature="doGet(...)",
        annotations=(),
    )
    g.add_edge(
        "io.example.MyServlet",
        "jakarta.servlet.http.HttpServlet",
        kind="extends",
        line=1,
    )
    eps = detect_endpoints(g)
    assert len(eps) == 1
    assert eps[0].framework == "servlet"
    assert eps[0].http_method == "GET"


def test_main_detection() -> None:
    g = _g()
    g.add_node(
        "io.example.App.main(java.lang.String[])",
        kind="method",
        file="App.java",
        line=1,
        signature="main(java.lang.String[])",
        annotations=(),
    )
    eps = detect_endpoints(g)
    assert eps[0].framework == "main"


def test_kafka_listener() -> None:
    g = _g()
    g.add_node(
        "io.example.Listener.onMsg(java.lang.String)",
        kind="method",
        file="L.java",
        line=1,
        signature="onMsg(java.lang.String)",
        annotations=("KafkaListener",),
    )
    eps = detect_endpoints(g)
    assert eps[0].framework == "kafka"


def test_no_endpoints_for_plain_method() -> None:
    g = _g()
    g.add_node(
        "io.example.Plain.f()",
        kind="method",
        file="P.java",
        line=1,
        signature="f()",
        annotations=(),
    )
    assert detect_endpoints(g) == []
