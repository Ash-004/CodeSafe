"""Endpoint detection from a Java callgraph (annotation map)."""
from __future__ import annotations

from typing import Iterable

import networkx as nx

from praetor.core.models import Endpoint, Parameter

# Annotation FQNs → (framework, http_method).  Simple-name fallback below handles
# the common case where OpenRewrite parses without classpath and emits unresolved
# simple names (mirrors CodeQL --build-mode=none behavior).
_HTTP_VERB_ANNOTATIONS: dict[str, tuple[str, str | None]] = {
    "org.springframework.web.bind.annotation.GetMapping": ("spring", "GET"),
    "org.springframework.web.bind.annotation.PostMapping": ("spring", "POST"),
    "org.springframework.web.bind.annotation.PutMapping": ("spring", "PUT"),
    "org.springframework.web.bind.annotation.DeleteMapping": ("spring", "DELETE"),
    "org.springframework.web.bind.annotation.PatchMapping": ("spring", "PATCH"),
    "org.springframework.web.bind.annotation.RequestMapping": ("spring", None),
    # JAX-RS (jakarta + legacy javax)
    "jakarta.ws.rs.GET": ("jaxrs", "GET"),
    "jakarta.ws.rs.POST": ("jaxrs", "POST"),
    "jakarta.ws.rs.PUT": ("jaxrs", "PUT"),
    "jakarta.ws.rs.DELETE": ("jaxrs", "DELETE"),
    "jakarta.ws.rs.PATCH": ("jaxrs", "PATCH"),
    "javax.ws.rs.GET": ("jaxrs", "GET"),
    "javax.ws.rs.POST": ("jaxrs", "POST"),
    "javax.ws.rs.PUT": ("jaxrs", "PUT"),
    "javax.ws.rs.DELETE": ("jaxrs", "DELETE"),
    "javax.ws.rs.PATCH": ("jaxrs", "PATCH"),
    # Kafka
    "org.springframework.kafka.annotation.KafkaListener": ("kafka", None),
}

# Simple-name → list of FQNs. Used when OpenRewrite emits unresolved type info.
_SIMPLE_TO_FQNS: dict[str, list[str]] = {}
for _fqn in _HTTP_VERB_ANNOTATIONS:
    _SIMPLE_TO_FQNS.setdefault(_fqn.rsplit(".", 1)[-1], []).append(_fqn)

_SERVLET_BASES = frozenset(
    {
        "javax.servlet.http.HttpServlet",
        "jakarta.servlet.http.HttpServlet",
    }
)

_SERVLET_METHODS = frozenset({"doGet", "doPost", "doPut", "doDelete", "doPatch", "doOptions", "doHead"})


def detect_endpoints(graph: nx.DiGraph) -> list[Endpoint]:
    """Walk graph nodes; emit one Endpoint per annotated method (or main / servlet)."""
    out: list[Endpoint] = []
    servlet_classes = _find_servlet_classes(graph)

    for node, attrs in graph.nodes(data=True):
        if attrs.get("kind") != "method":
            continue
        annotations: tuple[str, ...] = attrs.get("annotations", ())
        ep = _try_http_verb(node, attrs, annotations) or _try_servlet(node, attrs, servlet_classes) or _try_main(node, attrs)
        if ep:
            out.append(ep)
    return out


def _try_http_verb(node: str, attrs: dict, annotations: Iterable[str]) -> Endpoint | None:
    for ann in annotations:
        candidates: list[str] = []
        if ann in _HTTP_VERB_ANNOTATIONS:
            candidates.append(ann)
        elif ann in _SIMPLE_TO_FQNS:
            candidates.extend(_SIMPLE_TO_FQNS[ann])
        for fqn in candidates:
            framework, method = _HTTP_VERB_ANNOTATIONS[fqn]
            return Endpoint(
                qualified_name=node,
                file=attrs.get("file", ""),
                line=attrs.get("line", -1),
                framework=framework,  # type: ignore[arg-type]
                http_method=method,
                path_template=None,
                auth=[],
                parameters=[],
            )
    return None


def _try_servlet(node: str, attrs: dict, servlet_classes: frozenset[str]) -> Endpoint | None:
    # node looks like "owner.fqn.method(arg.types,...)" — split on '(' before any rsplit on '.'
    before_paren = node.split("(", 1)[0]
    if "." not in before_paren:
        return None
    owner, method_name = before_paren.rsplit(".", 1)
    if method_name not in _SERVLET_METHODS:
        return None
    if owner not in servlet_classes:
        return None
    return Endpoint(
        qualified_name=node,
        file=attrs.get("file", ""),
        line=attrs.get("line", -1),
        framework="servlet",
        http_method=method_name[2:].upper(),
        path_template=None,
        auth=[],
        parameters=[],
    )


def _try_main(node: str, attrs: dict) -> Endpoint | None:
    sig = attrs.get("signature", "")
    if not (sig.startswith("main(") and "String[]" in sig):
        return None
    return Endpoint(
        qualified_name=node,
        file=attrs.get("file", ""),
        line=attrs.get("line", -1),
        framework="main",
        http_method=None,
        path_template=None,
        auth=[],
        parameters=[Parameter(name="args", type="java.lang.String[]")],
    )


def _find_servlet_classes(graph: nx.DiGraph) -> frozenset[str]:
    """Classes that (transitively) extend an HttpServlet."""
    direct: set[str] = set()
    for src, dst, ed in graph.edges(data=True):
        if ed.get("kind") == "extends" and dst in _SERVLET_BASES:
            direct.add(src)
    # transitive: any class extending one already in `direct`
    closed = set(direct)
    changed = True
    while changed:
        changed = False
        for src, dst, ed in graph.edges(data=True):
            if ed.get("kind") == "extends" and dst in closed and src not in closed:
                closed.add(src)
                changed = True
    return frozenset(closed)


__all__ = ["detect_endpoints"]
