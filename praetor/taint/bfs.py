"""BFS fallback over the OpenRewrite callgraph using mined specs.

Used when CodeQL fails entirely OR for CWEs CodeQL doesn't model well
(pattern bugs: 327/330/798/295/614/434).

Algorithm:
  1. From mined Spec list, partition APIs into source / sink / sanitizer sets.
  2. From the callgraph, find every method that calls a source API → "source method".
  3. Find every method that calls a sink API → "sink method" (record sink_api + line).
  4. Find every method that calls a sanitizer → "sanitised method" (BFS skips through it).
  5. For each source_method, BFS reachability through invoke edges; if a sink_method
     is reached without crossing a sanitised method, emit a CandidatePath.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Iterable

import networkx as nx

from praetor.core.models import CandidatePath, PathNode, Spec

MAX_PATHS_PER_CWE = 50  # cap so a hot graph doesn't explode


def _api_set(specs: Iterable[Spec], kind: str) -> set[str]:
    return {s.api for s in specs if s.kind == kind}


def _node_attrs(graph: nx.DiGraph, node: str) -> dict:
    return graph.nodes[node] if node in graph.nodes else {}


def _make_path_node(graph: nx.DiGraph, node: str, label: str = "step") -> PathNode:
    a = _node_attrs(graph, node)
    return PathNode(
        file=a.get("file", "?"),
        line=a.get("line", -1),
        qualified_name=node,
        code=None,
        kind=label if label in {"source", "sink", "sanitizer", "step"} else "step",
    )


def find_paths_for_cwe(
    graph: nx.DiGraph,
    specs: list[Spec],
    cwe: str,
    *,
    max_depth: int = 8,
    max_paths: int = MAX_PATHS_PER_CWE,
) -> list[CandidatePath]:
    sources = _api_set(specs, "source")
    sinks = _api_set(specs, "sink")
    sanitizers = _api_set(specs, "sanitizer")

    if not sources or not sinks:
        return []

    # callers that invoke a source / sink / sanitizer API
    source_methods: set[str] = set()
    sink_methods: dict[str, list[tuple[str, int]]] = {}
    sanitised_methods: set[str] = set()
    for src, dst, ed in graph.edges(data=True):
        if ed.get("kind") != "invoke":
            continue
        if dst in sources:
            source_methods.add(src)
        if dst in sinks:
            sink_methods.setdefault(src, []).append((dst, ed.get("line", -1)))
        if dst in sanitizers:
            sanitised_methods.add(src)

    if not source_methods or not sink_methods:
        return []

    paths: list[CandidatePath] = []
    sink_method_set = set(sink_methods)

    for source_method in source_methods:
        if len(paths) >= max_paths:
            break
        # BFS over `invoke` edges only, depth-limited, sanitiser-blocked
        visited: set[str] = {source_method}
        queue: deque[tuple[str, list[str]]] = deque([(source_method, [source_method])])
        found_for_source = False
        while queue and not found_for_source:
            node, trail = queue.popleft()
            if len(trail) > max_depth:
                continue
            if node in sink_method_set and node != source_method:
                # Build a path that ends at the sink call inside `node`
                sink_api, sink_line = sink_methods[node][0]
                path_nodes: list[PathNode] = []
                for i, n in enumerate(trail):
                    label = (
                        "source" if i == 0 else "sink" if i == len(trail) - 1 else "step"
                    )
                    pn = _make_path_node(graph, n, label)
                    path_nodes.append(pn)
                # Append a synthetic node for the sink-API call site
                path_nodes.append(
                    PathNode(
                        file=path_nodes[-1].file,
                        line=sink_line,
                        qualified_name=sink_api,
                        code=None,
                        kind="sink",
                    )
                )
                paths.append(
                    CandidatePath(
                        cwe=cwe,
                        source_node=source_method,
                        sink_node=sink_api,
                        nodes=path_nodes,
                        found_by="bfs-fallback",
                    )
                )
                found_for_source = True
                if len(paths) >= max_paths:
                    break
                continue
            for succ in graph.successors(node):
                if succ in visited:
                    continue
                if succ in sanitised_methods:
                    continue  # sanitised — taint dies
                # only follow internal methods (those with a kind attr emitted by JavaBackend)
                if not graph.nodes[succ].get("kind"):
                    continue
                visited.add(succ)
                queue.append((succ, [*trail, succ]))
    return paths


def find_all(
    graph: nx.DiGraph,
    specs_by_cwe: dict[str, list[Spec]],
    *,
    max_depth: int = 8,
    max_paths: int = MAX_PATHS_PER_CWE,
) -> dict[str, list[CandidatePath]]:
    out: dict[str, list[CandidatePath]] = {}
    for cwe, specs in specs_by_cwe.items():
        out[cwe] = find_paths_for_cwe(graph, specs, cwe, max_depth=max_depth, max_paths=max_paths)
    return out


__all__ = ["find_paths_for_cwe", "find_all", "MAX_PATHS_PER_CWE"]
