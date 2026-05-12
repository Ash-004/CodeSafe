"""Language-backend Protocol — multi-lang ready (Phase 2 ships Java only)."""
from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

import networkx as nx


@runtime_checkable
class LanguageBackend(Protocol):
    """Each language backend builds a callgraph + endpoint list from a repo root."""

    name: str

    def supports(self, repo_root: Path) -> bool: ...

    def analyse(self, repo_root: Path) -> "AnalysisResult": ...


class AnalysisResult:
    """Result of a backend run."""

    def __init__(
        self,
        graph: nx.DiGraph,
        raw_path: Path | None = None,
        elapsed_ms: int = 0,
    ) -> None:
        self.graph = graph
        self.raw_path = raw_path
        self.elapsed_ms = elapsed_ms

    @property
    def node_count(self) -> int:
        return self.graph.number_of_nodes()

    @property
    def edge_count(self) -> int:
        return self.graph.number_of_edges()


__all__ = ["LanguageBackend", "AnalysisResult"]
