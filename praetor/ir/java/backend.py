"""Java backend — invoke praetor-emit jar, parse JSON, build networkx.DiGraph."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

import networkx as nx

from praetor.ir.base import AnalysisResult


# Resolve jar path: env override > sibling tools/ dir > CWD lookup.
def _default_jar_path() -> Path:
    env = os.environ.get("PRAETOR_EMIT_JAR")
    if env:
        return Path(env)
    here = Path(__file__).resolve()
    # praetor/praetor/ir/java/backend.py → up to praetor/tools/openrewrite-recipe/emit/target/...
    candidate = here.parents[3] / "tools" / "openrewrite-recipe" / "emit" / "target" / "praetor-emit-0.1.0.jar"
    return candidate


def _default_java() -> str:
    return os.environ.get("PRAETOR_JAVA", "/opt/homebrew/opt/openjdk@17/bin/java")


class JavaBackend:
    """Build a Java callgraph by shelling to praetor-emit jar."""

    name = "java"

    def __init__(
        self,
        jar_path: Path | None = None,
        java_bin: str | None = None,
        timeout_s: int = 600,
    ) -> None:
        self.jar_path = jar_path or _default_jar_path()
        self.java_bin = java_bin or _default_java()
        self.timeout_s = timeout_s

    def supports(self, repo_root: Path) -> bool:
        return next(repo_root.rglob("*.java"), None) is not None

    def analyse(self, repo_root: Path) -> AnalysisResult:
        if not self.jar_path.exists():
            raise FileNotFoundError(
                f"praetor-emit jar not found at {self.jar_path}. "
                "Build it via `mvn -B clean package -DskipTests` in tools/openrewrite-recipe/emit/."
            )
        repo = Path(repo_root).resolve()
        with tempfile.NamedTemporaryFile("w", suffix=".cg.json", delete=False) as tmp:
            out_path = Path(tmp.name)
        t0 = time.monotonic()
        try:
            subprocess.run(
                [self.java_bin, "-jar", str(self.jar_path), str(repo), str(out_path)],
                check=True,
                timeout=self.timeout_s,
                capture_output=True,
            )
            payload = json.loads(out_path.read_text())
        finally:
            try:
                out_path.unlink(missing_ok=True)
            except Exception:  # noqa: BLE001
                pass
        graph = self._build_graph(payload)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return AnalysisResult(graph=graph, elapsed_ms=elapsed_ms)

    @staticmethod
    def _build_graph(payload: dict[str, Any]) -> nx.DiGraph:
        g = nx.DiGraph()
        for node in payload.get("nodes", []):
            fqn = node.get("fqn") or node.get("name")
            if not fqn:
                continue
            g.add_node(
                fqn,
                file=node.get("file", ""),
                line=node.get("line", -1),
                signature=node.get("signature", ""),
                annotations=tuple(node.get("annotations") or []),
                kind=node.get("kind", "method"),
            )
        for edge in payload.get("edges", []):
            src = edge.get("from")
            dst = edge.get("to")
            if not src or not dst:
                continue
            g.add_edge(src, dst, line=edge.get("line", -1), kind=edge.get("kind", "invoke"))
        return g


__all__ = ["JavaBackend"]
