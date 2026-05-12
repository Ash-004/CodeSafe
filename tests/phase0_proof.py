"""Phase 0 proof: load SARIF → CandidatePath; build trivial graph; emit summary.

OpenRewrite JSON loading is stubbed — Phase 0.3 only validated compile;
real visitor emits {nodes, edges, annotations} in Phase 2.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import networkx as nx

ROOT = Path(__file__).resolve().parent.parent
SARIF = ROOT / "benchmarks" / "vulnado" / "vulnado-sqli.sarif"


@dataclass
class CandidatePath:
    rule_id: str
    file: str
    line: int
    message: str
    source: dict[str, Any] = field(default_factory=dict)
    sink: dict[str, Any] = field(default_factory=dict)


def load_sarif(path: Path) -> list[CandidatePath]:
    sarif = json.loads(path.read_text())
    paths: list[CandidatePath] = []
    for run in sarif.get("runs", []):
        for r in run.get("results", []):
            loc = r.get("locations", [{}])[0].get("physicalLocation", {})
            paths.append(
                CandidatePath(
                    rule_id=r.get("ruleId", "?"),
                    file=loc.get("artifactLocation", {}).get("uri", "?"),
                    line=loc.get("region", {}).get("startLine", -1),
                    message=r.get("message", {}).get("text", ""),
                    sink={"file": loc.get("artifactLocation", {}).get("uri"), "line": loc.get("region", {}).get("startLine")},
                )
            )
    return paths


def build_trivial_graph(paths: list[CandidatePath]) -> nx.DiGraph:
    g = nx.DiGraph()
    for p in paths:
        node_id = f"{p.file}:{p.line}"
        g.add_node(node_id, rule=p.rule_id, kind="sink")
    return g


def main() -> int:
    if not SARIF.exists():
        print(f"FAIL: SARIF not found at {SARIF}")
        return 1

    paths = load_sarif(SARIF)
    g = build_trivial_graph(paths)

    print(f"Phase 0 Python proof")
    print(f"  SARIF              : {SARIF.relative_to(ROOT)}")
    print(f"  CandidatePath count: {len(paths)}")
    print(f"  Graph nodes        : {g.number_of_nodes()}")
    print(f"  Graph edges        : {g.number_of_edges()}")
    print()
    for p in paths:
        print(f"  -> {p.rule_id} :: {p.file}:{p.line}")
        print(f"     msg: {p.message[:120]}")

    if not paths:
        print("FAIL: zero candidate paths from SARIF")
        return 1
    print("\nPhase 0 proof: GREEN")
    return 0


if __name__ == "__main__":
    sys.exit(main())
