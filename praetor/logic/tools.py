"""Six native tools handed to the business-logic agent.

The agent calls them via Anthropic ``tool_use`` (or Gemini ``function_call`` /
OpenAI ``tools``). All tools are read-only views over the Phase-2 callgraph,
endpoint list, and source tree. ``finish`` terminates the loop with a Verdict.
"""
from __future__ import annotations

from collections.abc import Iterable
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import networkx as nx

from praetor.core.models import CandidatePath, Endpoint, PathNode, Verdict
from praetor.llm.base import ToolDef

CONTEXT_LINES = 10
MAX_DATAFLOW_HOPS = 12


# ---- Tool schemas (handed to the model) ------------------------------------


def tool_defs() -> list[ToolDef]:
    return [
        ToolDef(
            name="get_code",
            description=(
                "Read source code around a method or class node. "
                "Returns ±10 lines of code with line numbers."
            ),
            input_schema={
                "type": "object",
                "properties": {"node_id": {"type": "string", "description": "fully-qualified name + signature"}},
                "required": ["node_id"],
            },
        ),
        ToolDef(
            name="get_callers",
            description=(
                "List endpoints that (transitively) call this method. "
                "Useful to know which HTTP routes reach a sensitive function."
            ),
            input_schema={
                "type": "object",
                "properties": {"node_id": {"type": "string"}},
                "required": ["node_id"],
            },
        ),
        ToolDef(
            name="get_callees",
            description="List methods that this method directly calls.",
            input_schema={
                "type": "object",
                "properties": {"node_id": {"type": "string"}},
                "required": ["node_id"],
            },
        ),
        ToolDef(
            name="lookup_endpoint",
            description=(
                "Look up an endpoint by HTTP path template OR by qualified method name. "
                "Returns framework, method, file, line, auth annotations."
            ),
            input_schema={
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
        ),
        ToolDef(
            name="get_dataflow",
            description=(
                "BFS over the call graph from `from_node` to `to_node`. "
                "Returns the path of node ids if reachable, else empty."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "from_node": {"type": "string"},
                    "to_node": {"type": "string"},
                },
                "required": ["from_node", "to_node"],
            },
        ),
        ToolDef(
            name="finish",
            description=(
                "Terminate the agent with the final Verdict. Call exactly once. "
                "Set is_exploitable, confidence (0..1), severity "
                "(CRITICAL/HIGH/MEDIUM/LOW/INFO), reasoning, and attack_payload."
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "is_exploitable": {"type": "boolean"},
                    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                    "severity": {"type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]},
                    "reasoning": {"type": "string"},
                    "attack_payload": {"type": "string", "description": "Concrete attack payload, or empty string if not exploitable."},
                },
                "required": ["is_exploitable", "confidence", "severity", "reasoning"],
            },
        ),
    ]


# ---- Stateful executor ------------------------------------------------------


@dataclass
class LogicTools:
    """Bound to one scan: graph + endpoints + repo root. Per-agent verdict state."""
    graph: nx.DiGraph
    endpoints: list[Endpoint]
    repo_root: Path
    verdict: Verdict | None = None
    call_log: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    async def execute(self, name: str, args: dict[str, Any]) -> Any:
        """Tool-loop dispatcher."""
        self.call_log.append((name, args))
        try:
            if name == "get_code":
                return self._get_code(args["node_id"])
            if name == "get_callers":
                return self._get_callers(args["node_id"])
            if name == "get_callees":
                return self._get_callees(args["node_id"])
            if name == "lookup_endpoint":
                return self._lookup_endpoint(args["query"])
            if name == "get_dataflow":
                return self._get_dataflow(args["from_node"], args["to_node"])
            if name == "finish":
                self.verdict = self._verdict_from_args(args)
                return {"status": "ok", "verdict_recorded": True}
        except Exception as e:  # noqa: BLE001
            return {"error": str(e), "tool": name}
        return {"error": f"unknown tool {name!r}"}

    # ---- tool implementations ----

    def _get_code(self, node_id: str) -> dict[str, Any]:
        attrs = self.graph.nodes.get(node_id) or {}
        if not attrs.get("kind"):
            return {"error": f"node {node_id!r} not in repo (external API)"}
        file = attrs.get("file", "")
        line = attrs.get("line", -1)
        snippet = self._read_snippet(file, line)
        return {"node_id": node_id, "file": file, "line": line, "code": snippet}

    def _get_callers(self, node_id: str) -> dict[str, Any]:
        if node_id not in self.graph:
            return {"error": f"node {node_id!r} unknown"}
        # Direct callers only — agent can recurse via further get_callers calls.
        callers = sorted(
            {
                src for src, _, ed in self.graph.in_edges(node_id, data=True)
                if ed.get("kind") == "invoke"
            }
        )
        # Map any caller that is itself an endpoint method.
        ep_index = self._endpoint_index()
        endpoint_callers = [ep_index[c].model_dump() for c in callers if c in ep_index]
        return {
            "node_id": node_id,
            "callers": callers,
            "endpoint_callers": endpoint_callers,
        }

    def _get_callees(self, node_id: str) -> dict[str, Any]:
        if node_id not in self.graph:
            return {"error": f"node {node_id!r} unknown"}
        callees = sorted(
            {
                dst for _, dst, ed in self.graph.out_edges(node_id, data=True)
                if ed.get("kind") == "invoke"
            }
        )
        return {"node_id": node_id, "callees": callees}

    def _lookup_endpoint(self, query: str) -> dict[str, Any]:
        q = query.strip()
        for ep in self.endpoints:
            if ep.path_template == q or ep.qualified_name == q or ep.qualified_name.endswith(q):
                return {"endpoint": ep.model_dump()}
        # fallback: substring
        for ep in self.endpoints:
            if q in ep.qualified_name or (ep.path_template and q in ep.path_template):
                return {"endpoint": ep.model_dump(), "match": "substring"}
        return {"endpoint": None, "tried": q}

    def _get_dataflow(self, from_node: str, to_node: str) -> dict[str, Any]:
        if from_node not in self.graph or to_node not in self.graph:
            return {"reachable": False, "missing_nodes": True}
        # BFS over invoke edges only, depth-capped.
        visited: set[str] = {from_node}
        queue: deque[tuple[str, list[str]]] = deque([(from_node, [from_node])])
        while queue:
            node, trail = queue.popleft()
            if len(trail) > MAX_DATAFLOW_HOPS:
                continue
            if node == to_node and len(trail) > 1:
                return {"reachable": True, "path": trail}
            for _src, dst, ed in self.graph.out_edges(node, data=True):
                if ed.get("kind") != "invoke" or dst in visited:
                    continue
                visited.add(dst)
                queue.append((dst, [*trail, dst]))
        return {"reachable": False, "path": []}

    @staticmethod
    def _verdict_from_args(args: dict[str, Any]) -> Verdict:
        sev_in = (args.get("severity") or "INFO").upper()
        sev = sev_in if sev_in in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} else "INFO"
        conf = float(args.get("confidence", 0.0))
        conf = max(0.0, min(1.0, conf))
        return Verdict(
            is_exploitable=bool(args.get("is_exploitable", False)),
            confidence=conf,
            severity=sev,  # type: ignore[arg-type]
            reasoning=str(args.get("reasoning", "")),
            attack_payload=args.get("attack_payload"),
            deep_mode_used=False,
        )

    # ---- helpers ----

    def _endpoint_index(self) -> dict[str, Endpoint]:
        return {ep.qualified_name: ep for ep in self.endpoints}

    def _read_snippet(self, file: str, line: int, span: int = CONTEXT_LINES) -> str:
        if not file or line <= 0:
            return ""
        full = self.repo_root / file
        if not full.exists() or not full.is_file():
            return ""
        try:
            text = full.read_text(errors="replace").splitlines()
        except OSError:
            return ""
        start = max(0, line - 1 - span)
        end = min(len(text), line + span)
        out: list[str] = []
        width = len(str(end))
        for i, content in enumerate(text[start:end], start=start + 1):
            mark = " >" if i == line else "  "
            out.append(f"{mark}{i:>{width}}: {content}")
        return "\n".join(out)


def candidate_path_from_verdict(
    endpoint: Endpoint,
    verdict: Verdict,
    cwe: str = "CWE-285",
) -> CandidatePath:
    """Wrap an endpoint+verdict as a CandidatePath for the unified report pipeline."""
    return CandidatePath(
        cwe=cwe,
        source_node=endpoint.qualified_name,
        sink_node=endpoint.qualified_name,
        nodes=[
            PathNode(
                file=endpoint.file,
                line=endpoint.line,
                qualified_name=endpoint.qualified_name,
                code=verdict.attack_payload,
                kind="sink",
            )
        ],
        found_by="bfs-fallback",
    )


__all__ = [
    "LogicTools",
    "tool_defs",
    "candidate_path_from_verdict",
    "MAX_DATAFLOW_HOPS",
    "CONTEXT_LINES",
]
