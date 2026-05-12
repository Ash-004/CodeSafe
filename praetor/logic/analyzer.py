"""Per-endpoint business-logic agent.

One LLM tool-loop per endpoint, parallel (TaskGroup + Semaphore(4)).
Hard cap: 12 tool calls per agent, 60 s wallclock per endpoint.
"""
from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import networkx as nx

from praetor.core.models import Endpoint, Verdict
from praetor.llm.base import ChatMessage, LLMProvider, ProviderError
from praetor.logic.tools import LogicTools, tool_defs

DEFAULT_MAX_ITERS = 12
DEFAULT_PER_ENDPOINT_TIMEOUT_S = 60.0
DEFAULT_CONCURRENCY = 4

SYSTEM_PROMPT = """\
You audit a Java web app for BUSINESS-LOGIC flaws that taint analysis cannot see.

Flaw taxonomy you must check on each endpoint:
  - IDOR (Insecure Direct Object Reference): user A can fetch / modify user B's
    objects because the handler trusts an id from request without ownership check.
  - Missing authorization: endpoint mutates / reveals data without
    @PreAuthorize, role check, or session-tied predicate.
  - Workflow / state-machine bypass: caller skips a required prior step
    (e.g. POST /confirm before /pay).
  - Broken authentication: password reset that does not invalidate prior sessions,
    JWT validation that ignores algorithm, login that returns user info on bad creds.
  - Race conditions / TOCTOU: check-then-use on a mutable resource.
  - Price / quantity manipulation: server trusts a price/total field from request.
  - Mass assignment: request body bound to entity directly, exposing protected fields.
  - Cookie tampering: server reads role / user-id directly from a cookie value.

Process:
  1. Call lookup_endpoint OR get_code on the endpoint method.
  2. Call get_callees / get_dataflow to follow what the handler actually does.
  3. For ID-bearing parameters: check whether the handler ties them to the
     authenticated principal (look for SecurityContext, @AuthenticationPrincipal,
     userId == principal.id, or similar).
  4. Be strict: confidence ≥ 0.7 only if you can name the bypass step and
     a concrete attack scenario.
  5. Call `finish` exactly once to record the Verdict.

Caps: 12 tool calls max, 60 seconds wallclock. Use them deliberately.
"""


@dataclass
class LogicResult:
    endpoint: Endpoint
    verdict: Verdict
    tool_calls: list[tuple[str, dict[str, Any]]]


class LogicAnalyzer:
    def __init__(
        self,
        provider: LLMProvider,
        graph: nx.DiGraph,
        endpoints: list[Endpoint],
        repo_root: Path,
        *,
        max_iters: int = DEFAULT_MAX_ITERS,
        per_endpoint_timeout_s: float = DEFAULT_PER_ENDPOINT_TIMEOUT_S,
        concurrency: int = DEFAULT_CONCURRENCY,
    ) -> None:
        self.provider = provider
        self.graph = graph
        self.endpoints = endpoints
        self.repo_root = Path(repo_root)
        self.max_iters = max_iters
        self.per_endpoint_timeout_s = per_endpoint_timeout_s
        self._sem = asyncio.Semaphore(concurrency)
        self._tools = tool_defs()

    async def analyse_endpoint(self, endpoint: Endpoint) -> LogicResult:
        tools = LogicTools(graph=self.graph, endpoints=self.endpoints, repo_root=self.repo_root)
        messages = [
            ChatMessage(
                role="system",
                content=SYSTEM_PROMPT,
                cache_control={"type": "ephemeral"},
            ),
            ChatMessage(
                role="user",
                content=(
                    "Audit this endpoint for business-logic flaws.\n\n"
                    f"qualified_name : {endpoint.qualified_name}\n"
                    f"framework      : {endpoint.framework}\n"
                    f"http_method    : {endpoint.http_method or 'n/a'}\n"
                    f"path_template  : {endpoint.path_template or 'n/a'}\n"
                    f"file:line      : {endpoint.file}:{endpoint.line}\n"
                    f"auth annots    : {endpoint.auth or '(none)'}\n\n"
                    "Use the tools, then call `finish` with your Verdict."
                ),
            ),
        ]
        async with self._sem:
            try:
                await asyncio.wait_for(
                    self.provider.tool_loop(messages, self._tools, tools.execute, max_iters=self.max_iters),
                    timeout=self.per_endpoint_timeout_s,
                )
            except (ProviderError, TimeoutError, Exception):  # noqa: BLE001
                pass
        verdict = tools.verdict or Verdict(
            is_exploitable=False,
            confidence=0.0,
            severity="INFO",
            reasoning="Agent exhausted budget without calling finish.",
            attack_payload=None,
            deep_mode_used=False,
        )
        return LogicResult(endpoint=endpoint, verdict=verdict, tool_calls=tools.call_log)

    async def analyse_all(self, endpoints: Sequence[Endpoint] | None = None) -> list[LogicResult]:
        eps = list(endpoints) if endpoints is not None else list(self.endpoints)
        if not eps:
            return []
        async with asyncio.TaskGroup() as tg:
            tasks = [tg.create_task(self.analyse_endpoint(ep)) for ep in eps]
        return [t.result() for t in tasks]


__all__ = [
    "LogicAnalyzer",
    "LogicResult",
    "SYSTEM_PROMPT",
    "DEFAULT_MAX_ITERS",
    "DEFAULT_PER_ENDPOINT_TIMEOUT_S",
    "DEFAULT_CONCURRENCY",
]
