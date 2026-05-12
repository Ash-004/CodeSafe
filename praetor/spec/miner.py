"""Spec mining — enumerate APIs from callgraph, batch + LLM-classify per (group × CWE)."""
from __future__ import annotations

import asyncio
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import networkx as nx

from praetor.core.models import Spec
from praetor.ir.java.pom import Dependency
from praetor.llm.base import LLMProvider, ProviderError  # noqa: F401
from praetor.spec.cache import SpecCache
from praetor.spec.prompts import (
    SpecBatchResponse,
    build_messages,
    supported_cwes,
)

# Default CWE set mined for every project. Override via config.
# Tier-1 taint-shaped (fits source→sink pipeline cleanly).
# Tier-2 pattern bugs (CWE-327/330/798/295/614) — emitted as sinks anyway;
#   Phase 5 LLM verifier filters noise.
DEFAULT_CWES: tuple[str, ...] = (
    # Taint-shaped (10)
    "CWE-89",   # SQL injection
    "CWE-22",   # Path traversal
    "CWE-78",   # OS command injection
    "CWE-79",   # XSS (server-rendered)
    "CWE-918",  # SSRF
    "CWE-502",  # Deserialization
    "CWE-611",  # XXE
    "CWE-94",   # Code injection
    "CWE-90",   # LDAP injection
    "CWE-643",  # XPath injection
    # Taint-shaped (5 more)
    "CWE-917",  # JNDI / EL injection (Log4Shell-class)
    "CWE-601",  # Open redirect
    "CWE-93",   # HTTP header injection / response splitting
    "CWE-1336", # Server-side template injection
    "CWE-434",  # Unrestricted file upload
    # Pattern bugs (5)
    "CWE-327",  # Broken/risky crypto algorithm
    "CWE-330",  # Insufficient randomness for security
    "CWE-798",  # Hard-coded credentials (literal-arg subset)
    "CWE-295",  # Improper certificate validation
    "CWE-614",  # Sensitive cookie without Secure flag
)


@dataclass(frozen=True)
class GroupKey:
    """Cache-line identity for a batch of mined specs."""
    artifact: str
    version: str

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return f"{self.artifact}:{self.version}"


def detect_project_packages(graph: nx.DiGraph, depth: int = 2) -> set[str]:
    """Top-`depth` packages of nodes defined in this project (the source repo).

    Only considers nodes that JavaBackend explicitly added (have a `kind` attr).
    Bare edge-endpoints auto-added by networkx are skipped — those are external.
    """
    pkgs: set[str] = set()
    for fqn, attrs in graph.nodes(data=True):
        if not fqn or fqn.startswith("?"):
            continue
        if not attrs.get("kind"):  # auto-added external endpoint
            continue
        parts = fqn.split("(", 1)[0].split(".")
        if len(parts) >= depth + 1:  # +1 because last part is class/method
            pkgs.add(".".join(parts[:depth]))
    return pkgs


def _owner_fqn(dst: str) -> str | None:
    """`com.foo.Bar.baz(int)` → `com.foo.Bar`."""
    before_paren = dst.split("(", 1)[0]
    if "." not in before_paren or before_paren.startswith("?"):
        return None
    owner, _ = before_paren.rsplit(".", 1)
    return owner or None


def enumerate_external_apis(
    graph: nx.DiGraph,
    project_packages: Iterable[str] | None = None,
    group_depth: int = 3,
) -> dict[str, list[str]]:
    """Group external API call targets by top-`group_depth` package.

    External = invoke edge whose target was auto-added by networkx (no attrs set)
    AND whose owner package isn't one of project_packages.
    """
    project_pkgs = list(project_packages or [])
    apis_by_group: dict[str, set[str]] = defaultdict(set)
    for _src, dst, data in graph.edges(data=True):
        if data.get("kind") != "invoke":
            continue
        # Internal targets were emitted by JavaBackend → have a `kind` attr.
        # External targets are auto-added bare endpoints with no attrs.
        if graph.nodes[dst].get("kind"):
            continue
        owner = _owner_fqn(dst)
        if owner is None:
            continue
        if any(owner == p or owner.startswith(p + ".") for p in project_pkgs):
            continue
        parts = owner.split(".")
        if len(parts) < 2:
            continue
        group = ".".join(parts[:group_depth])
        apis_by_group[group].add(dst)
    return {g: sorted(s) for g, s in apis_by_group.items()}


def resolve_group_to_dep(group_pkg: str, deps: list[Dependency]) -> Dependency | None:
    """Best-guess match: the dep whose group:artifact best prefixes the package."""
    candidates: list[tuple[int, Dependency]] = []
    for d in deps:
        if group_pkg.startswith(d.group):
            score = len(d.group)
            if d.artifact in group_pkg:
                score += len(d.artifact)
            candidates.append((score, d))
    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0], reverse=True)
    return candidates[0][1]


def chunk(items: list[str], size: int) -> list[list[str]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


class Miner:
    """Orchestrate batched LLM spec-mining with caching."""

    def __init__(
        self,
        provider: LLMProvider,
        cache: SpecCache,
        cwes: tuple[str, ...] = DEFAULT_CWES,
        batch_size: int = 50,
        concurrency: int = 4,
    ) -> None:
        unknown = [c for c in cwes if c not in supported_cwes()]
        if unknown:
            raise KeyError(f"Unsupported CWE(s): {unknown}; supported: {supported_cwes()}")
        self.provider = provider
        self.cache = cache
        self.cwes = cwes
        self.batch_size = batch_size
        self._sem = asyncio.Semaphore(concurrency)

    PER_CALL_TIMEOUT_S: float = 60.0

    async def mine_batch(self, cwe: str, apis: list[str]) -> list[Spec]:
        """One LLM call for one CWE on up to `batch_size` APIs.

        Any LLM-side failure (ProviderError, malformed JSON, schema mismatch,
        timeout) → empty list. Never crashes the surrounding mine_repo loop.
        """
        if not apis:
            return []
        messages = build_messages(cwe, apis)
        async with self._sem:
            try:
                resp = await asyncio.wait_for(
                    self.provider.generate_json(messages, SpecBatchResponse),
                    timeout=self.PER_CALL_TIMEOUT_S,
                )
            except (ProviderError, TimeoutError, Exception):  # noqa: BLE001
                return []
        if not isinstance(resp, SpecBatchResponse):
            return []
        # Filter: only return specs whose api was in the batch (model can't invent)
        api_set = set(apis)
        kept = SpecBatchResponse(specs=[m for m in resp.specs if m.api in api_set])
        return kept.to_specs(cwe)

    async def mine_group(
        self,
        artifact: str,
        version: str,
        apis: list[str],
    ) -> dict[str, list[Spec]]:
        """Mine all CWEs for one (artifact, version, apis). Cache per CWE."""
        out: dict[str, list[Spec]] = {}
        for cwe in self.cwes:
            cached = await self.cache.get(artifact, version, cwe)
            if cached is not None:
                self.cache._hits += 1
                out[cwe] = cached
                continue
            self.cache._misses += 1
            collected: list[Spec] = []
            for batch in chunk(apis, self.batch_size):
                collected.extend(await self.mine_batch(cwe, batch))
            await self.cache.put(artifact, version, cwe, collected)
            out[cwe] = collected
        return out

    async def mine_repo(
        self,
        graph: nx.DiGraph,
        deps: list[Dependency],
        project_packages: set[str] | None = None,
    ) -> dict[str, dict[str, list[Spec]]]:
        """End-to-end: graph → external APIs → per-group cache lookup or LLM mine."""
        pkgs = project_packages or detect_project_packages(graph)
        apis_by_group = enumerate_external_apis(graph, pkgs)
        out: dict[str, dict[str, list[Spec]]] = {}
        for group_pkg, apis in apis_by_group.items():
            dep = resolve_group_to_dep(group_pkg, deps)
            artifact = (
                f"{dep.group}:{dep.artifact}" if dep else group_pkg
            )
            version = dep.version if (dep and dep.version) else "unknown"
            out[group_pkg] = await self.mine_group(artifact, version, apis)
        return out


__all__ = [
    "DEFAULT_CWES",
    "Miner",
    "GroupKey",
    "detect_project_packages",
    "enumerate_external_apis",
    "resolve_group_to_dep",
    "chunk",
]
