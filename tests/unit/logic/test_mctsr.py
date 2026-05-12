"""Phase 5b MCTSr tests with mocked provider."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from praetor.core.cache import Cache
from praetor.core.models import CandidatePath, PathNode, Verdict
from praetor.llm.base import ProviderError
from praetor.logic.mctsr import (
    CandidateVerdict,
    ExpansionResponse,
    MCTSr,
    MCTSrConfig,
    Node,
    backprop,
    code_evidence,
    reward,
    select,
)


def _path() -> CandidatePath:
    return CandidatePath(
        cwe="CWE-89",
        source_node="A.h()",
        sink_node="java.sql.Statement.executeQuery(java.lang.String)",
        nodes=[
            PathNode(file="A.java", line=1, qualified_name="A.h()", kind="source"),
            PathNode(file="A.java", line=10, qualified_name="java.sql.Statement.executeQuery(java.lang.String)", kind="sink"),
        ],
        found_by="codeql",
    )


def _seed_verdict(c: float = 0.5) -> Verdict:
    return Verdict(
        is_exploitable=True,
        confidence=c,
        severity="HIGH",
        reasoning="seed",
        attack_payload="' OR 1=1",
        deep_mode_used=False,
    )


def test_code_evidence_full_match() -> None:
    assert code_evidence("' OR 1=1", "stmt.executeQuery(\"' OR 1=1\")") == 1.0


def test_code_evidence_partial_prefix() -> None:
    long = "very-long-payload-string"
    src = "x " + long[:12] + " other"
    assert code_evidence(long, src) == 0.5


def test_code_evidence_none() -> None:
    assert code_evidence(None, "anything") == 0.0
    assert code_evidence("nope", "elsewhere") == 0.0


def test_reward_mix() -> None:
    cv = CandidateVerdict(is_exploitable=True, confidence=0.9, severity="HIGH", reasoning="", attack_payload="x", prior=0.5)
    r = reward(cv, "x is in here")
    assert pytest.approx(r, abs=1e-6) == 0.6 * 0.9 + 0.4 * 1.0


def test_select_picks_high_prior_when_visits_zero() -> None:
    root = Node(verdict=None)
    a = Node(verdict=CandidateVerdict(is_exploitable=False, confidence=0.5, severity="LOW", reasoning="", attack_payload=None, prior=0.1), parent=root)
    b = Node(verdict=CandidateVerdict(is_exploitable=True, confidence=0.5, severity="HIGH", reasoning="", attack_payload=None, prior=0.9), parent=root)
    root.children = [a, b]
    leaf = select(root, c_puct=1.5)
    assert leaf is b


def test_backprop_updates_chain() -> None:
    root = Node(verdict=None)
    a = Node(verdict=CandidateVerdict(is_exploitable=True, confidence=0.5, severity="HIGH", reasoning="", attack_payload=None, prior=0.5), parent=root)
    root.children = [a]
    backprop(a, 0.8)
    assert a.visits == 1
    assert root.visits == 1
    assert a.value_sum == 0.8


@pytest.mark.asyncio
async def test_resolve_returns_seed_when_provider_fails(tmp_path: Path) -> None:
    inner: MagicMock = MagicMock()
    inner.name = "anthropic"
    inner.model = "opus"
    inner.generate_json = AsyncMock(side_effect=ProviderError("boom"))
    cache = Cache(tmp_path / "m.db")
    await cache.open()
    try:
        m = MCTSr(inner, cache=cache, config=MCTSrConfig(sim_budget=4, wallclock_s=10, dollar_budget=0.10))
        out = await m.resolve(_path(), function_source="...", seed_verdict=_seed_verdict(0.5))
        assert out.deep_mode_used is True
        assert out.confidence == 0.5  # fell back to seed
    finally:
        await cache.close()


@pytest.mark.asyncio
async def test_resolve_picks_best_visited_child(tmp_path: Path) -> None:
    inner: MagicMock = MagicMock()
    inner.name = "anthropic"
    inner.model = "opus"
    # Each expansion call returns 4 children with varying confidence + an attack payload
    # that DOES appear in the function source for the high-conf one (boosts code_evidence).
    function_source = "stmt.executeQuery(\"' OR 1=1\")"

    high = CandidateVerdict(is_exploitable=True, confidence=0.95, severity="HIGH", reasoning="real", attack_payload="' OR 1=1", prior=0.7)
    mid = CandidateVerdict(is_exploitable=True, confidence=0.6, severity="MEDIUM", reasoning="maybe", attack_payload="not-in-src", prior=0.5)
    low1 = CandidateVerdict(is_exploitable=False, confidence=0.2, severity="INFO", reasoning="nope", attack_payload=None, prior=0.2)
    low2 = CandidateVerdict(is_exploitable=False, confidence=0.1, severity="INFO", reasoning="nope2", attack_payload=None, prior=0.1)

    inner.generate_json = AsyncMock(return_value=ExpansionResponse(children=[high, mid, low1, low2]))

    cache = Cache(tmp_path / "m.db")
    await cache.open()
    try:
        m = MCTSr(inner, cache=cache, config=MCTSrConfig(sim_budget=8, depth_cap=2, wallclock_s=5, dollar_budget=1.0))
        out = await m.resolve(_path(), function_source=function_source, seed_verdict=_seed_verdict(0.5))
        assert out.deep_mode_used is True
        # High child has reward = 0.6*0.95 + 0.4*1.0 = 0.97 → wins selection
        assert out.confidence == 0.95
        assert out.is_exploitable is True
    finally:
        await cache.close()


@pytest.mark.asyncio
async def test_resolve_caches_result(tmp_path: Path) -> None:
    inner: MagicMock = MagicMock()
    inner.name = "anthropic"
    inner.model = "opus"
    cv = CandidateVerdict(is_exploitable=True, confidence=0.9, severity="HIGH", reasoning="r", attack_payload="x", prior=0.8)
    inner.generate_json = AsyncMock(return_value=ExpansionResponse(children=[cv]))
    cache = Cache(tmp_path / "m.db")
    await cache.open()
    try:
        m = MCTSr(inner, cache=cache, config=MCTSrConfig(sim_budget=2, depth_cap=2, wallclock_s=5, dollar_budget=1.0))
        first = await m.resolve(_path(), function_source="abc x def", seed_verdict=_seed_verdict(0.5))
        second = await m.resolve(_path(), function_source="abc x def", seed_verdict=_seed_verdict(0.5))
        assert first.model_dump() == second.model_dump()
        # Second call should hit cache → no further expansions
        assert inner.generate_json.await_count <= 2
    finally:
        await cache.close()
