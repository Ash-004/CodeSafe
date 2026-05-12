"""Phase 5 verifier tests with mocked provider."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from praetor.core.models import CandidatePath, PathNode, Verdict
from praetor.llm.base import ProviderError
from praetor.verify.prompts import ProjectContext
from praetor.verify.verifier import (
    ACCEPT_THRESHOLD,
    REJECT_THRESHOLD,
    Verifier,
    classify,
    split_by_branch,
)


def _ctx() -> ProjectContext:
    return ProjectContext(
        repo_root=Path("/tmp"),
        framework_hint="spring",
        dep_summary=[],
        file_tree=[],
        readme_excerpt="",
    )


def _path(idx: int = 0) -> CandidatePath:
    return CandidatePath(
        cwe="CWE-89",
        source_node=f"A.handle{idx}()",
        sink_node="java.sql.Statement.executeQuery(java.lang.String)",
        nodes=[
            PathNode(file="X.java", line=10, qualified_name=f"A.handle{idx}()", kind="source"),
            PathNode(file="X.java", line=30, qualified_name="A.runQuery()", kind="sink"),
        ],
        found_by="codeql",
    )


def _verdict(c: float, ex: bool = True) -> Verdict:
    return Verdict(
        is_exploitable=ex,
        confidence=c,
        severity="HIGH",
        reasoning="r",
        attack_payload="' OR 1=1",
        deep_mode_used=False,
    )


def test_classify_thresholds() -> None:
    assert classify(_verdict(0.95)) == "accept"
    assert classify(_verdict(0.7)) == "accept"
    assert classify(_verdict(0.5)) == "needs_deep"
    assert classify(_verdict(0.3)) == "reject"
    assert classify(_verdict(0.95, ex=False)) == "reject"
    assert classify(_verdict(0.95), deep_mode=True) == "needs_deep"


@pytest.mark.asyncio
async def test_verify_path_returns_verdict() -> None:
    inner: MagicMock = MagicMock()
    inner.name = "anthropic"
    inner.model = "opus"
    inner.generate_json = AsyncMock(return_value=_verdict(0.85))
    v = Verifier(inner, _ctx())
    out = await v.verify_path(_path())
    assert out.confidence == 0.85
    assert out.is_exploitable


@pytest.mark.asyncio
async def test_verify_path_provider_failure_returns_inconclusive() -> None:
    inner: MagicMock = MagicMock()
    inner.name = "anthropic"
    inner.model = "opus"
    inner.generate_json = AsyncMock(side_effect=ProviderError("boom"))
    v = Verifier(inner, _ctx())
    out = await v.verify_path(_path())
    assert out.confidence == 0.0
    assert out.is_exploitable is False
    assert "failed" in out.reasoning.lower()


@pytest.mark.asyncio
async def test_verify_all_runs_concurrently() -> None:
    inner: MagicMock = MagicMock()
    inner.name = "anthropic"
    inner.model = "opus"
    inner.generate_json = AsyncMock(side_effect=[_verdict(0.9), _verdict(0.5), _verdict(0.1)])
    v = Verifier(inner, _ctx(), concurrency=4)
    paths = [_path(i) for i in range(3)]
    results = await v.verify_all(paths)
    assert [r.branch for r in results] == ["accept", "needs_deep", "reject"]
    assert inner.generate_json.await_count == 3


def test_split_by_branch() -> None:
    from praetor.verify.verifier import VerifyResult
    r1 = VerifyResult(path=_path(0), verdict=_verdict(0.9), branch="accept")
    r2 = VerifyResult(path=_path(1), verdict=_verdict(0.5), branch="needs_deep")
    r3 = VerifyResult(path=_path(2), verdict=_verdict(0.1, False), branch="reject")
    by = split_by_branch([r1, r2, r3])
    assert len(by["accept"]) == 1
    assert len(by["needs_deep"]) == 1
    assert len(by["reject"]) == 1


def test_thresholds_are_documented() -> None:
    assert ACCEPT_THRESHOLD == 0.7
    assert REJECT_THRESHOLD == 0.3
