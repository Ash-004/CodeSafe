"""Per-path LLM verifier — accept / reject / hand to MCTSr branching."""
from __future__ import annotations

import asyncio
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

from praetor.core.models import CandidatePath, Verdict
from praetor.llm.base import LLMProvider, ProviderError
from praetor.verify.prompts import ProjectContext, build_messages

ACCEPT_THRESHOLD = 0.7
REJECT_THRESHOLD = 0.3
DEFAULT_CONCURRENCY = 8

Branch = Literal["accept", "reject", "needs_deep"]


@dataclass(frozen=True)
class VerifyResult:
    path: CandidatePath
    verdict: Verdict
    branch: Branch


def classify(verdict: Verdict, *, deep_mode: bool = False) -> Branch:
    """Decide what to do with a Verdict. --deep-mode forces every path through MCTSr."""
    if deep_mode:
        return "needs_deep"
    if verdict.confidence >= ACCEPT_THRESHOLD and verdict.is_exploitable:
        return "accept"
    if verdict.confidence <= REJECT_THRESHOLD or not verdict.is_exploitable:
        return "reject"
    return "needs_deep"


class Verifier:
    """Verify candidate paths in parallel, with bounded concurrency."""

    def __init__(
        self,
        provider: LLMProvider,
        project_ctx: ProjectContext,
        *,
        concurrency: int = DEFAULT_CONCURRENCY,
        deep_mode: bool = False,
    ) -> None:
        self.provider = provider
        self.project_ctx = project_ctx
        self.deep_mode = deep_mode
        self._sem = asyncio.Semaphore(concurrency)

    async def verify_path(self, path: CandidatePath) -> Verdict:
        messages = build_messages(self.project_ctx, path)
        async with self._sem:
            last_err: Exception | None = None
            for attempt in range(3):
                try:
                    result = await self.provider.generate_json(messages, Verdict)
                    break
                except (ProviderError, TimeoutError, Exception) as e:  # noqa: BLE001
                    last_err = e
                    await asyncio.sleep(2 ** attempt)  # 1, 2, 4 sec backoff
            else:
                return Verdict(
                    is_exploitable=False,
                    confidence=0.0,
                    severity="INFO",
                    reasoning=f"LLM call failed after 3 attempts: {type(last_err).__name__}",
                    attack_payload=None,
                    deep_mode_used=False,
                )
        if not isinstance(result, Verdict):
            return Verdict(
                is_exploitable=False,
                confidence=0.0,
                severity="INFO",
                reasoning="Invalid LLM response shape.",
                attack_payload=None,
                deep_mode_used=False,
            )
        return result

    async def verify_all(self, paths: Sequence[CandidatePath]) -> list[VerifyResult]:
        if not paths:
            return []
        async with asyncio.TaskGroup() as tg:
            tasks = [tg.create_task(self.verify_path(p)) for p in paths]
        out: list[VerifyResult] = []
        for path, task in zip(paths, tasks, strict=True):
            v = task.result()
            out.append(VerifyResult(path=path, verdict=v, branch=classify(v, deep_mode=self.deep_mode)))
        return out


def split_by_branch(results: Iterable[VerifyResult]) -> dict[Branch, list[VerifyResult]]:
    out: dict[Branch, list[VerifyResult]] = {"accept": [], "reject": [], "needs_deep": []}
    for r in results:
        out[r.branch].append(r)
    return out


__all__ = [
    "Verifier",
    "VerifyResult",
    "Branch",
    "classify",
    "split_by_branch",
    "ACCEPT_THRESHOLD",
    "REJECT_THRESHOLD",
    "DEFAULT_CONCURRENCY",
]
