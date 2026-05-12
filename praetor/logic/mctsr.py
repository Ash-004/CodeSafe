"""Refined MCTSr (Monte Carlo Tree Self-Refine) — deep-mode resolver.

Use behind ``--deep-mode`` or for verifier mid-confidence (0.3 < c < 0.7) cases.

Selection:    PUCT with LLM prior (c_puct=1.5).
Expansion:    one LLM batch call → 4 alternative child verdicts with priors.
Simulation:   parallel rollouts via ``asyncio.gather`` (depth-cap=4).
Reward:       0.6 * llm_verdict_confidence + 0.4 * code_evidence_signal
              (substring match of attack payload in candidate function source).
Backprop:     standard UCT update + virtual-loss for parallelism.
Caps:         16 sims, depth 4, 120 s wallclock, $0.50 budget.
Memo:         SQLite cache keyed (vuln_type, sha256(function_source)).
"""
from __future__ import annotations

import asyncio
import hashlib
import math
import time
from dataclasses import dataclass, field

from pydantic import BaseModel, Field

from praetor.core.cache import Cache
from praetor.core.models import CandidatePath, Verdict
from praetor.llm.base import ChatMessage, LLMProvider, ProviderError

C_PUCT = 1.5
DEFAULT_SIM_BUDGET = 16
DEFAULT_DEPTH_CAP = 4
DEFAULT_WALLCLOCK_S = 120.0
DEFAULT_DOLLAR_BUDGET = 0.50
DEFAULT_CHILDREN_PER_EXPANSION = 4
# Cost estimate: opus 4.x ~ $15/M input + $75/M output (worst-case). Use 1c per call as a coarse cap.
COST_PER_CALL_USD = 0.01


# ---- Schemas the LLM is asked to produce ------------------------------------


class CandidateVerdict(BaseModel):
    """One alternative verdict the model proposes during expansion."""
    is_exploitable: bool
    confidence: float = Field(ge=0.0, le=1.0)
    severity: str
    reasoning: str
    attack_payload: str | None = None
    prior: float = Field(ge=0.0, le=1.0)


class ExpansionResponse(BaseModel):
    """LLM expansion call — proposes K alternative child verdicts."""
    children: list[CandidateVerdict] = Field(default_factory=list)


# ---- Tree -------------------------------------------------------------------


@dataclass
class Node:
    verdict: CandidateVerdict | None  # None for the root sentinel
    parent: "Node | None" = None
    children: list["Node"] = field(default_factory=list)
    visits: int = 0
    value_sum: float = 0.0
    virtual_losses: int = 0

    @property
    def Q(self) -> float:
        eff = self.visits + self.virtual_losses
        return self.value_sum / eff if eff > 0 else 0.0

    @property
    def prior(self) -> float:
        return self.verdict.prior if self.verdict else 1.0


# ---- Configuration ---------------------------------------------------------


@dataclass(frozen=True)
class MCTSrConfig:
    sim_budget: int = DEFAULT_SIM_BUDGET
    depth_cap: int = DEFAULT_DEPTH_CAP
    wallclock_s: float = DEFAULT_WALLCLOCK_S
    dollar_budget: float = DEFAULT_DOLLAR_BUDGET
    children_per_expansion: int = DEFAULT_CHILDREN_PER_EXPANSION
    c_puct: float = C_PUCT


# ---- Helpers ---------------------------------------------------------------


def code_evidence(attack_payload: str | None, function_source: str) -> float:
    """Deterministic signal: 1.0 if the proposed payload's substring appears in source.

    Lenient: lowercase + strip; partial credit (0.5) for any shared 12-char substring.
    """
    if not attack_payload:
        return 0.0
    needle = attack_payload.strip().lower()
    haystack = function_source.lower()
    if not needle:
        return 0.0
    if needle in haystack:
        return 1.0
    if len(needle) >= 12 and needle[:12] in haystack:
        return 0.5
    return 0.0


def reward(v: CandidateVerdict, function_source: str) -> float:
    return 0.6 * v.confidence + 0.4 * code_evidence(v.attack_payload, function_source)


def _hash_key(cwe: str, function_source: str) -> str:
    h = hashlib.sha256(function_source.encode("utf-8")).hexdigest()
    return f"{cwe}::{h}"


# ---- Selection / expansion / simulation ------------------------------------


def select(node: Node, c_puct: float) -> Node:
    """Walk tree to a leaf using PUCT."""
    while node.children:
        parent_visits = max(node.visits + node.virtual_losses, 1)
        best, best_score = None, -float("inf")
        for ch in node.children:
            n_eff = ch.visits + ch.virtual_losses
            score = ch.Q + c_puct * ch.prior * math.sqrt(parent_visits) / (1 + n_eff)
            if score > best_score:
                best_score, best = score, ch
        node = best  # type: ignore[assignment]
    return node


def backprop(leaf: Node, value: float) -> None:
    n: Node | None = leaf
    while n is not None:
        n.visits += 1
        n.value_sum += value
        if n.virtual_losses > 0:
            n.virtual_losses -= 1
        n = n.parent


# ---- The runner ------------------------------------------------------------


class MCTSr:
    def __init__(
        self,
        provider: LLMProvider,
        cache: Cache | None = None,
        config: MCTSrConfig | None = None,
    ) -> None:
        self.provider = provider
        self.cache = cache
        self.config = config or MCTSrConfig()

    async def resolve(
        self,
        path: CandidatePath,
        function_source: str,
        seed_verdict: Verdict | None = None,
    ) -> Verdict:
        """Return the refined Verdict; falls back to seed if budget exhausts before any sim."""
        memo_key = _hash_key(path.cwe, function_source)
        if self.cache is not None:
            hit = await self.cache.get_llm(memo_key)
            if hit is not None:
                return Verdict.model_validate_json(hit["response"])

        # Root is the empty decision. Expansion populates children from LLM proposals.
        # The seed verdict (if any) is fed into the expansion prompt as "current
        # verdict to refine OR refute" — not as a tree node, otherwise PUCT
        # selection biases away from exploring alternatives.
        root = Node(verdict=None)
        self._seed_for_prompt = seed_verdict

        deadline = time.monotonic() + self.config.wallclock_s
        spent = 0.0
        sims = 0
        while (
            sims < self.config.sim_budget
            and time.monotonic() < deadline
            and spent < self.config.dollar_budget
        ):
            leaf = select(root, self.config.c_puct)
            depth = self._depth(leaf)
            if depth >= self.config.depth_cap:
                # Re-roll at this leaf
                value = reward(leaf.verdict, function_source) if leaf.verdict else 0.0
                backprop(leaf, value)
                sims += 1
                continue

            try:
                children = await self._expand(leaf, path, function_source)
                spent += COST_PER_CALL_USD
            except ProviderError:
                break

            if not children:
                value = reward(leaf.verdict, function_source) if leaf.verdict else 0.0
                backprop(leaf, value)
                sims += 1
                continue

            # Add virtual loss to discourage other selectors from this leaf during parallel sims
            for ch in children:
                ch.virtual_losses += 1

            try:
                values = await asyncio.gather(
                    *[
                        self._simulate(ch, function_source)
                        for ch in children
                    ],
                    return_exceptions=True,
                )
            except Exception:  # noqa: BLE001
                values = [reward(c.verdict, function_source) if c.verdict else 0.0 for c in children]
            spent += COST_PER_CALL_USD * len(children)

            for ch, v in zip(children, values, strict=True):
                if isinstance(v, BaseException):
                    backprop(ch, 0.0)
                else:
                    backprop(ch, float(v))
                sims += 1

        best_child = self._best(root)
        final = self._to_verdict(best_child, seed_verdict)
        if self.cache is not None:
            await self.cache.put_llm(
                memo_key,
                final.model_dump_json(),
                provider="mctsr",
                model=self.provider.model,
            )
        return final

    # ---- internals ----

    @staticmethod
    def _depth(node: Node) -> int:
        d = 0
        n = node
        while n.parent is not None:
            d += 1
            n = n.parent
        return d

    async def _expand(
        self,
        leaf: Node,
        path: CandidatePath,
        function_source: str,
    ) -> list[Node]:
        # Use the leaf's verdict if present, otherwise fall back to the
        # scan-level seed for the root expansion call.
        seed: CandidateVerdict | Verdict | None = leaf.verdict or getattr(self, "_seed_for_prompt", None)
        seed_block = ""
        if seed is not None:
            seed_block = (
                f"Current verdict (refine OR refute):\n"
                f"  is_exploitable={seed.is_exploitable}\n"
                f"  confidence={seed.confidence}\n"
                f"  attack_payload={seed.attack_payload!r}\n"
                f"  reasoning={seed.reasoning}\n"
            )
        messages = [
            ChatMessage(
                role="system",
                content=(
                    "You are running a Monte Carlo tree refinement on a SAST verdict. "
                    "Propose alternative verdicts that explore different exploitability "
                    "assumptions or attack vectors. Be diverse: include at least one "
                    "more pessimistic and one more optimistic alternative. "
                    "Each alternative gets a `prior` ∈ [0, 1] representing your confidence "
                    "that this alternative is closer to truth than the seed."
                ),
            ),
            ChatMessage(
                role="user",
                content=(
                    f"CWE: {path.cwe}\n"
                    f"Sink: {path.sink_node}\n\n"
                    f"Function source:\n```\n{function_source[:4000]}\n```\n\n"
                    f"{seed_block}\n"
                    f"Propose {self.config.children_per_expansion} alternative verdicts."
                ),
            ),
        ]
        try:
            resp = await self.provider.generate_json(messages, ExpansionResponse)
        except ProviderError:
            return []
        if not isinstance(resp, ExpansionResponse) or not resp.children:
            return []
        children = []
        for v in resp.children[: self.config.children_per_expansion]:
            n = Node(verdict=v, parent=leaf)
            leaf.children.append(n)
            children.append(n)
        return children

    async def _simulate(self, node: Node, function_source: str) -> float:
        # Cheap, deterministic rollout: just compute reward from the candidate verdict.
        # Real impl could fire one more LLM call to "score" the verdict; we use a
        # mixed deterministic signal to keep $/scan bounded.
        if node.verdict is None:
            return 0.0
        return reward(node.verdict, function_source)

    @staticmethod
    def _best(root: Node) -> Node | None:
        if not root.children:
            return None
        # Robust child = highest visit count; tie-break by mean reward
        return max(root.children, key=lambda c: (c.visits, c.Q))

    def _to_verdict(self, best: Node | None, seed: Verdict | None) -> Verdict:
        if best is None or best.verdict is None:
            if seed is not None:
                return seed.model_copy(update={"deep_mode_used": True})
            return Verdict(
                is_exploitable=False,
                confidence=0.0,
                severity="INFO",
                reasoning="MCTSr exhausted budget without an expansion.",
                attack_payload=None,
                deep_mode_used=True,
            )
        v = best.verdict
        sev_in: str = (v.severity or "INFO").upper()
        sev: str = sev_in if sev_in in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} else "INFO"
        return Verdict(
            is_exploitable=v.is_exploitable,
            confidence=v.confidence,
            severity=sev,  # type: ignore[arg-type]
            reasoning=v.reasoning,
            attack_payload=v.attack_payload,
            deep_mode_used=True,
        )


__all__ = [
    "MCTSr",
    "MCTSrConfig",
    "Node",
    "CandidateVerdict",
    "ExpansionResponse",
    "code_evidence",
    "reward",
    "select",
    "backprop",
    "C_PUCT",
]
