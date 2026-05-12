"""IaC verifier — confirms HIGH/MEDIUM. LOW pass-through.

Reduces FP from Checkov on test-fixture / example IaC.
"""
from __future__ import annotations

from pydantic import BaseModel, Field

from praetor.iac.checkov_runner import CheckovHit
from praetor.llm.base import ChatMessage, LLMProvider, ProviderError


class IacVerdict(BaseModel):
    is_real: bool
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str = ""


_SYS = (
    "You audit Checkov IaC findings. For each hit you decide whether the matched resource is "
    "a real production-impacting misconfig OR a test fixture / sample / documentation example / "
    "intentionally permissive dev-only config. Be strict: only mark is_real=true when the resource "
    "would actually be deployed to production based on file path, surrounding code, and CI hints."
)


async def verify_hit(provider: LLMProvider, hit: CheckovHit, file_excerpt: str = "") -> IacVerdict:
    if hit.severity in {"LOW", "INFO"}:
        # Pass-through; no LLM call.
        return IacVerdict(is_real=True, confidence=0.6, reason="LOW/INFO pass-through")
    user = (
        f"File    : {hit.file}:{hit.line}\n"
        f"Rule    : {hit.check_id} — {hit.check_name}\n"
        f"Resource: {hit.resource}\n"
        f"Severity: {hit.severity}\n\n"
        f"Surrounding code:\n```\n{file_excerpt[:1500]}\n```\n"
        "Decide is_real / confidence / reason."
    )
    messages = [ChatMessage(role="system", content=_SYS), ChatMessage(role="user", content=user)]
    try:
        out = await provider.generate_json(messages, IacVerdict)
    except (ProviderError, Exception):  # noqa: BLE001
        return IacVerdict(is_real=True, confidence=0.5, reason="verifier failed; defaulting to real")
    return out if isinstance(out, IacVerdict) else IacVerdict(is_real=True, confidence=0.5, reason="bad shape")


__all__ = ["IacVerdict", "verify_hit"]
