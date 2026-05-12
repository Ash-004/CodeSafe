"""LLM verifier — separate real secrets from placeholders."""
from __future__ import annotations

from pydantic import BaseModel, Field

from praetor.llm.base import ChatMessage, LLMProvider, ProviderError
from praetor.secrets.gitleaks_runner import GitleaksHit


class SecretVerdict(BaseModel):
    is_real: bool
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str = ""


_SYS = (
    "You audit Gitleaks hits. For each hit you decide whether the matched value is "
    "a real production secret OR a placeholder / test fixture / example / public token "
    "(e.g. `<your-api-key-here>`, `xxx`, `dummy`, `test_key_*`, `sk-test-*`, "
    "documentation snippets, default service-account fingerprints from open-source projects). "
    "Be strict: high-entropy random strings inside a fixture file, a .md docs page, or with "
    "obvious sentinel substrings ('example', 'placeholder', 'sample', 'TODO') are NOT real. "
    "Real keys typically appear in code/config that the runtime reads at boot."
)


async def verify_hit(provider: LLMProvider, hit: GitleaksHit, file_excerpt: str = "") -> SecretVerdict:
    user = (
        f"File   : {hit.file}:{hit.line}\n"
        f"Rule   : {hit.rule_id}\n"
        f"Entropy: {hit.entropy:.2f}\n"
        f"Preview: {hit.secret_preview!r}\n"
        f"Description: {hit.description}\n\n"
        f"Surrounding code (best effort):\n```\n{file_excerpt[:1500]}\n```\n"
        "Decide is_real / confidence / reason."
    )
    messages = [ChatMessage(role="system", content=_SYS), ChatMessage(role="user", content=user)]
    try:
        out = await provider.generate_json(messages, SecretVerdict)
    except (ProviderError, Exception):  # noqa: BLE001
        return SecretVerdict(is_real=True, confidence=0.5, reason="verifier failed; defaulting to real")
    return out if isinstance(out, SecretVerdict) else SecretVerdict(is_real=True, confidence=0.5, reason="bad shape")


__all__ = ["SecretVerdict", "verify_hit"]
