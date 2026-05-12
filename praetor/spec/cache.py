"""Spec-typed wrapper around core.cache spec_cache table."""
from __future__ import annotations

from praetor.core.cache import Cache
from praetor.core.models import Spec


class SpecCache:
    """Pydantic-typed view of the underlying SQLite spec_cache."""

    def __init__(self, inner: Cache) -> None:
        self.inner = inner

    async def get(self, artifact: str, version: str, cwe: str) -> list[Spec] | None:
        rows = await self.inner.get_specs(artifact, version, cwe)
        if rows is None:
            return None
        return [Spec.model_validate(r) for r in rows]

    async def put(self, artifact: str, version: str, cwe: str, specs: list[Spec]) -> None:
        await self.inner.put_specs(
            artifact, version, cwe,
            [s.model_dump() for s in specs],
        )

    async def hit_rate(self) -> tuple[int, int]:
        """Return (hits, misses) since last reset. Stub: counters live on this instance."""
        return (self._hits, self._misses)

    _hits: int = 0
    _misses: int = 0


__all__ = ["SpecCache"]
