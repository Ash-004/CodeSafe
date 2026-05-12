"""SpecCache typed wrapper tests."""
from __future__ import annotations

from pathlib import Path

import pytest

from praetor.core.cache import Cache
from praetor.core.models import Spec
from praetor.spec.cache import SpecCache


@pytest.mark.asyncio
async def test_spec_cache_roundtrip(tmp_path: Path) -> None:
    c = Cache(tmp_path / "x.db")
    await c.open()
    try:
        sc = SpecCache(c)
        assert await sc.get("g:a", "1.0", "CWE-89") is None
        specs = [
            Spec(
                api="java.sql.Statement.executeQuery(java.lang.String)",
                kind="sink", args=[0], cwe="CWE-89", confidence=0.95, source="mined",
            )
        ]
        await sc.put("g:a", "1.0", "CWE-89", specs)
        out = await sc.get("g:a", "1.0", "CWE-89")
        assert out is not None
        assert len(out) == 1
        assert out[0].api == specs[0].api
        assert out[0].kind == "sink"
        assert out[0].source == "mined"
    finally:
        await c.close()
