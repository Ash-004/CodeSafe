"""Phase 4 decision gate: run CodeQL end-to-end on Vulnado.

Slow integration test (codeql DB build ~5s + per-CWE analyse ~15s).
Skipped unless `PRAETOR_INTEGRATION=1`.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest

from praetor.taint.codeql import CodeqlConfig, run_taint

VULNADO = Path("/Users/ash/praetor/benchmarks/vulnado")


@pytest.mark.skipif(
    os.environ.get("PRAETOR_INTEGRATION") != "1",
    reason="set PRAETOR_INTEGRATION=1 to run codeql against Vulnado",
)
def test_phase4_finds_vulnado_sqli_and_cmdi() -> None:
    cwes = ["CWE-89", "CWE-78"]
    out = asyncio.run(
        run_taint(VULNADO, cwes, specs=[], config=CodeqlConfig(timeout_s=900))
    )
    sqli_paths = out.get("CWE-89", [])
    cmdi_paths = out.get("CWE-78", [])
    assert len(sqli_paths) >= 1, f"expected ≥1 CWE-89 path, got {len(sqli_paths)}"
    assert len(cmdi_paths) >= 1, f"expected ≥1 CWE-78 path, got {len(cmdi_paths)}"
    # Sanity: the SQLi finding should hit User.java which is the canonical sink
    sqli_files = {n.file for p in sqli_paths for n in p.nodes}
    assert any("User.java" in f for f in sqli_files), f"no User.java in SQLi sinks: {sqli_files}"
