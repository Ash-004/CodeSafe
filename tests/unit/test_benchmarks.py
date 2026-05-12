"""Tests for benchmark runner — no real clones or codeql calls."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "benchmarks"))
from benchmarks.run import (  # noqa: E402
    BenchSummary,
    ProjectResult,
    ProjectRow,
    summarise,
)


def test_project_row_cwe_norm() -> None:
    row = ProjectRow(
        id=1, project_slug="x", cve_id="CVE-2020-0001",
        cwe_id="CWE-022", github_username="u", github_repository_name="r",
        github_tag="t", github_url="u", buggy_commit_id="abc", fix_commit_ids="def",
    )
    assert row.cwe_norm == "CWE-22"


def test_summarise_all_pass() -> None:
    rs = [
        ProjectResult(project_slug=f"p{i}", cve_id=f"c{i}", cwe_id="CWE-22", tp=1, fn=0, elapsed_ms=i * 100)
        for i in range(1, 6)
    ]
    s = summarise(rs)
    assert s.completed == 5
    assert s.tp == 5 and s.fn == 0
    assert s.recall == 1.0
    assert s.f1 > 0
    assert s.median_ms == 300


def test_summarise_mixed() -> None:
    rs = [
        ProjectResult(project_slug="a", cve_id="c1", cwe_id="CWE-22", tp=1, fn=0, elapsed_ms=100),
        ProjectResult(project_slug="b", cve_id="c2", cwe_id="CWE-22", tp=0, fn=1, elapsed_ms=200),
        ProjectResult(project_slug="c", cve_id="c3", cwe_id="CWE-22", error="clone failed", elapsed_ms=50),
    ]
    s = summarise(rs)
    assert s.total == 3
    assert s.completed == 2
    assert s.errors == 1
    assert s.recall == 0.5
