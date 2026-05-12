"""Canonical JSON tests — determinism + non-finite rejection."""
from __future__ import annotations

import math
from pathlib import Path

import pytest

from praetor.core.models import (
    CandidatePath,
    Finding,
    Location,
    PathNode,
    Verdict,
)
from praetor.report.json_writer import (
    findings_to_canonical,
    to_canonical_json,
    write_canonical,
)


def _f(id: str, severity: str = "HIGH") -> Finding:
    return Finding(
        id=id,
        cwe="CWE-89",
        title="t",
        severity=severity,  # type: ignore[arg-type]
        confidence=0.9,
        location=Location(file="f", line=1),
        path=CandidatePath(
            cwe="CWE-89", source_node="s", sink_node="k",
            nodes=[PathNode(file="f", line=1, qualified_name="s", kind="sink")],
            found_by="codeql",
        ),
        verdict=Verdict(
            is_exploitable=True, confidence=0.9, severity=severity,  # type: ignore[arg-type]
            reasoning="r", attack_payload=None, deep_mode_used=False,
        ),
        scanner="praetor.taint",
    )


def test_canonical_json_deterministic_across_runs() -> None:
    findings = [_f("b"), _f("a"), _f("c")]
    a = findings_to_canonical(findings)
    b = findings_to_canonical(findings)
    assert a == b


def test_canonical_json_sorted_by_severity_then_id() -> None:
    findings = [_f("b", "LOW"), _f("a", "HIGH"), _f("c", "HIGH")]
    text = findings_to_canonical(findings)
    a_idx = text.find('"id": "a"')
    c_idx = text.find('"id": "c"')
    b_idx = text.find('"id": "b"')
    assert a_idx < c_idx < b_idx  # HIGH alpha-asc, then LOW


def test_rejects_non_finite_float() -> None:
    with pytest.raises(ValueError):
        to_canonical_json({"x": math.inf})
    with pytest.raises(ValueError):
        to_canonical_json({"x": math.nan})


def test_write_canonical(tmp_path: Path) -> None:
    out = tmp_path / "f.json"
    text = write_canonical([_f("z")], out)
    assert out.read_text() == text
    assert text.endswith("\n")
