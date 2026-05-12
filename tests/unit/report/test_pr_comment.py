"""PR-comment renderer tests."""
from __future__ import annotations

from praetor.core.models import (
    CandidatePath,
    Finding,
    Location,
    PathNode,
    Verdict,
)
from praetor.report.pr_comment import render


def _f(severity: str = "HIGH", cwe: str = "CWE-89", payload: str | None = "' OR 1=1") -> Finding:
    return Finding(
        id=f"x-{cwe}-{severity}",
        cwe=cwe,
        title="SQL injection",
        severity=severity,  # type: ignore[arg-type]
        confidence=0.9,
        location=Location(file="X.java", line=10),
        path=CandidatePath(
            cwe=cwe, source_node="s", sink_node="k",
            nodes=[PathNode(file="X.java", line=10, qualified_name="s", code="stmt.executeQuery(s)", kind="sink")],
            found_by="codeql",
        ),
        verdict=Verdict(
            is_exploitable=True, confidence=0.9, severity=severity,  # type: ignore[arg-type]
            reasoning="user input flows to sink",
            attack_payload=payload, deep_mode_used=False,
        ),
        scanner="praetor.taint",
    )


def test_render_empty_says_no_findings() -> None:
    out = render([])
    assert "No findings detected" in out


def test_render_groups_by_severity() -> None:
    out = render([_f("HIGH"), _f("CRITICAL"), _f("LOW")])
    crit = out.find("CRITICAL")
    high = out.find("### 🟧 HIGH")
    low = out.find("### 🟦 LOW")
    assert crit > -1 and high > -1 and low > -1
    # CRITICAL section before HIGH section
    assert out.find("### 🟥 CRITICAL") < high < low


def test_render_includes_payload_and_reasoning() -> None:
    out = render([_f("HIGH")])
    assert "user input flows to sink" in out
    assert "' OR 1=1" in out
    assert "Praetor" in out


def test_render_no_payload_no_payload_line() -> None:
    out = render([_f("HIGH", payload=None)])
    assert "Attack payload" not in out
