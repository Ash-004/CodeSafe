"""OpenVEX emitter tests."""
from __future__ import annotations

from praetor.core.models import (
    CandidatePath,
    Finding,
    Location,
    PathNode,
    Verdict,
)
from praetor.report.vex import JUSTIFICATIONS, build_vex


def _f(id: str = "x", title: str = "SQL injection") -> Finding:
    return Finding(
        id=id, cwe="CWE-89", title=title, severity="HIGH", confidence=0.9,
        location=Location(file="X.java", line=10),
        path=CandidatePath(
            cwe="CWE-89", source_node="s", sink_node="k",
            nodes=[PathNode(file="X.java", line=10, qualified_name="s", kind="sink")],
            found_by="codeql",
        ),
        verdict=Verdict(is_exploitable=True, confidence=0.9, severity="HIGH",
                         reasoning="r", attack_payload=None, deep_mode_used=False),
        scanner="praetor.taint",
    )


def test_vex_default_affected() -> None:
    doc = build_vex([_f("a")])
    assert doc["@context"].startswith("https://openvex.dev/")
    assert len(doc["statements"]) == 1
    assert doc["statements"][0]["status"] == "affected"
    assert doc["statements"][0]["vulnerability"]["name"] == "CWE-89"


def test_vex_with_not_affected_triage() -> None:
    doc = build_vex(
        [_f("a", title="GHSA-1234-aaaa-bbbb test")],
        triage={"a": {
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path",
            "impact_statement": "guarded by feature flag off in prod",
        }},
    )
    s = doc["statements"][0]
    assert s["status"] == "not_affected"
    assert s["justification"] in JUSTIFICATIONS
    assert "feature flag" in s["impact_statement"]
    assert s["vulnerability"]["name"].startswith("GHSA-")


def test_vex_invalid_justification_replaced() -> None:
    doc = build_vex(
        [_f("a")],
        triage={"a": {"status": "not_affected", "justification": "not_a_real_one"}},
    )
    s = doc["statements"][0]
    assert s["justification"] in JUSTIFICATIONS


def test_vex_deterministic() -> None:
    a = build_vex([_f("a"), _f("b")])
    b = build_vex([_f("b"), _f("a")])
    assert a["@id"] == b["@id"]
