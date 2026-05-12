"""Phase 3 prompts + schema tests."""
from __future__ import annotations

import pytest

from praetor.spec.prompts import (
    MinedAPI,
    SpecBatchResponse,
    build_messages,
    cwe_description,
    supported_cwes,
)


def test_supported_cwes_covers_20_categories() -> None:
    cwes = set(supported_cwes())
    expected = {
        # Taint-shaped (15)
        "CWE-89", "CWE-22", "CWE-78", "CWE-79", "CWE-918", "CWE-502", "CWE-611",
        "CWE-94", "CWE-90", "CWE-643", "CWE-917", "CWE-601", "CWE-93", "CWE-1336",
        "CWE-434",
        # Pattern bugs (5)
        "CWE-327", "CWE-330", "CWE-798", "CWE-295", "CWE-614",
    }
    missing = expected - cwes
    assert not missing, f"missing CWEs: {sorted(missing)}"


def test_default_cwes_in_miner_match_supported() -> None:
    from praetor.spec.miner import DEFAULT_CWES
    cwes = set(supported_cwes())
    assert len(DEFAULT_CWES) == 20
    for c in DEFAULT_CWES:
        assert c in cwes, f"DEFAULT_CWES has {c} but prompts.py doesn't"


def test_build_messages_shape() -> None:
    msgs = build_messages("CWE-89", ["java.sql.Statement.executeQuery(java.lang.String)"])
    assert len(msgs) == 2
    assert msgs[0].role == "system"
    assert "CWE-89" in msgs[0].content
    assert "SQL Injection" in msgs[0].content
    assert msgs[1].role == "user"
    assert "java.sql.Statement.executeQuery" in msgs[1].content


def test_build_messages_unsupported_raises() -> None:
    with pytest.raises(KeyError):
        build_messages("CWE-9999", ["x"])


def test_cwe_description_known() -> None:
    desc = cwe_description("CWE-22")
    assert "Path Traversal" in desc or "Path" in desc


def test_spec_batch_to_specs_round_trip() -> None:
    resp = SpecBatchResponse(
        specs=[
            MinedAPI(api="java.sql.Statement.executeQuery(java.lang.String)", kind="sink", args=[0], confidence=0.95),
            MinedAPI(api="javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", kind="source", args=[], confidence=0.9),
        ]
    )
    specs = resp.to_specs("CWE-89")
    assert len(specs) == 2
    assert specs[0].cwe == "CWE-89"
    assert specs[0].kind == "sink"
    assert specs[0].source == "mined"
    assert specs[1].kind == "source"


def test_confidence_validated() -> None:
    with pytest.raises(Exception):
        MinedAPI(api="x", kind="sink", args=[0], confidence=1.5)
