"""SARIF → CandidatePath parse tests (no codeql binary required)."""
from __future__ import annotations

from praetor.taint.codeql import parse_sarif


def _fixture_sarif() -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "java/sql-injection",
                        "message": {"text": "SQLi"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/main/java/Foo.java"},
                                    "region": {"startLine": 49, "snippet": {"text": "stmt.executeQuery(s)"}},
                                }
                            }
                        ],
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {"location": {"physicalLocation": {
                                                "artifactLocation": {"uri": "src/main/java/Ctrl.java"},
                                                "region": {"startLine": 12, "snippet": {"text": "req.getParameter(\"q\")"}},
                                            }}},
                                            {"location": {"physicalLocation": {
                                                "artifactLocation": {"uri": "src/main/java/Foo.java"},
                                                "region": {"startLine": 49, "snippet": {"text": "stmt.executeQuery(s)"}},
                                            }}},
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                ]
            }
        ],
    }


def test_parse_sarif_produces_candidatepath() -> None:
    paths = parse_sarif(_fixture_sarif(), "CWE-89")
    assert len(paths) == 1
    p = paths[0]
    assert p.cwe == "CWE-89"
    assert p.found_by == "codeql"
    assert len(p.nodes) >= 2
    assert p.nodes[0].kind == "source"
    assert p.nodes[-1].kind == "sink"
    assert "Ctrl.java" in p.source_node
    assert "Foo.java" in p.sink_node


def test_parse_sarif_no_results() -> None:
    paths = parse_sarif({"runs": [{"results": []}]}, "CWE-89")
    assert paths == []


def test_parse_sarif_no_codeflow_synthesises_sink_only() -> None:
    sarif = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "java/sql-injection",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "X.java"},
                                    "region": {"startLine": 7},
                                }
                            }
                        ],
                    }
                ]
            }
        ]
    }
    paths = parse_sarif(sarif, "CWE-89")
    assert len(paths) == 1
    assert len(paths[0].nodes) == 1
    assert paths[0].nodes[0].kind == "sink"
