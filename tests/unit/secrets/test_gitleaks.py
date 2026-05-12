"""Gitleaks runner + parser tests."""
from __future__ import annotations

from praetor.secrets.gitleaks_runner import GitleaksHit, _parse_hits, hit_to_finding


def test_parse_hits_basic() -> None:
    payload = [
        {
            "RuleID": "aws-access-token",
            "File": "src/config/aws.py",
            "StartLine": 42,
            "Secret": "AKIA1234567890ABCDEF",
            "Description": "AWS Access Token",
            "Entropy": 4.5,
            "Commit": "abc123",
        }
    ]
    hits = _parse_hits(payload)
    assert len(hits) == 1
    assert hits[0].rule_id == "aws-access-token"
    assert hits[0].file == "src/config/aws.py"
    assert hits[0].line == 42
    assert hits[0].secret_preview.startswith("AKIA")
    assert "…" in hits[0].secret_preview


def test_parse_hits_bad_payload() -> None:
    assert _parse_hits("not a list") == []
    assert _parse_hits([]) == []


def test_hit_to_finding_real() -> None:
    hit = GitleaksHit(
        rule_id="aws-access-token", file="a.py", line=1,
        secret_preview="AKIA…", description="AWS", entropy=4.5,
    )
    f = hit_to_finding(hit, is_real=True)
    assert f.severity == "HIGH"
    assert f.cwe == "CWE-798"
    assert f.verdict.confidence == 0.95


def test_hit_to_finding_placeholder_downgraded() -> None:
    hit = GitleaksHit(
        rule_id="generic-key", file="docs.md", line=10,
        secret_preview="xxx…", description="placeholder", entropy=1.2,
    )
    f = hit_to_finding(hit, is_real=False, reason="placeholder in docs")
    assert f.severity == "LOW"
    assert f.verdict.is_exploitable is False
    assert "placeholder" in f.verdict.reasoning
