"""Checkov runner + parser tests."""
from __future__ import annotations

from praetor.iac.checkov_runner import CheckovHit, _parse_hits, hit_to_finding


def test_parse_hits_from_summary_block() -> None:
    payload = {
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_DOCKER_3",
                    "check_name": "Ensure that a user for the container has been created",
                    "file_path": "/Dockerfile",
                    "file_line_range": [1, 5],
                    "resource": "Dockerfile",
                    "severity": "MEDIUM",
                    "guideline": "https://docs.bridgecrew.io/...",
                }
            ]
        }
    }
    hits = _parse_hits(payload)
    assert len(hits) == 1
    assert hits[0].check_id == "CKV_DOCKER_3"
    assert hits[0].file == "Dockerfile"
    assert hits[0].line == 1
    assert hits[0].severity == "MEDIUM"


def test_parse_hits_list_blocks() -> None:
    payload = [
        {"results": {"failed_checks": [{"check_id": "x", "check_name": "y", "file_path": "/d", "file_line_range": [3]}]}}
    ]
    hits = _parse_hits(payload)
    assert len(hits) == 1
    assert hits[0].line == 3


def test_hit_to_finding_shape() -> None:
    hit = CheckovHit(check_id="CKV_AWS_53", check_name="S3 block public ACL", file="main.tf", line=10, severity="HIGH")
    f = hit_to_finding(hit)
    assert f.scanner == "praetor.iac"
    assert f.severity == "HIGH"
    assert "CKV_AWS_53" in f.title
