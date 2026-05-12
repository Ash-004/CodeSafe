"""SCA — OSV client (mocked) + report mapper."""
from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from praetor.ir.java.pom import Dependency
from praetor.sca.osv_client import OSVClient, OSVHit, _parse_response
from praetor.sca.report import hits_to_findings, severity_str, to_finding


def _osv_payload() -> dict[str, Any]:
    return {
        "vulns": [
            {
                "id": "GHSA-1234-5678-90ab",
                "summary": "Jackson deserialization gadget",
                "aliases": ["CVE-2020-12345"],
                "severity": [{"type": "CVSS_V3", "score": "9.8"}],
                "database_specific": {"cwe_ids": ["CWE-502"], "severity": "CRITICAL"},
                "references": [{"url": "https://example/cve"}],
                "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.18.1"}]}]}],
            }
        ]
    }


def test_parse_response_extracts_hit() -> None:
    hits = _parse_response(_osv_payload())
    assert len(hits) == 1
    h = hits[0]
    assert h.osv_id == "GHSA-1234-5678-90ab"
    assert "CVE-2020-12345" in h.aliases
    assert h.cwes == ("CWE-502",)
    assert h.fixed_in == ("2.18.1",)


@pytest.mark.asyncio
async def test_osv_client_uses_injected_mock() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["package"]["name"] == "com.fasterxml.jackson.core:jackson-databind":
            return httpx.Response(200, json=_osv_payload())
        return httpx.Response(200, json={"vulns": []})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        async with OSVClient(client=client) as osv:
            deps = [
                Dependency("com.fasterxml.jackson.core", "jackson-databind", "2.17.0"),
                Dependency("org.springframework", "spring-web", "6.1.5"),
            ]
            result = await osv.query_many(deps)
    assert "com.fasterxml.jackson.core:jackson-databind:2.17.0" in result
    assert len(result["com.fasterxml.jackson.core:jackson-databind:2.17.0"]) == 1
    assert result["org.springframework:spring-web:6.1.5"] == []


@pytest.mark.asyncio
async def test_osv_skips_unknown_version() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("client should not query when version is unknown")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        async with OSVClient(client=client) as osv:
            out = await osv.query_one(Dependency("g", "a", None))
    assert out == []


def test_severity_str_normalises() -> None:
    assert severity_str("critical") == "CRITICAL"
    assert severity_str("URGENT") == "INFO"
    assert severity_str("") == "INFO"


def test_to_finding_shape() -> None:
    dep = Dependency("com.fasterxml.jackson.core", "jackson-databind", "2.17.0")
    hit = _parse_response(_osv_payload())[0]
    f = to_finding(dep, hit)
    assert f.scanner == "praetor.sca"
    assert f.cwe == "CWE-502"
    assert f.severity == "CRITICAL"
    assert f.confidence == 1.0
    assert "jackson-databind" in f.verdict.reasoning
    assert f.id  # stable


def test_hits_to_findings_zips_deps() -> None:
    dep = Dependency("com.fasterxml.jackson.core", "jackson-databind", "2.17.0")
    hit = _parse_response(_osv_payload())[0]
    deps_by_coord = {dep.coordinate: dep}
    findings = hits_to_findings({dep.coordinate: [hit]}, deps_by_coord)
    assert len(findings) == 1
    assert findings[0].id
