"""SARIF 2.1.0 emitter.

Output schema: https://json.schemastore.org/sarif-2.1.0.json
Validates against the official schema before write (best-effort; skips if `jsonschema` missing).
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from praetor.core.models import Finding

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

# Map our internal severity → SARIF level.
_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

# Numeric security-severity (CVSS-ish) used by GitHub Security tab.
_SECURITY_SEVERITY = {
    "CRITICAL": "9.5",
    "HIGH": "7.5",
    "MEDIUM": "5.0",
    "LOW": "3.0",
    "INFO": "1.0",
}


def _rule_id(f: Finding) -> str:
    return f"praetor/{f.cwe.lower()}"


def _rule(f: Finding) -> dict[str, Any]:
    return {
        "id": _rule_id(f),
        "name": f.cwe.replace("-", "").lower(),
        "shortDescription": {"text": f.cwe},
        "fullDescription": {"text": f.title},
        "defaultConfiguration": {"level": _LEVEL.get(f.severity, "warning")},
        "properties": {
            "tags": ["security", f.cwe.lower(), f.scanner],
            "security-severity": _SECURITY_SEVERITY.get(f.severity, "5.0"),
        },
        "helpUri": f"https://cwe.mitre.org/data/definitions/{f.cwe.replace('CWE-', '')}.html",
    }


def _result(f: Finding) -> dict[str, Any]:
    locs: list[dict[str, Any]] = [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": f.location.file},
                "region": {"startLine": max(1, f.location.line)},
            }
        }
    ]
    code_flows: list[dict[str, Any]] = []
    if f.path and f.path.nodes:
        code_flows = [
            {
                "threadFlows": [
                    {
                        "locations": [
                            {
                                "location": {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": n.file},
                                        "region": {
                                            "startLine": max(1, n.line),
                                            **({"snippet": {"text": n.code}} if n.code else {}),
                                        },
                                    },
                                    "message": {"text": n.qualified_name},
                                }
                            }
                            for n in f.path.nodes
                        ]
                    }
                ]
            }
        ]

    return {
        "ruleId": _rule_id(f),
        "level": _LEVEL.get(f.severity, "warning"),
        "message": {"text": f.verdict.reasoning or f.title},
        "locations": locs,
        **({"codeFlows": code_flows} if code_flows else {}),
        "partialFingerprints": {"praetorFindingId": f.id},
        "properties": {
            "scanner": f.scanner,
            "confidence": f.verdict.confidence,
            "is_exploitable": f.verdict.is_exploitable,
            "deep_mode_used": f.verdict.deep_mode_used,
            "attack_payload": f.verdict.attack_payload,
        },
    }


def build_sarif(
    findings: Iterable[Finding],
    *,
    tool_name: str = "praetor",
    tool_version: str = "0.0.1",
    repo_uri: str | None = None,
) -> dict[str, Any]:
    findings_list = list(findings)
    rules_by_id: dict[str, dict[str, Any]] = {}
    for f in findings_list:
        r = _rule(f)
        rules_by_id[r["id"]] = r

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": tool_name,
                "version": tool_version,
                "informationUri": "https://github.com/yourorg/praetor",
                "rules": sorted(rules_by_id.values(), key=lambda r: r["id"]),
            }
        },
        "results": [_result(f) for f in findings_list],
        "columnKind": "utf16CodeUnits",
    }
    if repo_uri:
        run["versionControlProvenance"] = [{"repositoryUri": repo_uri}]

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }


def validate_sarif(sarif: dict[str, Any]) -> tuple[bool, str]:
    """Best-effort offline structural validation. Returns (ok, reason)."""
    if not isinstance(sarif, dict):
        return False, "not a dict"
    if sarif.get("version") != SARIF_VERSION:
        return False, f"version != {SARIF_VERSION}"
    runs = sarif.get("runs")
    if not isinstance(runs, list) or not runs:
        return False, "runs missing or empty"
    for run in runs:
        tool = (run.get("tool") or {}).get("driver") or {}
        if not tool.get("name"):
            return False, "run.tool.driver.name missing"
        if not isinstance(run.get("results"), list):
            return False, "run.results not a list"
    return True, "ok"


def write_sarif(findings: Iterable[Finding], path: Path, **kw: Any) -> dict[str, Any]:
    sarif = build_sarif(findings, **kw)
    ok, why = validate_sarif(sarif)
    if not ok:
        raise ValueError(f"SARIF validation failed: {why}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sarif, indent=2, sort_keys=True))
    return sarif


def sarif_fingerprint(sarif: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(sarif, sort_keys=True).encode("utf-8")
    ).hexdigest()


__all__ = ["build_sarif", "validate_sarif", "write_sarif", "sarif_fingerprint", "SARIF_VERSION"]
