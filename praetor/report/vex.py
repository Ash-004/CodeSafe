"""OpenVEX 0.2.0 emitter.

Use to attach not_affected / under_investigation / fixed statements to findings.
Spec: https://openvex.dev/
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from typing import Any, Literal

from praetor.core.models import Finding

VexStatus = Literal["not_affected", "affected", "fixed", "under_investigation"]
JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}


def build_vex(
    findings: Iterable[Finding],
    *,
    author: str = "praetor",
    role: str = "Tooling",
    product_uri: str = "pkg:generic/praetor",
    triage: dict[str, dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Build an OpenVEX doc from findings.

    `triage` is keyed by `finding.id` and contains
        `{"status": "not_affected", "justification": "...", "impact_statement": "..."}`.
    Findings not in `triage` get a default "affected" statement.
    """
    triage = triage or {}
    statements: list[dict[str, Any]] = []
    for f in sorted(findings, key=lambda x: x.id):
        entry = triage.get(f.id, {})
        status = entry.get("status", "affected")
        vuln_id = _vuln_id(f)
        stmt: dict[str, Any] = {
            "vulnerability": {"name": vuln_id},
            "products": [{"@id": product_uri}],
            "status": status,
        }
        if status == "not_affected":
            justification = entry.get("justification")
            if justification:
                stmt["justification"] = (
                    justification if justification in JUSTIFICATIONS else "vulnerable_code_not_in_execute_path"
                )
            impact = entry.get("impact_statement")
            if impact:
                stmt["impact_statement"] = impact
        statements.append(stmt)

    doc: dict[str, Any] = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://praetor.io/vex/{_doc_id(statements)}",
        "author": author,
        "role": role,
        "statements": statements,
    }
    return doc


def _vuln_id(f: Finding) -> str:
    """Prefer CVE/GHSA if the finding title mentions one; else use CWE."""
    title = f.title or ""
    for token in title.split():
        u = token.strip(":,.")
        if u.startswith("CVE-") or u.startswith("GHSA-") or u.startswith("OSV-"):
            return u
    return f.cwe


def _doc_id(statements: list[dict[str, Any]]) -> str:
    raw = json.dumps(statements, sort_keys=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


__all__ = ["build_vex", "VexStatus", "JUSTIFICATIONS"]
