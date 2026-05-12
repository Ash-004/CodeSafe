"""Attestation: build/write Manifest + cosign offline guard."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from praetor.core.attestation import build_manifest, cosign_sign_blob, write_manifest
from praetor.core.models import (
    CandidatePath,
    Finding,
    Location,
    PathNode,
    Verdict,
)


def _f(id: str = "a") -> Finding:
    return Finding(
        id=id, cwe="CWE-89", title="t", severity="HIGH", confidence=0.9,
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


def test_build_manifest_hashes_findings_deterministically() -> None:
    a = build_manifest(scan_id="s1", findings=[_f("a"), _f("b")])
    b = build_manifest(scan_id="s1", findings=[_f("b"), _f("a")])
    assert a.findings_hash == b.findings_hash


def test_build_manifest_distinguishes_payload_changes() -> None:
    a = build_manifest(scan_id="s1", findings=[_f("a")])
    b = build_manifest(scan_id="s1", findings=[_f("a"), _f("b")])
    assert a.findings_hash != b.findings_hash


def test_write_manifest(tmp_path: Path) -> None:
    m = build_manifest(scan_id="s1", findings=[_f()])
    path = write_manifest(m, tmp_path / "manifest.json")
    parsed = json.loads(path.read_text())
    assert parsed["scan_id"] == "s1"
    assert parsed["findings_hash"]


@pytest.mark.asyncio
async def test_cosign_sign_blob_raises_when_binary_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda _: None)
    p = tmp_path / "manifest.json"
    p.write_text("{}")
    with pytest.raises(RuntimeError, match="not on PATH"):
        await cosign_sign_blob(p, cosign_bin="cosign")
