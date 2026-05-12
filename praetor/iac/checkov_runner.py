"""Checkov wrapper — IaC misconfig scan via SARIF output."""
from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from praetor.core.models import (
    CandidatePath,
    Finding,
    Location,
    PathNode,
    Verdict,
)


@dataclass(frozen=True)
class CheckovHit:
    check_id: str
    check_name: str
    file: str
    line: int
    resource: str = ""
    severity: str = "MEDIUM"
    cwes: tuple[str, ...] = ()
    guideline: str = ""
    raw: dict[str, Any] = field(default_factory=dict, hash=False, compare=False)


class CheckovRunner:
    def __init__(self, bin_path: str = "checkov", timeout_s: int = 600) -> None:
        self.bin_path = bin_path
        self.timeout_s = timeout_s

    async def scan(self, repo_root: Path) -> list[CheckovHit]:
        if not shutil.which(self.bin_path):
            return []
        with tempfile.TemporaryDirectory(prefix="praetor-checkov-") as tmpdir:
            cmd = [
                self.bin_path, "-d", str(repo_root),
                "-o", "json",
                "--soft-fail",
                "--quiet",
            ]
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            try:
                out, _ = await asyncio.wait_for(proc.communicate(), timeout=self.timeout_s)
            except TimeoutError:
                proc.kill()
                return []
            if not out:
                return []
            try:
                payload = json.loads(out.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                return []
            return _parse_hits(payload)


def _parse_hits(payload: Any) -> list[CheckovHit]:
    hits: list[CheckovHit] = []
    blocks = payload if isinstance(payload, list) else [payload]
    for block in blocks:
        results = (block.get("results") or {}).get("failed_checks") or []
        for it in results:
            file = str(it.get("file_path", "")).lstrip("/")
            line_range = it.get("file_line_range") or [1]
            line = int(line_range[0] or 1)
            sev = str(it.get("severity") or "MEDIUM").upper()
            sev = sev if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} else "MEDIUM"
            hits.append(
                CheckovHit(
                    check_id=str(it.get("check_id", "")),
                    check_name=str(it.get("check_name", "")),
                    file=file,
                    line=line,
                    resource=str(it.get("resource", "")),
                    severity=sev,
                    cwes=tuple(it.get("bc_check_id", "").split(":") if it.get("bc_check_id") else ()),
                    guideline=str(it.get("guideline", "") or ""),
                    raw=it,
                )
            )
    return hits


def hit_to_finding(hit: CheckovHit) -> Finding:
    cwe = "CWE-1390" if not hit.cwes else hit.cwes[0]  # "Weak Authentication" placeholder; raw mapping later
    return Finding(
        id=f"iac:{hit.check_id}:{hit.file}:{hit.line}",
        cwe=cwe,
        title=f"{hit.check_id}: {hit.check_name}"[:200],
        severity=hit.severity,  # type: ignore[arg-type]
        confidence=0.9,
        location=Location(file=hit.file, line=hit.line),
        path=CandidatePath(
            cwe=cwe,
            source_node=hit.resource or hit.file,
            sink_node=hit.check_id,
            nodes=[PathNode(file=hit.file, line=hit.line, qualified_name=hit.check_id, code=hit.check_name, kind="sink")],
            found_by="bfs-fallback",
        ),
        verdict=Verdict(
            is_exploitable=True,
            confidence=0.9,
            severity=hit.severity,  # type: ignore[arg-type]
            reasoning=f"Checkov rule {hit.check_id}: {hit.check_name}. Guideline: {hit.guideline[:200]}",
            attack_payload=None,
            deep_mode_used=False,
        ),
        scanner="praetor.iac",
    )


__all__ = ["CheckovRunner", "CheckovHit", "hit_to_finding"]
