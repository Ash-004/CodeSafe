"""Gitleaks wrapper + optional LLM verifier."""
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
class GitleaksHit:
    rule_id: str
    file: str
    line: int
    secret_preview: str   # first 8 chars + "…"
    description: str
    entropy: float = 0.0
    commit: str = ""
    raw: dict[str, Any] = field(default_factory=dict, hash=False, compare=False)


class GitleaksRunner:
    def __init__(self, bin_path: str = "gitleaks", timeout_s: int = 300) -> None:
        self.bin_path = bin_path
        self.timeout_s = timeout_s

    def _which(self) -> str | None:
        return shutil.which(self.bin_path) or self.bin_path if Path(self.bin_path).exists() else shutil.which(self.bin_path)

    async def scan(self, repo_root: Path) -> list[GitleaksHit]:
        if not shutil.which(self.bin_path):
            return []
        with tempfile.NamedTemporaryFile("w", suffix=".gitleaks.json", delete=False) as tmp:
            report_path = Path(tmp.name)
        try:
            cmd = [
                self.bin_path, "detect",
                "--source", str(repo_root),
                "--report-format", "json",
                "--report-path", str(report_path),
                "--no-banner",
                "--exit-code", "0",
            ]
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            try:
                await asyncio.wait_for(proc.communicate(), timeout=self.timeout_s)
            except TimeoutError:
                proc.kill()
                return []
            if not report_path.exists() or report_path.stat().st_size == 0:
                return []
            try:
                payload = json.loads(report_path.read_text())
            except json.JSONDecodeError:
                return []
            return _parse_hits(payload)
        finally:
            try:
                report_path.unlink(missing_ok=True)
            except Exception:  # noqa: BLE001
                pass


def _parse_hits(payload: Any) -> list[GitleaksHit]:
    if not isinstance(payload, list):
        return []
    hits: list[GitleaksHit] = []
    for it in payload:
        secret = str(it.get("Secret", ""))
        preview = (secret[:8] + "…") if len(secret) > 8 else secret
        hits.append(
            GitleaksHit(
                rule_id=str(it.get("RuleID", "unknown")),
                file=str(it.get("File", "")),
                line=int(it.get("StartLine", 0) or 0),
                secret_preview=preview,
                description=str(it.get("Description", "")),
                entropy=float(it.get("Entropy", 0.0) or 0.0),
                commit=str(it.get("Commit", "")),
                raw=it,
            )
        )
    return hits


def hit_to_finding(hit: GitleaksHit, is_real: bool = True, reason: str = "") -> Finding:
    severity = "HIGH" if is_real else "LOW"
    return Finding(
        id=f"secret:{hit.rule_id}:{hit.file}:{hit.line}",
        cwe="CWE-798",
        title=f"Hardcoded secret: {hit.rule_id}",
        severity=severity,  # type: ignore[arg-type]
        confidence=0.95 if is_real else 0.4,
        location=Location(file=hit.file, line=hit.line),
        path=CandidatePath(
            cwe="CWE-798",
            source_node=hit.file,
            sink_node=hit.rule_id,
            nodes=[PathNode(file=hit.file, line=hit.line, qualified_name=hit.rule_id, code=hit.secret_preview, kind="sink")],
            found_by="bfs-fallback",
        ),
        verdict=Verdict(
            is_exploitable=is_real,
            confidence=0.95 if is_real else 0.4,
            severity=severity,  # type: ignore[arg-type]
            reasoning=reason or f"Gitleaks rule {hit.rule_id} matched (entropy={hit.entropy:.2f}). {hit.description}",
            attack_payload=hit.secret_preview,
            deep_mode_used=False,
        ),
        scanner="praetor.secrets",
    )


__all__ = ["GitleaksRunner", "GitleaksHit", "hit_to_finding"]
