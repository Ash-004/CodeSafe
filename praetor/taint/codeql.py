"""CodeQL CLI wrapper.

build_db / run_query / parse SARIF → CandidatePath.
"""
from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from praetor.core.models import CandidatePath, PathNode, Spec
from praetor.taint.models_as_data import write_extension_yaml, write_qlpack_yaml

CODEQL_QUERIES_PACK = "/Users/ash/.codeql/packages/codeql/java-queries/1.11.0"

# CWE → list of stock CodeQL .ql paths to run.  Multiple queries per CWE handle
# variant detection (e.g. SqlTainted vs SqlConcatenated).
CWE_QUERY_MAP: dict[str, list[str]] = {
    "CWE-89":  ["Security/CWE/CWE-089/SqlTainted.ql", "Security/CWE/CWE-089/SqlConcatenated.ql"],
    "CWE-22":  ["Security/CWE/CWE-022/TaintedPath.ql", "Security/CWE/CWE-022/ZipSlip.ql"],
    "CWE-78":  ["Security/CWE/CWE-078/ExecTainted.ql", "Security/CWE/CWE-078/ExecUnescaped.ql"],
    "CWE-79":  ["Security/CWE/CWE-079/XSS.ql"],
    "CWE-918": ["Security/CWE/CWE-918/RequestForgery.ql"],
    "CWE-502": ["Security/CWE/CWE-502/UnsafeDeserialization.ql"],
    "CWE-611": ["Security/CWE/CWE-611/XXE.ql"],
    "CWE-94":  [
        "Security/CWE/CWE-094/SpelInjection.ql",
        "Security/CWE/CWE-094/GroovyInjection.ql",
        "Security/CWE/CWE-094/MvelInjection.ql",
        "Security/CWE/CWE-094/JexlInjection.ql",
        "Security/CWE/CWE-094/TemplateInjection.ql",
    ],
    "CWE-90":  ["Security/CWE/CWE-090/LdapInjection.ql"],
    "CWE-643": ["Security/CWE/CWE-643/XPathInjection.ql"],
    "CWE-917": ["Security/CWE/CWE-917/OgnlInjection.ql", "Security/CWE/CWE-074/JndiInjection.ql"],
    "CWE-601": ["Security/CWE/CWE-601/UrlRedirect.ql", "Security/CWE/CWE-552/UrlForward.ql"],
    "CWE-93":  ["Security/CWE/CWE-113/ResponseSplitting.ql"],
    "CWE-1336": ["Security/CWE/CWE-094/TemplateInjection.ql"],
    # Pattern-bug CWEs run the stock heuristic queries (no extension overlay benefit):
    "CWE-327": ["Security/CWE/CWE-327/BrokenCryptoAlgorithm.ql"],
    "CWE-330": ["Security/CWE/CWE-330/InsecureRandomness.ql"],
    "CWE-798": ["Security/CWE/CWE-798/HardcodedCredentialsApiCall.ql"],
    "CWE-295": ["Security/CWE/CWE-295/InsecureTrustManager.ql"],
    "CWE-614": ["Security/CWE/CWE-614/InsecureCookie.ql"],
}


@dataclass(frozen=True)
class CodeqlConfig:
    bin: str = "codeql"
    build_mode: str = "none"  # "none" | "autobuild" | "manual"
    threads: int = 4
    timeout_s: int = 1200
    java_queries_pack: str = CODEQL_QUERIES_PACK


@dataclass
class TaintRunResult:
    paths: list[CandidatePath]
    sarif: dict[str, Any]
    elapsed_ms: int = 0


class CodeQLBackend:
    def __init__(self, config: CodeqlConfig | None = None) -> None:
        self.config = config or CodeqlConfig()

    async def build_db(self, repo_root: Path, db_dir: Path) -> Path:
        """Wraps `codeql database create --build-mode=...`."""
        repo = Path(repo_root).resolve()
        db = Path(db_dir).resolve()
        if db.exists():
            shutil.rmtree(db)
        cmd = [
            self.config.bin, "database", "create", str(db),
            "--language=java",
            f"--build-mode={self.config.build_mode}",
            f"--source-root={repo}",
            "--overwrite",
        ]
        await self._run(cmd, timeout=self.config.timeout_s)
        return db

    async def run_query(
        self,
        db: Path,
        query_paths: Iterable[str],
        ext_pack_dir: Path | None = None,
    ) -> dict[str, Any]:
        """Wraps `codeql database analyze`. Returns parsed SARIF dict."""
        with tempfile.TemporaryDirectory(prefix="praetor-sarif-") as tmpdir:
            sarif_out = Path(tmpdir) / "out.sarif"
            cmd = [
                self.config.bin, "database", "analyze", str(db),
                *(self._absolute_query_path(q) for q in query_paths),
                "--format=sarif-latest",
                f"--output={sarif_out}",
                f"--threads={self.config.threads}",
                "--rerun",
            ]
            if ext_pack_dir is not None:
                cmd.extend(["--additional-packs", str(ext_pack_dir.resolve())])
            await self._run(cmd, timeout=self.config.timeout_s)
            if not sarif_out.exists():
                return {"runs": []}
            return json.loads(sarif_out.read_text())

    def _absolute_query_path(self, q: str) -> str:
        if Path(q).is_absolute():
            return q
        return str(Path(self.config.java_queries_pack) / q)

    async def _run(self, cmd: list[str], timeout: int) -> None:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except TimeoutError:
            proc.kill()
            raise
        if proc.returncode != 0:
            err = (stderr or b"").decode("utf-8", errors="replace")
            raise RuntimeError(f"codeql failed (rc={proc.returncode}): {' '.join(cmd[:4])}…\n{err[-2000:]}")


def parse_sarif(sarif: dict[str, Any], cwe: str) -> list[CandidatePath]:
    """Convert SARIF results → CandidatePath list (one per result)."""
    paths: list[CandidatePath] = []
    for run in sarif.get("runs", []):
        results = run.get("results", []) or []
        for r in results:
            primary = (r.get("locations") or [{}])[0].get("physicalLocation", {})
            sink_loc = primary.get("artifactLocation", {})
            sink_region = primary.get("region", {})

            nodes: list[PathNode] = []
            related = r.get("codeFlows", []) or []
            if related:
                for cf in related:
                    for tf in cf.get("threadFlows", []) or []:
                        for loc in tf.get("locations", []) or []:
                            phys = loc.get("location", {}).get("physicalLocation", {})
                            file = phys.get("artifactLocation", {}).get("uri", "?")
                            line = phys.get("region", {}).get("startLine", -1)
                            snippet = phys.get("region", {}).get("snippet", {}).get("text")
                            nodes.append(
                                PathNode(file=file, line=line, qualified_name=f"{file}:{line}", code=snippet, kind="step")
                            )
            if not nodes:
                # No code-flow → fabricate a single sink node
                nodes = [
                    PathNode(
                        file=sink_loc.get("uri", "?"),
                        line=sink_region.get("startLine", -1),
                        qualified_name=f"{sink_loc.get('uri','?')}:{sink_region.get('startLine','?')}",
                        code=sink_region.get("snippet", {}).get("text"),
                        kind="sink",
                    )
                ]

            source_node = nodes[0].qualified_name
            sink_node = nodes[-1].qualified_name
            if nodes:
                # Mark the first as source, last as sink for easier rendering
                first = nodes[0].model_copy(update={"kind": "source"})
                last = nodes[-1].model_copy(update={"kind": "sink"})
                if len(nodes) >= 2:
                    nodes = [first, *nodes[1:-1], last]
                else:
                    nodes = [last]
            paths.append(
                CandidatePath(
                    cwe=cwe,
                    source_node=source_node,
                    sink_node=sink_node,
                    nodes=nodes,
                    found_by="codeql",
                )
            )
    return paths


async def run_taint(
    repo_root: Path,
    cwes: Iterable[str],
    specs: Iterable[Spec],
    config: CodeqlConfig | None = None,
    work_dir: Path | None = None,
) -> dict[str, list[CandidatePath]]:
    """End-to-end: build DB → write extension pack → analyze each CWE → parse."""
    backend = CodeQLBackend(config)
    work = work_dir or Path(tempfile.mkdtemp(prefix="praetor-codeql-"))
    work.mkdir(parents=True, exist_ok=True)
    db = await backend.build_db(repo_root, work / "db")

    # Write the extension pack with all mined specs
    pack_dir = work / "models-pack"
    write_qlpack_yaml(pack_dir)
    write_extension_yaml(specs, pack_dir)

    out: dict[str, list[CandidatePath]] = {}
    for cwe in cwes:
        queries = CWE_QUERY_MAP.get(cwe)
        if not queries:
            out[cwe] = []
            continue
        sarif = await backend.run_query(db, queries, ext_pack_dir=pack_dir)
        out[cwe] = parse_sarif(sarif, cwe)
    return out


__all__ = [
    "CodeqlConfig",
    "CodeQLBackend",
    "CWE_QUERY_MAP",
    "TaintRunResult",
    "parse_sarif",
    "run_taint",
]
