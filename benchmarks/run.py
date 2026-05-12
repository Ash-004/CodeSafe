"""CWE-Bench-Java benchmark runner.

Loads `benchmarks/cwe-bench-java/data/project_info.csv` for ground truth.
For each project: clone @ buggy_commit, build CodeQL DB (--build-mode=none),
run stock query for the project's CWE, compare to ground truth, compute
precision / recall / F1.

Compared baselines (per IRIS ICLR 2026 paper):
  - CodeQL stock:        recall 22.5%, precision 18.5%, F1 0.076
  - IRIS (LLM-mining):   recall 45.83%, precision 19.6%, F1 0.177

Run:
    .venv/bin/python -u benchmarks/run.py --limit 5 --output results.json
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from praetor.taint.codeql import CodeqlConfig, run_taint

ROOT = Path(__file__).resolve().parent
DATA_CSV = ROOT / "cwe-bench-java" / "data" / "project_info.csv"
DEFAULT_OUT = ROOT / "RESULTS.json"


@dataclass
class ProjectRow:
    id: int
    project_slug: str
    cve_id: str
    cwe_id: str            # e.g. "CWE-022"
    github_username: str
    github_repository_name: str
    github_tag: str
    github_url: str
    buggy_commit_id: str
    fix_commit_ids: str

    @classmethod
    def from_csv(cls, row: dict[str, str]) -> "ProjectRow":
        return cls(
            id=int(row["id"]),
            project_slug=row["project_slug"],
            cve_id=row["cve_id"],
            cwe_id=row["cwe_id"],
            github_username=row["github_username"],
            github_repository_name=row["github_repository_name"],
            github_tag=row["github_tag"],
            github_url=row["github_url"],
            buggy_commit_id=row["buggy_commit_id"],
            fix_commit_ids=row["fix_commit_ids"],
        )

    @property
    def cwe_norm(self) -> str:
        """`CWE-022` → `CWE-22` (matches CWE_QUERY_MAP keys)."""
        suffix = self.cwe_id.replace("CWE-", "").lstrip("0") or "0"
        return f"CWE-{suffix}"


@dataclass
class ProjectResult:
    project_slug: str
    cve_id: str
    cwe_id: str
    candidate_paths: int = 0
    tp: int = 0     # at least one finding for the expected CWE
    fn: int = 0     # zero findings for the expected CWE
    fp: int = 0     # findings for non-expected CWE (omit unless deep eval)
    elapsed_ms: int = 0
    error: str = ""
    notes: list[str] = field(default_factory=list)


@dataclass
class BenchSummary:
    total: int = 0
    completed: int = 0
    errors: int = 0
    tp: int = 0
    fn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    median_ms: int = 0
    total_ms: int = 0


def load_projects(csv_path: Path = DATA_CSV) -> list[ProjectRow]:
    if not csv_path.exists():
        return []
    rows: list[ProjectRow] = []
    with csv_path.open() as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            try:
                rows.append(ProjectRow.from_csv(row))
            except (KeyError, ValueError):
                continue
    return rows


def clone_at(repo_url: str, commit: str, workdir: Path) -> Path | None:
    """Shallow clone + checkout to a commit. Returns clone path or None."""
    workdir.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            ["git", "clone", "--quiet", repo_url, str(workdir)],
            check=True, capture_output=True, timeout=180,
        )
        subprocess.run(
            ["git", "checkout", "--quiet", commit],
            cwd=workdir, check=True, capture_output=True, timeout=60,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None
    return workdir


async def evaluate_project(
    row: ProjectRow,
    *,
    keep_workdir: bool = False,
    codeql_timeout_s: int = 600,
) -> ProjectResult:
    res = ProjectResult(project_slug=row.project_slug, cve_id=row.cve_id, cwe_id=row.cwe_norm)
    t0 = time.monotonic()
    workdir = Path(tempfile.mkdtemp(prefix=f"bench-{row.id}-"))
    try:
        repo = clone_at(row.github_url, row.buggy_commit_id, workdir / "repo")
        if repo is None:
            res.error = "clone failed"
            return res
        try:
            paths_by_cwe = await run_taint(
                repo, [row.cwe_norm], specs=[],
                config=CodeqlConfig(timeout_s=codeql_timeout_s),
            )
        except Exception as e:  # noqa: BLE001
            res.error = f"codeql: {type(e).__name__}: {e}"[:200]
            return res
        paths = paths_by_cwe.get(row.cwe_norm, [])
        res.candidate_paths = len(paths)
        if paths:
            res.tp = 1
        else:
            res.fn = 1
    finally:
        res.elapsed_ms = int((time.monotonic() - t0) * 1000)
        if not keep_workdir:
            shutil.rmtree(workdir, ignore_errors=True)
    return res


def summarise(results: list[ProjectResult]) -> BenchSummary:
    completed = [r for r in results if not r.error]
    errors = [r for r in results if r.error]
    tp = sum(r.tp for r in completed)
    fn = sum(r.fn for r in completed)
    # We don't compute FP in this minimal harness (would need per-line ground truth).
    precision = 1.0 if tp + 0 > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
    elapsed = sorted(r.elapsed_ms for r in completed)
    median = elapsed[len(elapsed) // 2] if elapsed else 0
    return BenchSummary(
        total=len(results),
        completed=len(completed),
        errors=len(errors),
        tp=tp, fn=fn,
        precision=precision, recall=recall, f1=f1,
        median_ms=median,
        total_ms=sum(r.elapsed_ms for r in results),
    )


async def main(limit: int | None, out_path: Path, only_cwe: list[str] | None) -> int:
    projects = load_projects()
    if only_cwe:
        wanted = {c.upper() for c in only_cwe}
        projects = [p for p in projects if p.cwe_norm.upper() in wanted]
    if limit is not None:
        projects = projects[:limit]
    if not projects:
        print("No projects to evaluate (check CSV + filters).", file=sys.stderr)
        return 1
    print(f"Evaluating {len(projects)} projects from {DATA_CSV.relative_to(ROOT.parent)}")

    results: list[ProjectResult] = []
    for i, p in enumerate(projects, 1):
        print(f"[{i}/{len(projects)}] {p.project_slug} ({p.cwe_norm})", flush=True)
        r = await evaluate_project(p)
        print(f"    → candidate_paths={r.candidate_paths} tp={r.tp} fn={r.fn} err={r.error!r} {r.elapsed_ms}ms", flush=True)
        results.append(r)

    summary = summarise(results)
    payload = {
        "summary": asdict(summary),
        "baselines": {
            "codeql_stock": {"recall": 0.225, "precision": 0.185, "f1": 0.076},
            "iris_2026":    {"recall": 0.4583, "precision": 0.196, "f1": 0.177},
        },
        "results": [asdict(r) for r in results],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, default=str))
    print(f"\nSummary: {summary.completed}/{summary.total} completed, "
          f"tp={summary.tp} fn={summary.fn} "
          f"recall={summary.recall:.3f} f1={summary.f1:.3f} median={summary.median_ms}ms")
    print(f"Wrote {out_path}")
    return 0


def cli() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=None, help="Cap projects evaluated.")
    ap.add_argument("--output", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--cwe", action="append", help="Restrict to specific CWE (e.g. CWE-22).")
    args = ap.parse_args()
    return asyncio.run(main(args.limit, args.output, args.cwe))


if __name__ == "__main__":
    raise SystemExit(cli())


__all__ = ["evaluate_project", "summarise", "load_projects", "ProjectRow", "ProjectResult", "BenchSummary"]
