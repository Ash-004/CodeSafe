"""End-to-end Praetor demo on Vulnado: Phase 2 → 3 → 4 → 5 with real Vertex calls.

Run:
    GOOGLE_APPLICATION_CREDENTIALS=~/.config/praetor/vertex-sa.json \\
    VERTEX_PROJECT=qwiklabs-gcp-01-b05e6d7d0e85 \\
    VERTEX_LOCATION=us-central1 \\
    .venv/bin/python scripts/demo_vulnado_e2e.py
"""
from __future__ import annotations

import asyncio
import os
import time
from collections import Counter
from pathlib import Path

from praetor.core.cache import Cache
from praetor.ir.java.backend import JavaBackend
from praetor.ir.java.endpoints import detect_endpoints
from praetor.ir.java.pom import parse_repo as parse_poms
from praetor.llm.router import make_provider
from praetor.spec.cache import SpecCache
from praetor.spec.miner import Miner
from praetor.taint.codeql import run_taint
from praetor.verify.prompts import build_project_context
from praetor.verify.verifier import Verifier, split_by_branch

REPO = Path("/Users/ash/praetor/benchmarks/vulnado")
# Per-stage routing — Qwiklabs sandbox doesn't have gen-3 preview access.
SPEC_MINE_MODEL = "vertex:gemini-2.5-flash"
VERIFY_MODEL = "vertex:gemini-2.5-pro"
# Limit CWEs for the demo so spec mining costs stay <$0.10
DEMO_CWES = ("CWE-89", "CWE-78")  # 2 CWEs to keep total LLM calls ~44 not 88


def banner(s: str) -> None:
    line = "=" * len(s)
    print(f"\n{line}\n{s}\n{line}")


async def main() -> int:
    t_total = time.monotonic()

    banner("Phase 2 — Java IR (callgraph + endpoints + pom)")
    backend = JavaBackend()
    ir = backend.analyse(REPO)
    eps = detect_endpoints(ir.graph)
    deps = parse_poms(REPO)
    print(f"  callgraph    : {ir.node_count} nodes, {ir.edge_count} edges, {ir.elapsed_ms} ms")
    print(f"  endpoints    : {len(eps)} ({Counter(e.framework for e in eps).most_common()})")
    print(f"  dependencies : {len(deps)} (top: {[d.coordinate for d in deps[:3]]})")

    provider_kwargs = dict(
        project=os.environ.get("VERTEX_PROJECT"),
        location=os.environ.get("VERTEX_LOCATION", "us-central1"),
        credentials_path=os.environ.get("GOOGLE_APPLICATION_CREDENTIALS"),
    )
    spec_provider = make_provider(SPEC_MINE_MODEL, **provider_kwargs)
    verify_provider = make_provider(VERIFY_MODEL, **provider_kwargs)

    cache_path = Path("/tmp/praetor-demo-cache.db")
    cache_path.unlink(missing_ok=True)
    cache = Cache(cache_path)
    await cache.open()
    try:
        banner(f"Phase 3 — Spec mining ({SPEC_MINE_MODEL}, {len(DEMO_CWES)} CWEs)")
        sc = SpecCache(cache)
        miner = Miner(spec_provider, sc, cwes=DEMO_CWES, batch_size=50, concurrency=4)
        t = time.monotonic()
        mined = await miner.mine_repo(ir.graph, deps)
        spec_ms = int((time.monotonic() - t) * 1000)
        all_specs = [s for groups in mined.values() for cwe_specs in groups.values() for s in cwe_specs]
        kinds = Counter(s.kind for s in all_specs)
        cwes = Counter(s.cwe for s in all_specs)
        hits, misses = await sc.hit_rate()
        print(f"  mined groups : {len(mined)}")
        print(f"  total specs  : {len(all_specs)}")
        print(f"  by kind      : {dict(kinds)}")
        print(f"  by cwe       : {dict(cwes)}")
        print(f"  cache hits/misses: {hits}/{misses}")
        print(f"  spec mining took : {spec_ms} ms")

        for group, cwe_map in list(mined.items())[:3]:
            print(f"\n  Sample group: {group}")
            for cwe, specs in cwe_map.items():
                if not specs:
                    continue
                print(f"    {cwe} ({len(specs)} specs):")
                for s in specs[:3]:
                    print(f"      - {s.kind:10s} conf={s.confidence:.2f}  {s.api}")

        banner("Phase 4 — CodeQL with mined extensions")
        t = time.monotonic()
        paths_by_cwe = await run_taint(REPO, list(DEMO_CWES), all_specs)
        cq_ms = int((time.monotonic() - t) * 1000)
        total_paths = sum(len(p) for p in paths_by_cwe.values())
        print(f"  candidate paths : {total_paths}")
        for cwe, paths in paths_by_cwe.items():
            if paths:
                for p in paths[:3]:
                    sink = p.nodes[-1]
                    print(f"    {cwe}: {sink.file}:{sink.line}  (sink: {p.sink_node[:80]})")
        print(f"  codeql took    : {cq_ms} ms")

        flat_paths = [p for paths in paths_by_cwe.values() for p in paths]
        if not flat_paths:
            print("\n(no candidate paths — Phase 5 skipped)")
            return 0

        banner(f"Phase 5 — Verifier ({VERIFY_MODEL}, {len(flat_paths)} paths)")
        ctx = build_project_context(REPO, deps, framework_hint="spring")
        verifier = Verifier(verify_provider, ctx, concurrency=4)
        t = time.monotonic()
        results = await verifier.verify_all(flat_paths)
        v_ms = int((time.monotonic() - t) * 1000)
        by_branch = split_by_branch(results)
        print(f"  verified : {len(results)} paths in {v_ms} ms")
        print(f"  branches : accept={len(by_branch['accept'])} reject={len(by_branch['reject'])} needs_deep={len(by_branch['needs_deep'])}")
        print()
        for r in results:
            mark = {"accept": "[ACCEPT]", "reject": "[REJECT]", "needs_deep": "[DEEP] "}[r.branch]
            sink = r.path.nodes[-1]
            print(f"  {mark} {r.path.cwe} @ {sink.file}:{sink.line}")
            print(f"          conf={r.verdict.confidence:.2f} severity={r.verdict.severity} exploit={r.verdict.is_exploitable}")
            if r.verdict.attack_payload:
                print(f"          payload : {r.verdict.attack_payload[:120]}")
            print(f"          reasoning: {r.verdict.reasoning[:200]}")
    finally:
        await cache.close()

    banner("Summary")
    total_ms = int((time.monotonic() - t_total) * 1000)
    print(f"  Total wall clock: {total_ms} ms ({total_ms / 1000:.1f}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
