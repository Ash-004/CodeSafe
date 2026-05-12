"""Phase 6 decision gate: run business-logic agent on Vulnado endpoints.

Tests the IDOR/auth-bypass detection that taint analysis can't see.

Run:
    GOOGLE_APPLICATION_CREDENTIALS=~/.config/praetor/vertex-sa.json \\
    VERTEX_PROJECT=qwiklabs-gcp-01-b05e6d7d0e85 \\
    VERTEX_LOCATION=us-central1 \\
    .venv/bin/python -u scripts/demo_vulnado_logic.py
"""
from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

from praetor.ir.java.backend import JavaBackend
from praetor.ir.java.endpoints import detect_endpoints
from praetor.llm.router import make_provider
from praetor.logic.analyzer import LogicAnalyzer

REPO = Path("/Users/ash/praetor/benchmarks/vulnado")
MODEL = "vertex:gemini-2.5-pro"


async def main() -> int:
    t0 = time.monotonic()
    print("=" * 60)
    print("Phase 6 demo — business-logic agent on Vulnado")
    print("=" * 60)

    backend = JavaBackend()
    ir = backend.analyse(REPO)
    eps = detect_endpoints(ir.graph)
    print(f"Discovered {len(eps)} endpoints. Auditing each:")
    for e in eps:
        print(f"  - {e.framework:8s} {e.http_method or '-':6s} {e.qualified_name}")

    provider = make_provider(
        MODEL,
        project=os.environ["VERTEX_PROJECT"],
        location=os.environ.get("VERTEX_LOCATION", "us-central1"),
        credentials_path=os.environ["GOOGLE_APPLICATION_CREDENTIALS"],
    )
    analyzer = LogicAnalyzer(
        provider, ir.graph, eps, REPO,
        max_iters=12, per_endpoint_timeout_s=90.0, concurrency=2,
    )
    print(f"\nUsing {MODEL}, max_iters=12, timeout=90s, concurrency=2\n")

    t = time.monotonic()
    results = await analyzer.analyse_all()
    elapsed = int((time.monotonic() - t) * 1000)
    print(f"\nAnalyzed {len(results)} endpoints in {elapsed} ms ({elapsed / 1000:.1f}s)")
    print()

    flagged = [r for r in results if r.verdict.is_exploitable and r.verdict.confidence >= 0.5]
    safe = [r for r in results if not r.verdict.is_exploitable]
    print(f"Flagged: {len(flagged)}   Safe: {len(safe)}   Inconclusive: {len(results) - len(flagged) - len(safe)}")
    print()

    for r in results:
        mark = "🚩" if (r.verdict.is_exploitable and r.verdict.confidence >= 0.5) else "  "
        print(f"{mark} [{r.endpoint.http_method or '-':6s}] {r.endpoint.qualified_name}")
        print(f"     conf={r.verdict.confidence:.2f}  severity={r.verdict.severity}  exploitable={r.verdict.is_exploitable}")
        print(f"     tools used: {len(r.tool_calls)} ({', '.join(c[0] for c in r.tool_calls)[:140]})")
        if r.verdict.attack_payload:
            print(f"     payload : {r.verdict.attack_payload[:140]}")
        print(f"     reasoning: {r.verdict.reasoning[:300]}")
        print()

    total = int((time.monotonic() - t0) * 1000)
    print("=" * 60)
    print(f"Total wall: {total} ms ({total / 1000:.1f}s)")
    print(f"Decision gate: ≥1 IDOR found? {'YES' if flagged else 'NO'}")
    return 0 if flagged else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
