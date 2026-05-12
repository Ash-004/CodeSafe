# Benchmarks

Run:
```bash
.venv/bin/python -u benchmarks/run.py --limit 10 --output benchmarks/RESULTS.json
```

## Baselines (CWE-Bench-Java)

| Tool | Recall | Precision | F1 |
|---|---|---|---|
| CodeQL stock (default queries, no LLM) | 22.5% | 18.5% | 0.076 |
| **IRIS (ICLR 2026)** — LLM spec mining + CodeQL | **45.83%** | 19.6% | 0.177 |
| llm-sast-scanner (SunWeb3Sec, curated benchmark) | ~100% | ~98% | (curated) |
| Praetor v0.1.0 (this repo)             | TBD     | TBD       | TBD |

## How recall is computed

For each `(project, CWE)` pair in `cwe-bench-java/data/project_info.csv`:

1. Clone repo at `buggy_commit_id`.
2. Build CodeQL DB with `--build-mode=none`.
3. Run the stock CodeQL query for the project's expected CWE (via `praetor.taint.codeql.run_taint`).
4. **True positive** = ≥1 candidate path emitted for the expected CWE.
5. **False negative** = zero candidate paths emitted.

Precision is best-effort in this harness; per-line ground truth would require running each finding through the verifier.

## What's not measured here yet

- Per-line precision (true vs spurious paths).
- LLM cost per scan.
- Verifier accuracy on borderline cases (Phase 5 + MCTSr).
- End-to-end PR-mode wallclock (target ≤60s on Vulnado, ≤180s on WebGoat).

These are tracked in `RESULTS.md` once the full pipeline runs against the benchmark with a real API key.
