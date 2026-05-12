# Changelog

All notable changes to this project will be documented here.
The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.0.1] — 2026-04-30

### Added
- **Phase 0** — Toolchain spike: JDK 17 / Maven / CodeQL 2.25 / cosign 3 / gitleaks / checkov verified end-to-end on Vulnado.
- **Phase 1** — Skeleton + 6-provider LLM router (anthropic / openai / gemini / vertex / azure / local), SQLite spec + LLM cache, append-only audit log, click CLI, pydantic settings.
- **Phase 2** — Java IR: OpenRewrite-based callgraph emitter (`praetor-emit.jar`), endpoint detection (Spring / JAX-RS / Servlet / Kafka / main), pom.xml + Gradle dep parsers. 100% recall on WebGoat endpoint detection in 2.8s.
- **Phase 3** — Spec mining: 20 CWE templates, batched LLM calls (≤50 APIs/batch), per-(artifact, version, cwe) cache.
- **Phase 4** — Symbolic taint: CodeQL `--build-mode=none` wrapper, models-as-data `.ext.yml` emitter, BFS fallback over OpenRewrite callgraph. SARIF → CandidatePath parser.
- **Phase 5** — Path verification: async LLM verifier with prompt cache markers, ≥0.7 accept / ≤0.3 reject / mid → MCTSr branching, 3× retry with exp backoff.
- **Phase 5b** — Refined MCTSr (`praetor/logic/mctsr.py`, 361 LOC) with PUCT selection (c=1.5), batch expansion, deterministic reward (0.6 LLM + 0.4 code-evidence), 16-sim / 4-depth / 120s / $0.50 caps, SQLite memo.
- **Phase 6** — Business-logic agent: 6 native tools (`get_code`, `get_callers`, `get_callees`, `lookup_endpoint`, `get_dataflow`, `finish`), per-endpoint loop (12 iters / 60s).
- **Phase 7** — SCA (OSV.dev async client, Sem(16), tenacity retries) + secrets (gitleaks wrapper + LLM placeholder verifier) + IaC (checkov wrapper + LLM HIGH/MEDIUM verifier).
- **Phase 8** — Reporting + attestation: SARIF 2.1.0 emitter (fingerprint-stable), canonical JSON writer, Markdown PR comment, OpenVEX overlay, cosign keyless `sign-blob --bundle` (v3 API).
- **Phase 9** — FastAPI server (`POST /scan`, `GET /scans/{id}`, `/healthz`, `/metrics`), GitHub App webhook (HMAC verify, RS256 JWT, installation tokens), check_run lifecycle + SARIF gzip+b64 upload.
- **Phase 10** — CWE-Bench-Java benchmark runner with precision/recall/F1 computation, IRIS / CodeQL-stock baselines for comparison.
- **Phase 11** — Multi-stage Dockerfile (jdk-build / codeql-fetch / runtime), GitHub Action composite (`uses: praetor/scan-action@v0.0.1`), docs (architecture / deployment / config-reference / benchmarks / github-app-setup).

### Notes
- 20 CWEs covered (15 taint-shaped + 5 pattern bugs).
- LLM provider mixing per stage — different models for spec-mine vs verify vs logic vs MCTSr.
- Anthropic prompt caching markers on system prefix (90% off cache reads + 50% off Batch API → ~95% cost reduction in steady state).
- SOC 2 audit trail: every LLM call recorded to `audit.jsonl` with prompt_hash + response_hash + tokens.
- Manifest cosign-signed via Sigstore Fulcio (keyless OIDC).
- ~7,800 LOC src + tests; 145 unit tests passing in ~9s.

### Known limitations
- Qwiklabs sandboxes used during development expired before all end-to-end demos completed; verification of full pipeline on Vulnado requires a real GCP / Anthropic / OpenAI key.
- Benchmark numbers vs IRIS pending real benchmark run on `cwe-bench-java`.
- No JS/TS/Go/Python backends yet — Java only.
