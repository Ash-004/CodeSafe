# Praetor architecture

## 1. Pipeline (8 stages)

```
repo  →  Java IR  →  endpoints  →  spec mine  →  CodeQL taint  →  CandidatePath
                                                              ↓
                                                     verifier  →  Verdict
                                                              ↓
                                                 (deep) MCTSr →  refined Verdict
                                                              ↓
                                               logic agent     →  IDOR / authz / business-logic
                                                              ↓
                                         SCA + secrets + IaC  →  side-channel Findings
                                                              ↓
                                                     reporter →  SARIF + JSON + Markdown
                                                              ↓
                                                  attestation  →  cosign-signed Manifest
```

## 2. Components

| Component | Responsibility |
|---|---|
| `praetor/ir/java/` | OpenRewrite-based Java callgraph + endpoint detection |
| `praetor/spec/` | LLM-mined per-(dep × CWE) source/sink/sanitizer specs, cached |
| `praetor/taint/` | CodeQL CLI wrapper, models-as-data .ext.yml, BFS fallback |
| `praetor/verify/` | Per-path LLM verifier, prompt-cacheable system context |
| `praetor/logic/` | MCTSr (deep mode) + tool-use logic agent (IDOR/authz) |
| `praetor/sca/` | OSV.dev presence-only CVE matcher |
| `praetor/secrets/` | Gitleaks + LLM placeholder verifier |
| `praetor/iac/` | Checkov + LLM verifier on HIGH/MEDIUM |
| `praetor/report/` | SARIF 2.1.0 + canonical JSON + Markdown PR comment + OpenVEX |
| `praetor/core/attestation.py` | cosign keyless sign-blob of Manifest |
| `praetor/server/` | FastAPI app + GitHub App webhook + check_run lifecycle |
| `praetor/llm/` | 6 provider abstractions (anthropic, openai, gemini, vertex, azure, local) |

## 3. Data shapes

All cross-stage artefacts are pydantic. See `praetor/core/models.py`:
`Endpoint`, `Spec`, `CandidatePath`, `PathNode`, `Verdict`, `Finding`, `Manifest`.

## 4. Cache layers

- **SpecCache** (`praetor/core/cache.py` → `praetor.spec.cache.SpecCache`)
  SQLite per `(artifact, version, cwe)`. Forever.
- **LLM response cache** (`praetor/llm/cache.CachedProvider`)
  sha256 of `(provider, model, messages)`. Bypass with `--no-cache`.
- **MCTSr memo** (`praetor/logic/mctsr.MCTSr.cache`)
  Keyed `(cwe, sha256(function_source))`.

## 5. Determinism

- `praetor/report/json_writer.py` sorts keys + sorts findings by `(severity, id)`.
- SARIF rendering is fingerprint-stable across runs of the same input.
- `praetor/core/attestation.py` hashes findings via stable JSON dump.

## 6. Concurrency

- `praetor/spec/miner.Miner` — `Semaphore(N)`, per-call timeout, retry-on-rate-limit (provider level).
- `praetor/verify/verifier.Verifier` — `Semaphore(8)` + 3× backoff retry.
- `praetor/logic/analyzer.LogicAnalyzer` — `Semaphore(4)`, 12 tool-iters cap, 60s timeout per endpoint.
- `praetor/sca/osv_client.OSVClient` — `Semaphore(16)`.
