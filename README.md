# Praetor

> LLM-driven SAST for Java. Spec mining → CodeQL taint → LLM verifier → business-logic agent.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![CodeQL 2.18+](https://img.shields.io/badge/CodeQL-2.18+-green.svg)](https://github.com/github/codeql-cli-binaries)

## What

Praetor is an LLM-augmented SAST that:

1. Builds a Java callgraph **without compiling** (OpenRewrite, `--build-mode=none`).
2. Mines source / sink / sanitizer specs per `(dependency, CWE)` using frontier LLMs (no RAG — frontier models cover the taxonomy inline).
3. Feeds mined specs to **CodeQL** as `models-as-data` extensions (April 2026 sanitizers/validators support).
4. Runs an **LLM verifier** per candidate path → accepts (≥0.7), rejects (≤0.3), or escalates to **refined MCTSr** (`--deep-mode`) for borderline cases.
5. Runs a **business-logic agent** (`tool_use` loop with 6 native tools) per endpoint for IDOR / authz / workflow-bypass — bugs taint analysis can't see.
6. Adds SCA (OSV.dev) + secrets (gitleaks) + IaC (checkov) side channels.
7. Emits SARIF + canonical JSON + Markdown PR comment + OpenVEX overlay + cosign-signed in-toto manifest.

## CWE coverage

15 taint-shaped + 5 pattern bugs = 20 CWEs covering OWASP Top 10 ∩ MITRE Top 25 ∩ taint-detectable:

| Family | CWEs |
|---|---|
| Injection | 89 (SQLi), 78 (cmd), 79 (XSS), 90 (LDAP), 643 (XPath), 94 (code), 1336 (SSTI), 93 (HTTP) |
| Deserialization / XXE | 502, 611 |
| SSRF / JNDI / Open Redirect | 918, 917 (Log4Shell-class), 601 |
| Path / Upload | 22, 434 |
| Crypto / RNG / Creds / TLS / Cookie | 327, 330, 798, 295, 614 |

## Quick start

```bash
# Local
uv venv --python 3.12
uv pip install -e '.[llm,server]'

# Auth (pick one)
export ANTHROPIC_API_KEY=...
# or OPENAI_API_KEY=... / GOOGLE_API_KEY=... / Vertex SA path

praetor scan path/to/repo --output out.sarif
```

## Docker

```bash
docker build -t praetor:dev .
docker run --rm -v "$(pwd):/workspace" -e ANTHROPIC_API_KEY \
  praetor:dev scan /workspace --output /workspace/out.sarif
```

## GitHub Action

```yaml
- uses: yourorg/praetor/.github/actions/scan-action@v0.0.1
  with:
    path: .
    anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
```

## Per-stage LLM routing

Different model per stage. Mix providers freely.

```yaml
# praetor.yaml
routing:
  spec_mine:  vertex:gemini-2.5-flash       # cheap, batched
  verify:     anthropic:claude-opus-4-7     # accuracy stage
  logic:      anthropic:claude-opus-4-7     # tool_use loop
  mctsr:      anthropic:claude-opus-4-7     # deep reasoning
```

6 providers supported: `anthropic`, `openai`, `gemini`, `vertex` (SA), `azure`, `local` (OpenAI-compatible: vLLM / Ollama / llama.cpp-server).

## Caches

- **SpecCache** — per `(artifact, version, cwe)` SQLite. First scan of a dep pays; every subsequent scan is free.
- **LLM response cache** — sha256 of `(provider, model, messages)`. Bypass with `--no-cache`.
- **MCTSr memo** — per `(cwe, sha256(function_source))`.
- **Anthropic prompt cache** markers on system prefix → 90% off cache reads + 50% off Batch API.

## Audit trail (SOC 2 ready)

Every LLM call appended to `audit.jsonl`: model, prompt_hash, response_hash, tokens_in, tokens_out, stage, scan_id, ts. Combined with cosign-signed manifest → tamper-evident scan record.

## Benchmarks

See [`docs/benchmarks.md`](docs/benchmarks.md). Baselines:

| Tool | Recall | F1 |
|---|---|---|
| CodeQL stock | 22.5% | 0.076 |
| IRIS (ICLR 2026) | 45.83% | 0.177 |
| Praetor v0.1.0 | TBD | TBD |

## Documentation

| File | Purpose |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | 8-stage pipeline + components + cache layers |
| [`docs/deployment.md`](docs/deployment.md) | Local / Docker / GH Action / self-hosted server |
| [`docs/config-reference.md`](docs/config-reference.md) | `praetor.yaml` schema + env vars |
| [`docs/github-app-setup.md`](docs/github-app-setup.md) | GitHub App registration + check_run flow |
| [`docs/benchmarks.md`](docs/benchmarks.md) | CWE-Bench-Java methodology + IRIS comparison |
| [`CHANGELOG.md`](CHANGELOG.md) | Per-phase delivery notes |

## License

MIT.
