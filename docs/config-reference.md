# Configuration reference

`praetor.yaml` (loaded with `--config praetor.yaml` or `PRAETOR__CONFIG_PATH=...`).
All keys are env-overridable via `PRAETOR__<SECTION>__<KEY>` (double-underscore = nesting).

```yaml
routing:
  spec_mine:  anthropic:claude-sonnet-4-6
  verify:     anthropic:claude-opus-4-7
  logic:      anthropic:claude-opus-4-7
  mctsr:      anthropic:claude-opus-4-7

cache:
  db_path: .praetor/cache.db
  enabled: true

audit:
  log_path: .praetor/audit.jsonl
  enabled: true

codeql:
  bin: codeql
  build_mode: none   # none | autobuild | manual

scan:
  cwe_allowlist: []          # empty = all 20 supported CWEs
  confidence_gate: 0.7       # PR-mode threshold for `accept`
  deep_mode: false           # force every path through MCTSr
  max_paths_per_cwe: 50
  max_endpoints: 200
```

## Provider routing strings

`"<provider>:<model>"`. Providers: `anthropic` / `openai` / `gemini` / `vertex` / `azure` / `local`.

Example overrides:
- Anthropic Opus: `anthropic:claude-opus-4-7`
- Gemini Pro:     `gemini:gemini-2.5-pro`
- Vertex Pro:     `vertex:gemini-2.5-pro` (auth via SA env)
- Local Qwen:     `local:Qwen3-Coder-Next-80B-MoE` (set `LOCAL_LLM_BASE_URL`)

## Environment variables

| Variable | Purpose |
|---|---|
| `ANTHROPIC_API_KEY` | Anthropic provider auth |
| `OPENAI_API_KEY` | OpenAI provider auth |
| `GOOGLE_API_KEY` | Gemini AI Studio auth |
| `AZURE_OPENAI_API_KEY` + `AZURE_OPENAI_ENDPOINT` | Azure auth |
| `GOOGLE_APPLICATION_CREDENTIALS` | Vertex SA JSON path |
| `VERTEX_PROJECT` + `VERTEX_LOCATION` | Vertex project + region |
| `LOCAL_LLM_BASE_URL` | OpenAI-compatible local URL |
| `PRAETOR_EMIT_JAR` | Override path to `praetor-emit-*.jar` |
| `PRAETOR_JAVA` | Java binary path |
| `PRAETOR__CACHE__ENABLED=false` | Example: disable cache |
