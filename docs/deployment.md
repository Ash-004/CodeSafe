# Deployment

## Local

```bash
uv venv --python 3.12
uv pip install -e '.[llm,server]'
export ANTHROPIC_API_KEY=...   # or OPENAI_API_KEY / GOOGLE_API_KEY / vertex SA
praetor scan path/to/repo --output out.sarif
```

## Docker

```bash
docker build -t praetor:dev .
docker run --rm \
  -v "$(pwd):/workspace" \
  -e ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY \
  praetor:dev scan /workspace --output /workspace/out.sarif
```

The image bakes JRE 17 + Python 3.12 + CodeQL 2.18 + the praetor-emit jar.
First scan downloads `codeql/java-queries` (~80 MB cached in `~/.codeql`).

## GitHub Action

```yaml
name: Praetor security scan
on:
  pull_request: { branches: [main] }
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: yourorg/praetor/.github/actions/scan-action@v0.0.1
        with:
          path: .
          deep-mode: 'false'
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
```

SARIF auto-uploads to the Security tab.

## Self-hosted server

```bash
praetor serve --host 0.0.0.0 --port 8080 --config praetor.yaml
# POST /scan       -> scan a repo URL, returns 202 + scan_id
# GET  /scans/{id} -> status + sarif/manifest paths
# GET  /healthz    -> liveness
# GET  /metrics    -> Prometheus counters
```

GitHub App credentials read from env:
- `PRAETOR_GH_APP_ID`
- `PRAETOR_GH_PRIVATE_KEY_PEM`
- `PRAETOR_GH_WEBHOOK_SECRET`

Webhook URL: `https://your-host/gh/webhook`.

## Vertex AI service account

```bash
export GOOGLE_APPLICATION_CREDENTIALS=~/.config/praetor/vertex-sa.json
export VERTEX_PROJECT=my-gcp-project
export VERTEX_LOCATION=us-central1
```

In `praetor.yaml`:
```yaml
routing:
  spec_mine:  vertex:gemini-2.5-flash
  verify:     vertex:gemini-2.5-pro
  logic:      vertex:gemini-2.5-pro
```
