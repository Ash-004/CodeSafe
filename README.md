# CodeSafe

A collection of security tools for code analysis.

## Semgrep Graph Enricher

The Semgrep Graph Enricher is located in the `semgrep_enricher` directory. It scans a codebase for security vulnerabilities using Semgrep and enriches a call graph with the findings.

To use it, run:

```bash
python run_semgrep.py --app <path-to-app> --output <output-directory> --graph <path-to-graph>
```

For more details, see [SEMGREP_ENRICHER_README.md](semgrep_enricher/SEMGREP_ENRICHER_README.md).

## Installation

```bash
pip install .
```

## Usage

```bash
securecode scan <path_to_code>
``` 