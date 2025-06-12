# Semgrep Graph Enricher

This tool scans a codebase for security vulnerabilities using Semgrep and enriches a call graph with the findings.

## Overview

The workflow consists of the following steps:

1. Run Semgrep on a target codebase to identify security vulnerabilities
2. Load an existing call graph (GML format)
3. Enrich the graph with vulnerability data from Semgrep
4. Save the enriched graph for further analysis

## Components

- `run_semgrep_scan.py`: Scans a target directory with Semgrep and saves results to JSON
- `enrich_graph_with_semgrep.py`: Loads a graph and Semgrep results, enriches the graph, and saves it
- `run_semgrep_enricher.py`: Orchestrates the Docker container execution with proper volume mounts
- `semgrep-enricher-dockerfile`: Defines the Docker image for running the enrichment process

## Usage

### Prerequisites

- Docker installed and running
- Python 3.x

### Building the Docker Image

```bash
docker build -t semgrep-enricher -f semgrep-enricher-dockerfile .
```

### Running the Enrichment Process

```bash
python run_semgrep_enricher.py --app <path-to-app> --output <output-directory> --graph <path-to-graph>
```

Parameters:
- `--app`: Path to the application code to scan
- `--output`: Directory to store output files
- `--graph`: Path to the augmented graph file to enrich

### Output Files

The process generates the following output files:
- `semgrep_results.json`: Raw Semgrep scan results
- `jarvis_semgrep_enriched_graph.gml`: Enriched graph with vulnerability data

## Graph Structure

The enriched graph includes:
- Original nodes and edges from the input graph
- File nodes representing scanned files
- Vulnerability nodes with details from Semgrep findings
- Edges connecting file nodes to their associated vulnerabilities

## Example

```bash
python run_semgrep_enricher.py --app vulnerable-django-app --output output --graph output/augmented_vulnerable_django_app.gml
```

This will:
1. Scan the `vulnerable-django-app` directory with Semgrep
2. Load the graph from `output/augmented_vulnerable_django_app.gml`
3. Enrich the graph with Semgrep findings
4. Save the enriched graph to `output/jarvis_semgrep_enriched_graph.gml` 