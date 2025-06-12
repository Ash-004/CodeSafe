#!/usr/bin/env python3

import os
import subprocess
import argparse
import sys
import json
from pathlib import Path

def run_semgrep_enricher(vulnerable_app_path, output_dir, graph_file):
    """
    Run the semgrep-enricher Docker container to scan the vulnerable app and enrich the graph.
    
    Args:
        vulnerable_app_path: Path to the vulnerable Django application
        output_dir: Directory to store output files
        graph_file: Path to the augmented graph file to be enriched
    """
    # Ensure paths are absolute
    vulnerable_app_path = os.path.abspath(vulnerable_app_path)
    output_dir = os.path.abspath(output_dir)
    
    # Ensure output directory exists
    os.makedirs(output_dir, exist_ok=True)
    
    # Copy the graph file to the output directory if it's not already there
    graph_basename = os.path.basename(graph_file)
    output_graph_path = os.path.join(output_dir, graph_basename)
    
    if graph_file != output_graph_path:
        try:
            with open(graph_file, 'r') as src, open(output_graph_path, 'w') as dst:
                dst.write(src.read())
            print(f"Copied graph file to {output_graph_path}")
        except Exception as e:
            print(f"Error copying graph file: {e}")
            return False
    
    # Run the Docker container
    cmd = [
        "docker", "run", "--rm",
        "-v", f"{vulnerable_app_path}:/app/code:ro",
        "-v", f"{output_dir}:/app/output",
        "-e", f"AUGMENTED_JARVIS_GML_PATH=/app/output/{graph_basename}",
        "-e", "SEMGREP_RESULTS_PATH=/app/output/semgrep_results.json",
        "-e", "OUTPUT_ENRICHED_GML_PATH=/app/output/jarvis_semgrep_enriched_graph.gml",
        "semgrep-enricher"
    ]
    
    print(f"Running command: {' '.join(cmd)}")
    
    try:
        result = subprocess.run(cmd, check=True, text=True, capture_output=True)
        print("Container executed successfully")
        print(result.stdout)
        return True
    except subprocess.CalledProcessError as e:
        print(f"Error running container: {e}")
        print(f"STDOUT: {e.stdout}")
        print(f"STDERR: {e.stderr}")
        return False

def main():
    parser = argparse.ArgumentParser(description='Run Semgrep scanner and graph enricher')
    parser.add_argument('--app', required=True, help='Path to vulnerable Django application')
    parser.add_argument('--output', required=True, help='Directory to store output files')
    parser.add_argument('--graph', required=True, help='Path to augmented graph file')
    
    args = parser.parse_args()
    
    # Validate paths
    if not os.path.isdir(args.app):
        print(f"Error: Application path {args.app} is not a valid directory")
        sys.exit(1)
        
    if not os.path.isfile(args.graph):
        print(f"Error: Graph file {args.graph} does not exist")
        sys.exit(1)
    
    success = run_semgrep_enricher(args.app, args.output, args.graph)
    if success:
        print(f"Process completed successfully. Enriched graph saved to {os.path.join(args.output, 'jarvis_semgrep_enriched_graph.gml')}")
        sys.exit(0)
    else:
        print("Process failed")
        sys.exit(1)

if __name__ == "__main__":
    main() 