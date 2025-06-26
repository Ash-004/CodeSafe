import os
import subprocess
import json
import networkx as nx
import argparse
from pathlib import Path

def run_semgrep_scan(target_dir):
    """
    Run semgrep scan on the target directory and return the results as a dictionary.
    """
    print(f"Scanning {target_dir} with semgrep...")
    
    try:
        target_path = Path(target_dir)
        if not target_path.is_dir():
            print(f"Error: Target directory '{target_dir}' not found.")
            return None

        python_files = [str(p) for p in target_path.rglob('*.py')]
        
        if not python_files:
            print("No Python files found to scan.")
            return None
            
        print(f"Found {len(python_files)} Python files to scan.")
        
        semgrep_cmd = ["semgrep", "scan", "--json", "--config", "r/all", "--metrics", "off"] + python_files
        semgrep_result = subprocess.run(semgrep_cmd, capture_output=True, text=True, check=False)
        
        print(f"Semgrep return code: {semgrep_result.returncode}")
        if semgrep_result.stderr:
            print(f"Semgrep stderr:\n{semgrep_result.stderr}")
        
        if semgrep_result.returncode not in [0, 1]:
            print(f"Error running semgrep: {semgrep_result.stderr}")
            return None
        
        # Check for empty output
        if not semgrep_result.stdout:
            print("Semgrep produced no output.")
            return None

        return json.loads(semgrep_result.stdout)
        
    except FileNotFoundError:
        print("Error: 'semgrep' command not found. Make sure Semgrep is installed and in your PATH.")
        return None
    except json.JSONDecodeError:
        print("Error: Failed to decode Semgrep's JSON output.")
        return None
    except Exception as e:
        print(f"An error occurred during Semgrep scan: {e}")
        return None

def enrich_graph(graph_path, semgrep_results_path, enriched_graph_path, code_path):
    """
    Enriches a graph from a JSON file with vulnerability data from a Semgrep JSON output.

    :param graph_path: Path to the input graph JSON file.
    :param semgrep_results_path: Path to the Semgrep results JSON file.
    :param enriched_graph_path: Path to save the enriched graph JSON file.
    :param code_path: The path to the source code directory in the container.
    """
    print(f"Loading graph from {graph_path}...")
    try:
        with open(graph_path, 'r', encoding='utf-8') as f:
            graph_data = json.load(f)
    except json.JSONDecodeError as e:
        print(f"Error reading graph from {graph_path}: {e}")
        return
    except FileNotFoundError:
        print(f"Error: Graph file not found at {graph_path}")
        return

    # Handle 'edges' key for backward compatibility with older graph formats
    if isinstance(graph_data, dict) and 'edges' in graph_data and 'links' not in graph_data:
        graph_data['links'] = graph_data.pop('edges')

    # Normalize file paths in the graph data
    if 'nodes' in graph_data:
        for node in graph_data['nodes']:
            if 'file_path' in node and node['file_path']:
                # Standardize path separators
                normalized_path = node['file_path'].replace('\\\\', '/').replace('\\', '/')
                
                # Make path relative to the project root
                # Assumes the first component is the project dir, which we strip
                parts = normalized_path.split('/')
                if len(parts) > 1:
                    relative_path = '/'.join(parts[1:])
                else:
                    relative_path = parts[0]
                
                # Construct the absolute path within the container
                node['file_path'] = f"{code_path}/{relative_path}"

    graph = nx.node_link_graph(graph_data)
    print(f"Successfully loaded graph as JSON with {graph.number_of_nodes()} nodes and {graph.number_of_edges()} edges.")

    print("Enriching graph with Semgrep results...")
    try:
        with open(semgrep_results_path, 'r', encoding='utf-8') as f:
            semgrep_data = json.load(f)
        findings = semgrep_data.get("results", [])
        print(f"Found {len(findings)} findings in Semgrep results.")
    except (json.JSONDecodeError, FileNotFoundError) as e:
        print(f"Error reading Semgrep results from {semgrep_results_path}: {e}")
        return

    vuln_count = 0
    for finding in findings:
        vuln_path = finding["path"]
        # In the container, semgrep might produce relative paths. Make them absolute from the container root.
        if not os.path.isabs(vuln_path):
            vuln_path = os.path.abspath(os.path.join("/", vuln_path))

        start_line = finding["start"]["line"]
        end_line = finding["end"]["line"]
        
        found_node = False
        for node_id, data in graph.nodes(data=True):
            node_path = data.get("file_path")
            
            if node_path == vuln_path:
                node_start = data.get("start", [0, 0])[0]
                node_end = data.get("end", [0, 0])[0]
                
                if node_start <= start_line <= node_end:
                    vuln_count += 1
                    node_attrs = graph.nodes[node_id]
                    if 'vulnerabilities' not in node_attrs:
                        node_attrs['vulnerabilities'] = []
                    
                    node_attrs['vulnerabilities'].append({
                        'check_id': finding['check_id'],
                        'message': finding['extra']['message'],
                        'severity': finding['extra']['severity']
                    })
                    # Mark the node as vulnerable
                    node_attrs['is_vulnerable'] = True
                    found_node = True
                    break
        
        if not found_node:
            print(f"Warning: Could not find a matching node for vulnerability at {vuln_path}:{start_line}")

    print(f"Successfully attached {vuln_count} vulnerabilities to nodes in the graph.")

    try:
        # Since write_gml can have issues with complex attributes, we use node_link_data for robust JSON serialization
        graph_data_out = nx.node_link_data(graph)
        with open(enriched_graph_path, 'w') as f:
            json.dump(graph_data_out, f, indent=4)
        print(f"Enriched graph saved to {enriched_graph_path} with {graph.number_of_nodes()} nodes and {graph.number_of_edges()} edges.")
    except Exception as e:
        print(f"Error saving enriched graph to {enriched_graph_path}: {e}")

def main():
    parser = argparse.ArgumentParser(description='Run Semgrep scan and enrich a call graph.')
    parser.add_argument('--code', required=True, help='Path to the application code to scan.')
    parser.add_argument('--graph', required=True, help='Path to the input graph file (JSON format).')
    parser.add_argument('--out-graph', required=True, help='Path to save the enriched GML graph.')
    parser.add_argument('--out-semgrep', required=True, help='Path to save the raw Semgrep JSON results.')
    args = parser.parse_args()

    semgrep_results = run_semgrep_scan(args.code)
    if semgrep_results:
        enrich_graph(args.graph, args.out_semgrep, args.out_graph, args.code)
        print("Enrichment process completed successfully.")
    else:
        print("Enrichment process failed.")
        exit(1)

if __name__ == "__main__":
    main() 