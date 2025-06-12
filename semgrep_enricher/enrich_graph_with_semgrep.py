#!/usr/bin/env python3
import networkx as nx
import os
import uuid
import json
import logging
from typing import List, Dict, Any, Optional

# --- Configuration ---
# Get paths from environment variables or use defaults
AUGMENTED_JARVIS_GML_PATH = os.environ.get('AUGMENTED_JARVIS_GML_PATH', '/app/output/augmented_vulnerable_django_app.gml')
SEMGREP_RESULTS_PATH = os.environ.get('SEMGREP_RESULTS_PATH', '/app/output/semgrep_results.json')
OUTPUT_ENRICHED_GML_PATH = os.environ.get('OUTPUT_ENRICHED_GML_PATH', '/app/output/jarvis_semgrep_enriched_graph.gml')

logging.basicConfig(level=logging.DEBUG, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger("enrich_jarvis_semgrep")

def load_graph_from_gml(gml_path: str) -> Optional[nx.DiGraph]:
    """Loads a graph from a GML file."""
    logger.info(f"Attempting to load graph from: {gml_path}")
    if not os.path.exists(gml_path):
        logger.error(f"GML file not found: {gml_path}")
        return None
        
    try:
        # Check if file is empty
        if os.path.getsize(gml_path) == 0:
            logger.error(f"GML file is empty: {gml_path}")
            return None
            
        # Read file contents for debugging
        with open(gml_path, 'r') as f:
            content = f.read(1000)  # Read first 1000 chars for debugging
            logger.debug(f"GML file content (first 1000 chars): {content}")
        
        graph = nx.read_gml(gml_path)
        logger.info(f"Successfully loaded graph from {gml_path} ({graph.number_of_nodes()} nodes, {graph.number_of_edges()} edges).")
        return graph
    except Exception as e:
        logger.error(f"Error loading GML file {gml_path}: {e}", exc_info=True)
        return None

def load_semgrep_results(results_path: str) -> List[Dict[str, Any]]:
    """Loads semgrep results from a JSON file."""
    logger.info(f"Attempting to load Semgrep results from: {results_path}")
    if not os.path.exists(results_path):
        logger.error(f"Semgrep results file not found: {results_path}")
        return []
    try:
        with open(results_path, 'r') as f:
            data = json.load(f)
        findings = data.get('results', [])
        logger.info(f"Successfully loaded {len(findings)} findings from {results_path}.")
        return findings
    except Exception as e:
        logger.error(f"Error loading semgrep results from {results_path}: {e}", exc_info=True)
        return []

def find_or_create_file_node(graph: nx.DiGraph, abs_file_path: str) -> str:
    """
    Finds an existing node representing the file or creates a new one.
    The node ID will be the absolute file path.
    """
    node_id = abs_file_path
    if graph.has_node(node_id):
        # Ensure it has a 'file' type if it exists, or other basic attributes
        if 'type' not in graph.nodes[node_id]:
            graph.nodes[node_id]['type'] = 'file'
        if 'file' not in graph.nodes[node_id]:
            graph.nodes[node_id]['file'] = abs_file_path
        if 'scope' not in graph.nodes[node_id]:
            graph.nodes[node_id]['scope'] = 'project' # Assume project scope for scanned files
    else:
        graph.add_node(node_id,
                       type='file',
                       file=abs_file_path,
                       label=os.path.basename(abs_file_path),
                       scope='project',
                       description=f"Source file: {abs_file_path}")
        logger.debug(f"Created new file node: {node_id}")
    return node_id

def save_graph_to_gml(graph: nx.DiGraph, output_path: str):
    """Saves the graph to a GML file."""
    logger.info(f"Saving graph to: {output_path}")
    # Ensure all node/edge attributes are stringifiable for GML
    for _, data in graph.nodes(data=True):
        for key, value in data.items():
            if not isinstance(value, (str, int, float, bool)):
                data[key] = str(value)
    for _, _, data in graph.edges(data=True):
        for key, value in data.items():
            if not isinstance(value, (str, int, float, bool)):
                data[key] = str(value)

    try:
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        nx.write_gml(graph, output_path)
        logger.info(f"Successfully saved enriched graph to {output_path}")
    except Exception as e:
        logger.error(f"Error saving graph to {output_path}: {e}", exc_info=True)

def main():
    logger.info("Starting Semgrep enrichment for augmented Jarvis graph...")
    logger.info(f"Using GML path: {AUGMENTED_JARVIS_GML_PATH}")
    logger.info(f"Using Semgrep results path: {SEMGREP_RESULTS_PATH}")
    logger.info(f"Output will be saved to: {OUTPUT_ENRICHED_GML_PATH}")
    
    # List files in output directory for debugging
    output_dir = os.path.dirname(OUTPUT_ENRICHED_GML_PATH)
    if os.path.exists(output_dir):
        logger.info(f"Files in output directory: {os.listdir(output_dir)}")
    
    # If the augmented GML file is empty or doesn't exist, create a new graph
    if not os.path.exists(AUGMENTED_JARVIS_GML_PATH) or os.path.getsize(AUGMENTED_JARVIS_GML_PATH) == 0:
        logger.warning(f"GML file is missing or empty. Creating a new graph.")
        graph = nx.DiGraph()
    else:
        # 1. Load the augmented Jarvis graph
        graph = load_graph_from_gml(AUGMENTED_JARVIS_GML_PATH)
        if not graph:
            logger.warning("Creating a new graph since loading failed.")
            graph = nx.DiGraph()

    # 2. Load the semgrep findings
    semgrep_findings = load_semgrep_results(SEMGREP_RESULTS_PATH)
    if not semgrep_findings:
        logger.info("No findings from Semgrep. Saving graph as is.")
        save_graph_to_gml(graph, OUTPUT_ENRICHED_GML_PATH)
        return

    # 3. Integrate Semgrep findings into the graph
    logger.info(f"Integrating {len(semgrep_findings)} Semgrep findings...")
    for finding in semgrep_findings:
        file_path = finding.get('path')
        start_line = finding.get('start', {}).get('line')
        start_col = finding.get('start', {}).get('col')
        end_line = finding.get('end', {}).get('line')
        end_col = finding.get('end', {}).get('col')
        check_id = finding.get('check_id')
        message = finding.get('extra', {}).get('message', 'No message')
        severity = finding.get('extra', {}).get('metadata', {}).get('severity', 'UNKNOWN')
        if not severity:
            severity = finding.get('extra', {}).get('severity', 'UNKNOWN')

        if not file_path or start_line is None:
            logger.warning(f"Skipping Semgrep finding due to missing file path or line: {finding}")
            continue

        # Normalize the file path - remove /app/code prefix if present
        if file_path.startswith('/app/code/'):
            file_path = file_path[10:]  # Remove '/app/code/' prefix
        
        abs_file_path = file_path  # We'll use the normalized path as the node ID

        # Find or create a node representing this file
        affected_file_node_id = find_or_create_file_node(graph, abs_file_path)

        # Create a unique ID for the vulnerability node
        vuln_id = f"vulnerability::{uuid.uuid4()}"

        vuln_code_range = {
            'start': {'line': start_line, 'column': start_col},
            'end': {'line': end_line, 'column': end_col}
        }
        if start_col is None: del vuln_code_range['start']['column']
        if end_col is None: del vuln_code_range['end']['column']

        # Add the vulnerability node to the graph
        graph.add_node(vuln_id,
                      type='vulnerability',
                      scanner='semgrep',
                      vulnerability_type=check_id,
                      severity=severity,
                      description=message,
                      file=abs_file_path, # Redundant if linked to file node, but good for direct info
                      line=start_line,    # Primary line for quick reference
                      node_scope='internal' # Vulnerabilities are attributes of the code
                     )

        # Add an edge from the affected file node to the vulnerability node
        graph.add_edge(affected_file_node_id, vuln_id,
                      type='affected_by_vulnerability',
                      scanner_rule=check_id,
                      description=f"File {os.path.basename(abs_file_path)} affected by {check_id}")

        logger.debug(f"Added Semgrep vulnerability node {vuln_id} and linked it to file node {affected_file_node_id}.")

    # 4. Save the newly enriched graph
    save_graph_to_gml(graph, OUTPUT_ENRICHED_GML_PATH)

    logger.info("Semgrep enrichment process complete.")

if __name__ == "__main__":
    main() 