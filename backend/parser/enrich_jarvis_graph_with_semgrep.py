import networkx as nx
import os
import uuid
import logging
import glob
from typing import List, Optional, Dict, Any

# Attempt to import SemgrepScanner
try:
    from backend.scanner.scanners.semgrep_scanner import SemgrepScanner
except ImportError:
    logging.error(
        "Failed to import SemgrepScanner from backend.scanner.scanners.semgrep_scanner."
    )
    logging.error(
        "Ensure the script is run from a location where the 'backend' package is accessible,"
    )
    logging.error("or adjust PYTHONPATH.")
    # As a fallback for environments where backend might be in parent dir (e.g. script in a /scripts folder)
    try:
        import sys

        sys.path.append(os.path.join(os.path.dirname(__file__), ".."))  # Add parent dir
        from backend.scanner.scanners.semgrep_scanner import SemgrepScanner

        logging.info(
            "Successfully imported SemgrepScanner using relative path adjustment."
        )
    except ImportError:
        logging.critical(
            "SemgrepScanner import failed even with relative path. Exiting."
        )
        exit(1)


# --- Configuration ---
# Make sure these paths are correct for your environment
AUGMENTED_JARVIS_GML_PATH = "/app/output/augmented_vulnerable_django_app.gml"
DJANGO_PROJECT_ROOT = "/app/vulnerable-django-app"  # Used to find source files
OUTPUT_ENRICHED_GML_PATH = "/app/output/jarvis_semgrep_enriched_graph.gml"

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("enrich_jarvis_semgrep")


def load_graph_from_gml(gml_path: str) -> Optional[nx.DiGraph]:
    """Loads a graph from a GML file."""
    if not os.path.exists(gml_path):
        logger.error(f"GML file not found: {gml_path}")
        return None
    try:
        graph = nx.read_gml(gml_path)
        logger.info(
            f"Successfully loaded graph from {gml_path} ({graph.number_of_nodes()} nodes, {graph.number_of_edges()} edges)."
        )
        return graph
    except Exception as e:
        logger.error(f"Error loading GML file {gml_path}: {e}", exc_info=True)
        return None


def collect_python_files(project_root: str) -> List[str]:
    """Collects all Python (.py) files from the project root, recursively."""
    if not os.path.isdir(project_root):
        logger.error(f"Project root directory not found: {project_root}")
        return []

    python_files = glob.glob(os.path.join(project_root, "**", "*.py"), recursive=True)

    # Filter out files from common virtual environment directories
    filtered_files = []
    common_venv_names = ["venv", ".venv", "env", ".env"]
    for py_file in python_files:
        is_in_venv = False
        path_parts = os.path.normpath(py_file).split(os.sep)
        for part in path_parts:
            if part in common_venv_names:
                is_in_venv = True
                break
        if not is_in_venv:
            filtered_files.append(os.path.abspath(py_file))  # Ensure absolute paths

    logger.info(f"Found {len(filtered_files)} Python files to scan in {project_root}.")
    return filtered_files


def find_or_create_file_node(graph: nx.DiGraph, abs_file_path: str) -> str:
    """
    Finds an existing node representing the file or creates a new one.
    The node ID will be the absolute file path.
    """
    node_id = abs_file_path
    if graph.has_node(node_id):
        # Ensure it has a 'file' type if it exists, or other basic attributes
        if "type" not in graph.nodes[node_id]:
            graph.nodes[node_id]["type"] = "file"
        if "file" not in graph.nodes[node_id]:
            graph.nodes[node_id]["file"] = abs_file_path
        if "scope" not in graph.nodes[node_id]:
            graph.nodes[node_id][
                "scope"
            ] = "project"  # Assume project scope for scanned files
    else:
        graph.add_node(
            node_id,
            type="file",
            file=abs_file_path,
            label=os.path.basename(abs_file_path),
            scope="project",
            description=f"Source file: {abs_file_path}",
        )
        logger.debug(f"Created new file node: {node_id}")
    return node_id


def save_graph_to_gml(graph: nx.DiGraph, output_path: str):
    """Saves the graph to a GML file."""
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

    # 1. Load the augmented Jarvis graph
    graph = load_graph_from_gml(AUGMENTED_JARVIS_GML_PATH)
    if not graph:
        return

    # 2. Collect Python files from the Django project root
    python_files_to_scan = collect_python_files(DJANGO_PROJECT_ROOT)
    if not python_files_to_scan:
        logger.warning(
            "No Python files found to scan with Semgrep. Skipping Semgrep analysis."
        )
        save_graph_to_gml(
            graph, OUTPUT_ENRICHED_GML_PATH
        )  # Save the original graph if no files
        return

    # 3. Initialize SemgrepScanner
    try:
        semgrep_scanner = SemgrepScanner()
        logger.info("SemgrepScanner initialized.")
    except Exception as e:
        logger.error(f"Failed to initialize SemgrepScanner: {e}", exc_info=True)
        return

    # 4. Run Semgrep scan
    logger.info(f"Running Semgrep on {len(python_files_to_scan)} files...")
    semgrep_findings = []
    try:
        semgrep_findings = semgrep_scanner.scan_files(file_paths=python_files_to_scan)
        logger.info(f"Semgrep scan completed. Found {len(semgrep_findings)} findings.")
    except Exception as e:
        logger.error(f"Error during Semgrep scan: {e}", exc_info=True)
        # Continue with saving the graph even if Semgrep fails, or choose to exit
        save_graph_to_gml(graph, OUTPUT_ENRICHED_GML_PATH)
        return

    if not semgrep_findings:
        logger.info("No findings from Semgrep. Saving graph as is.")
        save_graph_to_gml(graph, OUTPUT_ENRICHED_GML_PATH)
        return

    # 5. Integrate Semgrep findings into the graph
    logger.info(f"Integrating {len(semgrep_findings)} Semgrep findings...")
    for finding in semgrep_findings:
        file_path = finding.get("file")
        start_line = finding.get("line")
        start_col = finding.get("column")
        end_line = finding.get("end_line", start_line)
        end_col = finding.get("end_column")

        if not file_path or start_line is None:
            logger.warning(
                f"Skipping Semgrep finding due to missing file path or line: {finding}"
            )
            continue

        abs_file_path = os.path.abspath(os.path.normpath(file_path))

        # Find or create a node representing this file
        affected_file_node_id = find_or_create_file_node(graph, abs_file_path)

        # Create a unique ID for the vulnerability node
        vuln_id = f"vulnerability::{uuid.uuid4()}"

        vuln_code_range = {
            "start": {"line": start_line, "column": start_col},
            "end": {"line": end_line, "column": end_col},
        }
        if start_col is None:
            del vuln_code_range["start"]["column"]
        if end_col is None:
            del vuln_code_range["end"]["column"]

        # Add the vulnerability node to the graph
        graph.add_node(
            vuln_id,
            type="vulnerability",
            scanner="semgrep",
            vulnerability_type=finding.get("check_id", "N/A"),
            severity=finding.get("severity", "INFO"),
            confidence=finding.get("confidence", "UNKNOWN"),
            description=finding.get("message", "N/A"),
            code_snippet=finding.get("code_snippet", ""),
            code_range=vuln_code_range,
            cwe=finding.get("cwe", "N/A"),
            file=abs_file_path,  # Redundant if linked to file node, but good for direct info
            line=start_line,  # Primary line for quick reference
            node_scope="internal",  # Vulnerabilities are attributes of the code
        )

        # Add an edge from the affected file node to the vulnerability node
        graph.add_edge(
            affected_file_node_id,
            vuln_id,
            type="affected_by_vulnerability",
            scanner_rule=finding.get("check_id", "N/A"),
            description=f"File {os.path.basename(abs_file_path)} affected by {finding.get('check_id')}",
        )

        logger.debug(
            f"Added Semgrep vulnerability node {vuln_id} and linked it to file node {affected_file_node_id}."
        )

    # 6. Save the newly enriched graph
    save_graph_to_gml(graph, OUTPUT_ENRICHED_GML_PATH)

    logger.info("Semgrep enrichment process complete.")


if __name__ == "__main__":
    main()
