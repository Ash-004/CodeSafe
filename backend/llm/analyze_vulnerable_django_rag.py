#!/usr/bin/env python3
"""
Analyze vulnerable Django app for business logic flaws using MCTSrRAG with Gemini API
"""

import os
import sys
import logging
import argparse
import json
import networkx as nx
from typing import List, Dict, Any, Optional
import glob
import time

# Ensure Python can find the modules
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(os.path.dirname(current_dir))
sys.path.append(parent_dir)

# Use relative imports when run from within the backend/llm directory
try:
    from mctsr_rag import MCTSrRAG
    from models import LLMModel
    from backend.db.query_business_logic_rag import query_rag
except ImportError:
    # Fall back to absolute imports when run from project root
    from backend.llm.mctsr_rag import MCTSrRAG
    from backend.llm.models import LLMModel
    from backend.db.query_business_logic_rag import query_rag

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("django_business_logic_analysis.log"),
    ],
)

logger = logging.getLogger(__name__)


def load_call_graph(graph_path: str) -> Optional[nx.DiGraph]:
    """
    Load call graph from GML file

    Args:
        graph_path: Path to GML file

    Returns:
        NetworkX DiGraph or None if loading fails
    """
    try:
        logger.info(f"Loading call graph from {graph_path}")
        graph = nx.read_gml(graph_path)
        logger.info(
            f"Loaded call graph with {len(graph.nodes)} nodes and {len(graph.edges)} edges"
        )
        return graph
    except Exception as e:
        logger.error(f"Error loading call graph: {e}")
        return None


def find_django_files(app_dir: str, extensions: List[str] = None) -> List[str]:
    """
    Find Django Python files in the app directory

    Args:
        app_dir: Root directory of the Django app
        extensions: List of file extensions to look for

    Returns:
        List of file paths
    """
    if not extensions:
        extensions = [".py"]

    all_files = []

    # Main app files
    for ext in extensions:
        pattern = os.path.join(app_dir, f"**/*{ext}")
        all_files.extend(glob.glob(pattern, recursive=True))

    # Filter out migration files, test files, and other non-app files
    filtered_files = [
        f
        for f in all_files
        if "migrations" not in f
        and "test" not in f
        and "__pycache__" not in f
        and "venv" not in f
    ]

    return sorted(filtered_files)


def analyze_django_app(
    app_path: str,
    call_graph: nx.DiGraph,
    model: LLMModel,
    rag_enabled: bool = True,
    rag_results: int = 3,
    simulation_count: int = 3,
    output_path: str = "django_vulnerabilities.json",
    confidence_threshold: float = 0.7,  # Increased confidence threshold
) -> List[Dict[str, Any]]:
    """
    Analyze Django app for business logic flaws

    Args:
        app_path: Path to Django app
        call_graph: Call graph for the app
        model: LLM model
        rag_enabled: Whether to use RAG
        rag_results: Number of RAG results to retrieve
        simulation_count: Number of simulations for MCTSr
        output_path: Path to write results
        confidence_threshold: Minimum confidence to report a vulnerability

    Returns:
        List of vulnerabilities found
    """
    # Find all relevant Python files
    target_files = find_django_files(app_path)
    logger.info(f"Found {len(target_files)} files to analyze in {app_path}")

    if not target_files:
        logger.error(f"No Python files found in {app_path}")
        return []

    # Initialize MCTSrRAG with Gemini
    mctsr_rag = MCTSrRAG(model, rag_enabled=rag_enabled, rag_results=rag_results)

    # Assign call graph and enhance with file information if needed
    if call_graph:
        logger.info(f"Enhancing call graph with file information")
        # Ensure call graph nodes have proper file:line format
        renamed_nodes = {}
        nodes_to_add = []

        # First, collect nodes to rename (can't modify during iteration)
        for node in call_graph.nodes():
            # Check if node is already in file:line format
            if ":" not in str(node):
                # If node is a file path or function name, add line number
                renamed_nodes[node] = f"{node}:1"
            elif not str(node).split(":")[1].isdigit():
                # If format is wrong, fix it
                renamed_nodes[node] = f"{node.split(':')[0]}:1"

        # Rename nodes
        for old_name, new_name in renamed_nodes.items():
            if old_name in call_graph:
                # Add new node with edges preserved
                call_graph.add_node(new_name, **call_graph.nodes[old_name])

                # Copy edges
                for pred in call_graph.predecessors(old_name):
                    pred_name = renamed_nodes.get(pred, pred)
                    call_graph.add_edge(pred_name, new_name)

                for succ in call_graph.successors(old_name):
                    succ_name = renamed_nodes.get(succ, succ)
                    call_graph.add_edge(new_name, succ_name)

                # Remove old node
                call_graph.remove_node(old_name)

        # Add nodes for files we're analyzing if they're not in the graph
        for file_path in target_files:
            file_node = f"{file_path}:1"
            if file_node not in call_graph:
                call_graph.add_node(file_node)
                # Try to find other nodes in the same file to connect
                same_file_nodes = [
                    n for n in call_graph.nodes() if n.startswith(f"{file_path}:")
                ]
                for node in same_file_nodes:
                    call_graph.add_edge(file_node, node)

        mctsr_rag.call_graph = call_graph
        logger.info(f"Call graph enhanced and assigned to MCTSrRAG")

    # Get all business logic flaws
    flaws = mctsr_rag.business_logic_flaws

    if not flaws:
        logger.warning("No business logic flaws loaded from database")
        return []

    logger.info(
        f"Analyzing {len(target_files)} files with {len(flaws)} business logic flaw patterns"
    )

    # Track all validated vulnerabilities
    all_vulnerabilities = []

    # Maximum number of vulnerabilities to prevent excessive false positives
    max_vulnerabilities_per_file = 1
    max_total_vulnerabilities = min(
        len(target_files), 5
    )  # At most 5 vulnerabilities total or 1 per file

    # Analyze each file
    for file_index, file_path in enumerate(target_files):
        logger.info(f"[{file_index+1}/{len(target_files)}] Analyzing {file_path}")

        # Stop if we've already found enough vulnerabilities
        if len(all_vulnerabilities) >= max_total_vulnerabilities:
            logger.info(
                f"Maximum number of vulnerabilities ({max_total_vulnerabilities}) reached. Stopping analysis."
            )
            break

        try:
            # Read file content
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                file_content = f.read()

            # Skip empty or very small files
            if len(file_content) < 100:
                logger.info(f"Skipping file {file_path}: too small (<100 chars)")
                continue

            # Query RAG for relevant flaws for this file
            if rag_enabled:
                try:
                    # Extract file basename for more focused RAG query
                    file_basename = os.path.basename(file_path)
                    query = f"django vulnerability {file_basename}"
                    rag_flaws = query_rag(
                        query, rag_results * 2
                    )  # Get more results to filter
                    logger.debug(
                        f"Retrieved {len(rag_flaws)} relevant RAG results for {file_basename}"
                    )

                    # Only use high relevance results
                    rag_flaws = [
                        r for r in rag_flaws if r.get("relevance_score", 0) > 0.8
                    ]  # Further increased threshold

                    # Map to flaw IDs to prioritize
                    priority_flaws = []
                    for result in rag_flaws:
                        # Look for flaw IDs in the RAG results
                        for flaw_id, flaw in flaws.items():
                            if (
                                flaw.get("title", "").lower()
                                in result.get("content", "").lower()
                            ):
                                if flaw_id not in priority_flaws:
                                    priority_flaws.append(flaw_id)

                except Exception as e:
                    logger.warning(f"Error querying RAG: {e}")
                    priority_flaws = []
            else:
                priority_flaws = []

            # Analyze with all flaws or prioritized flaws
            file_vulnerabilities = []

            # First check priority flaws from RAG
            if priority_flaws:
                logger.info(
                    f"Checking {len(priority_flaws)} priority flaws for {file_path}"
                )
                for flaw_id in priority_flaws:
                    # Stop if we found enough vulnerabilities for this file
                    if len(file_vulnerabilities) >= max_vulnerabilities_per_file:
                        break

                    flaw = flaws.get(flaw_id)
                    if not flaw:
                        continue

                    # Find a reasonable line number for vulnerability in this file
                    # First, check if there are any call graph nodes for this file
                    line_number = 1
                    if call_graph:
                        file_nodes = [
                            n
                            for n in call_graph.nodes()
                            if n.startswith(f"{file_path}:")
                        ]
                        if file_nodes:
                            # Use the line number from the first node
                            try:
                                line_number = int(file_nodes[0].split(":")[1])
                            except (IndexError, ValueError):
                                pass

                    vulnerability = {
                        "type": f"Business Logic Flaw: {flaw.get('title', 'Unknown')}",
                        "file": file_path,
                        "line": line_number,
                        "attack_scenario": flaw.get("description", "")
                        + "\n\n"
                        + json.dumps(flaw.get("attack_patterns", [])[:2], indent=2),
                        "flaw_id": flaw_id,
                        "category": flaw.get("category", ""),
                    }

                    # Add RAG results to the vulnerability for MCTSrRAG
                    if rag_enabled:
                        rel_results = [
                            r
                            for r in rag_flaws
                            if flaw.get("title", "").lower()
                            in r.get("content", "").lower()
                        ]
                        if rel_results:
                            vulnerability["rag_results"] = rel_results

                    # Validate with MCTSrRAG
                    logger.info(
                        f"Validating priority flaw: {flaw.get('title', 'Unknown')}"
                    )
                    is_exploitable, confidence, details = mctsr_rag.validate(
                        vulnerability=vulnerability, simulation_count=simulation_count
                    )

                    # Very strict validation:
                    # 1. Must be exploitable
                    # 2. Must have high confidence
                    # 3. Must have evidence validated as real code snippets
                    has_evidence_validation = False
                    if "simulations" in details:
                        for sim in details["simulations"]:
                            if "details" in sim and sim["details"].get(
                                "evidence_validated", False
                            ):
                                has_evidence_validation = True
                                break

                    if (
                        is_exploitable
                        and confidence >= confidence_threshold
                        and has_evidence_validation
                    ):
                        logger.info(
                            f"Found exploitable vulnerability: {flaw.get('title')} with confidence {confidence:.2f}"
                        )

                        # Collect the validated evidence from simulations
                        validated_evidence = []
                        if "simulations" in details:
                            for sim in details["simulations"]:
                                if "details" in sim and sim["details"].get(
                                    "evidence_validated", False
                                ):
                                    validated_evidence.append(
                                        sim["details"].get("evidence", "")
                                    )

                        vuln_report = {
                            "file": file_path,
                            "type": f"business-logic-{flaw.get('category', 'unknown').lower().replace(' ', '-')}",
                            "title": flaw.get("title", "Unknown Business Logic Flaw"),
                            "severity": flaw.get("severity", "MEDIUM"),
                            "confidence": confidence,
                            "description": flaw.get("description", ""),
                            "validation_details": details,
                            "rag_enhanced": rag_enabled,
                            "has_validated_evidence": has_evidence_validation,
                            "validated_evidence": validated_evidence,
                        }
                        file_vulnerabilities.append(vuln_report)
                    else:
                        reason = (
                            "insufficient evidence validation"
                            if not has_evidence_validation
                            else f"confidence too low ({confidence:.2f})"
                        )
                        logger.info(
                            f"Skipping vulnerability due to {reason}: {flaw.get('title')}"
                        )

            # Then check remaining flaws if we haven't found any yet (limit to 3 for speed)
            if (
                not file_vulnerabilities
                and file_content
                and len(all_vulnerabilities) < max_total_vulnerabilities
            ):
                # Choose a subset of flaws to check (limit to 3 for speed)
                import random

                remaining_flaws = [
                    fid for fid in flaws.keys() if fid not in priority_flaws
                ]
                check_flaws = random.sample(
                    remaining_flaws, min(2, len(remaining_flaws))
                )

                logger.info(
                    f"Checking {len(check_flaws)} additional flaws for {file_path}"
                )
                for flaw_id in check_flaws:
                    flaw = flaws.get(flaw_id)
                    if not flaw:
                        continue

                    # Find a reasonable line number as before
                    line_number = 1
                    if call_graph:
                        file_nodes = [
                            n
                            for n in call_graph.nodes()
                            if n.startswith(f"{file_path}:")
                        ]
                        if file_nodes:
                            try:
                                line_number = int(file_nodes[0].split(":")[1])
                            except (IndexError, ValueError):
                                pass

                    vulnerability = {
                        "type": f"Business Logic Flaw: {flaw.get('title', 'Unknown')}",
                        "file": file_path,
                        "line": line_number,
                        "attack_scenario": flaw.get("description", "")
                        + "\n\n"
                        + json.dumps(flaw.get("attack_patterns", [])[:1], indent=2),
                        "flaw_id": flaw_id,
                        "category": flaw.get("category", ""),
                    }

                    # Validate with MCTSrRAG
                    logger.info(
                        f"Validating additional flaw: {flaw.get('title', 'Unknown')}"
                    )
                    is_exploitable, confidence, details = mctsr_rag.validate(
                        vulnerability=vulnerability,
                        simulation_count=simulation_count
                        - 1,  # Use fewer simulations for random flaws
                    )

                    # Very strict validation requirements for non-priority flaws
                    has_evidence_validation = False
                    if "simulations" in details:
                        for sim in details["simulations"]:
                            if "details" in sim and sim["details"].get(
                                "evidence_validated", False
                            ):
                                has_evidence_validation = True
                                break

                    if (
                        is_exploitable
                        and confidence >= confidence_threshold + 0.1
                        and has_evidence_validation
                    ):
                        logger.info(
                            f"Found exploitable vulnerability: {flaw.get('title')} with confidence {confidence:.2f}"
                        )

                        # Collect the validated evidence from simulations
                        validated_evidence = []
                        if "simulations" in details:
                            for sim in details["simulations"]:
                                if "details" in sim and sim["details"].get(
                                    "evidence_validated", False
                                ):
                                    validated_evidence.append(
                                        sim["details"].get("evidence", "")
                                    )

                        vuln_report = {
                            "file": file_path,
                            "type": f"business-logic-{flaw.get('category', 'unknown').lower().replace(' ', '-')}",
                            "title": flaw.get("title", "Unknown Business Logic Flaw"),
                            "severity": flaw.get("severity", "MEDIUM"),
                            "confidence": confidence,
                            "description": flaw.get("description", ""),
                            "validation_details": details,
                            "rag_enhanced": False,
                            "has_validated_evidence": has_evidence_validation,
                            "validated_evidence": validated_evidence,
                        }
                        file_vulnerabilities.append(vuln_report)
                    else:
                        reason = (
                            "insufficient evidence validation"
                            if not has_evidence_validation
                            else f"confidence too low ({confidence:.2f})"
                        )
                        logger.info(
                            f"Skipping vulnerability due to {reason}: {flaw.get('title')}"
                        )

            all_vulnerabilities.extend(file_vulnerabilities)

            # Write intermediate results in case of failure
            if file_index % 5 == 0 and all_vulnerabilities:
                with open(output_path, "w", encoding="utf-8") as f:
                    json.dump(all_vulnerabilities, f, indent=2)
                logger.info(
                    f"Intermediate results written to {output_path} ({len(all_vulnerabilities)} vulnerabilities)"
                )

        except Exception as e:
            logger.error(f"Error analyzing {file_path}: {e}")

    # Write final results
    if all_vulnerabilities:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(all_vulnerabilities, f, indent=2)
        logger.info(
            f"Results written to {output_path} ({len(all_vulnerabilities)} vulnerabilities)"
        )
    else:
        logger.info(
            f"No vulnerabilities found with confidence threshold {confidence_threshold} and required evidence validation."
        )
        # Write empty results
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump([], f, indent=2)

    return all_vulnerabilities


def main():
    parser = argparse.ArgumentParser(
        description="Analyze vulnerable Django app with RAG-enhanced MCTSr"
    )
    parser.add_argument(
        "--app", default="vulnerable-django-app", help="Path to Django app"
    )
    parser.add_argument(
        "--graph",
        default="output/jarvis_semgrep_enriched_graph.gml",
        help="Path to call graph",
    )
    parser.add_argument(
        "--model", default="gemini-1.5-pro-latest", help="Gemini model to use"
    )
    parser.add_argument("--api-key", help="Google API key")
    parser.add_argument(
        "--output", default="django_vulnerabilities.json", help="Output file path"
    )
    parser.add_argument("--no-rag", action="store_true", help="Disable RAG enhancement")
    parser.add_argument(
        "--simulations", type=int, default=3, help="Number of MCTSr simulations to run"
    )
    parser.add_argument(
        "--confidence",
        type=float,
        default=0.8,
        help="Minimum confidence threshold (0.0-1.0)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Enable strict evidence validation (recommended)",
    )

    args = parser.parse_args()

    # Get API key from arguments or environment
    api_key = args.api_key or os.environ.get("GOOGLE_API_KEY")
    if not api_key:
        parser.error(
            "Google API key required. Provide with --api-key or set GOOGLE_API_KEY environment variable."
        )

    # Validate confidence threshold
    if args.confidence < 0.5:
        print(
            f"WARNING: Low confidence threshold ({args.confidence}) may lead to false positives."
        )
        print(
            "Consider using a higher threshold (--confidence 0.8 or higher) for more reliable results."
        )
        print("Waiting 3 seconds to continue...")
        time.sleep(3)

    try:
        # Load the call graph
        call_graph = load_call_graph(args.graph)
        if not call_graph:
            parser.error(f"Failed to load call graph from {args.graph}")

        # Initialize Gemini model
        logger.info(f"Initializing {args.model} model")
        model = LLMModel(model_name=args.model, api_key=api_key, provider="gemini")

        if not model.client:
            parser.error(
                f"Failed to initialize {args.model} model. Check API key and dependencies."
            )

        # Log analysis parameters for debugging
        logger.info(
            f"Starting analysis with parameters: model={args.model}, simulations={args.simulations}, "
            f"confidence={args.confidence}, rag_enabled={not args.no_rag}, strict={args.strict}"
        )

        # Run the analysis
        vulnerabilities = analyze_django_app(
            app_path=args.app,
            call_graph=call_graph,
            model=model,
            rag_enabled=not args.no_rag,
            simulation_count=args.simulations,
            output_path=args.output,
            confidence_threshold=args.confidence,
        )

        print(
            f"Analysis complete! Found {len(vulnerabilities)} potential business logic vulnerabilities."
        )
        print(f"Results saved to {args.output}")

        # Print summary of vulnerabilities by type
        if vulnerabilities:
            vuln_types = {}
            confidence_tiers = {
                "high": [],  # 0.9-1.0
                "medium": [],  # 0.8-0.89
                "low": [],  # < 0.8
            }

            for v in vulnerabilities:
                v_type = v.get("title", "Unknown")
                vuln_types[v_type] = vuln_types.get(v_type, 0) + 1

                # Categorize by confidence
                confidence = v.get("confidence", 0)
                if confidence >= 0.9:
                    confidence_tiers["high"].append(v)
                elif confidence >= 0.8:
                    confidence_tiers["medium"].append(v)
                else:
                    confidence_tiers["low"].append(v)

            print("\nVulnerabilities by type:")
            for v_type, count in vuln_types.items():
                print(f"- {v_type}: {count}")

            print("\nVulnerabilities by confidence level:")
            print(f"- High confidence (0.9-1.0): {len(confidence_tiers['high'])}")
            print(f"- Medium confidence (0.8-0.89): {len(confidence_tiers['medium'])}")
            print(f"- Low confidence (<0.8): {len(confidence_tiers['low'])}")

            # Print the highest confidence findings
            if confidence_tiers["high"]:
                print("\nHighest confidence findings:")
                for i, vuln in enumerate(
                    sorted(
                        confidence_tiers["high"],
                        key=lambda x: x.get("confidence", 0),
                        reverse=True,
                    )[:3]
                ):
                    print(f"{i+1}. {vuln.get('title')} in {vuln.get('file')}")
                    print(f"   Confidence: {vuln.get('confidence', 0):.2f}")

                    # Print validated evidence if available
                    if vuln.get("validated_evidence"):
                        evidence = (
                            vuln["validated_evidence"][0]
                            if vuln["validated_evidence"]
                            else "No validated evidence"
                        )
                        # Truncate long evidence
                        if len(evidence) > 100:
                            evidence = evidence[:100] + "..."
                        print(f"   Evidence: {evidence}")
                    print()

            # Warn if all vulnerabilities have the exact same confidence score
            confidences = [v.get("confidence", 0) for v in vulnerabilities]
            if len(set(confidences)) == 1 and len(vulnerabilities) > 1:
                print(
                    "\nWARNING: All vulnerabilities have the exact same confidence score, which is suspicious."
                )
                print(
                    "This may indicate LLM hallucination or overconfidence. Consider manual verification."
                )

        else:
            print(
                "\nNo business logic vulnerabilities were found that meet the confidence threshold."
            )
            print(
                f"This could mean the app is secure, or you may want to try with a lower confidence threshold."
            )

        return 0

    except KeyboardInterrupt:
        print("\nAnalysis interrupted by user.")
        return 130
    except Exception as e:
        logger.error(f"Error during analysis: {e}", exc_info=True)
        print(f"Error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
