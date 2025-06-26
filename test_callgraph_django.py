#!/usr/bin/env python3
"""
Test script for building a call graph of the vulnerable-django-app using the CodeSafe parser module.
This script demonstrates the comprehensive capabilities of the call graph generator.
"""

import os
import sys
import json
import logging
import argparse
from pathlib import Path
import networkx as nx
import matplotlib.pyplot as plt

# Add the backend directory to the path so we can import the parser module
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from backend.parser.ast_parser import EnhancedASTParser
from backend.parser.call_graph_builder import CallGraphBuilder
from backend.parser.graph_enricher import GraphEnricher

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Build and visualize a call graph for the vulnerable-django-app"
    )
    
    parser.add_argument(
        "--app-path",
        default="vulnerable-django-app",
        help="Path to the vulnerable-django-app directory"
    )
    
    parser.add_argument(
        "-o", "--output",
        default="django_callgraph.json",
        help="Output file path for the call graph (default: django_callgraph.json)"
    )
    
    parser.add_argument(
        "--visualize",
        action="store_true",
        help="Generate a visualization of the call graph"
    )
    
    parser.add_argument(
        "--security-analysis",
        action="store_true",
        help="Perform security analysis to detect potential vulnerabilities"
    )
    
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose logging"
    )
    
    return parser.parse_args()

def find_django_views(app_path):
    """Find all Django view files in the app."""
    views_files = []
    
    # Look for views.py files
    for root, _, files in os.walk(app_path):
        for file in files:
            if file == "views.py":
                views_files.append(os.path.join(root, file))
    
    return views_files

def analyze_django_app(app_path, output_path, security_analysis=False, visualize=False):
    """
    Analyze the Django app and generate a call graph.
    
    Args:
        app_path: Path to the Django app directory
        output_path: Path to save the call graph
        security_analysis: Whether to perform security analysis
        visualize: Whether to generate a visualization
        
    Returns:
        The call graph as a NetworkX DiGraph
    """
    logger.info(f"Analyzing Django app at {app_path}")
    
    # Initialize the AST parser and call graph builder
    ast_parser = EnhancedASTParser()
    call_graph_builder = CallGraphBuilder()
    
    # Find Django view files
    view_files = find_django_views(app_path)
    if not view_files:
        logger.error(f"No view files found in {app_path}")
        sys.exit(1)
    
    logger.info(f"Found {len(view_files)} view files: {view_files}")
    
    # Build the call graph for the entire application directory
    call_graph = call_graph_builder.build_call_graph(app_path)
    
    # Enrich the graph with application-level context
    logger.info("Enriching the call graph with application-level context...")
    enricher = GraphEnricher(
        graph=call_graph,
        asts_absolute=call_graph_builder.ast_parser.parsed_files,
        project_root=app_path,
        language=call_graph_builder.language
    )
    enriched_graph = enricher.enrich()
    
    # Convert the ENRICHED call graph to a dictionary
    graph_dict = call_graph_builder.to_dict()
    
    # Perform security analysis if requested
    if security_analysis:
        logger.info("Performing security analysis...")
        taint_flows = call_graph_builder.find_taint_flows()
        
        # Connect taint flows to endpoints
        for flow in taint_flows:
            source_path = flow.get('path', [])[0] if flow.get('path') else None
            if source_path:
                # Find the endpoint that contains this function
                for node_id, data in enriched_graph.nodes(data=True):
                    if data.get('is_endpoint') and source_path in node_id:
                        # Add vulnerability info to the endpoint
                        if 'vulnerabilities' not in data:
                            enriched_graph.nodes[node_id]['vulnerabilities'] = []
                        
                        # Add detailed vulnerability info
                        vuln_info = {
                            'type': 'taint_flow',
                            'source': flow.get('source'),
                            'sink': flow.get('sink'),
                            'path': flow.get('path'),
                            'severity': 'high' if 'sql' in flow.get('sink', '').lower() or 'subprocess' in flow.get('sink', '').lower() else 'medium'
                        }
                        enriched_graph.nodes[node_id]['vulnerabilities'].append(vuln_info)
                        logger.debug(f"Connected taint flow to endpoint {node_id}: {vuln_info}")
        
        graph_dict["security_analysis"] = {
            "taint_flows": taint_flows,
            "potential_vulnerabilities": len(taint_flows)
        }
        
        # Log security findings
        if taint_flows:
            logger.info(f"Found {len(taint_flows)} potential security vulnerabilities:")
            for i, flow in enumerate(taint_flows, 1):
                logger.info(f"  {i}. Taint flow from {flow['source']} to {flow['sink']}")
                logger.info(f"     Path: {' -> '.join(flow['path'])}")
        else:
            logger.info("No potential security vulnerabilities found")
    
    # Save the call graph to the output file
    with open(output_path, 'w') as f:
        json.dump(graph_dict, f, indent=2)
    
    logger.info(f"Call graph saved to {output_path}")
    
    # Generate visualization if requested
    if visualize:
        visualize_call_graph(graph_dict, output_path)
    
    return enriched_graph

def visualize_call_graph(graph_dict, output_path):
    """Generate a visualization of the call graph."""
    logger.info("Generating call graph visualization...")
    
    # Create a new graph from the dictionary
    G = nx.DiGraph()
    
    # Add nodes
    for node in graph_dict["nodes"]:
        node_type = node.get("type", "unknown")
        is_endpoint = node.get("is_endpoint", False)
        has_vulnerabilities = "vulnerabilities" in node
        
        G.add_node(
            node["id"],
            type=node_type,
            is_endpoint=is_endpoint,
            has_vulnerabilities=has_vulnerabilities,
            label=node.get("name", node["id"].split("::")[-1])
        )
    
    # Add edges
    for edge in graph_dict["edges"]:
        if edge["type"] == "calls":
            G.add_edge(edge["source"], edge["target"])
    
    # Filter to only include function nodes and call edges for better visualization
    function_nodes = [n for n, d in G.nodes(data=True) if d.get("type") in ["function", "method", "function_definition", "endpoint"]]
    if not function_nodes:
        logger.warning("No function nodes found for visualization.")
        return
    
    # Create a subgraph with only function nodes and their connections
    subgraph = G.subgraph(function_nodes)
    
    # Set up the plot
    plt.figure(figsize=(12, 10))
    
    # Use a layout algorithm
    pos = nx.spring_layout(subgraph, k=0.15, iterations=20)
    
    # Define node colors based on type and vulnerability status
    node_colors = []
    node_sizes = []
    for node in subgraph.nodes():
        data = subgraph.nodes[node]
        if data.get("has_vulnerabilities", False):
            node_colors.append("red")  # Vulnerable endpoints in red
            node_sizes.append(700)  # Larger size for vulnerable endpoints
        elif data.get("is_endpoint", False):
            node_colors.append("green")  # Safe endpoints in green
            node_sizes.append(600)  # Medium size for endpoints
        elif "EXTERNAL" in node or "BUILTIN" in node:
            node_colors.append("lightgray")
            node_sizes.append(400)
        else:
            node_colors.append("skyblue")
            node_sizes.append(500)
    
    # Draw the graph
    nx.draw_networkx_nodes(subgraph, pos, node_size=node_sizes, node_color=node_colors, alpha=0.8)
    nx.draw_networkx_edges(subgraph, pos, width=1.0, alpha=0.5, arrows=True, arrowsize=15)
    
    # Add labels with smaller font
    labels = {node: subgraph.nodes[node].get("label", node.split("::")[-1]) for node in subgraph.nodes()}
    nx.draw_networkx_labels(subgraph, pos, labels, font_size=8)
    
    # Add a legend
    legend_elements = [
        plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='red', markersize=10, label='Vulnerable Endpoint'),
        plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='green', markersize=10, label='Safe Endpoint'),
        plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='skyblue', markersize=10, label='Function'),
        plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='lightgray', markersize=10, label='External/Builtin')
    ]
    plt.legend(handles=legend_elements, loc='upper right')
    
    # Save the visualization
    viz_output = os.path.splitext(output_path)[0] + ".png"
    plt.title("Django App Call Graph Visualization")
    plt.axis("off")
    plt.tight_layout()
    plt.savefig(viz_output, dpi=300)
    plt.close()
    
    logger.info(f"Visualization saved to {viz_output}")

def analyze_django_security(call_graph_builder):
    """Perform security analysis on the Django app."""
    logger.info("Performing Django-specific security analysis...")
    
    # Find potential security issues in Django views
    security_issues = []
    
    # Check for CSRF exempt views
    csrf_exempt_views = []
    for node_id, data in call_graph_builder.graph.nodes(data=True):
        if data.get("type") == "function" and "csrf_exempt" in str(node_id):
            csrf_exempt_views.append(node_id)
    
    if csrf_exempt_views:
        security_issues.append({
            "type": "csrf_exempt_views",
            "description": "Views with CSRF protection disabled",
            "affected_views": csrf_exempt_views
        })
    
    # Check for SQL injection vulnerabilities
    sql_injection_risks = []
    for u, v, data in call_graph_builder.graph.edges(data=True):
        if "raw" in str(v).lower() or "execute" in str(v).lower():
            sql_injection_risks.append({
                "source": u,
                "sink": v
            })
    
    if sql_injection_risks:
        security_issues.append({
            "type": "sql_injection_risk",
            "description": "Potential SQL injection vulnerabilities",
            "risks": sql_injection_risks
        })
    
    return security_issues

def main():
    """Main entry point."""
    args = parse_args()
    
    # Set logging level
    if args.verbose:
        logging.basicConfig(
            level=logging.DEBUG,
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        )
        # Suppress overly verbose libraries
        logging.getLogger("matplotlib").setLevel(logging.WARNING)
        logging.getLogger("PIL").setLevel(logging.WARNING)
        logger.info("Verbose logging enabled.")
    else:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s - %(levelname)s - %(message)s"
        )
    
    # Ensure the app path exists
    app_path = args.app_path
    if not os.path.exists(app_path):
        logger.error(f"App path does not exist: {app_path}")
        sys.exit(1)
    
    # Analyze the Django app
    call_graph = analyze_django_app(
        app_path, 
        args.output, 
        args.security_analysis,
        args.visualize
    )
    
    # Print summary from enriched graph
    endpoints = []
    vulnerabilities = []
    vulnerable_endpoints = []
    
    for node_id, data in call_graph.nodes(data=True):
        if data.get("is_endpoint", False):
            endpoints.append(node_id)
            # Check if this endpoint has vulnerabilities
            if data.get("vulnerabilities"):
                vulnerable_endpoints.append((node_id, data["vulnerabilities"]))
        if data.get("type") == "vulnerability":
            vulnerabilities.append(node_id)
    
    print("\nEnrichment Summary:")
    print(f"- Endpoints (Views/Routes) found: {len(endpoints)}")
    if endpoints:
        print("  - " + "\n  - ".join(endpoints[:5])) # Print first 5
    print(f"- Vulnerabilities found by scanner: {len(vulnerabilities)}")
    
    # Print vulnerable endpoints
    if vulnerable_endpoints:
        print("\nVulnerable Endpoints:")
        for endpoint, vulns in vulnerable_endpoints:
            print(f"  - {endpoint}:")
            for vuln in vulns:
                severity = vuln.get("severity", "unknown").upper()
                source = vuln.get("source", "unknown")
                sink = vuln.get("sink", "unknown")
                print(f"    * [{severity}] Taint flow from {source} to {sink}")
    
    print(f"\nResults saved to {args.output}")
    
    if args.visualize:
        viz_output = os.path.splitext(args.output)[0] + ".png"
        print(f"Visualization saved to {viz_output}")

if __name__ == "__main__":
    main() 