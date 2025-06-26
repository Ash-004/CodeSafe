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

# Update imports to use the new module structure
from backend.parser import EnhancedASTParser, CallGraphBuilder, GraphEnricher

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
                            'type': flow.get('vulnerability_type', 'taint_flow'),
                            'source': flow.get('source'),
                            'source_type': flow.get('source_type', 'unknown'),
                            'sink': flow.get('sink'),
                            'sink_type': flow.get('sink_type', 'unknown'),
                            'path': flow.get('path'),
                            'confidence': flow.get('confidence', 'medium'),
                            'is_sanitized': flow.get('is_sanitized', False),
                            'sanitizer': flow.get('sanitizer'),
                            'severity': 'high' if flow.get('vulnerability_type') in ['sql_injection', 'command_injection'] else 'medium'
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
                vuln_type = flow.get('vulnerability_type', 'unknown')
                source_type = flow.get('source_type', 'unknown')
                sink_type = flow.get('sink_type', 'unknown')
                confidence = flow.get('confidence', 'medium')
                
                logger.info(f"  {i}. {vuln_type.upper()} - {confidence.upper()} confidence")
                logger.info(f"     Source ({source_type}): {flow['source']}")
                logger.info(f"     Sink ({sink_type}): {flow['sink']}")
                logger.info(f"     Path: {' -> '.join(flow['path'])}")
                
                if flow.get('is_sanitized'):
                    logger.info(f"     Note: Data is sanitized by {flow['sanitizer']}")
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
        is_tainted = node.get("is_tainted", False)
        is_source = node.get("is_source", False)
        is_sink = node.get("is_sink", False)
        
        G.add_node(
            node["id"],
            type=node_type,
            is_endpoint=is_endpoint,
            has_vulnerabilities=has_vulnerabilities,
            is_tainted=is_tainted,
            is_source=is_source,
            is_sink=is_sink,
            label=node.get("name", node["id"].split("::")[-1])
        )
    
    # Add edges
    for edge in graph_dict["edges"]:
        edge_type = edge.get("type", "unknown")
        G.add_edge(
            edge["source"], 
            edge["target"], 
            type=edge_type,
            propagates_taint=edge.get("propagates_taint", False)
        )
    
    # Filter to only include function nodes and call edges for better visualization
    function_nodes = [n for n, d in G.nodes(data=True) if d.get("type") in ["function", "method", "function_definition", "endpoint"]]
    if not function_nodes:
        logger.warning("No function nodes found for visualization.")
        return
    
    # Create a subgraph with only function nodes and their connections
    subgraph = G.subgraph(function_nodes)
    
    # Set up the plot
    plt.figure(figsize=(14, 12))
    
    # Use a layout algorithm
    pos = nx.spring_layout(subgraph, k=0.15, iterations=20)
    
    # Define node colors based on type and vulnerability status
    node_colors = []
    node_sizes = []
    for node in subgraph.nodes():
        data = subgraph.nodes[node]
        if data.get("has_vulnerabilities", False):
            node_colors.append("red")  # Vulnerable endpoints in red
            node_sizes.append(800)  # Larger size for vulnerable endpoints
        elif data.get("is_source", False):
            node_colors.append("orange")  # Sources in orange
            node_sizes.append(700)
        elif data.get("is_sink", False):
            node_colors.append("purple")  # Sinks in purple
            node_sizes.append(700)
        elif data.get("is_endpoint", False):
            node_colors.append("green")  # Safe endpoints in green
            node_sizes.append(600)  # Medium size for endpoints
        elif data.get("is_tainted", False):
            node_colors.append("yellow")  # Tainted nodes in yellow
            node_sizes.append(550)
        elif "EXTERNAL" in node or "BUILTIN" in node:
            node_colors.append("lightgray")
            node_sizes.append(400)
        else:
            node_colors.append("skyblue")
            node_sizes.append(500)
    
    # Define edge colors based on type
    edge_colors = []
    edge_widths = []
    for u, v in subgraph.edges():
        if subgraph.edges[u, v].get("type") == "taint_flow":
            edge_colors.append("red")
            edge_widths.append(2.0)
        elif subgraph.edges[u, v].get("propagates_taint", False):
            edge_colors.append("orange")
            edge_widths.append(1.5)
        elif subgraph.edges[u, v].get("type") == "data_flow":
            edge_colors.append("blue")
            edge_widths.append(1.5)
        else:
            edge_colors.append("gray")
            edge_widths.append(1.0)
    
    # Draw the graph
    nx.draw_networkx_nodes(subgraph, pos, node_size=node_sizes, node_color=node_colors, alpha=0.8)
    nx.draw_networkx_edges(subgraph, pos, width=edge_widths, edge_color=edge_colors, alpha=0.6, arrows=True, arrowsize=15)
    
    # Add labels with smaller font
    labels = {node: subgraph.nodes[node].get("label", node.split("::")[-1]) for node in subgraph.nodes()}
    nx.draw_networkx_labels(subgraph, pos, labels, font_size=8)
    
    # Add a legend
    legend_elements = [
        plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='red', markersize=10, label='Vulnerable Endpoint'),
        plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='orange', markersize=10, label='Source'),
        plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='purple', markersize=10, label='Sink'),
        plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='green', markersize=10, label='Safe Endpoint'),
        plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='yellow', markersize=10, label='Tainted Node'),
        plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='skyblue', markersize=10, label='Function'),
        plt.Line2D([0], [0], marker='o', color='w', markerfacecolor='lightgray', markersize=10, label='External/Builtin'),
        plt.Line2D([0], [0], color='red', lw=2, label='Taint Flow'),
        plt.Line2D([0], [0], color='orange', lw=2, label='Taint Propagation'),
        plt.Line2D([0], [0], color='blue', lw=2, label='Data Flow'),
        plt.Line2D([0], [0], color='gray', lw=2, label='Call')
    ]
    plt.legend(handles=legend_elements, loc='upper right')
    
    # Remove axis
    plt.axis('off')
    
    # Add a title
    plt.title('Django Application Call Graph with Security Analysis', fontsize=16)
    
    # Save the visualization
    viz_path = output_path.replace('.json', '.png')
    plt.savefig(viz_path, dpi=300, bbox_inches='tight')
    logger.info(f"Call graph visualization saved to {viz_path}")
    
    # Close the plot to free memory
    plt.close()

def analyze_django_security(call_graph_builder):
    """
    Analyze the Django app for security vulnerabilities.
    
    Args:
        call_graph_builder: The CallGraphBuilder instance
        
    Returns:
        A list of potential vulnerabilities
    """
    logger.info("Performing Django-specific security analysis...")
    
    vulnerabilities = []
    
    # Find all Django view functions
    view_functions = []
    for node_id in call_graph_builder.graph.nodes():
        if 'views.' in node_id and call_graph_builder.graph.nodes[node_id].get('type') == 'function_definition':
            view_functions.append(node_id)
    
    logger.info(f"Found {len(view_functions)} Django view functions")
    
    # Check each view function for potential vulnerabilities
    for view_func in view_functions:
        # Check for SQL injection
        if any('raw' in edge[1] or 'execute' in edge[1] for edge in call_graph_builder.graph.out_edges(view_func)):
            vulnerabilities.append({
                'type': 'sql_injection',
                'location': view_func,
                'severity': 'high',
                'description': f"Potential SQL injection in view function {view_func}"
            })
        
        # Check for XSS
        if any('render' in edge[1] and not ('escape' in edge[1] or 'safe' in edge[1]) for edge in call_graph_builder.graph.out_edges(view_func)):
            vulnerabilities.append({
                'type': 'xss',
                'location': view_func,
                'severity': 'medium',
                'description': f"Potential XSS in view function {view_func}"
            })
        
        # Check for command injection
        if any('subprocess' in edge[1] or 'os.system' in edge[1] for edge in call_graph_builder.graph.out_edges(view_func)):
            vulnerabilities.append({
                'type': 'command_injection',
                'location': view_func,
                'severity': 'high',
                'description': f"Potential command injection in view function {view_func}"
            })
    
    return vulnerabilities

def main():
    """Main entry point."""
    args = parse_args()
    
    # Set verbose logging if requested
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Analyze the Django app
    analyze_django_app(
        app_path=args.app_path,
        output_path=args.output,
        security_analysis=args.security_analysis,
        visualize=args.visualize
    )

if __name__ == "__main__":
    main() 