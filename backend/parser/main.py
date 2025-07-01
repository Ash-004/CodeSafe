#!/usr/bin/env python
import os
import sys
import argparse
import logging
import json
import time
from typing import Dict, Any, List

from .ast.ast_parser import EnhancedASTParser
from .graph.call_graph_builder import CallGraphBuilder
from .utils.custom_analyzer import FrameworkDetectionAnalyzer, SecurityControlAnalyzer

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Python Call Graph Generator with Enhanced AST Analysis"
    )
    
    parser.add_argument(
        "target",
        help="Path to Python file or directory to analyze"
    )
    
    parser.add_argument(
        "-o", "--output",
        default="callgraph_output.json",
        help="Output file path for the call graph (default: callgraph_output.json)"
    )
    
    parser.add_argument(
        "--visualize",
        action="store_true",
        help="Generate a visualization of the call graph (requires matplotlib and networkx)"
    )
    
    parser.add_argument(
        "--security-analysis",
        action="store_true",
        help="Perform security analysis to detect potential vulnerabilities"
    )
    
    parser.add_argument(
        "--impact-analysis",
        action="store_true",
        help="Perform impact analysis on detected vulnerabilities using program slicing"
    )
    
    parser.add_argument(
        "--framework-detection",
        action="store_true",
        help="Detect web frameworks and their usage patterns"
    )
    
    parser.add_argument(
        "--security-controls",
        action="store_true",
        help="Detect security controls and authentication flows"
    )
    
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose logging"
    )
    
    return parser.parse_args()

def analyze_target(target_path: str, output_path: str, security_analysis: bool = False, 
                  impact_analysis: bool = False, framework_detection: bool = False,
                  security_controls: bool = False) -> Dict[str, Any]:
    """Analyze the target path and generate a call graph."""
    start_time = time.time()
    
    # Define directories to exclude from analysis
    EXCLUDE_DIRS = ['.git', '.venv', '__pycache__', 'node_modules', 'dist', 'build']
    
    # Initialize the AST parser and call graph builder
    ast_parser = EnhancedASTParser()
    call_graph_builder = CallGraphBuilder(exclude_dirs=EXCLUDE_DIRS)
    
    # Register custom analyzers if requested
    if framework_detection:
        framework_analyzer = FrameworkDetectionAnalyzer()
        call_graph_builder.register_analyzer(framework_analyzer)
    
    if security_controls:
        security_control_analyzer = SecurityControlAnalyzer()
        call_graph_builder.register_analyzer(security_control_analyzer)
    
    # Check if the target is a file or directory
    if os.path.isfile(target_path):
        if not target_path.endswith(".py"):
            logger.error(f"Target file is not a Python file: {target_path}")
            sys.exit(1)
            
        logger.info(f"Analyzing single file: {target_path}")
        
        # Parse the file
        result = ast_parser.parse_file(target_path)
        if not result:
            logger.error(f"Failed to parse file: {target_path}")
            sys.exit(1)
            
        # Build a call graph for the directory containing the file
        directory = os.path.dirname(target_path)
        if not directory:
            directory = "."
            
        call_graph = call_graph_builder.build_call_graph(directory)
        
    elif os.path.isdir(target_path):
        logger.info(f"Analyzing directory: {target_path}")
        
        # Build a call graph for the directory
        call_graph = call_graph_builder.build_call_graph(target_path)
        
    else:
        logger.error(f"Target path does not exist: {target_path}")
        sys.exit(1)
        
    # Convert the call graph to a dictionary
    graph_dict = call_graph_builder.to_dict()
    
    # Add metadata
    graph_dict["metadata"] = {}
    
    # Add timing information
    elapsed_time = time.time() - start_time
    graph_dict["metadata"]["analysis_time"] = elapsed_time
    
    # Add files analyzed
    graph_dict["metadata"]["files_analyzed"] = len(ast_parser.parsed_files)
    
    # Find entry points (nodes with no incoming "calls" edges)
    entry_points = [
        n for n, in_degree in call_graph.in_degree() if in_degree == 0
    ]
    graph_dict["metadata"]["entry_points"] = entry_points
    
    # Perform security analysis if requested
    if security_analysis:
        logger.info("Performing security analysis...")
        taint_flows = call_graph_builder.find_taint_flows()
        graph_dict["security_analysis"] = {
            "taint_flows": taint_flows,
            "potential_vulnerabilities": len(taint_flows)
        }
        
        # Perform impact analysis if requested
        if impact_analysis and taint_flows:
            logger.info("Performing vulnerability impact analysis...")
            impact_results = call_graph_builder.analyze_all_vulnerabilities()
            graph_dict["impact_analysis"] = {
                "results": impact_results,
                "analyzed_vulnerabilities": len(impact_results)
            }
            
            # Add summary information
            affected_functions = set()
            for result in impact_results:
                if 'affected_functions' in result:
                    affected_functions.update(result['affected_functions'])
            
            graph_dict["impact_analysis"]["summary"] = {
                "total_affected_functions": len(affected_functions),
                "affected_functions": list(affected_functions)
            }
    
    # Add results from custom analyzers
    for analyzer in call_graph_builder.custom_analyzers:
        analyzer_name = analyzer.name.lower().replace(" ", "_")
        graph_dict[analyzer_name] = analyzer.get_results()
        
        logger.info(f"Added results from custom analyzer: {analyzer.name}")
    
    # Save the call graph to the output file
    call_graph_builder.save_to_file(output_path)
    
    logger.info(f"Analysis completed in {elapsed_time:.2f} seconds")
    logger.info(f"Call graph saved to {output_path}")
    
    return graph_dict

def visualize_call_graph(graph_dict: Dict[str, Any], output_path: str):
    """Generate a visualization of the call graph."""
    try:
        import matplotlib.pyplot as plt
        import networkx as nx
        from matplotlib.colors import LinearSegmentedColormap
    except ImportError:
        logger.error("Visualization requires matplotlib and networkx. Install with: pip install matplotlib networkx")
        return
        
    logger.info("Generating call graph visualization...")
    
    # Create a new graph from the dictionary
    G = nx.DiGraph()
    
    # Add nodes
    for node in graph_dict["nodes"]:
        node_type = node.get("type", "unknown")
        G.add_node(
            node["id"],
            type=node_type,
            label=node.get("name", node["id"].split(".")[-1])
        )
        
    # Add edges
    for edge in graph_dict["edges"]:
        if edge["type"] == "calls":
            G.add_edge(edge["source"], edge["target"])
            
    # Filter to only include function nodes and call edges for better visualization
    function_nodes = [n for n, d in G.nodes(data=True) if d.get("type") in ["function", "method_definition", "function_definition"]]
    if not function_nodes:
        logger.warning("No function nodes found for visualization.")
        return
        
    # Create a subgraph with only function nodes and their connections
    subgraph = G.subgraph(function_nodes)
    
    # Set up the plot
    plt.figure(figsize=(12, 10))
    
    # Use a layout algorithm
    pos = nx.spring_layout(subgraph, k=0.15, iterations=20)
    
    # Define node colors based on type
    node_colors = []
    for node in subgraph.nodes():
        if "EXTERNAL" in node or "BUILTIN" in node:
            node_colors.append("lightgray")
        else:
            node_colors.append("skyblue")
    
    # Draw the graph
    nx.draw_networkx_nodes(subgraph, pos, node_size=500, node_color=node_colors, alpha=0.8)
    nx.draw_networkx_edges(subgraph, pos, width=1.0, alpha=0.5, arrows=True, arrowsize=15)
    
    # Add labels with smaller font
    labels = {node: subgraph.nodes[node].get("label", node.split(".")[-1]) for node in subgraph.nodes()}
    nx.draw_networkx_labels(subgraph, pos, labels, font_size=8)
    
    # Save the visualization
    viz_output = os.path.splitext(output_path)[0] + ".png"
    plt.title("Call Graph Visualization")
    plt.axis("off")
    plt.tight_layout()
    plt.savefig(viz_output, dpi=300)
    plt.close()
    
    logger.info(f"Visualization saved to {viz_output}")

def main():
    """Main entry point."""
    args = parse_args()
    
    # Set logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Analyze the target
    graph_dict = analyze_target(
        args.target, 
        args.output, 
        args.security_analysis, 
        args.impact_analysis,
        args.framework_detection,
        args.security_controls
    )
    
    # Generate visualization if requested
    if args.visualize:
        visualize_call_graph(graph_dict, args.output)
        
    # Print summary
    print("\nAnalysis Summary:")
    print(f"- Files analyzed: {graph_dict['metadata']['files_analyzed']}")
    print(f"- Nodes in call graph: {len(graph_dict['nodes'])}")
    print(f"- Edges in call graph: {len(graph_dict['edges'])}")
    print(f"- Entry points found: {len(graph_dict['metadata']['entry_points'])}")
    
    if args.security_analysis and "security_analysis" in graph_dict:
        print(f"- Potential security vulnerabilities: {graph_dict['security_analysis']['potential_vulnerabilities']}")
    
    if args.impact_analysis and "impact_analysis" in graph_dict:
        print(f"- Vulnerabilities analyzed for impact: {graph_dict['impact_analysis']['analyzed_vulnerabilities']}")
        print(f"- Functions affected by vulnerabilities: {graph_dict['impact_analysis']['summary']['total_affected_functions']}")
    
    if args.framework_detection and "frameworkdetectionanalyzer" in graph_dict:
        frameworks = graph_dict["frameworkdetectionanalyzer"].get("detected_frameworks", {})
        if frameworks:
            print(f"- Detected frameworks: {', '.join(frameworks.keys())}")
            primary = graph_dict["frameworkdetectionanalyzer"].get("primary_framework")
            if primary:
                print(f"- Primary framework: {primary}")
    
    if args.security_controls and "securitycontrolanalyzer" in graph_dict:
        controls = graph_dict["securitycontrolanalyzer"].get("detected_controls", {})
        if controls:
            print(f"- Detected security controls: {', '.join(controls.keys())}")
            score = graph_dict["securitycontrolanalyzer"].get("security_score", {})
            if score:
                print(f"- Security score: {score.get('percentage', 0):.1f}% ({score.get('rating', 'unknown')})")
    
    print(f"\nResults saved to {args.output}")
    
    if args.visualize:
        viz_output = os.path.splitext(args.output)[0] + ".png"
        print(f"Visualization saved to {viz_output}")

if __name__ == "__main__":
    main() 