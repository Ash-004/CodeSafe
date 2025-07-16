#!/usr/bin/env python
import os
import sys
import argparse
import logging
import json
import time
from datetime import datetime
from typing import Dict, Any, List
import networkx as nx
import matplotlib.pyplot as plt
import subprocess
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "..", "..", ".env"))

from .ast.ast_parser import EnhancedASTParser
from .graph.call_graph_builder import CallGraphBuilder
from .graph.graph_enricher import GraphEnricher
from .utils.custom_analyzer import FrameworkDetectionAnalyzer, SecurityControlAnalyzer
from .advanced_analysis_engine import AdvancedAnalysisEngine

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
        "--advanced-analysis",
        action="store_true",
        help="Perform advanced analysis using data flow, control flow, and function summaries"
    )
    
    parser.add_argument(
        "--django-analysis",
        action="store_true",
        help="Perform detailed analysis for Django applications with enhanced sanitizer modeling"
    )
    
    parser.add_argument(
        "--enhanced-taint-analysis",
        action="store_true",
        help="Use IFDS/IDE solver for precise taint analysis (requires LLM)"
    )
    
    parser.add_argument(
        "--semgrep-results",
        type=str,
        help="Path to Semgrep JSON results file to enrich the graph"
    )
    
    parser.add_argument(
        "--run-semgrep",
        action="store_true",
        help="Automatically run Semgrep scan on the target code"
    )
    
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose logging"
    )
    
    return parser.parse_args()

def find_django_views(app_path: str) -> List[str]:
    """Find all Django view files in the app."""
    views_files = []
    
    # Look for views.py files
    for root, _, files in os.walk(app_path):
        for file in files:
            if file == "views.py":
                views_files.append(os.path.join(root, file))
    
    return views_files

def enrich_with_semgrep_results(graph: nx.DiGraph, semgrep_results_path: str) -> nx.DiGraph:
    """
    Enrich the call graph with Semgrep findings.
    
    Args:
        graph: The call graph (as a NetworkX DiGraph)
        semgrep_results_path: Path to the Semgrep JSON results file
        
    Returns:
        The enriched graph
    """
    logger.info(f"Enriching graph with Semgrep results from {semgrep_results_path}")
    
    try:
        with open(semgrep_results_path, 'r') as f:
            semgrep_data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        logger.error(f"Error reading Semgrep results file: {e}")
        return graph
        
    findings = semgrep_data.get("results", [])
    
    for finding in findings:
        check_id = finding.get("check_id", "unknown")
        path = finding.get("path", "")
        start_line = finding.get("start", {}).get("line")
        message = finding.get("extra", {}).get("message", "")
        severity = finding.get("extra", {}).get("severity", "INFO")
        
        # Find the corresponding node in the graph
        for node_id, data in graph.nodes(data=True):
            if data.get("file_path") == path and data.get("start_line") == start_line:
                if "vulnerabilities" not in data:
                    graph.nodes[node_id]['vulnerabilities'] = []
                
                vuln_info = {
                    'type': 'semgrep_finding',
                    'check_id': check_id,
                    'description': message,
                    'severity': severity,
                    'confidence': 'high' # Semgrep findings are generally high confidence
                }
                graph.nodes[node_id]['vulnerabilities'].append(vuln_info)
                logger.debug(f"Added Semgrep finding to node {node_id}: {check_id}")
                
    return graph

def analyze_target(target_path: str, output_path: str, security_analysis: bool = False, 
                  impact_analysis: bool = False, framework_detection: bool = False,
                  security_controls: bool = False, advanced_analysis: bool = False,
                  django_analysis: bool = False, enhanced_taint_analysis: bool = False,
                  semgrep_results: str = None, run_semgrep: bool = False) -> Dict[str, Any]:
    """Analyze the target path and generate a call graph."""
    start_time = time.time()
    
    # Initialize enhanced results container to collect ALL analysis results
    enhanced_results = {
        "ssa_alias_analysis": {},
        "django_sanitizer_analysis": {},
        "ifds_taint_analysis": {},
        "advanced_analysis_summary": {}
    }
    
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

    # Enhanced Django analysis with our new features
    if django_analysis:
        logger.info("Performing enhanced Django-specific analysis...")
        
        # Initialize LLM client for Django sanitizer analysis
        llm_client = None
        try:
            from backend.llm.vertex_client import VertexAIClient
            llm_client = VertexAIClient(
                project_id=os.environ.get("GOOGLE_CLOUD_PROJECT_ID"),
                location=os.environ.get("GOOGLE_CLOUD_LOCATION", "us-east4"),
                credentials_file=os.environ.get("GOOGLE_CLOUD_CREDENTIALS_FILE")
            )
            logger.info("LLM client initialized for Django analysis")
        except Exception as e:
            logger.warning(f"Could not initialize LLM client for Django analysis: {e}")
        
        # Standard Django enrichment
        enricher = GraphEnricher(
            graph=call_graph,
            asts_absolute=call_graph_builder.ast_parser.parsed_files,
            project_root=target_path,
            language='python'
        )
        call_graph = enricher.enrich()
        
        # Enhanced Django-specific taint analysis
        if llm_client:
            from backend.llm.agents.taint_analyzer import TaintAnalyzerAgent
            django_taint_analyzer = TaintAnalyzerAgent(llm_client=llm_client)
            
            # FIRST: Run traditional taint flow detection to mark sources and sinks
            logger.info("Running traditional taint flow detection to identify Django sources and sinks...")
            traditional_django_flows = call_graph_builder.find_taint_flows()
            logger.info(f"Traditional Django analysis identified {len([n for n, d in call_graph.nodes(data=True) if d.get('is_source', False)])} sources and {len([n for n, d in call_graph.nodes(data=True) if d.get('is_sink', False)])} sinks")
            
            # Get data flow graph from control flow graphs
            django_data_flow_graph = None
            if call_graph_builder.control_flow_graphs:
                # Use the first available control flow graph as data flow graph
                django_data_flow_graph = next(iter(call_graph_builder.control_flow_graphs.values()))
            else:
                # Fallback: use call graph as data flow graph
                django_data_flow_graph = call_graph
            
            # Run Django-specific analysis on the properly marked call graph
            django_results = django_taint_analyzer.analyze_with_ifds(
                call_graph, 
                django_data_flow_graph
            )
            
            # Add Django-specific results to enhanced results
            enhanced_results["django_enhanced_analysis"] = {
                "django_vulnerabilities": django_results.get('vulnerabilities', []),
                "sources_analyzed": django_results.get('sources_analyzed', 0),
                "sinks_analyzed": django_results.get('sinks_analyzed', 0),
                "sanitizers_found": django_results.get('sanitizers_found', 0),
                "traditional_django_flows": len(traditional_django_flows)
            }
            
            logger.info(f"Django enhanced analysis found {len(django_results.get('vulnerabilities', []))} vulnerabilities")
        
        logger.info("Django enrichment completed (includes Semgrep scan and enhanced analysis)")

    # Run Semgrep scan if requested AND not already run during Django enrichment
    if run_semgrep and not django_analysis:
        # Determine the directory to scan
        scan_dir = target_path if os.path.isdir(target_path) else os.path.dirname(target_path)
        
        # Generate Semgrep results file path
        semgrep_output = f"{os.path.splitext(output_path)[0]}_semgrep.json"
        
        # Run the scan
        semgrep_results_file = run_semgrep_scan(scan_dir, semgrep_output)
        
        if semgrep_results_file:
            logger.info(f"Semgrep scan completed. Results saved to: {semgrep_results_file}")
            # Use the generated results for enrichment
            if not semgrep_results:  # Only if not already provided via command line
                semgrep_results = semgrep_results_file
        else:
            logger.warning("Semgrep scan failed, continuing without Semgrep enrichment")
    elif run_semgrep and django_analysis:
        logger.info("Skipping separate Semgrep scan - already integrated during Django enrichment")

    # Enrich with Semgrep results if provided via command line (and not already integrated during Django enrichment)
    if semgrep_results and not django_analysis:
        call_graph = enrich_with_semgrep_results(call_graph, semgrep_results)
    elif semgrep_results and django_analysis:
        logger.info("Skipping separate Semgrep enrichment - already integrated during Django enrichment")
        
    # Perform security analysis if requested
    if security_analysis:
        logger.info("Performing security analysis...")
        taint_flows = call_graph_builder.find_taint_flows()
        
        # Connect taint flows to endpoints for Django
        if django_analysis:
            for flow in taint_flows:
                source_path = flow.get('path', [])[0] if flow.get('path') else None
                if source_path:
                    # Find the endpoint that contains this function
                    for node_id, data in call_graph.nodes(data=True):
                        if data.get('is_endpoint') and source_path in node_id:
                            # Add vulnerability info to the endpoint
                            if 'vulnerabilities' not in data:
                                call_graph.nodes[node_id]['vulnerabilities'] = []
                            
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
                            call_graph.nodes[node_id]['vulnerabilities'].append(vuln_info)
                            logger.debug(f"Connected taint flow to endpoint {node_id}: {vuln_info}")

        # Store security analysis results in enhanced_results
        enhanced_results["security_analysis"] = {
            "taint_flows": taint_flows,
            "potential_vulnerabilities": len(taint_flows)
        }
        
        # Perform impact analysis if requested
        if impact_analysis and taint_flows:
            logger.info("Performing vulnerability impact analysis...")
            impact_results = call_graph_builder.analyze_all_vulnerabilities()
            enhanced_results["impact_analysis"] = {
                "results": impact_results,
                "analyzed_vulnerabilities": len(impact_results)
            }
            
            # Add summary information
            affected_functions = set()
            for result in impact_results:
                if 'affected_functions' in result:
                    affected_functions.update(result['affected_functions'])
            
            enhanced_results["impact_analysis"]["summary"] = {
                "total_affected_functions": len(affected_functions),
                "affected_functions": list(affected_functions)
            }
    
    # Enhanced standalone taint analysis
    if enhanced_taint_analysis and not advanced_analysis:
        logger.info("Performing enhanced IFDS taint analysis...")
        
        # FIRST: Run traditional taint flow detection to mark sources and sinks
        logger.info("Running traditional taint flow detection to identify sources and sinks...")
        traditional_taint_flows = call_graph_builder.find_taint_flows()
        logger.info(f"Traditional analysis identified {len([n for n, d in call_graph.nodes(data=True) if d.get('is_source', False)])} sources and {len([n for n, d in call_graph.nodes(data=True) if d.get('is_sink', False)])} sinks")
        
        # Initialize LLM client
        llm_client = None
        try:
            from backend.llm.vertex_client import VertexAIClient
            llm_client = VertexAIClient(
                project_id=os.environ.get("GOOGLE_CLOUD_PROJECT_ID"),
                location=os.environ.get("GOOGLE_CLOUD_LOCATION", "us-east4"),
                credentials_file=os.environ.get("GOOGLE_CLOUD_CREDENTIALS_FILE")
            )
        except Exception as e:
            logger.error(f"Enhanced taint analysis requires LLM client: {e}")
            
        if llm_client:
            from backend.llm.agents.taint_analyzer import TaintAnalyzerAgent
            taint_analyzer = TaintAnalyzerAgent(llm_client=llm_client)
            
            # Build data flow graphs from control flow analysis
            data_flow_graphs = {}
            
            # Use the control flow graphs as the basis for data flow analysis
            if hasattr(call_graph_builder, 'control_flow_graphs') and call_graph_builder.control_flow_graphs:
                data_flow_graphs = call_graph_builder.control_flow_graphs
            else:
                # Fallback: Create data flow graphs from call graph structure
                for file_path, file_info in ast_parser.parsed_files.items():
                    if "normalized_ast" in file_info:
                        import networkx as nx
                        dfg = nx.DiGraph()
                        
                        # Create nodes based on call graph structure
                        relevant_nodes = [n for n, d in call_graph.nodes(data=True) 
                                        if d.get('file_path', '').endswith(file_path.split('/')[-1])]
                        
                        for node in relevant_nodes:
                            node_data = call_graph.nodes[node]
                            dfg.add_node(node, **node_data)
                            
                        # Add edges based on call relationships
                        for source, target, edge_data in call_graph.edges(data=True):
                            if source in relevant_nodes and target in relevant_nodes:
                                dfg.add_edge(source, target, **edge_data)
                                
                        data_flow_graphs[file_path] = dfg
            
            # Run enhanced IFDS analysis on the properly marked graph
            ifds_results = taint_analyzer.analyze_with_ifds(call_graph, data_flow_graphs)
            
            # Add to enhanced results
            enhanced_results["enhanced_taint_analysis"] = {
                "ifds_vulnerabilities": ifds_results.get('vulnerabilities', []),
                "total_flows": ifds_results.get('total_flows', 0),
                "sources_analyzed": ifds_results.get('sources_analyzed', 0),
                "sinks_analyzed": ifds_results.get('sinks_analyzed', 0),
                "sanitizers_found": ifds_results.get('sanitizers_found', 0),
                "traditional_taint_flows": len(traditional_taint_flows)
            }
            
            logger.info(f"Enhanced taint analysis found {len(ifds_results.get('vulnerabilities', []))} IFDS vulnerabilities")
            logger.info(f"Traditional analysis found {len(traditional_taint_flows)} traditional taint flows")
    if advanced_analysis:
        logger.info("Performing enhanced advanced analysis...")
        
        # Try to initialize LLM client for enhanced features
        llm_client = None
        try:
            from backend.llm.vertex_client import VertexAIClient
            llm_client = VertexAIClient(
                project_id=os.environ.get("GOOGLE_CLOUD_PROJECT_ID"),
                location=os.environ.get("GOOGLE_CLOUD_LOCATION", "us-east4"),
                credentials_file=os.environ.get("GOOGLE_CLOUD_CREDENTIALS_FILE")
            )
            logger.info("LLM client initialized for enhanced analysis")
        except Exception as e:
            logger.warning(f"Could not initialize LLM client: {e}. Running without enhanced features.")
        
        # Initialize the enhanced analysis engine
        advanced_engine = AdvancedAnalysisEngine(
            ast_parser=ast_parser,
            call_graph_builder=call_graph_builder,
            llm_client=llm_client  # This enables our enhanced features
        )
        
        # Perform the enhanced analysis
        advanced_results = advanced_engine.analyze(
            target_path,
            output_path=f"{os.path.splitext(output_path)[0]}_advanced.json"
        )
        
        # Add enhanced results to enhanced results collection
        enhanced_results["advanced_analysis"] = {
            "function_summaries": advanced_results["function_summaries"],
            "data_flow_graphs": advanced_results["data_flow_graphs"],
            "control_flow_graphs": advanced_results["control_flow_graphs"],
            "vulnerabilities": advanced_results["vulnerabilities"],
            "web_framework": advanced_results["web_framework"],
            "enhanced_analysis": advanced_results.get("enhanced_analysis", {})
        }
        
        # Integrate enhanced vulnerabilities into the main call graph
        enhanced_vulnerabilities = advanced_results.get("vulnerabilities", [])
        for vuln in enhanced_vulnerabilities:
            # Find corresponding nodes in the call graph and add vulnerability info
            for node_id, node_data in call_graph.nodes(data=True):
                if (node_data.get('file_path') == vuln.get('file_path') and
                    node_data.get('line') == vuln.get('line_number')):
                    
                    if 'vulnerabilities' not in node_data:
                        call_graph.nodes[node_id]['vulnerabilities'] = []
                    
                    # Add enhanced vulnerability with detailed analysis
                    enhanced_vuln_info = {
                        'type': vuln.get('vulnerability_type', 'unknown'),
                        'severity': vuln.get('severity', 'medium'),
                        'confidence': vuln.get('confidence', 0.5),
                        'description': vuln.get('description', ''),
                        'analysis_method': vuln.get('analysis_method', 'enhanced'),
                        'source': vuln.get('source', ''),
                        'sink': vuln.get('sink', ''),
                        'django_analysis': vuln.get('django_analysis', {}),
                        'ifds_analysis': vuln.get('analysis_method') == 'IFDS'
                    }
                    call_graph.nodes[node_id]['vulnerabilities'].append(enhanced_vuln_info)
                    
                    # Mark node as having enhanced analysis
                    call_graph.nodes[node_id]['enhanced_analysis'] = True
        
        logger.info(f"Enhanced analysis completed: found {len(enhanced_vulnerabilities)} vulnerabilities")
        logger.info(f"Analysis methods used: {advanced_results.get('enhanced_analysis', {})}")
        
        # NOTE: Call graph already updated with enhanced vulnerabilities above
        # No need to overwrite graph_dict here
    
    # Now build the FINAL graph_dict with ALL results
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
    graph_dict["metadata"]["analysis_timestamp"] = datetime.now().isoformat()
    graph_dict["metadata"]["target_path"] = target_path
    
    # Add ALL enhanced analysis results
    graph_dict["enhanced_analysis"] = enhanced_results
    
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
    except ImportError:
        logger.error("Visualization requires matplotlib and networkx. Install with: pip install matplotlib networkx")
        return
        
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
    plt.title('Application Call Graph with Security Analysis', fontsize=16)
    
    # Save the visualization
    viz_path = output_path.replace('.json', '.png')
    plt.savefig(viz_path, dpi=300, bbox_inches='tight')
    logger.info(f"Call graph visualization saved to {viz_path}")
    
    # Close the plot to free memory
    plt.close()

def run_semgrep_scan(target_dir: str, output_path: str = None) -> str:
    """
    Run Semgrep scan on the target directory and save results to JSON.
    
    Args:
        target_dir: Directory to scan
        output_path: Path to save JSON results (optional)
        
    Returns:
        Path to the generated Semgrep results JSON file
    """
    logger.info(f"Running Semgrep scan on {target_dir}...")
    
    try:
        target_path = Path(target_dir)
        if not target_path.is_dir():
            logger.error(f"Target directory '{target_dir}' not found.")
            return None

        # Find Python files to scan
        python_files = [str(p) for p in target_path.rglob('*.py')]
        
        if not python_files:
            logger.warning("No Python files found to scan.")
            return None
            
        logger.info(f"Found {len(python_files)} Python files to scan.")
        
        # Generate output path if not provided
        if output_path is None:
            output_path = "semgrep_results.json"
        
        # Run Semgrep command
        semgrep_cmd = [
            "semgrep", 
            "scan", 
            "--json", 
            "--config", "r/all",  # Use all rules
            "--metrics", "off",   # Disable metrics collection
            "--output", output_path
        ] + python_files
        
        logger.debug(f"Running command: {' '.join(semgrep_cmd)}")
        
        semgrep_result = subprocess.run(
            semgrep_cmd, 
            capture_output=True, 
            text=True, 
            check=False
        )
        
        logger.debug(f"Semgrep return code: {semgrep_result.returncode}")
        
        if semgrep_result.stderr:
            logger.debug(f"Semgrep stderr: {semgrep_result.stderr}")
        
        # Semgrep returns 0 for success, 1 for findings, >1 for errors
        if semgrep_result.returncode > 1:
            logger.error(f"Error running Semgrep: {semgrep_result.stderr}")
            return None
        
        # Check if output file was created
        if not os.path.exists(output_path):
            logger.error(f"Semgrep did not create output file: {output_path}")
            return None
            
        # Validate JSON output
        try:
            with open(output_path, 'r') as f:
                semgrep_data = json.load(f)
                findings_count = len(semgrep_data.get("results", []))
                logger.info(f"Semgrep scan completed. Found {findings_count} findings.")
        except json.JSONDecodeError:
            logger.error(f"Invalid JSON in Semgrep output file: {output_path}")
            return None
        
        return output_path
        
    except FileNotFoundError:
        logger.error("'semgrep' command not found. Please install Semgrep: pip install semgrep")
        return None
    except Exception as e:
        logger.error(f"Error during Semgrep scan: {e}")
        return None

def main():
    """Main entry point."""
    args = parse_args()
    
    # Set logging level
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    # Log configuration
    logger.info("Starting CodeSafe analysis...")
    if args.run_semgrep:
        logger.info("Semgrep scanning enabled")
    if args.django_analysis:
        logger.info("Django-specific analysis enabled")
    if args.security_analysis:
        logger.info("Security analysis enabled")
    
    # Analyze the target
    graph_dict = analyze_target(
        args.target,
        args.output,
        security_analysis=args.security_analysis,
        impact_analysis=args.impact_analysis,
        framework_detection=args.framework_detection,
        security_controls=args.security_controls,
        advanced_analysis=args.advanced_analysis,
        django_analysis=args.django_analysis,
        enhanced_taint_analysis=args.enhanced_taint_analysis,
        semgrep_results=args.semgrep_results,
        run_semgrep=args.run_semgrep
    )
    
    # Generate visualization if requested
    if args.visualize:
        visualize_call_graph(graph_dict, args.output)
    
    return 0

if __name__ == "__main__":
    sys.exit(main())