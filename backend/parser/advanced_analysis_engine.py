import os
import logging
import networkx as nx
import json
from typing import Dict, Any, List, Optional, Set, Tuple

from .graph.data_flow_builder import DataFlowBuilder
from .graph.function_summary_builder import FunctionSummaryBuilder
from .graph.control_flow_constraints import ControlFlowConstraintBuilder
from .framework_analyzers.web_framework_analyzer import WebFrameworkAnalyzer
from ..llm.agents.taint_analyzer import TaintAnalyzerAgent

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

class AdvancedAnalysisEngine:
    """
    Advanced code analysis engine that integrates multiple analysis components:
    
    1. Precise intra-procedural data-flow (DFG)
    2. Inter-procedural, context-sensitive summaries
    3. Control-flow reachability & constraints
    4. Framework-specific attack surface expansion
    
    This engine provides a unified interface to all these analysis components.
    """
    
    def __init__(self, ast_parser=None, call_graph_builder=None, llm_client=None):
        """
        Initialize the advanced analysis engine.
        
        Args:
            ast_parser: The AST parser for code analysis
            call_graph_builder: The call graph builder for the program
            llm_client: LLM client for enhanced analysis
        """
        self.ast_parser = ast_parser
        self.call_graph_builder = call_graph_builder
        self.llm_client = llm_client
        
        # Initialize the analysis components
        self.data_flow_builder = DataFlowBuilder(ast_parser)
        self.function_summary_builder = FunctionSummaryBuilder(data_flow_builder=self.data_flow_builder)
        self.control_flow_constraint_builder = ControlFlowConstraintBuilder(ast_parser)
        self.web_framework_analyzer = WebFrameworkAnalyzer(ast_parser=ast_parser)
        self.taint_analyzer = TaintAnalyzerAgent(llm_client=llm_client) if llm_client else None
        
        # Analysis results
        self.call_graph = None
        self.function_dfgs = {}
        self.function_cfgs = {}
        self.function_summaries = {}
        self.web_framework = None
        self.enhanced_vulnerabilities = []
    
    def analyze(self, target_path: str, output_path: Optional[str] = None) -> Dict[str, Any]:
        """
        Perform comprehensive analysis on the target code.
        
        Args:
            target_path: Path to the target file or directory to analyze
            output_path: Optional path to save the analysis results
            
        Returns:
            Dict containing analysis results
        """
        logger.info(f"Starting advanced analysis of {target_path}")
        
        # Step 1: Build the call graph using the existing call graph builder
        if self.call_graph_builder:
            self.call_graph = self.call_graph_builder.build_call_graph(target_path)
            logger.info(f"Built call graph with {len(self.call_graph.nodes)} nodes and {len(self.call_graph.edges)} edges")
        else:
            raise ValueError("Call graph builder is required for analysis")
        
        # Step 2: Perform web framework analysis and expand the attack surface
        self.web_framework = self.web_framework_analyzer.analyze(self.call_graph)
        logger.info(f"Detected web framework: {self.web_framework_analyzer.get_framework()}")
        
        # Step 3: Build detailed data flow graphs for all functions
        self._build_data_flow_graphs()
        logger.info(f"Built data flow graphs for {len(self.function_dfgs)} functions")
        
        # Step 4: Add control flow constraints and path conditions
        self._enhance_control_flow_graphs()
        logger.info(f"Enhanced control flow graphs for {len(self.function_cfgs)} functions")
        
        # Step 5: Generate function summaries
        self.function_summaries = self.function_summary_builder.build_all_function_summaries(self.call_graph)
        logger.info(f"Generated summaries for {len(self.function_summaries)} functions")
        
        # Step 6: Enhanced taint analysis with IFDS solver
        if self.taint_analyzer:
            enhanced_analysis = self.taint_analyzer.analyze_with_ifds(self.call_graph, self.function_dfgs)
            self.enhanced_vulnerabilities = enhanced_analysis.get('vulnerabilities', [])
            logger.info(f"Enhanced IFDS analysis found {len(self.enhanced_vulnerabilities)} vulnerabilities")
        
        # Step 7: Find additional vulnerabilities using traditional methods
        traditional_vulnerabilities = self._find_vulnerabilities()
        logger.info(f"Traditional analysis found {len(traditional_vulnerabilities)} vulnerabilities")
        
        # Combine and deduplicate vulnerabilities
        all_vulnerabilities = self._merge_vulnerability_results(self.enhanced_vulnerabilities, traditional_vulnerabilities)
        
        # Prepare results
        results = {
            "call_graph": {
                "nodes": len(self.call_graph.nodes),
                "edges": len(self.call_graph.edges)
            },
            "web_framework": self.web_framework_analyzer.get_framework(),
            "function_summaries": len(self.function_summaries),
            "data_flow_graphs": len(self.function_dfgs),
            "control_flow_graphs": len(self.function_cfgs),
            "vulnerabilities": all_vulnerabilities,
            "enhanced_analysis": {
                "ifds_vulnerabilities": len(self.enhanced_vulnerabilities),
                "traditional_vulnerabilities": len(traditional_vulnerabilities),
                "total_unique": len(all_vulnerabilities)
            }
        }
        
        # Save results to file if specified
        if output_path:
            self._save_results(results, output_path)
        
        return results
    
    def _build_data_flow_graphs(self):
        """Build detailed data flow graphs for all functions in the call graph."""
        # Find all function nodes in the call graph
        function_nodes = [
            (node_id, data)
            for node_id, data in self.call_graph.nodes(data=True)
            if data.get("type") in ("function", "method_definition", "function_definition")
        ]
        
        # Process each function
        for node_id, data in function_nodes:
            # Skip nodes without AST information
            if "ast_node" not in data or not data["ast_node"]:
                continue
                
            file_path = data.get("file_path", "")
            
            # Build a data flow graph for this function
            dfg = self.data_flow_builder.build_dfg_for_function(data["ast_node"], file_path)
            
            # Store the DFG
            self.function_dfgs[node_id] = dfg
    
    def _enhance_control_flow_graphs(self):
        """Add control flow constraints and path conditions to function CFGs."""
        # Find all function nodes in the call graph
        function_nodes = [
            (node_id, data)
            for node_id, data in self.call_graph.nodes(data=True)
            if data.get("type") in ("function", "method_definition", "function_definition")
        ]
        
        # Process each function
        for node_id, data in function_nodes:
            # Skip nodes without AST information
            if "ast_node" not in data or not data["ast_node"]:
                continue
                
            file_path = data.get("file_path", "")
            
            # Check if there's a basic CFG already available
            if "cfg" in data:
                basic_cfg = data["cfg"]
            else:
                # Create a basic CFG for this function
                # In a real implementation, this would use the actual CFG builder
                basic_cfg = nx.DiGraph()
                basic_cfg.add_node("entry", type="entry")
                basic_cfg.add_node("exit", type="exit")
                basic_cfg.add_edge("entry", "exit")
            
            # Enhance the CFG with constraints
            enhanced_cfg = self.control_flow_constraint_builder.enhance_cfg_with_constraints(
                basic_cfg, data["ast_node"], file_path
            )
            
            # Store the enhanced CFG
            self.function_cfgs[node_id] = enhanced_cfg
    
    def _find_vulnerabilities(self) -> List[Dict[str, Any]]:
        """
        Find potential vulnerabilities based on all the analysis components.
        
        Returns:
            List of potential vulnerabilities
        """
        vulnerabilities = []
        
        # Look for sink nodes in the call graph
        for node_id, node_data in self.call_graph.nodes(data=True):
            # Check for explicit sink markings (new data structure)
            if node_data.get("is_sink", False):
                # Get sink type from the vulnerability_type or sink_type field
                sink_type = node_data.get("vulnerability_type") or node_data.get("sink_type", "unknown")
                
                # Check if there's a path from a source to this sink
                source_paths = self._find_source_to_sink_paths(self.call_graph, node_id)
                
                if source_paths:
                    for path in source_paths:
                        # Check if the path is feasible
                        is_feasible = True  # Default to feasible for now
                        constraints = []
                        
                        if node_id in self.function_cfgs:
                            is_feasible, constraints = self.control_flow_constraint_builder.analyze_path_feasibility(
                                self.function_cfgs[node_id], path
                            )
                            if not is_feasible:
                                logger.debug(f"Path to sink {node_id} is not feasible: {constraints}")
                                continue
                        
                        vulnerability = {
                            "type": sink_type,
                            "sink_node": node_id,
                            "sink_file": node_data.get("file_path", ""),
                            "sink_line": node_data.get("line", 0),
                            "sink_function": node_data.get("function_name", ""),
                            "source_path": path,
                            "description": f"Potential {sink_type} vulnerability in {node_data.get('function_name', 'unknown function')}",
                            "confidence": "medium",
                            "file_path": node_data.get("file_path", ""),
                            "line_number": node_data.get("line", 0)
                        }
                        
                        # Add function summary if available
                        if node_id in self.function_summaries:
                            vulnerability["function_summary"] = self.function_summaries[node_id]
                        
                        # Add semgrep findings if available
                        if "semgrep_findings" in node_data:
                            vulnerability["semgrep_findings"] = node_data["semgrep_findings"]
                        
                        vulnerabilities.append(vulnerability)
                else:
                    # Even if no source path is found, report the sink if it has taint indicators
                    if node_data.get("is_tainted", False):
                        vulnerability = {
                            "type": sink_type,
                            "sink_node": node_id,
                            "sink_file": node_data.get("file_path", ""),
                            "sink_line": node_data.get("line", 0),
                            "sink_function": node_data.get("function_name", ""),
                            "source_path": [],
                            "description": f"Potential {sink_type} vulnerability in {node_data.get('function_name', 'unknown function')} (tainted sink without clear source path)",
                            "confidence": "low",
                            "file_path": node_data.get("file_path", ""),
                            "line_number": node_data.get("line", 0)
                        }
                        
                        # Add function summary if available
                        if node_id in self.function_summaries:
                            vulnerability["function_summary"] = self.function_summaries[node_id]
                        
                        # Add semgrep findings if available
                        if "semgrep_findings" in node_data:
                            vulnerability["semgrep_findings"] = node_data["semgrep_findings"]
                        
                        vulnerabilities.append(vulnerability)
            
            # Also check for legacy sink format (for backward compatibility)
            if node_data.get("sinks"):
                for sink in node_data.get("sinks", []):
                    # Check if there's a path from a source to this sink
                    source_paths = self._find_source_to_sink_paths(self.call_graph, node_id)
                    
                    if source_paths:
                        for path in source_paths:
                            # Check if the path is feasible
                            if node_id in self.function_cfgs:
                                is_feasible, constraints = self.control_flow_constraint_builder.analyze_path_feasibility(
                                    self.function_cfgs[node_id], path
                                )
                                if not is_feasible:
                                    logger.debug(f"Path to sink {node_id} is not feasible: {constraints}")
                                    continue
                            
                            # Get the sink type from the sink definition
                            sink_type = sink.get("sink", {}).get("type", "unknown") if isinstance(sink, dict) else "unknown"
                            
                            vulnerability = {
                                "type": sink_type,
                                "sink_node": node_id,
                                "sink_file": node_data.get("file_path", ""),
                                "sink_line": node_data.get("line", 0),
                                "sink_function": node_data.get("function_name", ""),
                                "source_path": path,
                                "description": f"Potential {sink_type} vulnerability",
                                "confidence": "medium",
                                "file_path": node_data.get("file_path", ""),
                                "line_number": node_data.get("line", 0)
                            }
                            
                            # Add function summary if available
                            if node_id in self.function_summaries:
                                vulnerability["function_summary"] = self.function_summaries[node_id]
                            
                            vulnerabilities.append(vulnerability)
        
        return vulnerabilities
    
    def _find_source_to_sink_paths(self, call_graph: nx.DiGraph, sink_node: str) -> List[List[str]]:
        """
        Find paths from sources to a sink in the call graph.
        
        Args:
            call_graph: The program call graph
            sink_node: The ID of the sink node
            
        Returns:
            List of paths (each path is a list of node IDs)
        """
        paths = []
        
        # Find all source nodes in the call graph (using new data structure)
        source_nodes = [
            node_id
            for node_id, data in call_graph.nodes(data=True)
            if data.get("is_source", False) or data.get("sources")
        ]
        
        logger.debug(f"Found {len(source_nodes)} source nodes for sink {sink_node}")
        
        # For each source, try to find a path to the sink
        for source_node in source_nodes:
            try:
                # Find all simple paths from source to sink (limit to reasonable number)
                path_count = 0
                for path in nx.all_simple_paths(call_graph, source_node, sink_node, cutoff=10):
                    paths.append(path)
                    path_count += 1
                    if path_count > 50:  # Limit paths to prevent explosion
                        break
                        
                logger.debug(f"Found {path_count} paths from source {source_node} to sink {sink_node}")
                        
            except nx.NetworkXNoPath:
                # No path exists
                logger.debug(f"No path from source {source_node} to sink {sink_node}")
                continue
            except nx.NetworkXError as e:
                # Handle other NetworkX errors
                logger.debug(f"NetworkX error finding path from {source_node} to {sink_node}: {e}")
                continue
        
        return paths
    
    def _save_results(self, results: Dict[str, Any], output_path: str):
        """
        Save analysis results to a file.
        
        Args:
            results: Analysis results
            output_path: Path to save the results
        """
        # Create a serializable version of the results
        serializable_results = results.copy()
        
        # Convert any non-serializable objects
        # For example, convert NetworkX graphs to dictionaries
        if "call_graph" in serializable_results and isinstance(serializable_results["call_graph"], nx.DiGraph):
            serializable_results["call_graph"] = {
                "nodes": [{"id": n, **d} for n, d in serializable_results["call_graph"].nodes(data=True)],
                "edges": [{"source": e[0], "target": e[1], **d} for e in serializable_results["call_graph"].edges(data=True)]
            }
        
        # Write to file
        with open(output_path, 'w') as f:
            json.dump(serializable_results, f, indent=2)
        
        logger.info(f"Results saved to {output_path}")
    
    def get_function_summary(self, function_id: str) -> Optional[Dict[str, Any]]:
        """
        Get the summary for a specific function.
        
        Args:
            function_id: The function identifier
            
        Returns:
            The function summary or None if not found
        """
        return self.function_summaries.get(function_id)
    
    def get_data_flow_graph(self, function_id: str) -> Optional[nx.DiGraph]:
        """
        Get the data flow graph for a specific function.
        
        Args:
            function_id: The function identifier
            
        Returns:
            The data flow graph or None if not found
        """
        return self.function_dfgs.get(function_id)
    
    def get_enhanced_control_flow_graph(self, function_id: str) -> Optional[nx.DiGraph]:
        """
        Get the enhanced control flow graph for a specific function.
        
        Args:
            function_id: The function identifier
            
        Returns:
            The enhanced control flow graph or None if not found
        """
        return self.function_cfgs.get(function_id)
    
    def analyze_path_feasibility(self, function_id: str, path: List[str]) -> Tuple[bool, Dict[str, Any]]:
        """
        Analyze the feasibility of a path through a function's control flow graph.
        
        Args:
            function_id: The function identifier
            path: A list of node IDs representing a path through the CFG
            
        Returns:
            Tuple of (is_feasible, constraints)
        """
        if function_id not in self.function_cfgs:
            return False, {"error": f"Function {function_id} not found"}
            
        return self.control_flow_constraint_builder.analyze_path_feasibility(
            self.function_cfgs[function_id], path
        )
    
    def _merge_vulnerability_results(self, enhanced_vulns: List[Dict], traditional_vulns: List[Dict]) -> List[Dict]:
        """
        Merge and deduplicate vulnerability results from different analysis methods.
        
        Args:
            enhanced_vulns: Results from IFDS analysis
            traditional_vulns: Results from traditional analysis
            
        Returns:
            Merged and deduplicated vulnerability list
        """
        # Use a set to track unique vulnerabilities
        seen_vulns = set()
        merged_vulns = []
        
        # Add enhanced vulnerabilities first (higher priority)
        for vuln in enhanced_vulns:
            # Create a signature for deduplication
            signature = (
                vuln.get('vulnerability_type', ''),
                vuln.get('sink', ''),
                vuln.get('source', '')
            )
            
            if signature not in seen_vulns:
                seen_vulns.add(signature)
                merged_vulns.append(vuln)
        
        # Add traditional vulnerabilities if not already found
        for vuln in traditional_vulns:
            signature = (
                vuln.get('type', ''),
                vuln.get('sink_node', ''),
                vuln.get('file_path', '') + str(vuln.get('line_number', 0))
            )
            
            if signature not in seen_vulns:
                seen_vulns.add(signature)
                # Convert to unified format
                unified_vuln = {
                    'vulnerability_type': vuln.get('type', 'UNKNOWN'),
                    'severity': vuln.get('confidence', 'medium').upper() if isinstance(vuln.get('confidence'), str) else 'MEDIUM',
                    'confidence': 0.7,  # Default confidence for traditional analysis
                    'description': vuln.get('description', ''),
                    'file_path': vuln.get('file_path', ''),
                    'line_number': vuln.get('line_number', 0),
                    'sink': vuln.get('sink_node', ''),
                    'analysis_method': 'traditional'
                }
                merged_vulns.append(unified_vuln)
        
        logger.info(f"Merged {len(enhanced_vulns)} IFDS + {len(traditional_vulns)} traditional = {len(merged_vulns)} unique vulnerabilities")
        return merged_vulns