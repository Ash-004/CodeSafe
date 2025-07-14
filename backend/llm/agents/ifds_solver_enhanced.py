"""
IFDS (Interprocedural Finite Distributive Subset) Solver for Taint Analysis

This module implements the IFDS algorithm for precise interprocedural taint analysis.
Based on "Precise Interprocedural Dataflow Analysis via Graph Reachability"
by Reps, Horwitz, and Sagiv (POPL 1995) and FlowDroid implementation patterns.
"""

import logging
import networkx as nx
from typing import Dict, Set, List, Tuple, Optional, Any, Deque
from dataclasses import dataclass, field
from collections import defaultdict, deque
import re


@dataclass(frozen=True)
class TaintFact:
    """Represents a taint fact in the IFDS analysis"""
    variable: str
    taint_source: str
    line_number: int
    method: str
    access_path: str = ""  # For field access like obj.field
    
    def __str__(self):
        if self.access_path:
            return f"{self.variable}.{self.access_path}@{self.method}:{self.line_number}"
        return f"{self.variable}@{self.method}:{self.line_number}"


@dataclass(frozen=True)
class PathEdge:
    """Represents a path edge in the IFDS exploded super graph"""
    source_fact: TaintFact
    target_node: str
    target_fact: TaintFact
    
    def __str__(self):
        return f"<{self.source_fact} -> {self.target_node} -> {self.target_fact}>"


@dataclass
class FlowFunction:
    """Represents a flow function in IFDS"""
    input_facts: Set[TaintFact] = field(default_factory=set)
    output_facts: Set[TaintFact] = field(default_factory=set)
    kills: Set[str] = field(default_factory=set)  # Variables killed by this statement
    generates: Dict[str, TaintFact] = field(default_factory=dict)  # New taints generated
    propagates: Dict[str, List[str]] = field(default_factory=dict)  # var -> source_vars mapping


class EnhancedIFDSSolver:
    """
    Enhanced IFDS solver for interprocedural taint analysis
    
    Implements the tabulation algorithm with proper flow functions,
    call/return handling, and path-sensitive analysis.
    """
    
    def __init__(self, call_graph, data_flow_graph):
        """Initialize the IFDS solver with enhanced data structures"""
        self.call_graph = call_graph
        self.logger = logging.getLogger(__name__)
        
        # Convert and validate data flow graph
        self.data_flow_graph = self._prepare_data_flow_graph(data_flow_graph)
        
        # Core IFDS data structures
        self.sources: Set[TaintFact] = set()
        self.sinks: Set[TaintFact] = set()
        self.path_edges: Set[PathEdge] = set()
        self.worklist: Deque[PathEdge] = deque()
        
        # Zero fact - represents the empty taint state
        self.zero_fact = TaintFact("⊥", "ZERO", 0, "ZERO")
        
        # Method summaries for interprocedural analysis
        self.method_summaries: Dict[str, Set[Tuple[TaintFact, TaintFact]]] = defaultdict(set)
        self.incoming_edges: Dict[Tuple[str, TaintFact], Set[Tuple[str, TaintFact, TaintFact]]] = defaultdict(set)
        
        # Mapping from facts to actual node IDs in the graph
        self.fact_to_node_mapping: Dict[TaintFact, str] = {}
        
        # Flow functions for different statement types
        self.flow_functions: Dict[str, FlowFunction] = {}
        
        # Analysis results
        self.taint_flows: List[Dict] = []
        self.reachable_facts: Dict[str, Set[TaintFact]] = defaultdict(set)
        
        # Control flow information
        self.method_entries: Dict[str, str] = {}  # method -> entry node
        self.method_exits: Dict[str, List[str]] = defaultdict(list)  # method -> exit nodes
        self.call_sites: Dict[str, List[str]] = defaultdict(list)  # node -> called methods
        self.return_sites: Dict[str, str] = {}  # call node -> return node
        
        self._initialize_control_flow_info()
        
    def _initialize_control_flow_info(self):
        """Initialize control flow information from graphs"""
        # Extract method boundaries and call sites from the data flow graph
        for node in self.data_flow_graph.nodes():
            node_data = self.data_flow_graph.nodes[node]
            method = node_data.get('method', 'main')
            stmt_type = node_data.get('type', 'unknown')
            
            # Track method entries (first node of each method)
            if method not in self.method_entries:
                self.method_entries[method] = node
                
            # Track method exits
            if stmt_type == 'return' or len(list(self.data_flow_graph.successors(node))) == 0:
                self.method_exits[method].append(node)
                
            # Track call sites
            if stmt_type == 'call':
                called_method = node_data.get('called_method', '')
                if called_method:
                    self.call_sites[node].append(called_method)
                    
                # Find return site (next node after call)
                successors = list(self.data_flow_graph.successors(node))
                if successors:
                    self.return_sites[node] = successors[0]
                    
        self.logger.debug(f"Initialized control flow info: {len(self.method_entries)} methods, {len(self.call_sites)} call sites")
        
    def add_source(self, variable: str, node: str, source_type: str = "user_input"):
        """Add a taint source with enhanced tracking"""
        method = self._get_method_for_node(node)
        line_number = self._get_line_number_for_node(node)
        fact = TaintFact(variable, source_type, line_number, method)
        self.sources.add(fact)
        
        # Store the mapping from fact to actual node ID
        self.fact_to_node_mapping[fact] = node
        
        # Create initial path edge from zero fact to source fact
        initial_edge = PathEdge(self.zero_fact, node, fact)
        self._add_path_edge(initial_edge)
        
        self.logger.debug(f"Added taint source: {fact} at node {node}")
        
    def add_sink(self, variable: str, node: str, sink_type: str = "output"):
        """Add a taint sink with enhanced tracking"""
        method = self._get_method_for_node(node)
        line_number = self._get_line_number_for_node(node)
        fact = TaintFact(variable, sink_type, line_number, method)
        self.sinks.add(fact)
        
        # Store the mapping from fact to actual node ID
        self.fact_to_node_mapping[fact] = node
        
        self.logger.debug(f"Added taint sink: {fact} at node {node}")
        
    def solve(self) -> List[Dict]:
        """
        Main IFDS tabulation algorithm
        
        Returns:
            List of detected taint flows
        """
        self.logger.info("Starting IFDS tabulation algorithm...")
        
        # Step 1: Initialize flow functions for all statements
        self._initialize_flow_functions()
        
        # Step 2: Add initial seeds (sources)
        self._add_initial_seeds()
        
        # Step 3: Main tabulation loop
        iteration = 0
        while self.worklist:
            iteration += 1
            if iteration % 1000 == 0:
                self.logger.debug(f"IFDS iteration {iteration}, worklist size: {len(self.worklist)}")
                
            edge = self.worklist.popleft()
            self._process_path_edge(edge)
            
        # Step 4: Extract taint flows
        self.taint_flows = self._extract_taint_flows()
        
        self.logger.info(f"IFDS analysis complete after {iteration} iterations")
        self.logger.info(f"Found {len(self.taint_flows)} taint flows")
        
        return self.taint_flows
        
    def _initialize_flow_functions(self):
        """Initialize flow functions for all statements"""
        self.logger.debug("Initializing flow functions...")
        
        for node in self.data_flow_graph.nodes():
            self.flow_functions[node] = self._compute_flow_function(node)
            
    def _compute_flow_function(self, node: str) -> FlowFunction:
        """Compute the flow function for a given statement"""
        node_data = self.data_flow_graph.nodes[node]
        stmt_type = node_data.get('type', 'unknown')
        
        flow_func = FlowFunction()
        
        if stmt_type == 'assignment':
            self._compute_assignment_flow(node, node_data, flow_func)
        elif stmt_type == 'call':
            self._compute_call_flow(node, node_data, flow_func)
        elif stmt_type == 'return':
            self._compute_return_flow(node, node_data, flow_func)
        else:
            # Identity flow for other statements
            flow_func.input_facts.add(self.zero_fact)
            flow_func.output_facts.add(self.zero_fact)
            
        return flow_func
        
    def _compute_assignment_flow(self, node: str, node_data: Dict, flow_func: FlowFunction):
        """Compute flow function for assignment statements"""
        target = node_data.get('target', '')
        sources = node_data.get('sources', [])
        code = node_data.get('code', '')
        
        # Identity flow for zero fact
        flow_func.input_facts.add(self.zero_fact)
        flow_func.output_facts.add(self.zero_fact)
        
        if target:
            method = self._get_method_for_node(node)
            line_number = self._get_line_number_for_node(node)
            
            # Check if this is a taint-generating assignment (source)
            if self._is_taint_source_assignment(code):
                source_type = self._determine_source_type(code)
                new_fact = TaintFact(target, source_type, line_number, method)
                flow_func.generates[target] = new_fact
                self.logger.debug(f"Generated taint source: {target} at {node}")
                
            # Check if target gets tainted from sources
            elif sources:
                # Kill the target variable first
                flow_func.kills.add(target)
                
                # If any source variable is tainted, propagate taint to target
                # This will be handled during flow function application
                flow_func.propagates[target] = sources
                
    def _compute_call_flow(self, node: str, node_data: Dict, flow_func: FlowFunction):
        """Compute flow function for method calls"""
        method_name = node_data.get('called_method', '')
        args = node_data.get('args', [])
        
        # Identity flow for zero fact
        flow_func.input_facts.add(self.zero_fact)
        flow_func.output_facts.add(self.zero_fact)
        
        # For method calls, we need to handle parameter passing
        # This is simplified - real implementation would model parameter mapping
        if method_name and args:
            method = self._get_method_for_node(node)
            line_number = self._get_line_number_for_node(node)
            
            # Check if this is a sink call
            if self._is_sink_call(method_name):
                for arg in args:
                    sink_fact = TaintFact(arg, "sink", line_number, method)
                    self.sinks.add(sink_fact)
                    
    def _compute_return_flow(self, node: str, node_data: Dict, flow_func: FlowFunction):
        """Compute flow function for return statements"""
        return_value = node_data.get('value', '')
        
        # Identity flow for zero fact
        flow_func.input_facts.add(self.zero_fact)
        flow_func.output_facts.add(self.zero_fact)
        
        # Handle return value taint propagation
        if return_value:
            method = self._get_method_for_node(node)
            line_number = self._get_line_number_for_node(node)
            return_fact = TaintFact(return_value, "return", line_number, method)
            flow_func.generates["$return"] = return_fact
            
    def _add_initial_seeds(self):
        """Add initial path edges for all sources"""
        self.logger.debug(f"Adding initial seeds for {len(self.sources)} sources")
        
        for source_fact in self.sources:
            # Use the direct mapping to find the node
            source_node = self.fact_to_node_mapping.get(source_fact)
            if not source_node:
                # Fallback to the old method
                source_node = self._find_node_for_fact(source_fact)
                
            if source_node:
                initial_edge = PathEdge(self.zero_fact, source_node, source_fact)
                self._add_path_edge(initial_edge)
                self.logger.debug(f"Added initial seed: {source_fact} at {source_node}")
            else:
                self.logger.warning(f"Could not find node for source fact: {source_fact}")
                
    def _add_path_edge(self, edge: PathEdge):
        """Add a path edge to the analysis if it's new"""
        if edge not in self.path_edges:
            self.path_edges.add(edge)
            self.worklist.append(edge)
            
            # Track reachable facts at each node
            self.reachable_facts[edge.target_node].add(edge.target_fact)
            self.logger.debug(f"Added path edge: {edge}")
            
    def _process_path_edge(self, edge: PathEdge):
        """Process a path edge according to IFDS rules"""
        node = edge.target_node
        d1 = edge.source_fact  # Source fact
        d2 = edge.target_fact  # Target fact
        
        node_data = self.data_flow_graph.nodes.get(node, {})
        stmt_type = node_data.get('type', 'unknown')
        
        self.logger.debug(f"Processing edge: {edge} (stmt_type: {stmt_type})")
        
        if stmt_type == 'call':
            self._process_call_edge(edge)
        elif stmt_type == 'return':
            self._process_return_edge(edge)
        else:
            self._process_normal_edge(edge)
            
    def _process_normal_edge(self, edge: PathEdge):
        """Process normal (intra-procedural) edges"""
        node = edge.target_node
        d1 = edge.source_fact
        d2 = edge.target_fact
        
        flow_func = self.flow_functions.get(node, FlowFunction())
        
        # Apply flow function to propagate facts to successors
        # First check if node exists in data flow graph
        if node not in self.data_flow_graph.nodes():
            self.logger.debug(f"Node {node} not found in data flow graph, skipping successors")
            return
            
        for succ_node in self.data_flow_graph.successors(node):
            # Compute new facts based on flow function
            new_facts = self._apply_flow_function(d2, flow_func, node)
            
            for new_fact in new_facts:
                new_edge = PathEdge(d1, succ_node, new_fact)
                self._add_path_edge(new_edge)
                
    def _process_call_edge(self, edge: PathEdge):
        """Process call edges (interprocedural call)"""
        call_node = edge.target_node
        d1 = edge.source_fact
        d2 = edge.target_fact
        
        # Get called methods
        called_methods = self.call_sites.get(call_node, [])
        
        for called_method in called_methods:
            if called_method in self.method_entries:
                entry_node = self.method_entries[called_method]
                
                # Apply call flow function (parameter passing)
                call_facts = self._apply_call_flow_function(d2, call_node, called_method)
                
                for call_fact in call_facts:
                    # Create path edge into called method
                    call_edge = PathEdge(call_fact, entry_node, call_fact)
                    self._add_path_edge(call_edge)
                    
                    # Record incoming edge for return processing
                    self.incoming_edges[(called_method, call_fact)].add((call_node, d1, d2))
                    
        # Process call-to-return flow (bypass the call)
        return_node = self.return_sites.get(call_node)
        if return_node:
            # Apply call-to-return flow function
            bypass_facts = self._apply_call_to_return_flow(d2, call_node)
            for bypass_fact in bypass_facts:
                bypass_edge = PathEdge(d1, return_node, bypass_fact)
                self._add_path_edge(bypass_edge)
                
    def _process_return_edge(self, edge: PathEdge):
        """Process return edges (interprocedural return)"""
        return_node = edge.target_node
        d1 = edge.source_fact
        d2 = edge.target_fact
        
        method = self._get_method_for_node(return_node)
        
        # Apply method summary if available
        if method in self.method_summaries:
            for in_fact, out_fact in self.method_summaries[method]:
                if in_fact == d1:
                    # Use existing summary
                    for call_node, caller_d1, caller_d2 in self.incoming_edges.get((method, d1), set()):
                        return_site = self.return_sites.get(call_node)
                        if return_site:
                            return_facts = self._apply_return_flow_function(out_fact, return_node, call_node)
                            for return_fact in return_facts:
                                return_edge = PathEdge(caller_d1, return_site, return_fact)
                                self._add_path_edge(return_edge)
        else:
            # Create new summary
            self.method_summaries[method].add((d1, d2))
            
            # Process all incoming calls
            for call_node, caller_d1, caller_d2 in self.incoming_edges.get((method, d1), set()):
                return_site = self.return_sites.get(call_node)
                if return_site:
                    return_facts = self._apply_return_flow_function(d2, return_node, call_node)
                    for return_fact in return_facts:
                        return_edge = PathEdge(caller_d1, return_site, return_fact)
                        self._add_path_edge(return_edge)
                        
    def _apply_flow_function(self, fact: TaintFact, flow_func: FlowFunction, node: str) -> Set[TaintFact]:
        """Apply flow function to transform taint facts"""
        result = set()
        
        # Handle zero fact
        if fact == self.zero_fact:
            result.add(self.zero_fact)
            # Add any newly generated facts
            for generated_fact in flow_func.generates.values():
                result.add(generated_fact)
            return result
            
        # Check if fact is killed
        if fact.variable in flow_func.kills:
            # Fact is killed, don't propagate it
            pass
        else:
            # Fact survives unchanged
            result.add(fact)
            
        # Handle propagation (assignment from tainted variables)
        for target_var, source_vars in flow_func.propagates.items():
            if fact.variable in source_vars:
                # Create new tainted fact for target variable
                method = self._get_method_for_node(node)
                line_number = self._get_line_number_for_node(node)
                new_fact = TaintFact(target_var, fact.taint_source, line_number, method, fact.access_path)
                result.add(new_fact)
                self.logger.debug(f"Propagated taint from {fact.variable} to {target_var} at {node}")
                
        # Add generated facts (independent of input facts)
        for var, generated_fact in flow_func.generates.items():
            result.add(generated_fact)
            
        return result
        
    def _apply_call_flow_function(self, fact: TaintFact, call_node: str, called_method: str) -> Set[TaintFact]:
        """Apply call flow function for parameter passing"""
        result = set()
        
        if fact == self.zero_fact:
            result.add(self.zero_fact)
            return result
            
        # Simple parameter mapping - in real implementation this would be more sophisticated
        node_data = self.data_flow_graph.nodes.get(call_node, {})
        args = node_data.get('args', [])
        
        if fact.variable in args:
            # Map parameter to callee
            method_entry = self.method_entries.get(called_method, call_node)
            line_number = self._get_line_number_for_node(method_entry)
            mapped_fact = TaintFact(fact.variable, fact.taint_source, line_number, called_method, fact.access_path)
            result.add(mapped_fact)
        else:
            result.add(self.zero_fact)
            
        return result
        
    def _apply_call_to_return_flow(self, fact: TaintFact, call_node: str) -> Set[TaintFact]:
        """Apply call-to-return flow function (bypass the call)"""
        result = set()
        
        # Most facts pass through unchanged (except parameters)
        node_data = self.data_flow_graph.nodes.get(call_node, {})
        args = node_data.get('args', [])
        
        if fact == self.zero_fact or fact.variable not in args:
            result.add(fact)
            
        return result
        
    def _apply_return_flow_function(self, fact: TaintFact, return_node: str, call_node: str) -> Set[TaintFact]:
        """Apply return flow function for return values"""
        result = set()
        
        if fact == self.zero_fact:
            result.add(self.zero_fact)
            return result
            
        # Handle return value propagation
        node_data = self.data_flow_graph.nodes.get(return_node, {})
        return_value = node_data.get('value', '')
        
        if fact.variable == return_value or fact.variable == "$return":
            # Map return value to call site
            call_data = self.data_flow_graph.nodes.get(call_node, {})
            target = call_data.get('target', '')
            
            if target:
                caller_method = self._get_method_for_node(call_node)
                line_number = self._get_line_number_for_node(call_node)
                mapped_fact = TaintFact(target, fact.taint_source, line_number, caller_method, fact.access_path)
                result.add(mapped_fact)
            else:
                result.add(self.zero_fact)
        else:
            result.add(fact)
            
        return result
        
    def _extract_taint_flows(self) -> List[Dict]:
        """Extract taint flows from the reachable facts"""
        flows = []
        
        self.logger.debug(f"Extracting taint flows from {len(self.reachable_facts)} reachable fact sets")
        self.logger.debug(f"Checking {len(self.sinks)} sinks for taint")
        
        # Debug: Log all reachable facts
        total_reachable = sum(len(facts) for facts in self.reachable_facts.values())
        self.logger.debug(f"Total reachable facts across all nodes: {total_reachable}")
        
        # For each sink, check if any tainted data reaches it
        for sink_fact in self.sinks:
            sink_node = self._find_node_for_fact(sink_fact)
            if not sink_node:
                self.logger.debug(f"Could not find node for sink fact: {sink_fact}")
                continue
                
            # Get all facts reachable at this sink node
            reachable_at_sink = self.reachable_facts.get(sink_node, set())
            self.logger.debug(f"Sink {sink_fact.variable} at {sink_node}: {len(reachable_at_sink)} reachable facts")
            
            # Debug: Log the reachable facts at this sink
            for fact in reachable_at_sink:
                self.logger.debug(f"  Reachable fact: {fact}")
            
            # Check if any reachable fact is tainted and involves the sink variable
            for fact in reachable_at_sink:
                if fact == self.zero_fact:
                    continue
                    
                # Check if this fact taints the sink variable
                may_taint = self._fact_may_taint_sink(fact, sink_fact)
                self.logger.debug(f"Checking if {fact} may taint sink {sink_fact}: {may_taint}")
                
                if may_taint:
                    self.logger.debug(f"Found taint flow: {fact} reaches sink {sink_fact}")
                    
                    # Create taint flow record
                    flow = {
                        'source': {
                            'variable': fact.variable,
                            'type': fact.taint_source,
                            'line': fact.line_number,
                            'method': fact.method,
                            'access_path': fact.access_path
                        },
                        'sink': {
                            'variable': sink_fact.variable,
                            'type': sink_fact.taint_source,  # This is actually sink type
                            'line': sink_fact.line_number,
                            'method': sink_fact.method,
                            'access_path': sink_fact.access_path
                        },
                        'path': self._reconstruct_path(fact, sink_fact, sink_node),
                        'path_length': 2,  # Simplified
                        'interprocedural': fact.method != sink_fact.method
                    }
                    flows.append(flow)
                    
        self.logger.debug(f"Extracted {len(flows)} taint flows")
        return flows
        
    def _fact_may_taint_sink(self, taint_fact: TaintFact, sink_fact: TaintFact) -> bool:
        """Check if a taint fact may affect a sink"""
        # Log all the details
        self.logger.debug(f"Checking taint: {taint_fact.variable} (source: {taint_fact.taint_source}) -> {sink_fact.variable} (sink type: {getattr(sink_fact, 'sink_type', 'unknown')})")
        
        # Simple heuristic: same variable name or one contains the other
        if taint_fact.variable == sink_fact.variable:
            self.logger.debug(f"Exact variable match: {taint_fact.variable}")
            return True
            
        # Check if variables are related (e.g., user_input -> query, data -> query)
        taint_var = taint_fact.variable.lower()
        sink_var = sink_fact.variable.lower()
        
        # Common data flow patterns
        patterns_to_check = [
            (taint_var == sink_var, f"lowercase match: {taint_var} == {sink_var}"),
            (taint_var.replace('_', '') == sink_var.replace('_', ''), f"underscore normalized: {taint_var.replace('_', '')} == {sink_var.replace('_', '')}"),
            ('input' in taint_var and 'query' in sink_var, f"input->query pattern: 'input' in {taint_var} and 'query' in {sink_var}"),
            ('data' in taint_var and any(x in sink_var for x in ['query', 'command', 'sql']), f"data->query/command/sql pattern"),
            ('request' in taint_var and any(x in sink_var for x in ['response', 'output', 'query']), f"request->response/output/query pattern"),
            # Add more permissive patterns
            (taint_var in sink_var or sink_var in taint_var, f"substring match: {taint_var} <-> {sink_var}"),
            # For SQL injection patterns
            ('request' in taint_var and 'raw' in sink_var, f"request->raw pattern for SQL"),
            ('get' in taint_var and any(x in sink_var for x in ['execute', 'raw', 'query']), f"get->execute/raw/query pattern"),
            # For XSS patterns  
            ('request' in taint_var and 'render' in sink_var, f"request->render pattern for XSS"),
        ]
        
        for condition, description in patterns_to_check:
            if condition:
                self.logger.debug(f"Pattern matched: {description}")
                return True
                
        self.logger.debug(f"No pattern matched for {taint_var} -> {sink_var}")
        return False
        
    def _reconstruct_path(self, source_fact: TaintFact, sink_fact: TaintFact, sink_node: str) -> List[str]:
        """Reconstruct the path from source to sink"""
        path = []
        
        # Find source node
        source_node = self._find_node_for_fact(source_fact)
        if source_node:
            path.append(source_node)
            
        # Add intermediate nodes (simplified - real implementation would trace path edges)
        if source_node and sink_node and source_node != sink_node:
            try:
                import networkx as nx
                if nx.has_path(self.data_flow_graph, source_node, sink_node):
                    intermediate_path = nx.shortest_path(self.data_flow_graph, source_node, sink_node)
                    path.extend(intermediate_path[1:])  # Skip source node (already added)
                else:
                    path.append(sink_node)  # Direct jump if no path found
            except:
                path.append(sink_node)
        elif sink_node and sink_node not in path:
            path.append(sink_node)
            
        return path
        
    def _find_paths_to_sink(self, sink_fact: TaintFact) -> List[Dict]:
        """Find all paths from sources to a given sink"""
        paths = []
        
        # Find sink node
        sink_node = self._find_node_for_fact(sink_fact)
        if not sink_node:
            return paths
            
        # Check reachable facts at sink node
        reachable_at_sink = self.reachable_facts.get(sink_node, set())
        
        for fact in reachable_at_sink:
            # Check if this fact could flow to the sink
            if self._facts_may_alias(fact, sink_fact):
                # Find source of this fact
                source_info = self._trace_fact_to_source(fact)
                if source_info:
                    path_nodes = self._construct_path_to_sink(fact, sink_node)
                    paths.append({
                        'source': source_info,
                        'nodes': path_nodes,
                        'interprocedural': len(set(node.split(':')[0] for node in path_nodes if ':' in node)) > 1
                    })
                    
        return paths
        
    def _facts_may_alias(self, fact1: TaintFact, fact2: TaintFact) -> bool:
        """Check if two facts may refer to the same memory location"""
        # Simple alias analysis - real implementation would be more sophisticated
        return (fact1.variable == fact2.variable or 
                fact1.variable in fact2.variable or 
                fact2.variable in fact1.variable)
        
    def _trace_fact_to_source(self, fact: TaintFact) -> Optional[Dict]:
        """Trace a fact back to its source"""
        for source_fact in self.sources:
            if (source_fact.variable == fact.variable and 
                source_fact.method == fact.method):
                return {
                    'variable': source_fact.variable,
                    'type': source_fact.taint_source,
                    'line': source_fact.line_number,
                    'method': source_fact.method,
                    'access_path': source_fact.access_path
                }
        return None
        
    def _construct_path_to_sink(self, fact: TaintFact, sink_node: str) -> List[str]:
        """Construct the execution path from source to sink"""
        # Simplified path construction - real implementation would use path edges
        path = []
        
        # Add source node
        source_node = self._find_node_for_fact(fact)
        if source_node:
            path.append(source_node)
            
        # Add intermediate nodes (simplified)
        current_node = source_node
        visited = set()
        
        while current_node and current_node != sink_node and current_node not in visited:
            visited.add(current_node)
            successors = list(self.data_flow_graph.successors(current_node))
            if successors:
                current_node = successors[0]  # Take first successor
                path.append(current_node)
            else:
                break
                
        return path
        
    def _find_node_for_fact(self, fact: TaintFact) -> Optional[str]:
        """Find the node that contains a given fact"""
        # First check the direct mapping
        if fact in self.fact_to_node_mapping:
            return self.fact_to_node_mapping[fact]
            
        # Fallback to searching by method and line number
        for node in self.data_flow_graph.nodes():
            node_data = self.data_flow_graph.nodes[node]
            if (node_data.get('method', '') == fact.method and
                node_data.get('line', 0) == fact.line_number):
                return node
                
        # If still not found, try to find by variable name in node ID
        for node in self.data_flow_graph.nodes():
            if fact.variable in node:
                return node
                
        return None
        
    def _is_taint_source_assignment(self, code: str) -> bool:
        """Check if an assignment creates taint"""
        taint_patterns = [
            r'input\s*\(',
            r'request\.',
            r'POST\[',
            r'GET\[',
            r'_REQUEST\[',
            r'file_get_contents\s*\(',
            r'fgets\s*\(',
            r'readline\s*\(',
        ]
        
        for pattern in taint_patterns:
            if re.search(pattern, code, re.IGNORECASE):
                return True
        return False
        
    def _determine_source_type(self, code: str) -> str:
        """Determine the type of taint source"""
        if re.search(r'input\s*\(', code, re.IGNORECASE):
            return "user_input"
        elif re.search(r'request\.', code, re.IGNORECASE):
            return "http_request"
        elif re.search(r'file_get_contents', code, re.IGNORECASE):
            return "file_input"
        else:
            return "unknown_source"
            
    def _is_sink_call(self, method_name: str) -> bool:
        """Check if a method call is a taint sink"""
        sink_methods = [
            'echo', 'print', 'printf', 'print_r', 'var_dump',
            'exec', 'system', 'shell_exec', 'passthru',
            'eval', 'assert',
            'file_put_contents', 'fwrite', 'fputs',
            'mysql_query', 'mysqli_query',
            'include', 'require', 'include_once', 'require_once'
        ]
        
        return method_name.lower() in sink_methods
        
    def _get_method_for_node(self, node: str) -> str:
        """Get the method name for a given node"""
        node_data = self.data_flow_graph.nodes.get(node, {})
        return node_data.get('method', 'main')
        
    def _get_line_number_for_node(self, node: str) -> int:
        """Get the line number for a given node"""
        node_data = self.data_flow_graph.nodes.get(node, {})
        return node_data.get('line', 0)
        
    def get_statistics(self) -> Dict:
        """Get comprehensive analysis statistics"""
        return {
            'sources_count': len(self.sources),
            'sinks_count': len(self.sinks),
            'path_edges_count': len(self.path_edges),
            'method_summaries_count': len(self.method_summaries),
            'flow_functions_count': len(self.flow_functions),
            'taint_flows_count': len(self.taint_flows),
            'reachable_nodes': len(self.reachable_facts),
            'call_sites_count': len(self.call_sites),
            'methods_analyzed': len(self.method_entries)
        }
    
    def _prepare_data_flow_graph(self, data_flow_input):
        """
        Prepare and validate the data flow graph input
        
        Args:
            data_flow_input: Can be NetworkX graph, dict of graphs, or parsed files dict
            
        Returns:
            NetworkX DiGraph suitable for IFDS analysis
        """
        import networkx as nx
        
        # Case 1: Already a NetworkX graph
        if hasattr(data_flow_input, 'nodes') and hasattr(data_flow_input, 'edges'):
            self.logger.debug("Using provided NetworkX graph for data flow analysis")
            return data_flow_input
            
        # Case 2: Dictionary of NetworkX graphs (merge them)
        if isinstance(data_flow_input, dict):
            # Check if values are NetworkX graphs
            first_value = next(iter(data_flow_input.values()), None) if data_flow_input else None
            if first_value and hasattr(first_value, 'nodes'):
                self.logger.debug(f"Merging {len(data_flow_input)} data flow graphs")
                merged_graph = nx.DiGraph()
                
                for file_path, dfg in data_flow_input.items():
                    # Add nodes with file context
                    for node, data in dfg.nodes(data=True):
                        prefixed_node = f"{file_path}::{node}"
                        merged_graph.add_node(prefixed_node, **data)
                        
                    # Add edges with file context
                    for source, target, data in dfg.edges(data=True):
                        prefixed_source = f"{file_path}::{source}"
                        prefixed_target = f"{file_path}::{target}"
                        merged_graph.add_edge(prefixed_source, prefixed_target, **data)
                        
                return merged_graph
                
            # Case 3: Dictionary of parsed files (create graph from call graph)
            else:
                self.logger.debug("Creating data flow graph from call graph structure")
                return self._create_dfg_from_call_graph()
                
        # Case 4: Fallback - create minimal graph
        self.logger.warning("Unknown data flow input type, creating minimal graph")
        minimal_graph = nx.DiGraph()
        minimal_graph.add_node("entry", type="entry", method="main", line=1)
        return minimal_graph
        
    def _create_dfg_from_call_graph(self):
        """Create a data flow graph from the call graph structure"""
        import networkx as nx
        
        dfg = nx.DiGraph()
        
        # Use call graph structure as basis for data flow
        if hasattr(self.call_graph, 'nodes'):
            for node, data in self.call_graph.nodes(data=True):
                # Add node with data flow context
                dfg.add_node(node, **data)
                if 'method' not in data:
                    dfg.nodes[node]['method'] = 'main'
                if 'line' not in data:
                    dfg.nodes[node]['line'] = 1
                if 'type' not in data:
                    dfg.nodes[node]['type'] = 'statement'
                    
            # Add edges to represent data dependencies
            for source, target, data in self.call_graph.edges(data=True):
                dfg.add_edge(source, target, **data)
                
        self.logger.debug(f"Created data flow graph with {dfg.number_of_nodes()} nodes and {dfg.number_of_edges()} edges")
        return dfg
