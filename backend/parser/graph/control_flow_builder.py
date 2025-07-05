import logging
from typing import Dict, Any, List, Optional, Set, Tuple
import networkx as nx
from backend.parser.ast.normalized_ast import NormalizedASTNode
import os
import re

logger = logging.getLogger(__name__)

class ControlFlowBuilder:
    """
    Builds a control flow graph (CFG) from a normalized AST.
    The CFG represents the flow of control between statements in the code.
    """
    
    def __init__(self):
        self.cfg = nx.DiGraph()
        self.current_node_id = 0
        self.entry_nodes = {}  # Maps function/method to entry node
        self.exit_nodes = {}   # Maps function/method to exit node
        
    def build_cfg(self, ast_root: NormalizedASTNode) -> nx.DiGraph:
        """
        Build a control flow graph from a normalized AST.
        
        Args:
            ast_root: The root node of the normalized AST
            
        Returns:
            A NetworkX DiGraph representing the control flow
        """
        logger.info("Building control flow graph...")
        
        # Reset the graph and counters
        self.cfg = nx.DiGraph()
        self.current_node_id = 0
        self.entry_nodes = {}
        self.exit_nodes = {}
        
        # Process each function definition in the AST
        for func_node in ast_root.find_all('function_definition'):
            self._process_function(func_node)
        
        # Process each class definition in the AST to find methods
        for class_node in ast_root.find_all('class_definition'):
            self._process_class(class_node)
        
        # Process the module-level code
        self._process_module(ast_root)
        
        # Enhance the CFG with branch information for path feasibility analysis
        self.enhance_cfg_with_branch_information()
        
        # Compute control and data dependencies for program slicing
        self.compute_control_dependencies()
        self.compute_data_dependencies()
        
        logger.info(f"Control flow graph built with {self.cfg.number_of_nodes()} nodes and {self.cfg.number_of_edges()} edges")
        return self.cfg
    
    def _process_function(self, func_node: NormalizedASTNode):
        """Process a function definition and build its CFG."""
        func_name = func_node.get_function_name()
        if not func_name:
            return
            
        logger.debug(f"Building CFG for function: {func_name}")
        
        # Create entry and exit nodes for the function
        entry_node = self._add_cfg_node("ENTRY", func_node, node_type="entry")
        exit_node = self._add_cfg_node("EXIT", func_node, node_type="exit")
        
        # Store the entry and exit nodes
        func_id = f"{func_node.file_path}::{func_name}"
        self.entry_nodes[func_id] = entry_node
        self.exit_nodes[func_id] = exit_node
        
        # Find the function body (block)
        body_node = None
        for child in func_node.children:
            if child.type == 'block':
                body_node = child
                break
        
        if not body_node:
            # If no body found, connect entry directly to exit
            self.cfg.add_edge(entry_node, exit_node, type="control_flow")
            return
        
        # Process the function body
        last_node = self._process_block(body_node, entry_node, exit_node)
        
        # Connect the last node to the exit node if not already connected
        if last_node != exit_node and not self.cfg.has_edge(last_node, exit_node):
            self.cfg.add_edge(last_node, exit_node, type="control_flow")
    
    def _process_class(self, class_node: NormalizedASTNode):
        """Process a class definition to find and process methods."""
        class_name = class_node.get_class_name()
        if not class_name:
            return
            
        logger.debug(f"Processing class: {class_name}")
        
        # Find all method definitions in the class
        for child in class_node.children:
            if child.type == 'block':
                for method_node in child.find_all('function_definition'):
                    method_name = method_node.get_function_name()
                    if method_name:
                        logger.debug(f"Building CFG for method: {class_name}.{method_name}")
                        self._process_function(method_node)
    
    def _process_module(self, module_node: NormalizedASTNode):
        """Process module-level code."""
        logger.debug("Building CFG for module-level code")
        
        # Create entry and exit nodes for the module
        entry_node = self._add_cfg_node("MODULE_ENTRY", module_node, node_type="module_entry")
        exit_node = self._add_cfg_node("MODULE_EXIT", module_node, node_type="module_exit")
        
        # Store the entry and exit nodes
        module_id = f"{module_node.file_path}::module"
        self.entry_nodes[module_id] = entry_node
        self.exit_nodes[module_id] = exit_node
        
        # Process all top-level statements
        current_node = entry_node
        
        for child in module_node.children:
            # Skip function and class definitions as they are processed separately
            if child.type in ['function_definition', 'class_definition']:
                continue
                
            # Process the statement
            next_node = self._process_statement(child, current_node, exit_node)
            if next_node:
                current_node = next_node
        
        # Connect the last node to the exit node if not already connected
        if current_node != exit_node and not self.cfg.has_edge(current_node, exit_node):
            self.cfg.add_edge(current_node, exit_node, type="control_flow")
    
    def _process_block(self, block_node: NormalizedASTNode, entry_node: int, exit_node: int) -> int:
        """
        Process a block of statements and build its CFG.
        
        Args:
            block_node: The block node to process
            entry_node: The entry node ID for the block
            exit_node: The exit node ID for the block
            
        Returns:
            The ID of the last node in the block
        """
        current_node = entry_node
        
        for child in block_node.children:
            next_node = self._process_statement(child, current_node, exit_node)
            if next_node:
                current_node = next_node
        
        return current_node
    
    def _process_statement(self, stmt_node: NormalizedASTNode, prev_node: int, exit_node: int) -> int:
        """
        Process a single statement and build its CFG.
        
        Args:
            stmt_node: The statement node to process
            prev_node: The previous node ID
            exit_node: The exit node ID for the current scope
            
        Returns:
            The ID of the last node in the statement
        """
        if stmt_node.type == 'if_statement':
            return self._process_if_statement(stmt_node, prev_node, exit_node)
        elif stmt_node.type == 'for_statement':
            return self._process_for_statement(stmt_node, prev_node, exit_node)
        elif stmt_node.type == 'while_statement':
            return self._process_while_statement(stmt_node, prev_node, exit_node)
        elif stmt_node.type == 'try_statement':
            return self._process_try_statement(stmt_node, prev_node, exit_node)
        elif stmt_node.type == 'return_statement':
            return self._process_return_statement(stmt_node, prev_node, exit_node)
        elif stmt_node.type == 'assignment':
            return self._process_assignment(stmt_node, prev_node)
        elif stmt_node.type == 'call_expression':
            return self._process_call_expression(stmt_node, prev_node)
        else:
            # For other statements, create a simple node and connect it
            node_id = self._add_cfg_node(stmt_node.type, stmt_node)
            self.cfg.add_edge(prev_node, node_id, type="control_flow")
            return node_id
    
    def _process_if_statement(self, if_node: NormalizedASTNode, prev_node: int, exit_node: int) -> int:
        """Process an if statement and build its CFG."""
        # Create a node for the condition
        condition_node = self._add_cfg_node("if_condition", if_node, node_type="condition")
        self.cfg.add_edge(prev_node, condition_node, type="control_flow")
        
        # Find the condition, then block, and else block (if any)
        condition = if_node.children[1] if len(if_node.children) > 1 else None
        then_block = None
        else_block = None
        
        for i, child in enumerate(if_node.children):
            if child.type == 'block' and i == 2:  # First block after condition
                then_block = child
            elif child.type == 'block' and i > 2:  # Second block (else)
                else_block = child
        
        # Create a merge node where control flow will converge after the if/else
        merge_node = self._add_cfg_node("if_merge", if_node, node_type="merge")
        
        # Process the then block
        if then_block:
            then_last = self._process_block(then_block, condition_node, exit_node)
            self.cfg.add_edge(then_last, merge_node, type="control_flow")
        else:
            self.cfg.add_edge(condition_node, merge_node, type="control_flow")
        
        # Process the else block
        if else_block:
            else_last = self._process_block(else_block, condition_node, exit_node)
            self.cfg.add_edge(else_last, merge_node, type="control_flow")
        else:
            # If no else block, add a direct edge from condition to merge
            self.cfg.add_edge(condition_node, merge_node, type="control_flow")
        
        return merge_node
    
    def _process_for_statement(self, for_node: NormalizedASTNode, prev_node: int, exit_node: int) -> int:
        """Process a for loop and build its CFG."""
        # Create nodes for the loop header and body
        header_node = self._add_cfg_node("for_header", for_node, node_type="loop_header")
        self.cfg.add_edge(prev_node, header_node, type="control_flow")
        
        # Find the loop body
        body_block = None
        for child in for_node.children:
            if child.type == 'block':
                body_block = child
                break
        
        # Create a merge node for after the loop
        merge_node = self._add_cfg_node("for_merge", for_node, node_type="merge")
        
        # Process the loop body
        if body_block:
            body_last = self._process_block(body_block, header_node, exit_node)
            # Connect the last node of the body back to the header
            self.cfg.add_edge(body_last, header_node, type="control_flow")
        
        # Connect the header to the merge node (for when the loop condition is false)
        self.cfg.add_edge(header_node, merge_node, type="control_flow")
        
        return merge_node
    
    def _process_while_statement(self, while_node: NormalizedASTNode, prev_node: int, exit_node: int) -> int:
        """Process a while loop and build its CFG."""
        # Create nodes for the loop condition and body
        condition_node = self._add_cfg_node("while_condition", while_node, node_type="condition")
        self.cfg.add_edge(prev_node, condition_node, type="control_flow")
        
        # Find the loop body
        body_block = None
        for child in while_node.children:
            if child.type == 'block':
                body_block = child
                break
        
        # Create a merge node for after the loop
        merge_node = self._add_cfg_node("while_merge", while_node, node_type="merge")
        
        # Process the loop body
        if body_block:
            body_last = self._process_block(body_block, condition_node, exit_node)
            # Connect the last node of the body back to the condition
            self.cfg.add_edge(body_last, condition_node, type="control_flow")
        
        # Connect the condition to the merge node (for when the condition is false)
        self.cfg.add_edge(condition_node, merge_node, type="control_flow")
        
        return merge_node
    
    def _process_try_statement(self, try_node: NormalizedASTNode, prev_node: int, exit_node: int) -> int:
        """Process a try/except statement and build its CFG."""
        # Create a node for the try block
        try_entry_node = self._add_cfg_node("try_entry", try_node, node_type="try")
        self.cfg.add_edge(prev_node, try_entry_node, type="control_flow")
        
        # Find the try block and except blocks
        try_block = None
        except_blocks = []
        
        for child in try_node.children:
            if child.type == 'block' and not try_block:
                try_block = child
            elif child.type == 'except_clause':
                except_blocks.append(child)
        
        # Create a merge node for after the try/except
        merge_node = self._add_cfg_node("try_merge", try_node, node_type="merge")
        
        # Process the try block
        if try_block:
            try_last = self._process_block(try_block, try_entry_node, exit_node)
            # Connect the try block to the merge node
            self.cfg.add_edge(try_last, merge_node, type="control_flow")
            
            # Connect the try entry to each except block (for exceptions)
            for except_block in except_blocks:
                except_entry = self._add_cfg_node("except_entry", except_block, node_type="except")
                self.cfg.add_edge(try_entry_node, except_entry, type="exception")
                
                # Find the except block body
                except_body = None
                for child in except_block.children:
                    if child.type == 'block':
                        except_body = child
                        break
                
                if except_body:
                    except_last = self._process_block(except_body, except_entry, exit_node)
                    # Connect the except block to the merge node
                    self.cfg.add_edge(except_last, merge_node, type="control_flow")
        
        return merge_node
    
    def _process_return_statement(self, return_node: NormalizedASTNode, prev_node: int, exit_node: int) -> int:
        """Process a return statement and build its CFG."""
        # Create a node for the return statement
        return_node_id = self._add_cfg_node("return", return_node, node_type="return")
        self.cfg.add_edge(prev_node, return_node_id, type="control_flow")
        
        # Connect the return node directly to the function exit node
        self.cfg.add_edge(return_node_id, exit_node, type="control_flow")
        
        return return_node_id
    
    def _process_assignment(self, assign_node: NormalizedASTNode, prev_node: int) -> int:
        """Process an assignment statement and build its CFG."""
        # Create a node for the assignment
        assign_node_id = self._add_cfg_node("assignment", assign_node, node_type="assignment")
        self.cfg.add_edge(prev_node, assign_node_id, type="control_flow")
        
        # Add data flow information
        target = assign_node.get_assignment_target()
        value = assign_node.get_assignment_value()
        
        if target and value:
            # Store the assignment information in the node attributes
            self.cfg.nodes[assign_node_id]['target'] = target.text
            self.cfg.nodes[assign_node_id]['value'] = value.text
            
            # If the value is tainted, mark the target as tainted too
            if hasattr(value, 'tainted') and value.tainted:
                target.tainted = True
                target.taint_source = value.taint_source
                
                # Store taint information in the node attributes
                self.cfg.nodes[assign_node_id]['tainted'] = True
                self.cfg.nodes[assign_node_id]['taint_source'] = value.taint_source
        
        return assign_node_id
    
    def _process_call_expression(self, call_node: NormalizedASTNode, prev_node: int) -> int:
        """Process a function call and build its CFG."""
        # Create a node for the function call
        call_node_id = self._add_cfg_node("call", call_node, node_type="call")
        self.cfg.add_edge(prev_node, call_node_id, type="control_flow")
        
        # Get the function being called
        func_name = call_node.get_call_target()
        if func_name:
            self.cfg.nodes[call_node_id]['function'] = func_name
            
            # Check if this is a known dangerous sink
            dangerous_sinks = {
                'execute': 'sql_injection',
                'raw': 'sql_injection',
                'eval': 'code_injection',
                'exec': 'code_injection',
                'subprocess.call': 'command_injection',
                'subprocess.Popen': 'command_injection',
                'subprocess.check_output': 'command_injection',
                'os.system': 'command_injection',
                'render': 'xss',
                'render_to_string': 'xss',
                'render_to_response': 'xss',
                'HttpResponse': 'xss',
                'open': 'path_traversal',
                'file': 'path_traversal',
                'read': 'path_traversal',
                'pickle.loads': 'deserialization',
                'yaml.load': 'deserialization',
                'json.loads': 'deserialization',
                'redirect': 'open_redirect',
                'send_mail': 'email_injection',
                'urlopen': 'ssrf',
                'objects.filter': 'sql_injection',
                'objects.get': 'sql_injection',
                'objects.exclude': 'sql_injection',
                'objects.raw': 'sql_injection',
                'cursor.execute': 'sql_injection'
            }
            
            for sink_name, vuln_type in dangerous_sinks.items():
                if sink_name in func_name:
                    self.cfg.nodes[call_node_id]['is_sink'] = True
                    self.cfg.nodes[call_node_id]['sink_type'] = sink_name
                    self.cfg.nodes[call_node_id]['vulnerability_type'] = vuln_type
                    call_node.mark_as_sink(sink_name)
                    break
        
            # Check if this is a known source of tainted data
            tainted_sources = {
                'request.GET.get': 'http_get_parameter',
                'request.GET': 'http_get_parameter',
                'request.POST.get': 'http_post_parameter',
                'request.POST': 'http_post_parameter',
                'request.COOKIES.get': 'http_cookie',
                'request.COOKIES': 'http_cookie',
                'request.FILES.get': 'http_file_upload',
                'request.FILES': 'http_file_upload',
                'request.META.get': 'http_header',
                'request.META': 'http_header',
                'request.body': 'http_body',
                'request.data': 'api_data',  # DRF
                'request.query_params': 'api_query_params',  # DRF
                'request.parser_context': 'api_context',  # DRF
                'request.user.username': 'user_input',
                'request.user': 'user_input',
                'request.session.get': 'session_data',
                'request.session': 'session_data',
                'request.headers.get': 'http_header',
                'request.headers': 'http_header',
                'input': 'user_input',
                'sys.argv': 'command_line_arg',
                'os.environ.get': 'environment_variable',
                'os.environ': 'environment_variable',
                'django.http.request': 'http_parameter',
                'flask.request': 'http_parameter',
                'request': 'django_view_parameter'
            }
            
            for source_name, source_type in tainted_sources.items():
                if source_name in func_name:
                    self.cfg.nodes[call_node_id]['is_source'] = True
                    self.cfg.nodes[call_node_id]['source_type'] = source_type
                    self.cfg.nodes[call_node_id]['source_name'] = source_name
                    self.cfg.nodes[call_node_id]['tainted'] = True
                    call_node.mark_as_source(source_type)
                    break
        
        # Get the arguments to the call
        args = call_node.get_call_arguments()
        if args:
            arg_texts = [arg.text for arg in args]
            self.cfg.nodes[call_node_id]['arguments'] = arg_texts
            
            # Check if any arguments are tainted
            for arg in args:
                if hasattr(arg, 'tainted') and arg.tainted:
                    self.cfg.nodes[call_node_id]['has_tainted_args'] = True
                    self.cfg.nodes[call_node_id]['tainted_arg_sources'] = [
                        arg.taint_source for arg in args if hasattr(arg, 'tainted') and arg.tainted
                    ]
                    break
        
        return call_node_id
    
    def _add_cfg_node(self, label: str, ast_node: NormalizedASTNode, node_type: str = "statement") -> int:
        """
        Add a node to the CFG.
        
        Args:
            label: A label for the node
            ast_node: The corresponding AST node
            node_type: The type of CFG node
            
        Returns:
            The ID of the new node
        """
        node_id = self.current_node_id
        self.current_node_id += 1
        
        self.cfg.add_node(
            node_id,
            label=label,
            type=node_type,
            ast_node_type=ast_node.type,
            file_path=ast_node.file_path,
            start_point=ast_node.start_point,
            end_point=ast_node.end_point,
            text=ast_node.text[:50] if len(ast_node.text) > 50 else ast_node.text  # Truncate long text
        )
        
        return node_id
    
    def find_paths_between_nodes(self, source_node: int, sink_node: int, max_length: int = 10) -> List[List[int]]:
        """
        Find all paths between two nodes in the CFG.
        
        Args:
            source_node: The source node ID
            sink_node: The sink node ID
            max_length: Maximum path length to consider
            
        Returns:
            A list of paths, where each path is a list of node IDs
        """
        try:
            paths = list(nx.all_simple_paths(self.cfg, source_node, sink_node, cutoff=max_length))
            return paths
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return []
    
    def find_tainted_paths(self) -> List[Dict[str, Any]]:
        """
        Find paths from sources to sinks where taint is propagated.
        Enhanced to provide more detailed path information and better tracking of complete paths.
        
        Returns:
            List of dictionaries containing tainted paths
        """
        tainted_paths = []
        
        # First, identify sources and sinks in the CFG
        sources = []
        sinks = []
        
        for node_id, node_data in self.cfg.nodes(data=True):
            if node_data.get('is_source', False) or node_data.get('tainted', False):
                    sources.append(node_id)
            if node_data.get('is_sink', False):
                sinks.append(node_id)
            
        logger.info(f"Found {len(sources)} sources and {len(sinks)} sinks")
        
        # Track tainted variables throughout the CFG
        tainted_vars = self._track_tainted_variables(sources)
        
        # For each source-sink pair, find paths between them
        for source in sources:
            source_data = self.cfg.nodes[source]
            source_type = source_data.get('source_type', 'unknown')
            
            for sink in sinks:
                sink_data = self.cfg.nodes[sink]
                sink_type = sink_data.get('sink_type', 'unknown')
                vuln_type = sink_data.get('vulnerability_type', 'unknown')
                
                # Skip incompatible source-sink pairs
                if not self._is_compatible_source_sink_pair(source_type, sink_type, vuln_type):
                    continue
                
                # First try to find direct paths in the CFG
                direct_paths = self.find_paths_between_nodes(source, sink)
                
                # If no direct paths, try to find indirect paths through tainted variables
                if not direct_paths and source in tainted_vars:
                    # Get variables tainted by this source
                    for var_node in tainted_vars[source]:
                        # Try to find paths from the tainted variable to the sink
                        var_to_sink_paths = self.find_paths_between_nodes(var_node, sink)
                        if var_to_sink_paths:
                            # For each path from var to sink, prepend the source to var path
                            for var_path in var_to_sink_paths:
                                # Create a complete path: source -> var -> sink
                                complete_path = [source] + var_path[1:]  # Avoid duplicate var node
                                direct_paths.append(complete_path)
                
                # Process all found paths
                for path in direct_paths:
                    # Check if the path actually propagates taint
                    is_taint_propagated = True
                    tainted_vars_in_path = set()
                    
                    for i in range(len(path) - 1):
                        if not self._is_taint_propagated(path[i], path[i+1]):
                            is_taint_propagated = False
                            break
                            
                        # Track tainted variables along the path
                        edge_data = self.cfg.get_edge_data(path[i], path[i+1])
                        if edge_data and 'variable_name' in edge_data:
                            tainted_vars_in_path.add(edge_data['variable_name'])
                    
                    if is_taint_propagated:
                        # Check for sanitization along the path
                        sanitization = self._check_sanitization(path)
                        
                        # Compute a confidence score based on path characteristics
                        confidence = self._compute_path_confidence(path, sanitization)
                        
                        # Get code snippets for each node in the path
                        path_snippets = []
                        for node_id in path:
                            snippet = self._get_code_snippet(node_id)
                            path_snippets.append({
                                'node_id': node_id,
                                'snippet': snippet,
                                'node_type': self.cfg.nodes[node_id].get('type', 'unknown'),
                                'function_name': self.cfg.nodes[node_id].get('function', ''),
                                'is_source': self.cfg.nodes[node_id].get('is_source', False),
                                'is_sink': self.cfg.nodes[node_id].get('is_sink', False),
                                'code': snippet.get('code', ''),
                                'context_before': snippet.get('context_before', ''),
                                'context_after': snippet.get('context_after', '')
                            })
                        
                        # Create the tainted path record with enhanced information
                        tainted_paths.append({
                            'source': source,
                            'source_type': source_type,
                            'source_function': source_data.get('function', ''),
                            'source_snippet': self._get_code_snippet(source),
                            'sink': sink,
                            'sink_type': sink_type,
                            'sink_function': sink_data.get('function', ''),
                            'sink_snippet': self._get_code_snippet(sink),
                            'path': path,
                            'path_snippets': path_snippets,
                            'length': len(path),
                            'tainted_variables': list(tainted_vars_in_path),
                            'vulnerability_type': vuln_type,
                            'confidence': confidence,
                            'is_sanitized': sanitization.get('sanitized', False),
                            'sanitizer': sanitization.get('sanitizer'),
                            'description': self._generate_vulnerability_description(source, sink),
                            'recommendations': self._generate_fix_recommendations(vuln_type),
                            'is_feasible': self._check_path_feasibility(path)
                        })
        
        # If no paths found through standard analysis, try to find implicit data flows
        if not tainted_paths:
            logger.info("No tainted paths found through standard analysis. Attempting to find implicit data flows...")
            implicit_paths = self._find_implicit_data_flows(sources, sinks, tainted_vars)
            tainted_paths.extend(implicit_paths)
        
        return tainted_paths
    
    def _track_tainted_variables(self, sources: List[int]) -> Dict[int, List[int]]:
        """
        Track variables that become tainted from sources through data flow.
        
        Args:
            sources: List of source node IDs
            
        Returns:
            Dictionary mapping source nodes to lists of tainted variable nodes
        """
        tainted_vars = {source: [] for source in sources}
        
        # For each source, track variables that get tainted
        for source in sources:
            # Get outgoing edges from the source
            for _, to_node in self.cfg.out_edges(source):
                to_data = self.cfg.nodes[to_node]
                
                # If this is an assignment, the target variable becomes tainted
                if to_data.get('type') == 'assignment':
                    tainted_vars[source].append(to_node)
                    
                    # Recursively track taint propagation through this variable
                    self._track_taint_propagation(source, to_node, tainted_vars)
        
        return tainted_vars
    
    def _track_taint_propagation(self, source: int, var_node: int, tainted_vars: Dict[int, List[int]], visited: Set[int] = None):
        """
        Recursively track taint propagation from a tainted variable.
        
        Args:
            source: The original source node
            var_node: The current tainted variable node
            tainted_vars: Dictionary tracking tainted variables
            visited: Set of already visited nodes to prevent cycles
        """
        if visited is None:
            visited = set()
        
        if var_node in visited:
            return
        
        visited.add(var_node)
        
        # Get outgoing edges from this variable
        for _, to_node in self.cfg.out_edges(var_node):
            # If taint propagates to this node
            if self._is_taint_propagated(var_node, to_node):
                # Add it to the list of tainted variables for this source
                if to_node not in tainted_vars[source]:
                    tainted_vars[source].append(to_node)
                    
                    # Continue tracking taint propagation
                    self._track_taint_propagation(source, to_node, tainted_vars, visited)
    
    def _find_implicit_data_flows(self, sources: List[int], sinks: List[int], tainted_vars: Dict[int, List[int]]) -> List[Dict[str, Any]]:
        """
        Find implicit data flows between sources and sinks that aren't captured by control flow.
        This handles framework-specific patterns like Django's request handling.
        
        Args:
            sources: List of source node IDs
            sinks: List of sink node IDs
            tainted_vars: Dictionary mapping sources to tainted variables
            
        Returns:
            List of dictionaries representing implicit tainted paths
        """
        implicit_paths = []
        
        # First, identify Django view functions
        django_views = set()
        for node_id, node_data in self.cfg.nodes(data=True):
            # Check if this is a function that takes a 'request' parameter
            if node_data.get('type') == 'function_def':
                function_name = node_data.get('function_name', '')
                parameters = node_data.get('parameters', [])
                
                if parameters and 'request' in parameters:
                    django_views.add(node_id)
                    
                    # Mark the request parameter as a source
                    self.cfg.nodes[node_id]['is_source'] = True
                    self.cfg.nodes[node_id]['source_type'] = 'django_view_parameter'
                    self.cfg.nodes[node_id]['tainted'] = True
                    
                    # Add this to our sources list
                    if node_id not in sources:
                        sources.append(node_id)
        
        # For each source-sink pair, check for implicit flows
        for source in sources:
            source_data = self.cfg.nodes[source]
            source_type = source_data.get('source_type', 'unknown')
            
            for sink in sinks:
                sink_data = self.cfg.nodes[sink]
                sink_type = sink_data.get('sink_type', 'unknown')
                vuln_type = sink_data.get('vulnerability_type', 'unknown')
                
                # Skip incompatible source-sink pairs
                if not self._is_compatible_source_sink_pair(source_type, sink_type, vuln_type):
                    continue
                
                # Check for Django-specific patterns
                if self._check_django_specific_flow(source_data, sink_data):
                    # Get code snippets for source and sink
                    source_snippet = self._get_code_snippet(source)
                    sink_snippet = self._get_code_snippet(sink)
                    
                    # Create path snippets for better reporting
                    path_snippets = [
                        {
                            'node_id': source,
                            'snippet': source_snippet,
                            'node_type': source_data.get('type', 'unknown'),
                            'function_name': source_data.get('function', ''),
                            'is_source': True,
                            'is_sink': False,
                            'code': source_snippet.get('code', ''),
                            'context_before': source_snippet.get('context_before', ''),
                            'context_after': source_snippet.get('context_after', '')
                        },
                        {
                            'node_id': sink,
                            'snippet': sink_snippet,
                            'node_type': sink_data.get('type', 'unknown'),
                            'function_name': sink_data.get('function', ''),
                            'is_source': False,
                            'is_sink': True,
                            'code': sink_snippet.get('code', ''),
                            'context_before': sink_snippet.get('context_before', ''),
                            'context_after': sink_snippet.get('context_after', '')
                        }
                    ]
                    
                    # Generate vulnerability description and fix recommendations
                    description = self._generate_vulnerability_description(source, sink)
                    recommendations = self._generate_fix_recommendations(vuln_type)
                    
                    # Create an implicit path with enhanced information
                    path = [source, sink]
                    
                    implicit_paths.append({
                        'source': source,
                        'source_type': source_type,
                        'source_function': source_data.get('function', ''),
                        'source_snippet': source_snippet,
                        'sink': sink,
                        'sink_type': sink_type,
                        'sink_function': sink_data.get('function', ''),
                        'sink_snippet': sink_snippet,
                        'path': path,
                        'path_snippets': path_snippets,
                        'length': len(path),
                        'vulnerability_type': vuln_type,
                        'confidence': 'medium',  # Lower confidence for implicit paths
                        'is_sanitized': False,
                        'sanitizer': None,
                        'implicit': True,  # Mark as an implicit flow
                        'description': description,
                        'recommendations': recommendations,
                        'cwe': self._map_vulnerability_to_cwe(vuln_type),
                        'severity': self._calculate_severity(vuln_type, 'medium')
                    })
                    
                # Check for special case: Django view function containing a sink
                elif source in django_views:
                    # Check if the sink is within the scope of this view function
                    sink_function = sink_data.get('function_scope', '')
                    source_function = source_data.get('function_name', '')
                    
                    if sink_function and source_function and sink_function.startswith(source_function):
                        # This sink is within the view function, so there's an implicit flow
                        # from the request parameter to this sink
                        
                        # Get code snippets for source and sink
                        source_snippet = self._get_code_snippet(source)
                        sink_snippet = self._get_code_snippet(sink)
                        
                        # Create path snippets
                        path_snippets = [
                            {
                                'node_id': source,
                                'snippet': source_snippet,
                                'node_type': source_data.get('type', 'unknown'),
                                'function_name': source_data.get('function', ''),
                                'is_source': True,
                                'is_sink': False,
                                'code': source_snippet.get('code', ''),
                                'context_before': source_snippet.get('context_before', ''),
                                'context_after': source_snippet.get('context_after', '')
                            },
                            {
                                'node_id': sink,
                                'snippet': sink_snippet,
                                'node_type': sink_data.get('type', 'unknown'),
                                'function_name': sink_data.get('function', ''),
                                'is_source': False,
                                'is_sink': True,
                                'code': sink_snippet.get('code', ''),
                                'context_before': sink_snippet.get('context_before', ''),
                                'context_after': sink_snippet.get('context_after', '')
                            }
                        ]
                        
                        # Generate vulnerability description and fix recommendations
                        description = self._generate_vulnerability_description(source, sink)
                        recommendations = self._generate_fix_recommendations(vuln_type)
                        
                        # Create an implicit path
                        path = [source, sink]
                        
                        implicit_paths.append({
                            'source': source,
                            'source_type': 'django_view_parameter',
                            'source_function': source_function,
                            'source_snippet': source_snippet,
                            'sink': sink,
                            'sink_type': sink_type,
                            'sink_function': sink_function,
                            'sink_snippet': sink_snippet,
                            'path': path,
                            'path_snippets': path_snippets,
                            'length': len(path),
                            'vulnerability_type': vuln_type,
                            'confidence': 'medium',  # Lower confidence for implicit paths
                            'is_sanitized': False,
                            'sanitizer': None,
                            'implicit': True,  # Mark as an implicit flow
                            'description': description,
                            'recommendations': recommendations,
                            'cwe': self._map_vulnerability_to_cwe(vuln_type),
                            'severity': self._calculate_severity(vuln_type, 'medium')
                        })
        
        return implicit_paths
    
    def _check_django_specific_flow(self, source_data: Dict[str, Any], sink_data: Dict[str, Any]) -> bool:
        """
        Check for Django-specific data flow patterns.
        
        Args:
            source_data: Data for the source node
            sink_data: Data for the sink node
        
        Returns:
            True if there's a Django-specific flow pattern
        """
        # Check for Django view parameter to any sink
        if source_data.get('source_type') == 'django_view_parameter':
            # Django view parameters can flow to any sink
            return True
        
        # Check for request parameter to SQL query flow
        if any(s in source_data.get('source_type', '') for s in ['http_parameter', 'http_get_parameter', 'http_post_parameter']) and \
           any(s in sink_data.get('sink_type', '') for s in ['raw', 'filter', 'get', 'exclude']):
            return True
            
        # Check for request parameter to template rendering flow
        if any(s in source_data.get('source_type', '') for s in ['http_parameter', 'http_get_parameter', 'http_post_parameter']) and \
           any(s in sink_data.get('sink_type', '') for s in ['render', 'render_to_string', 'render_to_response', 'HttpResponse']):
            return True
            
        # Check for request parameter to file operation flow
        if any(s in source_data.get('source_type', '') for s in ['http_parameter', 'http_get_parameter', 'http_post_parameter']) and \
           any(s in sink_data.get('sink_type', '') for s in ['open', 'file', 'read']):
            return True
            
        # Check for request parameter to command execution flow
        if any(s in source_data.get('source_type', '') for s in ['http_parameter', 'http_get_parameter', 'http_post_parameter']) and \
           any(s in sink_data.get('sink_type', '') for s in ['system', 'popen', 'call', 'check_output']):
            return True
            
        # Check for request parameter to redirect flow (open redirect)
        if any(s in source_data.get('source_type', '') for s in ['http_parameter', 'http_get_parameter', 'http_post_parameter']) and \
           'redirect' in sink_data.get('sink_type', ''):
            return True
            
        # Check for request parameter to email flow
        if any(s in source_data.get('source_type', '') for s in ['http_parameter', 'http_get_parameter', 'http_post_parameter']) and \
           'send_mail' in sink_data.get('sink_type', ''):
            return True
            
        # Check for request parameter to deserialization flow
        if any(s in source_data.get('source_type', '') for s in ['http_parameter', 'http_get_parameter', 'http_post_parameter']) and \
           any(s in sink_data.get('sink_type', '') for s in ['loads', 'load']):
            return True
            
        # Check for request parameter to URL opening flow (SSRF)
        if any(s in source_data.get('source_type', '') for s in ['http_parameter', 'http_get_parameter', 'http_post_parameter']) and \
           'urlopen' in sink_data.get('sink_type', ''):
            return True
            
        # Check for implicit flows in Django views
        if 'django_view_parameter' in source_data.get('source_type', '') and sink_data.get('is_sink', False):
            return True
            
        return False
    
    def _check_sanitization(self, path: List[int]) -> Dict[str, Any]:
        """
        Check if a path contains sanitization functions.
        
        Args:
            path: List of node IDs representing a path
            
        Returns:
            Dictionary with sanitization information
        """
        sanitizers = []
        
        for node_id in path:
            node_data = self.cfg.nodes[node_id]
            
            # Check if this is a sanitization function
            if node_data.get('type') == 'call':
                func_name = node_data.get('function', '')
                
                # Common sanitization functions
                if any(san in func_name.lower() for san in [
                    'escape', 'sanitize', 'clean', 'validate', 'filter',
                    'strip_tags', 'html_escape', 'quote_plus', 'urlencode'
                ]):
                    sanitizers.append({
                        'node': node_id,
                        'function': func_name
                    })
        
        return {
            'sanitized': len(sanitizers) > 0,
            'sanitizer': sanitizers[0]['node'] if sanitizers else None,
            'sanitizers': sanitizers
        }
    
    def _compute_path_confidence(self, path: List[int], sanitization: Dict[str, Any] = None) -> str:
        """
        Compute confidence level for a tainted path.
        
        Args:
            path: List of node IDs representing a path
            sanitization: Dictionary with sanitization information
        
        Returns:
            Confidence level: 'high', 'medium', or 'low'
        """
        # If the path is sanitized, lower confidence
        if sanitization and sanitization.get('sanitized', False):
            return 'low'
            
        # If the path is very short (direct flow), higher confidence
        if len(path) <= 3:
            return 'high'
            
        # If the path is very long, lower confidence
        if len(path) > 10:
            return 'low'
            
        # Default to medium confidence
        return 'medium'

    def analyze_path_feasibility(self, path: List[int]) -> Dict[str, Any]:
        """
        Analyze the feasibility of a path using constraint solving.
        
        Args:
            path: List of node IDs representing a path
        
        Returns:
            Dictionary with feasibility information
        """
        if not path:
            return {'feasible': False, 'reason': 'Empty path'}
            
        # Collect path constraints
        constraints = []
        contradictions = []
        
        for i in range(len(path) - 1):
            from_node = path[i]
            to_node = path[i + 1]
            
            # Check if there's an edge between these nodes
            if not self.cfg.has_edge(from_node, to_node):
                return {'feasible': False, 'reason': f'No edge between nodes {from_node} and {to_node}'}
                
            # Get edge data
            edge_data = self.cfg.edges[from_node, to_node]
            
            # If this is a conditional edge, add the constraint
            if edge_data.get('type') == 'conditional':
                condition = edge_data.get('condition')
                branch_type = edge_data.get('branch_type')
                
                if condition:
                    # For 'true' branches, add the condition as is
                    # For 'false' branches, add the negation of the condition
                    if branch_type == 'false':
                        constraints.append(f"NOT ({condition})")
                    else:
                        constraints.append(condition)
                        
                    # Check for contradictions with previous constraints
                    for prev_constraint in constraints[:-1]:
                        if self._are_constraints_contradictory(prev_constraint, constraints[-1]):
                            contradictions.append((prev_constraint, constraints[-1]))
        
        # If there are contradictions, the path is infeasible
        if contradictions:
            return {
                'feasible': False,
                'reason': 'Contradictory constraints',
                'contradictions': contradictions
            }
            
        # If there are no constraints, the path is definitely feasible
        if not constraints:
            return {'feasible': True, 'reason': 'No constraints'}
            
        # Try to solve the constraints
        try:
            is_satisfiable = self._solve_constraints(constraints)
            
            if is_satisfiable:
                return {'feasible': True, 'reason': 'Constraints are satisfiable'}
            else:
                return {'feasible': False, 'reason': 'Constraints are not satisfiable'}
        except Exception as e:
            # If we can't solve the constraints, mark as unknown
            return {
                'feasible': None,
                'unknown': True,
                'reason': f'Could not solve constraints: {str(e)}',
                'constraints': constraints
            }
    
    def _are_constraints_contradictory(self, constraint1: str, constraint2: str) -> bool:
        """
        Check if two constraints are contradictory.
        This is a simple check for direct contradictions like 'x > 5' and 'x <= 5'.
        
        Args:
            constraint1: First constraint
            constraint2: Second constraint
            
        Returns:
            True if the constraints are contradictory
        """
        # Simple check for direct negations
        if constraint1.startswith('NOT (') and constraint1[5:-1] == constraint2:
            return True
            
        if constraint2.startswith('NOT (') and constraint2[5:-1] == constraint1:
            return True
            
        # Check for common comparison contradictions
        comparisons = {
            '>': '<=',
            '<': '>=',
            '>=': '<',
            '<=': '>',
            '==': '!=',
            '!=': '=='
        }
        
        # Extract variable and comparison from constraints
        # This is a simplified version that works for basic comparisons
        for op, neg_op in comparisons.items():
            if op in constraint1:
                parts1 = constraint1.split(op)
                var1 = parts1[0].strip()
                val1 = parts1[1].strip()
                
                if neg_op in constraint2:
                    parts2 = constraint2.split(neg_op)
                    var2 = parts2[0].strip()
                    val2 = parts2[1].strip()
                    
                    # If same variable and same value, constraints are contradictory
                    if var1 == var2 and val1 == val2:
                        return True
        
        return False
    
    def _solve_constraints(self, constraints: List[str]) -> bool:
        """
        Solve a set of constraints to determine if they are satisfiable.
        This is a simplified version that uses a basic approach for common cases.
        
        Args:
            constraints: List of constraint strings
            
        Returns:
            True if the constraints are satisfiable
        """
        # For now, we'll use a simplified approach
        # In a real implementation, you'd use a constraint solver like Z3
        
        # Check for simple contradictions
        for i in range(len(constraints)):
            for j in range(i + 1, len(constraints)):
                if self._are_constraints_contradictory(constraints[i], constraints[j]):
                    return False
        
        # If no contradictions found, assume satisfiable
        # This is a conservative approach - in reality, you'd use a proper solver
        return True

    def find_feasible_tainted_paths(self) -> List[Dict[str, Any]]:
        """
        Find tainted paths that are feasible based on path constraints.
        This uses constraint solving to determine if a path is actually executable.
            
        Returns:
            A list of dictionaries, each representing a feasible tainted path
        """
        tainted_paths = self.find_tainted_paths()
        feasible_paths = []
        
        for path_info in tainted_paths:
            path = path_info['path']
            
            # Analyze path feasibility
            feasibility = self.analyze_path_feasibility(path)
            
            # Add feasibility information to the path info
            path_info['feasibility'] = feasibility
            
            # If the path is feasible or we're not sure, include it
            if feasibility.get('feasible', False) or feasibility.get('unknown', True):
                feasible_paths.append(path_info)
                
                # Adjust confidence based on feasibility
                if feasibility.get('feasible', False):
                    # Increase confidence for definitely feasible paths
                    if path_info['confidence'] == 'medium':
                        path_info['confidence'] = 'high'
                elif feasibility.get('unknown', True):
                    # Slightly decrease confidence for paths with unknown feasibility
                    if path_info['confidence'] == 'high':
                        path_info['confidence'] = 'medium'
        
        return feasible_paths

    def enhance_cfg_with_branch_information(self) -> None:
        """
        Enhance the CFG with branch information.
        This adds metadata to edges indicating whether they represent true/false branches.
        """
        for node_id, node_data in self.cfg.nodes(data=True):
            if node_data.get('type') == 'condition':
                # Find outgoing edges
                outgoing_edges = list(self.cfg.out_edges(node_id))
                
                if len(outgoing_edges) >= 2:
                    # First edge is typically the true branch
                    self.cfg.edges[outgoing_edges[0]]['branch'] = 'true'
                    
                    # Second edge is typically the false branch
                    self.cfg.edges[outgoing_edges[1]]['branch'] = 'false'
                    
                    # Log the enhancement
                    logger.debug(f"Enhanced condition node {node_id} with branch information")
        
        logger.debug("CFG enhanced with branch information") 

    def compute_control_dependencies(self) -> None:
        """
        Compute control dependencies for each node in the CFG.
        A node n is control dependent on a node m if m directly determines whether n executes.
        """
        logger.info("Computing control dependencies...")
        
        # Initialize control dependencies
        self.control_dependencies = {node: set() for node in self.cfg.nodes()}
        
        # For each condition node, find the nodes it controls
        for node_id, node_data in self.cfg.nodes(data=True):
            if node_data.get('type') == 'condition':
                # Get outgoing edges with branch information
                true_branch_nodes = set()
                false_branch_nodes = set()
                
                for src, dst, data in self.cfg.edges(node_id, data=True):
                    if data.get('branch') == 'true':
                        # Follow the true branch and collect all nodes until reaching a merge point
                        true_branch_nodes = self._collect_branch_nodes(dst)
                    elif data.get('branch') == 'false':
                        # Follow the false branch and collect all nodes
                        false_branch_nodes = self._collect_branch_nodes(dst)
                
                # Nodes in either branch are control dependent on the condition
                for dependent_node in true_branch_nodes | false_branch_nodes:
                    if dependent_node != node_id:  # Avoid self-dependencies
                        self.control_dependencies[dependent_node].add(node_id)
        
        # Store control dependencies in the graph
        for node, dependencies in self.control_dependencies.items():
            self.cfg.nodes[node]['control_dependencies'] = list(dependencies)
    
    def _collect_branch_nodes(self, start_node: int) -> Set[int]:
        """
        Collect all nodes in a branch starting from the given node.
        Stops at merge points or nodes with multiple incoming edges.
        
        Args:
            start_node: The starting node of the branch
            
        Returns:
            A set of node IDs in the branch
        """
        branch_nodes = {start_node}
        visited = set()
        queue = [start_node]
        
        while queue:
            node = queue.pop(0)
            if node in visited:
                continue
                
            visited.add(node)
            branch_nodes.add(node)
            
            # Get successors
            successors = list(self.cfg.successors(node))
            
            # If there's only one successor, continue following the branch
            if len(successors) == 1:
                successor = successors[0]
                # If the successor doesn't have multiple incoming edges (not a merge point)
                if len(list(self.cfg.predecessors(successor))) == 1:
                    queue.append(successor)
        
        return branch_nodes
    
    def compute_data_dependencies(self) -> None:
        """
        Compute data dependencies for each node in the CFG.
        A node n is data dependent on a node m if m defines a variable that n uses.
        """
        logger.info("Computing data dependencies...")
        
        # Initialize data dependencies
        self.data_dependencies = {node: set() for node in self.cfg.nodes()}
        
        # Track variable definitions (node_id where variable is defined)
        var_defs = {}
        
        # First pass: collect all variable definitions
        for node_id, node_data in self.cfg.nodes(data=True):
            if node_data.get('type') == 'assignment':
                target = node_data.get('target', '')
                if target:
                    var_defs[target] = node_id
        
        # Second pass: find uses and establish dependencies
        for node_id, node_data in self.cfg.nodes(data=True):
            # Check for variable uses in different node types
            if node_data.get('type') == 'assignment':
                value = node_data.get('value', '')
                self._add_data_dependencies(node_id, value, var_defs)
            elif node_data.get('type') == 'condition':
                condition = node_data.get('condition', '')
                self._add_data_dependencies(node_id, condition, var_defs)
            elif node_data.get('type') == 'call':
                for arg in node_data.get('arguments', []):
                    self._add_data_dependencies(node_id, arg, var_defs)
        
        # Store data dependencies in the graph
        for node, dependencies in self.data_dependencies.items():
            self.cfg.nodes[node]['data_dependencies'] = list(dependencies)
    
    def _add_data_dependencies(self, node_id: int, text: str, var_defs: Dict[str, int]) -> None:
        """
        Add data dependencies for a node based on variables used in text.
        
        Args:
            node_id: The node ID to add dependencies to
            text: The text to analyze for variable uses
            var_defs: Dictionary mapping variable names to their definition nodes
        """
        # Simple approach: check if any variable name appears in the text
        for var, def_node in var_defs.items():
            # Avoid self-dependencies
            if def_node != node_id and var in text:
                self.data_dependencies[node_id].add(def_node) 

    def _is_compatible_source_sink_pair(self, source_type: str, sink_type: str, vuln_type: str) -> bool:
        """
        Check if a source-sink pair is compatible for the given vulnerability type.
        
        Args:
            source_type: The type of the source
            sink_type: The type of the sink
            vuln_type: The vulnerability type
            
        Returns:
            True if the source-sink pair is compatible, False otherwise
        """
        # SQL injection: HTTP parameters to raw SQL queries
        if vuln_type == 'sql_injection':
            if source_type in ['http_parameter', 'http_get_parameter', 'http_post_parameter'] and sink_type in ['raw', 'execute']:
                return True
        
        # XSS: HTTP parameters to template rendering
        elif vuln_type == 'xss':
            if source_type in ['http_parameter', 'http_get_parameter', 'http_post_parameter'] and sink_type in ['render', 'template_rendering']:
                return True
        
        # Path traversal: HTTP parameters to file operations
        elif vuln_type == 'path_traversal':
            if source_type in ['http_parameter', 'http_get_parameter', 'http_post_parameter'] and sink_type in ['file_operation', 'open']:
                return True
        
        # Command injection: HTTP parameters to command execution
        elif vuln_type == 'command_injection':
            if source_type in ['http_parameter', 'http_get_parameter', 'http_post_parameter'] and sink_type in ['command_execution', 'system', 'exec']:
                return True
        
        # If no specific rules match, allow the pair by default
        # This ensures we don't miss potential vulnerabilities
        return True

    def _get_code_snippet(self, node_id: str) -> Dict[str, str]:
        """
        Get a code snippet for a node in the graph.
        
        Args:
            node_id: The ID of the node
            
        Returns:
            Dictionary with code snippet information
        """
        node_data = self.cfg.nodes[node_id]
        file_path = node_data.get('file_path')
        
        if not file_path or file_path == 'external' or not os.path.exists(file_path):
            return {'code': '', 'context_before': '', 'context_after': ''}
        
        try:
            with open(file_path, 'r') as f:
                lines = f.readlines()
                
            # Get line and column information
            start_line = node_data.get('line', 0)
            if start_line <= 0 and 'start' in node_data and isinstance(node_data['start'], tuple):
                start_line = node_data['start'][0] + 1  # Convert to 1-indexed
                
            end_line = node_data.get('end_line', start_line)
            if end_line <= 0 and 'end' in node_data and isinstance(node_data['end'], tuple):
                end_line = node_data['end'][0] + 1  # Convert to 1-indexed
                
            # Ensure we have valid line numbers
            if start_line <= 0 or start_line > len(lines):
                return {'code': '', 'context_before': '', 'context_after': ''}
                
            # Adjust to 0-indexed for list access
            start_line -= 1
            end_line = min(end_line - 1, len(lines) - 1)
            
            # Get the code snippet
            code = ''.join(lines[start_line:end_line+1])
            
            # Get context before and after
            context_before = ''
            context_after = ''
            
            # Get 5 lines before
            context_start = max(0, start_line - 5)
            if context_start < start_line:
                context_before = ''.join(lines[context_start:start_line])
                
            # Get 5 lines after
            context_end = min(len(lines) - 1, end_line + 5)
            if context_end > end_line:
                context_after = ''.join(lines[end_line+1:context_end+1])
                
            return {
                'code': code,
                'context_before': context_before,
                'context_after': context_after,
                'file_path': file_path,
                'start_line': start_line + 1,  # Convert back to 1-indexed
                'end_line': end_line + 1       # Convert back to 1-indexed
            }
        except Exception as e:
            logger.error(f"Error getting code snippet for node {node_id}: {str(e)}")
            return {'code': '', 'context_before': '', 'context_after': ''}
    
    def _is_taint_propagated(self, source_node: str, target_node: str) -> bool:
        """
        Check if taint is propagated from source node to target node.
        Enhanced to handle more complex taint propagation scenarios and update edge metadata.
        
        Args:
            source_node: Source node ID
            target_node: Target node ID
            
        Returns:
            True if taint is propagated, False otherwise
        """
        # Check if source node exists and has taint information
        if source_node not in self.cfg.nodes or target_node not in self.cfg.nodes:
            return False
            
        # If source node is not tainted, no propagation
        if not self.cfg.nodes[source_node].get('tainted', False) and not self.cfg.nodes[source_node].get('is_source', False):
            return False
        
        source_data = self.cfg.nodes[source_node]
        target_data = self.cfg.nodes[target_node]
        
        # Track variable names for better taint tracking
        source_var_name = source_data.get('variable_name', '')
        target_var_name = target_data.get('variable_name', '')
        
        # Case 1: Direct assignment from tainted source to target
        if target_data.get('type') == 'assignment':
            target_text = target_data.get('text', '')
            if source_var_name and source_var_name in target_text:
                # Mark target as tainted and propagate source information
                self.cfg.nodes[target_node]['tainted'] = True
                self.cfg.nodes[target_node]['taint_source'] = source_data.get('taint_source', source_node)
                self.cfg.nodes[target_node]['source_type'] = source_data.get('source_type', 'unknown')
                
                # Update edge with taint propagation information
                edge_data = self.cfg.get_edge_data(source_node, target_node) or {}
                edge_data['taint_propagated'] = True
                edge_data['variable_name'] = target_var_name
                self.cfg.add_edge(source_node, target_node, **edge_data)
                return True
        
        # Case 2: Function call with tainted argument
        if target_data.get('type') == 'call':
            args = target_data.get('arguments', [])
            if source_var_name and any(source_var_name in arg for arg in args):
                # Mark call as having tainted arguments
                self.cfg.nodes[target_node]['has_tainted_args'] = True
                if 'tainted_arg_sources' not in self.cfg.nodes[target_node]:
                    self.cfg.nodes[target_node]['tainted_arg_sources'] = []
                self.cfg.nodes[target_node]['tainted_arg_sources'].append(source_data.get('taint_source', source_node))
                
                # If the call is a sink, mark it as tainted
                if self.cfg.nodes[target_node].get('is_sink', False):
                    self.cfg.nodes[target_node]['tainted'] = True
                
                # Update edge with taint propagation information
                edge_data = self.cfg.get_edge_data(source_node, target_node) or {}
                edge_data['taint_propagated'] = True
                edge_data['tainted_args'] = [i for i, arg in enumerate(args) if source_var_name in arg]
                self.cfg.add_edge(source_node, target_node, **edge_data)
                return True
        
        # Case 3: Field access or method call on tainted object
        if '.' in target_data.get('text', '') and source_var_name:
            target_text = target_data.get('text', '')
            if target_text.startswith(source_var_name + '.'):
                # Extract field name or method
                field_match = re.search(rf'{re.escape(source_var_name)}\.([a-zA-Z_][a-zA-Z0-9_]*)', target_text)
                if field_match:
                    field_name = field_match.group(1)
                    
                    # Mark target as tainted through field access
                    self.cfg.nodes[target_node]['tainted'] = True
                    self.cfg.nodes[target_node]['taint_source'] = source_data.get('taint_source', source_node)
                    self.cfg.nodes[target_node]['source_type'] = source_data.get('source_type', 'unknown')
                    
                    # Update edge with field access information
                    edge_data = self.cfg.get_edge_data(source_node, target_node) or {}
                    edge_data['taint_propagated'] = True
                    edge_data['field_access'] = True
                    edge_data['field_name'] = field_name
                    edge_data['variable_name'] = source_var_name
                    self.cfg.add_edge(source_node, target_node, **edge_data)
                    return True
        
        # Case 4: String concatenation or operations involving tainted data
        if target_data.get('type') in ['binary_expression', 'string_concatenation']:
            target_text = target_data.get('text', '')
            if source_var_name and source_var_name in target_text:
                # Mark result of operation as tainted
                self.cfg.nodes[target_node]['tainted'] = True
                self.cfg.nodes[target_node]['taint_source'] = source_data.get('taint_source', source_node)
                self.cfg.nodes[target_node]['source_type'] = source_data.get('source_type', 'unknown')
                
                # Update edge with operation information
                edge_data = self.cfg.get_edge_data(source_node, target_node) or {}
                edge_data['taint_propagated'] = True
                edge_data['operation_type'] = target_data.get('type', 'unknown')
                self.cfg.add_edge(source_node, target_node, **edge_data)
                return True
        
        # Case 5: Return statement with tainted value
        if target_data.get('type') == 'return' and source_var_name:
            target_text = target_data.get('text', '')
            if source_var_name in target_text:
                # Mark return as tainted
                self.cfg.nodes[target_node]['tainted'] = True
                self.cfg.nodes[target_node]['taint_source'] = source_data.get('taint_source', source_node)
                
                # Update edge
                edge_data = self.cfg.get_edge_data(source_node, target_node) or {}
                edge_data['taint_propagated'] = True
                edge_data['variable_name'] = source_var_name
                self.cfg.add_edge(source_node, target_node, **edge_data)
                return True
        
        # Default: No taint propagation detected
        return False
    
    def _generate_vulnerability_description(self, source: int, sink: int) -> str:
        """
        Generate a description of the vulnerability.
        
        Args:
            source: Source node ID
            sink: Sink node ID
            
        Returns:
            Vulnerability description
        """
        source_data = self.cfg.nodes[source]
        sink_data = self.cfg.nodes[sink]
        
        source_type = source_data.get('source_type', 'unknown')
        sink_type = sink_data.get('sink_type', 'unknown')
        vuln_type = sink_data.get('vulnerability_type', 'unknown')
        
        if vuln_type == 'sql_injection':
            return (f"A potential SQL injection vulnerability was detected. "
                   f"User input from {source_type} is used in a SQL operation "
                   f"without proper sanitization. This could allow an attacker to execute "
                   f"arbitrary SQL commands on the database.")
        elif vuln_type == 'command_injection':
            return (f"A potential command injection vulnerability was detected. "
                   f"User input from {source_type} is used in a command execution function "
                   f"without proper validation. This could allow an attacker to execute "
                   f"arbitrary system commands on the server.")
        elif vuln_type == 'xss':
            return (f"A potential cross-site scripting (XSS) vulnerability was detected. "
                   f"User input from {source_type} is rendered in a template "
                   f"without proper escaping. This could allow an attacker to inject "
                   f"malicious scripts that execute in users' browsers.")
        elif vuln_type == 'path_traversal':
            return (f"A potential path traversal vulnerability was detected. "
                   f"User input from {source_type} is used in a file operation "
                   f"without proper path validation. This could allow an attacker to access "
                   f"files outside the intended directory.")
        else:
            return (f"A potential security vulnerability was detected. "
                   f"User input from {source_type} flows to {sink_type} "
                   f"without proper validation or sanitization.")
    
    def _generate_fix_recommendations(self, vuln_type: str) -> List[Dict[str, str]]:
        """
        Generate recommendations for fixing a vulnerability.
        
        Args:
            vuln_type: Type of vulnerability
            
        Returns:
            List of fix recommendations
        """
        fix_recommendations = []
        
        if vuln_type == 'sql_injection':
            fix_recommendations.append({
                'type': 'sanitization',
                'description': 'Use parameterized queries instead of string concatenation',
                'example': "cursor.execute('SELECT * FROM users WHERE username = %s', [username])"
            })
        elif vuln_type == 'xss':
            fix_recommendations.append({
                'type': 'sanitization',
                'description': 'Use HTML escaping for user-controlled content',
                'example': "from django.utils.html import escape\noutput = escape(user_input)"
            })
        elif vuln_type == 'command_injection':
            fix_recommendations.append({
                'type': 'sanitization',
                'description': 'Use safe alternatives to os.system or validate command arguments',
                'example': "import shlex\nsafe_args = shlex.quote(user_input)\nsubprocess.run(['ping', safe_args], shell=False)"
            })
        elif vuln_type == 'path_traversal':
            fix_recommendations.append({
                'type': 'validation',
                'description': 'Validate file paths to prevent directory traversal',
                'example': "import os\nfrom pathlib import Path\n\ndef is_safe_path(basedir, path):\n    return os.path.abspath(path).startswith(basedir)"
            })
        
        return fix_recommendations
    
    def _check_path_feasibility(self, path: List[int]) -> bool:
        """
        Check if a path is feasible by analyzing constraints along the path.
        Uses constraint solving to determine if the path is actually executable.
        
        Args:
            path: List of node IDs in the path
            
        Returns:
            True if the path is feasible, False otherwise
        """
        # Collect constraints along the path
        constraints = []
        
        for i in range(len(path) - 1):
            node_id = path[i]
            node_data = self.cfg.nodes[node_id]
            
            # If this is a condition node, extract the constraint
            if node_data.get('type') == 'condition':
                constraint = node_data.get('condition', '')
                if constraint:
                    constraints.append(constraint)
                    
                    # Check if the next node is a true or false branch
                    next_node = path[i + 1]
                    edge_data = self.cfg.get_edge_data(node_id, next_node)
                    if edge_data and edge_data.get('branch') == 'false':
                        # Negate the constraint for false branches
                        constraints[-1] = f"not ({constraint})"
        
        # If no constraints, the path is feasible
        if not constraints:
            return True
            
        # Check if constraints are contradictory
        for i in range(len(constraints)):
            for j in range(i + 1, len(constraints)):
                if self._are_constraints_contradictory(constraints[i], constraints[j]):
                    return False
        
        # Try to solve the constraints
        return self._solve_constraints(constraints)
    
    def to_dict(self) -> Dict[str, Any]:
        """
        Convert the CFG to a dictionary for serialization.
        Enhanced to include code snippets and context for better LLM analysis.
        
        Returns:
            Dictionary representation of the CFG
        """
        nodes = []
        for node_id, node_data in self.cfg.nodes(data=True):
            # Get code snippet for this node
            snippet = self._get_code_snippet(node_id)
            
            node_dict = {
                'id': node_id,
                'label': node_data.get('label', ''),
                'type': node_data.get('type', 'unknown'),
                'file_path': node_data.get('file_path', ''),
                'start_line': node_data.get('start_point', (0, 0))[0] + 1 if 'start_point' in node_data else 0,
                'end_line': node_data.get('end_point', (0, 0))[0] + 1 if 'end_point' in node_data else 0,
                'text': node_data.get('text', ''),
                'function': node_data.get('function', ''),
                'is_entry': node_id in self.entry_nodes.values(),
                'is_exit': node_id in self.exit_nodes.values(),
                'is_source': node_data.get('is_source', False),
                'is_sink': node_data.get('is_sink', False),
                'is_sanitizer': node_data.get('is_sanitizer', False),
                'is_validator': node_data.get('is_validator', False),
                'tainted': node_data.get('tainted', False),
                'source_type': node_data.get('source_type', ''),
                'sink_type': node_data.get('sink_type', ''),
                'code_snippet': snippet.get('code', ''),
                'context_before': snippet.get('context_before', ''),
                'context_after': snippet.get('context_after', '')
            }
            
            # Add vulnerability information if available
            if node_data.get('is_vulnerable', False):
                node_dict['is_vulnerable'] = True
                node_dict['vulnerability_type'] = node_data.get('vulnerability_type', 'unknown')
                
                # Add taint sources if available
                if 'taint_sources' in node_data:
                    node_dict['taint_sources'] = node_data['taint_sources']
                    
                # Add detailed vulnerability information
                node_dict['vulnerability_details'] = {
                    'description': self._generate_vulnerability_description(node_id, node_data.get('taint_sources', [])[0] if node_data.get('taint_sources') else None),
                    'recommendations': self._generate_fix_recommendations(node_data.get('vulnerability_type', 'unknown')),
                    'confidence': node_data.get('confidence', 'medium'),
                    'cwe': self._map_vulnerability_to_cwe(node_data.get('vulnerability_type', 'unknown')),
                    'severity': self._calculate_severity(node_data.get('vulnerability_type', 'unknown'), node_data.get('confidence', 'medium'))
                }
            
            nodes.append(node_dict)
        
        edges = []
        for source, target, data in self.cfg.edges(data=True):
            edge_dict = {
                'source': source,
                'target': target,
                'type': data.get('type', 'unknown'),
                'taint_propagated': data.get('taint_propagated', False)
            }
            
            # Add variable name if available
            if 'variable_name' in data:
                edge_dict['variable_name'] = data['variable_name']
            
            # Add tainted args if available
            if 'tainted_args' in data:
                edge_dict['tainted_args'] = data['tainted_args']
                
            # Add branch information if available
            if 'branch' in data:
                edge_dict['branch'] = data['branch']
                edge_dict['condition'] = data.get('condition', '')
            
            edges.append(edge_dict)
        
        return {
            'nodes': nodes,
            'edges': edges
        }
        
    def _map_vulnerability_to_cwe(self, vuln_type: str) -> str:
        """
        Map vulnerability type to CWE ID.
        
        Args:
            vuln_type: Vulnerability type
            
        Returns:
            CWE ID
        """
        cwe_mapping = {
            'sql_injection': 'CWE-89',
            'xss': 'CWE-79',
            'command_injection': 'CWE-78',
            'path_traversal': 'CWE-22',
            'deserialization': 'CWE-502',
            'csrf': 'CWE-352',
            'ssrf': 'CWE-918',
            'open_redirect': 'CWE-601',
            'authentication': 'CWE-287',
            'authorization': 'CWE-285',
            'insecure_direct_object_reference': 'CWE-639',
            'insecure_cryptography': 'CWE-327',
            'information_disclosure': 'CWE-200',
            'insecure_deserialization': 'CWE-502',
            'xml_external_entity': 'CWE-611',
            'denial_of_service': 'CWE-400',
            'race_condition': 'CWE-362',
            'memory_corruption': 'CWE-119'
        }
        
        return cwe_mapping.get(vuln_type.lower(), 'CWE-1035')  # Default to "Vulnerable Code"
        
    def _calculate_severity(self, vuln_type: str, confidence: str) -> str:
        """
        Calculate severity based on vulnerability type and confidence.
        
        Args:
            vuln_type: Vulnerability type
            confidence: Confidence level
            
        Returns:
            Severity level
        """
        # High-severity vulnerabilities
        high_severity_vulns = ['sql_injection', 'command_injection', 'deserialization', 'insecure_deserialization']
        
        # Medium-severity vulnerabilities
        medium_severity_vulns = ['xss', 'path_traversal', 'csrf', 'ssrf', 'open_redirect', 'authentication', 'authorization']
        
        if vuln_type.lower() in high_severity_vulns:
            if confidence.lower() == 'high':
                return 'critical'
            else:
                return 'high'
        elif vuln_type.lower() in medium_severity_vulns:
            if confidence.lower() == 'high':
                return 'high'
            else:
                return 'medium'
        else:
            if confidence.lower() == 'high':
                return 'medium'
            else:
                return 'low' 