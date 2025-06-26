import logging
from typing import Dict, Any, List, Optional, Set, Tuple
import networkx as nx
from backend.parser.ast.normalized_ast import NormalizedASTNode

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
                'os.system': 'command_injection',
                'render': 'xss',
                'open': 'path_traversal',
                'pickle.loads': 'deserialization'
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
                'request.POST.get': 'http_post_parameter',
                'request.COOKIES.get': 'http_cookie',
                'request.FILES.get': 'http_file_upload',
                'request.META.get': 'http_header',
                'request.body': 'http_body',
                'request.data': 'api_data',  # DRF
                'request.query_params': 'api_query_params',  # DRF
                'request.parser_context': 'api_context',  # DRF
                'request.user.username': 'user_input',
                'request.session.get': 'session_data',
                'request.headers.get': 'http_header',
                'input': 'user_input',
                'sys.argv': 'command_line_arg',
                'os.environ.get': 'environment_variable'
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
        Find paths from tainted sources to dangerous sinks in the CFG.
        Enhanced to better identify Django-specific tainted data flows.
        
        Returns:
            A list of dictionaries, each representing a tainted path
        """
        tainted_paths = []
        
        # Find all nodes that are sources (inputs)
        sources = []
        for node_id, data in self.cfg.nodes(data=True):
            # Check for explicit taint markers
            if data.get('tainted') or data.get('is_source'):
                sources.append(node_id)
            
            # Check for Django-specific sources
            elif data.get('type') == 'call':
                func_name = data.get('function', '')
                # Django request parameters are common sources of tainted data
                if any(pattern in func_name for pattern in [
                    'request.GET', 'request.POST', 'request.COOKIES', 
                    'request.FILES', 'request.META', 'request.body',
                    'request.data', 'request.query_params'
                ]):
                    sources.append(node_id)
                    # Mark the node as a source for future reference
                    self.cfg.nodes[node_id]['is_source'] = True
                    self.cfg.nodes[node_id]['source_type'] = 'http_parameter'
                    self.cfg.nodes[node_id]['tainted'] = True
        
        # Find all nodes that are sinks (dangerous operations)
        sinks = []
        for node_id, data in self.cfg.nodes(data=True):
            # Check for explicit sink markers
            if data.get('is_sink') or data.get('sink_type'):
                sinks.append(node_id)
            
            # Check for Django-specific sinks
            elif data.get('type') == 'call':
                func_name = data.get('function', '')
                
                # Django template rendering can be an XSS sink
                if 'render' in func_name:
                    sinks.append(node_id)
                    self.cfg.nodes[node_id]['is_sink'] = True
                    self.cfg.nodes[node_id]['sink_type'] = 'render'
                    self.cfg.nodes[node_id]['vulnerability_type'] = 'xss'
                
                # Raw SQL queries are SQL injection sinks
                elif 'raw' in func_name and ('objects' in func_name or 'query' in func_name):
                    sinks.append(node_id)
                    self.cfg.nodes[node_id]['is_sink'] = True
                    self.cfg.nodes[node_id]['sink_type'] = 'raw'
                    self.cfg.nodes[node_id]['vulnerability_type'] = 'sql_injection'
                
                # File operations can be path traversal sinks
                elif any(op in func_name for op in ['open', 'read_file', 'file_get_contents']):
                    sinks.append(node_id)
                    self.cfg.nodes[node_id]['is_sink'] = True
                    self.cfg.nodes[node_id]['sink_type'] = 'file_operation'
                    self.cfg.nodes[node_id]['vulnerability_type'] = 'path_traversal'
                
                # Command execution can be command injection sinks
                elif any(op in func_name for op in ['exec', 'system', 'popen', 'subprocess', 'shell_exec']):
                    sinks.append(node_id)
                    self.cfg.nodes[node_id]['is_sink'] = True
                    self.cfg.nodes[node_id]['sink_type'] = 'command_execution'
                    self.cfg.nodes[node_id]['vulnerability_type'] = 'command_injection'
        
        # For each source-sink pair, find paths between them
        for source in sources:
            source_data = self.cfg.nodes[source]
            source_type = source_data.get('source_type', 'unknown')
            
            for sink in sinks:
                sink_data = self.cfg.nodes[sink]
                sink_type = sink_data.get('sink_type', 'unknown')
                vuln_type = sink_data.get('vulnerability_type', 'unknown')
                
                # Skip incompatible source-sink pairs
                # For example, SQL injection only matters if the source can reach a SQL operation
                if not self._is_compatible_source_sink_pair(source_type, sink_type, vuln_type):
                    continue
                
                paths = self.find_paths_between_nodes(source, sink)
                for path in paths:
                    # Check if the path actually propagates taint
                    is_taint_propagated = True
                    for i in range(len(path) - 1):
                        if not self._is_taint_propagated(path[i], path[i+1]):
                            is_taint_propagated = False
                            break
                    
                    if is_taint_propagated:
                        # Compute a confidence score based on path characteristics
                        confidence = self._compute_path_confidence(path)
                        
                        # Create the tainted path record
                        tainted_paths.append({
                            'source': source,
                            'source_type': source_type,
                            'sink': sink,
                            'sink_type': sink_type,
                            'vulnerability_type': vuln_type,
                            'path': path,
                            'length': len(path),
                            'confidence': confidence,
                            'sanitization': self._check_sanitization(path)
                        })
        
        return tainted_paths
    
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
    
    def _is_taint_propagated(self, from_node: int, to_node: int) -> bool:
        """
        Check if taint is propagated from one node to another.
        Enhanced with better data flow tracking between nodes.
        
        Args:
            from_node: The source node ID
            to_node: The target node ID
            
        Returns:
            True if taint is propagated, False otherwise
        """
        from_data = self.cfg.nodes[from_node]
        to_data = self.cfg.nodes[to_node]
        
        # If there's a direct control flow edge, check for data dependencies
        if self.cfg.has_edge(from_node, to_node):
            edge_type = self.cfg.edges[from_node, to_node].get('type')
            
            # Data flow edges directly propagate taint
            if edge_type == 'data_flow':
            return True
        
            # For control flow edges, we need to check data dependencies
            if edge_type == 'control_flow':
                # If the target node has a data dependency on the source node,
                # taint is propagated through variable use
                if 'data_deps' in to_data and from_node in to_data['data_deps']:
                    return True
                    
                # Check for assignment propagation
                if from_data.get('type') == 'assignment' and to_data.get('type') in ['assignment', 'call', 'condition']:
                    target_var = from_data.get('target', '')
                    
                    # Check if the target variable is used in the next node
                    if to_data.get('type') == 'assignment':
                        value = to_data.get('value', '')
                        if target_var and target_var in value:
                            return True
                    elif to_data.get('type') == 'call':
                        # Check if the variable is used in any argument
                        args = to_data.get('arguments', [])
                        if target_var and any(target_var in arg for arg in args):
                            return True
                    elif to_data.get('type') == 'condition':
                        condition_text = to_data.get('text', '')
                        if target_var and target_var in condition_text:
                            return True
                
                # Check for call result propagation
                if from_data.get('type') == 'call' and to_data.get('type') == 'assignment':
                    # If a call result is assigned to a variable, and the call is tainted,
                    # the variable becomes tainted
                    if from_data.get('is_source') or from_data.get('has_tainted_args'):
                        return True
        
        # Check for data dependencies even without direct edge
        # This handles cases where data flows through intermediate variables
        if 'data_deps' in to_data and from_node in to_data['data_deps']:
            return True
            
        # For Django-specific patterns
        if from_data.get('is_source') and to_data.get('is_sink'):
            # Check for common Django patterns where request data flows to a sink
            from_source_type = from_data.get('source_type', '')
            to_sink_type = to_data.get('sink_type', '')
            
            # Specific checks for Django patterns
            if from_source_type in ['http_get_parameter', 'http_post_parameter'] and to_sink_type in ['raw', 'execute']:
                # Direct flow from request params to SQL operations is suspicious
                return True
                
            if from_source_type in ['http_get_parameter', 'http_post_parameter'] and to_sink_type == 'open':
                # Direct flow from request params to file operations is suspicious
            return True
        
        return False

    def analyze_path_feasibility(self, path: List[int]) -> Dict[str, Any]:
        """
        Analyze the feasibility of a path in the control flow graph.
        Enhanced with better handling of Django-specific patterns and improved constraint analysis.
        
        Args:
            path: A list of node IDs representing a path in the CFG
            
        Returns:
            A dictionary with feasibility information
        """
        if not path or len(path) < 2:
            return {"feasible": False, "reason": "Path is too short"}
        
        # Check if all edges in the path exist in the CFG
        for i in range(len(path) - 1):
            if not self.cfg.has_edge(path[i], path[i+1]):
                return {
                    "feasible": False, 
                    "reason": f"No edge between nodes {path[i]} and {path[i+1]}"
                }
        
        # Get source and sink information
        source_node = path[0]
        sink_node = path[-1]
        source_data = self.cfg.nodes[source_node]
        sink_data = self.cfg.nodes[sink_node]
        
        # Check for Django-specific patterns
        django_specific_result = self._check_django_specific_feasibility(source_data, sink_data, path)
        if django_specific_result and not django_specific_result.get('feasible', True):
            return django_specific_result
        
        # Track variables and their constraints along the path
        variables = {}  # variable name -> {value, constraints}
        conditions = {}  # condition text -> branch taken
        
        # Track sanitization status
        sanitization = self._check_sanitization(path)
        if sanitization.get('sanitized', False):
            # If proper sanitization is applied, the path is not vulnerable
            return {
                "feasible": False,
                "reason": f"Path contains proper sanitization: {', '.join(s['function'] for s in sanitization['sanitizers'])}"
                }
        
        # Check for contradictory conditions
        for i in range(len(path)):
            node_id = path[i]
            node_data = self.cfg.nodes[node_id]
            
            # If this is a condition node, analyze it
            if node_data.get('type') == 'condition':
                condition_text = node_data.get('text', '')
                
                # Look at the next node to determine if this is a true or false branch
                if i < len(path) - 1:
                    next_node = path[i+1]
                    edge_data = self.cfg.edges[node_id, next_node]
                    
                    # Extract variable constraints from the condition
                    branch = edge_data.get('branch', '')
                    if branch and condition_text:
                        # Check for contradictions with previous conditions
                        if condition_text in conditions and conditions[condition_text] != branch:
                            return {
                                "feasible": False,
                                "reason": f"Contradictory conditions for '{condition_text}'"
                            }
                        
                        conditions[condition_text] = branch
                        
                        # Extract variable constraints
                        var_constraints = self._extract_variable_constraints(condition_text, branch)
                        for var_name, constraint in var_constraints.items():
                            if var_name in variables:
                                # Check if the new constraint contradicts existing constraints
                                if not self._are_constraints_compatible(variables[var_name].get('constraints', []), constraint):
                                    return {
                                        "feasible": False,
                                        "reason": f"Contradictory constraints for variable '{var_name}'"
                                    }
                                variables[var_name]['constraints'].append(constraint)
                            else:
                                variables[var_name] = {'constraints': [constraint]}
            
            # If this is an assignment, track the variable value
            elif node_data.get('type') == 'assignment':
                target = node_data.get('target', '')
                value = node_data.get('value', '')
                
                if target:
                    if target in variables:
                        # Update the variable value
                        variables[target]['value'] = value
                    else:
                        variables[target] = {'value': value, 'constraints': []}
        
        # Check for loop constraints
        loop_iterations = {}
        for i in range(len(path)):
            node_id = path[i]
            node_data = self.cfg.nodes[node_id]
            
            if node_data.get('type') == 'loop_header':
                loop_id = node_data.get('loop_id', str(node_id))
                
                if loop_id not in loop_iterations:
                    loop_iterations[loop_id] = 0
                
                loop_iterations[loop_id] += 1
                
                # Check if the loop iteration count is reasonable
                if loop_iterations[loop_id] > 10:  # Arbitrary limit for analysis
                    return {
                        "feasible": False,
                        "reason": f"Loop {loop_id} appears to iterate too many times"
                    }
        
        # If we reach here, the path is potentially feasible
        return {
            "feasible": True,
            "conditions": conditions,
            "variables": variables,
            "loop_iterations": loop_iterations,
            "sanitization": sanitization
        }
    
    def _check_django_specific_feasibility(self, source_data: Dict[str, Any], sink_data: Dict[str, Any], path: List[int]) -> Optional[Dict[str, Any]]:
        """
        Check Django-specific feasibility patterns.
        
        Args:
            source_data: Data for the source node
            sink_data: Data for the sink node
            path: The full path between source and sink
        
        Returns:
            A feasibility result dictionary if a specific pattern is matched, None otherwise
        """
        # Check for Django form validation
        if source_data.get('source_type') in ['http_get_parameter', 'http_post_parameter']:
            # Look for form validation in the path
            for node_id in path:
                node_data = self.cfg.nodes[node_id]
                if node_data.get('type') == 'call':
                    func_name = node_data.get('function', '')
                    if 'form.is_valid' in func_name and 'form.cleaned_data' in func_name:
                        # Django form validation is present, which reduces the risk
                        return {
                            "feasible": True,
                            "reason": "Path contains Django form validation",
                            "confidence": "low"  # Lower confidence in the vulnerability
                        }
        
        # Check for Django ORM safe queries vs raw queries
        if sink_data.get('sink_type') == 'raw' and sink_data.get('vulnerability_type') == 'sql_injection':
            # Raw SQL queries are vulnerable
            return {
                "feasible": True,
                "reason": "Path contains raw SQL query which is vulnerable to injection",
                "confidence": "high"
            }
        
        # No specific pattern matched
        return None
    
    def _extract_variable_constraints(self, condition_text: str, branch: str) -> Dict[str, Dict[str, Any]]:
        """
        Extract variable constraints from a condition.
        
        Args:
            condition_text: The text of the condition
            branch: The branch taken ('true' or 'false')
            
        Returns:
            A dictionary mapping variable names to constraints
        """
        constraints = {}
        
        # Simple pattern matching for common comparison patterns
        # This is a simplified implementation - in a real-world scenario,
        # you would use a proper parser to analyze the condition
        
        # Pattern: var == value
        if '==' in condition_text:
            parts = condition_text.split('==')
            if len(parts) == 2:
                var_name = parts[0].strip()
                value = parts[1].strip()
                
                if branch == 'true':
                    constraints[var_name] = {'type': 'equals', 'value': value}
                else:
                    constraints[var_name] = {'type': 'not_equals', 'value': value}
        
        # Pattern: var != value
        elif '!=' in condition_text:
            parts = condition_text.split('!=')
            if len(parts) == 2:
                var_name = parts[0].strip()
                value = parts[1].strip()
                
                if branch == 'true':
                    constraints[var_name] = {'type': 'not_equals', 'value': value}
                else:
                    constraints[var_name] = {'type': 'equals', 'value': value}
        
        # Pattern: var > value
        elif '>' in condition_text and '>=' not in condition_text:
            parts = condition_text.split('>')
            if len(parts) == 2:
                var_name = parts[0].strip()
                value = parts[1].strip()
                
                if branch == 'true':
                    constraints[var_name] = {'type': 'greater_than', 'value': value}
                else:
                    constraints[var_name] = {'type': 'less_than_or_equal', 'value': value}
        
        # Pattern: var >= value
        elif '>=' in condition_text:
            parts = condition_text.split('>=')
            if len(parts) == 2:
                var_name = parts[0].strip()
                value = parts[1].strip()
                
                if branch == 'true':
                    constraints[var_name] = {'type': 'greater_than_or_equal', 'value': value}
                else:
                    constraints[var_name] = {'type': 'less_than', 'value': value}
        
        # Pattern: var < value
        elif '<' in condition_text and '<=' not in condition_text:
            parts = condition_text.split('<')
            if len(parts) == 2:
                var_name = parts[0].strip()
                value = parts[1].strip()
                
                if branch == 'true':
                    constraints[var_name] = {'type': 'less_than', 'value': value}
                else:
                    constraints[var_name] = {'type': 'greater_than_or_equal', 'value': value}
        
        # Pattern: var <= value
        elif '<=' in condition_text:
            parts = condition_text.split('<=')
            if len(parts) == 2:
                var_name = parts[0].strip()
                value = parts[1].strip()
                
                if branch == 'true':
                    constraints[var_name] = {'type': 'less_than_or_equal', 'value': value}
                else:
                    constraints[var_name] = {'type': 'greater_than', 'value': value}
        
        # Pattern: var in collection
        elif ' in ' in condition_text:
            parts = condition_text.split(' in ')
            if len(parts) == 2:
                var_name = parts[0].strip()
                collection = parts[1].strip()
                
                if branch == 'true':
                    constraints[var_name] = {'type': 'in', 'value': collection}
                else:
                    constraints[var_name] = {'type': 'not_in', 'value': collection}
        
        return constraints
    
    def _are_constraints_compatible(self, existing_constraints: List[Dict[str, Any]], new_constraint: Dict[str, Any]) -> bool:
        """
        Check if a new constraint is compatible with existing constraints.
        
        Args:
            existing_constraints: List of existing constraints
            new_constraint: New constraint to check
        
        Returns:
            True if the constraints are compatible, False otherwise
        """
        # This is a simplified implementation - in a real-world scenario,
        # you would use a constraint solver to check compatibility
        
        for existing in existing_constraints:
            # Check for direct contradictions
            if existing['type'] == 'equals' and new_constraint['type'] == 'equals':
                if existing['value'] != new_constraint['value']:
                    return False
            
            elif existing['type'] == 'equals' and new_constraint['type'] == 'not_equals':
                if existing['value'] == new_constraint['value']:
                    return False
            
            elif existing['type'] == 'not_equals' and new_constraint['type'] == 'equals':
                if existing['value'] == new_constraint['value']:
                    return False
            
            # More compatibility checks could be added here
        
        return True

    def find_feasible_tainted_paths(self) -> List[Dict[str, Any]]:
        """
        Find all feasible tainted paths in the control flow graph.
        A feasible path is one where:
        1. Data flow is consistent (taint is propagated through the path)
        2. Path conditions are satisfiable
        3. The path connects a source to a sink
        
        Enhanced to better handle Django-specific patterns and create direct paths
        when standard analysis doesn't find paths.
        
        Returns:
            A list of dictionaries containing information about feasible tainted paths
        """
        # First, find all tainted paths
        tainted_paths = self.find_tainted_paths()
        
        # Ensure data dependencies are computed
        if not hasattr(self, 'data_dependencies'):
            self.compute_data_dependencies()
        
        feasible_paths = []
        
        # If no tainted paths found through standard analysis, try to create direct paths
        if not tainted_paths:
            logger.info("No tainted paths found through standard analysis. Attempting direct source-sink connection...")
            
            # Find all sources and sinks in the CFG
            sources = []
            sinks = []
            
            for node_id, node_data in self.cfg.nodes(data=True):
                if node_data.get('is_source', False):
                    sources.append(node_id)
                if node_data.get('is_sink', False):
                    sinks.append(node_id)
            
            # Create direct paths between compatible sources and sinks
            direct_paths = []
            for source in sources:
                source_data = self.cfg.nodes[source]
                for sink in sinks:
                    sink_data = self.cfg.nodes[sink]
                    
                    # Check if this source-sink pair is compatible
                    source_type = source_data.get('source_type', 'unknown')
                    sink_type = sink_data.get('sink_type', 'unknown')
                    vuln_type = sink_data.get('vulnerability_type', 'unknown')
                    
                    # Only create paths between compatible sources and sinks
                    if self._is_compatible_source_sink_pair(source_type, sink_type, vuln_type):
                        # Create a direct path
                        path = self._create_direct_source_sink_path(source, sink)
                        direct_paths.append(path)
            
            logger.info(f"Created {len(direct_paths)} direct source-sink paths for analysis")
            
            # Analyze these direct paths
            for path in direct_paths:
                # Get source and sink info
                source = path[0]
                sink = path[-1]
                source_data = self.cfg.nodes[source]
                sink_data = self.cfg.nodes[sink]
                
                # Analyze feasibility
                feasibility_result = self.analyze_path_feasibility(path)
                
                if feasibility_result.get('is_feasible', False):
                    # Extract data flow information
                    data_flow = self._extract_data_flow_info(path)
                    
                    # Compute confidence score
                    confidence = self._compute_path_confidence(path)
                    
                    # Check for sanitization
                    sanitization = self._check_sanitization(path)
                    
                    # Create a record for this feasible path
                    feasible_path = {
                        'source': source,
                        'source_type': source_data.get('source_type', 'unknown'),
                        'sink': sink,
                        'sink_type': sink_data.get('sink_type', 'unknown'),
                        'vulnerability_type': sink_data.get('vulnerability_type', 'unknown'),
                        'path': path,
                        'length': len(path),
                        'confidence': confidence,
                        'sanitized': sanitization.get('sanitized', False),
                        'sanitizers': sanitization.get('sanitizers', []),
                        'data_flow': data_flow,
                        'feasibility': feasibility_result
                    }
                    
                    feasible_paths.append(feasible_path)
            else:
            # Analyze feasibility of each tainted path
            for tainted_path in tainted_paths:
                path = tainted_path['path']
                
                # Check data flow consistency
                if not self._check_data_flow_consistency(path):
                    logger.debug(f"Path {path} is not data flow consistent")
                    continue
                
                # Analyze path feasibility
                feasibility_result = self.analyze_path_feasibility(path)
                
                if feasibility_result.get('is_feasible', False):
                    # Extract data flow information
                    data_flow = self._extract_data_flow_info(path)
                    
                    # Add feasibility information to the tainted path
                    tainted_path['feasibility'] = feasibility_result
                    tainted_path['data_flow'] = data_flow
                    
                    feasible_paths.append(tainted_path)
                else:
                    logger.debug(f"Path {path} is not feasible: {feasibility_result.get('reason', 'unknown')}")
        
        logger.info(f"Found {len(feasible_paths)} feasible tainted paths out of {len(tainted_paths)} total paths")
        return feasible_paths

    def _create_direct_source_sink_path(self, source_node: int, sink_node: int) -> List[int]:
        """
        Create a direct path between a source and sink node when no path is found through standard analysis.
        This is useful for cases where the CFG doesn't fully capture the data flow.
        
        Args:
            source_node: The ID of the source node
            sink_node: The ID of the sink node
            
        Returns:
            A list of node IDs representing a direct path from source to sink
        """
        # Create a simple path with just the source and sink
        path = [source_node, sink_node]
        
        # Get node data
        source_data = self.cfg.nodes[source_node]
        sink_data = self.cfg.nodes[sink_node]
        
        # Log the creation of this direct path
        source_type = source_data.get('source_type', 'unknown')
        sink_type = sink_data.get('sink_type', 'unknown')
        logger.debug(f"Creating direct path from {source_type} source to {sink_type} sink")
        
        # Add metadata to the nodes to improve analysis
        if 'is_source' not in source_data:
            self.cfg.nodes[source_node]['is_source'] = True
        
        if 'is_sink' not in sink_data:
            self.cfg.nodes[sink_node]['is_sink'] = True
            
        # Infer vulnerability type if not present
        if 'vulnerability_type' not in sink_data:
            vuln_type = self._infer_vulnerability_type(source_data, sink_data)
            self.cfg.nodes[sink_node]['vulnerability_type'] = vuln_type
            
        return path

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