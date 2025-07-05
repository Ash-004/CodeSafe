import logging
import networkx as nx
import os
from typing import Dict, Any, List, Optional, Set
import re
import datetime
import json
import traceback

from backend.parser.ast.ast_parser import EnhancedASTParser
from backend.parser.ast.normalized_ast import NormalizedASTNode
from backend.parser.graph.control_flow_builder import ControlFlowBuilder
from backend.parser.core.type_inference import TypeInference

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

class CallGraphBuilder:
    """
    Builds a call graph from the normalized ASTs of a project.
    It uses the symbol table and resolver from the EnhancedASTParser.
    """

    def __init__(self, ast_parser=None, exclude_dirs: Optional[List[str]] = None):
        self.ast_parser = ast_parser or EnhancedASTParser()
        self.graph = nx.DiGraph()
        self.language = 'python'  # Default language
        self.control_flow_graphs = {}  # Map of file paths to CFGs
        self.cfg_builder = ControlFlowBuilder()
        self.type_inferrer = TypeInference(self.ast_parser)
        self.custom_analyzers = []  # Extension point for custom analyzers
        self.exclude_dirs = exclude_dirs or []

    def register_analyzer(self, analyzer):
        """
        Register a custom analyzer to extend the call graph analysis.
        
        Args:
            analyzer: An object with an analyze(graph, ast_parser) method
        """
        if not hasattr(analyzer, 'analyze') or not callable(getattr(analyzer, 'analyze')):
            logger.error("Custom analyzer must have an 'analyze' method")
            return False
        
        self.custom_analyzers.append(analyzer)
        logger.info(f"Registered custom analyzer: {analyzer.__class__.__name__}")
        return True

    def build_call_graph(self, directory_path: str) -> nx.DiGraph:
        """
        Build a call graph for all supported files in a directory.
        """
        logger.info(f"Building call graph for directory: {directory_path}")
        
        # Parse all supported files in the directory, respecting exclusions
        self.ast_parser.parse_directory(directory_path, exclude_dirs=self.exclude_dirs)
        
        # Run type inference on all parsed files
        for file_path, file_info in self.ast_parser.parsed_files.items():
            if "normalized_ast" in file_info:
                root = file_info["normalized_ast"]
                self.type_inferrer.infer_types(root)
        
        # Add nodes for all symbols
        self._add_symbol_nodes()
        
        # Add data flow edges
        self._add_data_flow_edges()
        
        # Process calls in all parsed files
        for file_path, file_info in self.ast_parser.parsed_files.items():
            if "normalized_ast" in file_info:
                root = file_info["normalized_ast"]
                self._process_calls_in_file(root, "")
                
                # Build control flow graph for the file
                cfg = self.cfg_builder.build_cfg(root)
                self.control_flow_graphs[file_path] = cfg
                
                # Integrate CFG information into the call graph
                self._integrate_cfg_info(file_path, cfg)
        
        # Run custom analyzers
        for analyzer in self.custom_analyzers:
            try:
                logger.info(f"Running custom analyzer: {analyzer.__class__.__name__}")
                analyzer.analyze(self.graph, self.ast_parser)
            except Exception as e:
                logger.error(f"Error in custom analyzer {analyzer.__class__.__name__}: {str(e)}")
        
        logger.info(f"Call graph built with {self.graph.number_of_nodes()} nodes and {self.graph.number_of_edges()} edges")
        return self.graph

    def _add_symbol_nodes(self):
        """Add nodes for all symbols in the symbol table with enhanced information."""
        for qname, details in self.ast_parser.symbols.items():
            node_type = details.get('type', 'unknown')
            
            # Create a more detailed node with semantic information
            node_data = {
                'type': node_type,
                'file_path': details.get('file_path'),
                'start': details.get('start'),
                'end': details.get('end'),
                'function_name': qname.split('.')[-1] if '.' in qname else qname,
                'full_qualified_name': qname,
                'is_source': False,
                'is_sink': False,
                'is_sanitizer': False,
                'is_validator': False
            }
            
            # Add line and column information if available
            if isinstance(details.get('start'), tuple) and len(details.get('start', ())) >= 2:
                node_data['line'] = details['start'][0] + 1  # Convert to 1-indexed
                node_data['column'] = details['start'][1] + 1  # Convert to 1-indexed
            
            # Add taint information if available
            if 'taint_info' in details:
                node_data['taint_info'] = details['taint_info']
                node_data['is_tainted'] = True
            
            # Add the node to the graph
            self.graph.add_node(qname, **node_data)

    def _add_data_flow_edges(self):
        """Add data flow edges with enhanced taint propagation information."""
        for qname, details in self.ast_parser.symbols.items():
            if 'data_flow_to' in details:
                for target_qname in details['data_flow_to']:
                    if self.graph.has_node(qname) and self.graph.has_node(target_qname):
                        # Get variable name if available
                        var_name = qname.split('.')[-1] if '.' in qname else qname
                        
                        # Add enhanced edge data
                        self.graph.add_edge(
                            qname, 
                            target_qname, 
                            type='data_flow',
                            variable_name=var_name,
                            taint_propagated=self.graph.nodes[qname].get('is_tainted', False)
                        )
                        
                        # If source is tainted, propagate taint to target
                        if self.graph.nodes[qname].get('is_tainted', False):
                            self.graph.nodes[target_qname]['is_tainted'] = True
                            
                        logger.debug(f"Added data flow edge: {qname} -> {target_qname}")

    def _process_calls_in_file(self, node: NormalizedASTNode, scope: str):
        """
        Process calls in a file recursively.
        
        Args:
            node: The current AST node
            scope: The current scope (e.g., a function or class qname)
        """
        new_scope = self._get_new_scope(node)

        if self.language == 'python' and node.type == 'call_expression':
            self._handle_python_call(node, new_scope or scope)

        for child in node.children:
            self._process_calls_in_file(child, new_scope or scope)

    def _get_new_scope(self, node: NormalizedASTNode) -> str:
        """Determines if the current node defines a new scope and returns its qname by looking it up in the symbol table."""
        if node.type in ['function_definition', 'class_definition']:
            # Find the qualified name from the symbol table using file path and start position
            for qname, details in self.ast_parser.symbols.items():
                if (details.get('file_path') == node.file_path and
                    details.get('start') == node.start_point):
                    return qname
        return ""

    def _handle_python_call(self, call_node: NormalizedASTNode, caller_scope: str):
        """Handles a python call expression with enhanced argument and parameter tracking."""
        if not call_node.children:
            return

        callee_node = call_node.children[0]
        callee_name = callee_node.text

        resolved_qname = None
        # Prioritize type inference for method calls
        if '.' in callee_name:
            parts = callee_name.split('.')
            object_name = parts[0]
            method_name = '.'.join(parts[1:])
            
            # Check the type of the object
            object_type = self.type_inferrer.get_type(object_name, caller_scope)
            if object_type != 'any':
                # Assuming the type name corresponds to a module or class qname
                resolved_qname = f"{object_type}.{method_name}"

        # If type inference fails, fall back to the symbol resolver
        if not resolved_qname:
            resolved_qname = self.ast_parser.resolver.resolve(callee_name, call_node.file_path, caller_scope)

        if resolved_qname:
            # If the resolved qname is an external function, let's try to make it more specific
            # e.g., if we resolved 'decode', and the object type is 'bytes', it becomes 'bytes.decode'
            if '.' in callee_name and resolved_qname in self.type_inferrer.function_return_types:
                 parts = callee_name.split('.')
                 object_name = parts[0]
                 object_type = self.type_inferrer.get_type(object_name, caller_scope)
                 if object_type != 'any':
                     resolved_qname = f"{object_type}.{resolved_qname}"

            logger.info(f"Resolved call to '{callee_name}' as '{resolved_qname}' from scope '{caller_scope}'")
            
            # Generate a unique ID for this call instance that includes location information
            call_id = resolved_qname
            if call_node.start_point and isinstance(call_node.start_point, tuple) and len(call_node.start_point) >= 2:
                line = call_node.start_point[0] + 1  # Convert to 1-indexed
                col = call_node.start_point[1] + 1   # Convert to 1-indexed
                call_id = f"{resolved_qname}_call_{line}_{col}"
            
            # Extract arguments information
            args = call_node.get_call_arguments()
            arg_values = []
            for arg in args:
                arg_values.append({
                    'text': arg.text,
                    'type': arg.type,
                    'is_tainted': self._is_argument_tainted(arg.text, caller_scope)
                })
            
            # Add nodes for caller and callee if they don't exist
            if not self.graph.has_node(caller_scope):
                self.graph.add_node(
                    caller_scope,
                    type="function_definition",
                    file_path=call_node.file_path,
                    start=call_node.start_point,
                    end=call_node.end_point,
                    function_name=caller_scope.split('.')[-1] if '.' in caller_scope else caller_scope,
                    full_qualified_name=caller_scope,
                    is_source=False,
                    is_sink=False,
                    is_sanitizer=False,
                    is_validator=False
                )
                logger.info(f"Added missing caller node: {caller_scope}")
                
            # Add node for this specific call instance
            self.graph.add_node(
                call_id,
                type="call",
                file_path=call_node.file_path,
                start=call_node.start_point,
                end=call_node.end_point,
                function_name=callee_name,
                full_qualified_name=call_id,
                arguments=arg_values,
                is_source=self._is_source(callee_name),
                is_sink=self._is_sink(callee_name),
                is_sanitizer=self._is_sanitizer(callee_name),
                is_validator=self._is_validator(callee_name)
            )
            
            # Add line and column information if available
            if call_node.start_point and isinstance(call_node.start_point, tuple) and len(call_node.start_point) >= 2:
                self.graph.nodes[call_id]['line'] = call_node.start_point[0] + 1  # Convert to 1-indexed
                self.graph.nodes[call_id]['column'] = call_node.start_point[1] + 1  # Convert to 1-indexed
            
            # If this is a known external library function, add it
            if not self.graph.has_node(resolved_qname):
                # This is likely an external library function
                self.graph.add_node(
                    resolved_qname,
                    type="external_function",
                    file_path="external",
                    is_external=True,
                    function_name=resolved_qname.split('.')[-1] if '.' in resolved_qname else resolved_qname,
                    full_qualified_name=resolved_qname,
                    is_source=self._is_source(resolved_qname),
                    is_sink=self._is_sink(resolved_qname),
                    is_sanitizer=self._is_sanitizer(resolved_qname),
                    is_validator=self._is_validator(resolved_qname)
                )
                logger.info(f"Added external library node: {resolved_qname}")
            
            # Now add the edges
            # Edge from caller to this specific call instance
            self.graph.add_edge(
                caller_scope, 
                call_id, 
                type='contains_call',
                taint_propagated=False
            )
            
            # Edge from this specific call instance to the resolved function
            self.graph.add_edge(
                call_id, 
                resolved_qname, 
                type='calls',
                taint_propagated=False
            )
            
            # Check for taint propagation through function calls
            self._check_call_taint_propagation(call_node, caller_scope, call_id, resolved_qname)
        else:
            logger.info(f"Could not resolve call to '{callee_name}' from scope '{caller_scope}'")
    
    def _check_call_taint_propagation(self, call_node: NormalizedASTNode, caller_scope: str, call_id: str, callee_qname: str):
        """Check if taint is propagated through a function call with enhanced tracking."""
        # Get the arguments to the call
        args = call_node.get_call_arguments()
        
        # Check if any arguments are tainted
        tainted_args = []
        for i, arg in enumerate(args):
            arg_qname = self.ast_parser.resolver.resolve(arg.text, call_node.file_path, caller_scope)
            if arg_qname and self.graph.has_node(arg_qname) and self.graph.nodes[arg_qname].get('is_tainted'):
                tainted_args.append((i, arg_qname))
        
        if tainted_args:
            # Mark the edge as propagating taint
            self.graph.edges[caller_scope, call_id]['taint_propagated'] = True
            self.graph.edges[caller_scope, call_id]['tainted_args'] = [i for i, _ in tainted_args]
            
            # Mark the call instance as receiving tainted input
            self.graph.nodes[call_id]['receives_tainted_input'] = True
            self.graph.nodes[call_id]['tainted_arg_indices'] = [i for i, _ in tainted_args]
            
            # If this is a sink, mark it as a potential vulnerability
            if self.graph.nodes[call_id].get('is_sink'):
                self.graph.nodes[call_id]['is_vulnerable'] = True
                self.graph.nodes[call_id]['vulnerability_type'] = self._determine_vulnerability_type(callee_qname)
                
                # Track the source of tainted data
                taint_sources = []
                for _, arg_qname in tainted_args:
                    source_node = self._find_taint_source(arg_qname)
                    if source_node:
                        taint_sources.append(source_node)
                
                self.graph.nodes[call_id]['taint_sources'] = taint_sources
            
            # Propagate taint to the callee function
            self.graph.edges[call_id, callee_qname]['taint_propagated'] = True
            self.graph.edges[call_id, callee_qname]['tainted_args'] = [i for i, _ in tainted_args]
            self.graph.nodes[callee_qname]['receives_tainted_input'] = True
            
            logger.debug(f"Taint propagated from {caller_scope} to {call_id} through arguments {[i for i, _ in tainted_args]}")
    
    def _is_argument_tainted(self, arg_text: str, scope: str) -> bool:
        """Check if an argument is tainted based on symbol information."""
        arg_qname = self.ast_parser.resolver.resolve(arg_text, '', scope)
        if arg_qname and self.graph.has_node(arg_qname):
            return self.graph.nodes[arg_qname].get('is_tainted', False)
        return False
    
    def _is_source(self, function_name: str) -> bool:
        """Check if a function is a known source of tainted data."""
        sources = {
            'request.GET', 'request.POST', 'request.FILES', 'request.body', 
            'request.META', 'request.COOKIES', 'request.session', 'request.user',
            'request.query_params', 'request.data', 'request.parser',
            'open', 'read', 'readline', 'readlines',
            'objects.get', 'objects.filter', 'objects.all', 'objects.raw', 'objects.values',
            'urllib.request.urlopen', 'requests.get', 'requests.post', 'requests.put',
            'http.client', 'socket.recv', 'websocket.receive',
            'sys.argv', 'argparse', 'getopt',
            'os.environ', 'os.getenv',
            'input', 'raw_input',
            'form.cleaned_data', 'form.data', 'form.files'
        }
        
        return any(source in function_name for source in sources)
    
    def _is_sink(self, function_name: str) -> bool:
        """Check if a function is a known sink for tainted data."""
        sinks = {
            'subprocess.call', 'subprocess.check_call', 'subprocess.check_output', 'subprocess.run',
            'subprocess.Popen', 'os.system', 'os.popen', 'os.exec', 'os.spawn',
            'eval', 'exec', 'execfile',
            'execute', 'executemany', 'raw', 'cursor.execute', 'connection.execute',
            'objects.raw', 'objects.extra', 'filter', 'exclude', 'annotate',
            'open', 'write', 'writelines', 'file',
            'render', 'render_to_string', 'render_to_response', 'template.render',
            'mark_safe', 'format_html', 'SafeString',
            'pickle.loads', 'yaml.load', 'json.loads', 'marshal.loads', 'eval',
            'os.path.join', 'open', 'os.makedirs', 'os.mkdir', 'shutil.copy',
            'shutil.move', 'os.rename', 'os.replace',
            'redirect', 'HttpResponseRedirect', 'send_file', 'url_for'
        }
        
        return any(sink in function_name for sink in sinks)
    
    def _is_sanitizer(self, function_name: str) -> bool:
        """Check if a function is a known sanitizer."""
        sanitizers = {
            'escape', 'sanitize', 'clean', 'validate', 'bleach', 
            'strip_tags', 'html_escape', 'quote_plus', 'urlencode',
            'shlex.quote', 'parameterized', 'prepared'
        }
        
        return any(sanitizer in function_name.lower() for sanitizer in sanitizers)
    
    def _is_validator(self, function_name: str) -> bool:
        """Check if a function is a known validator."""
        validators = {
            'is_valid', 'validate', 'check', 'verify', 'assert',
            'form.is_valid', 'clean', 'clean_data'
        }
        
        return any(validator in function_name.lower() for validator in validators)
    
    def _determine_vulnerability_type(self, function_name: str) -> str:
        """Determine the type of vulnerability based on the sink function name."""
        if any(cmd in function_name.lower() for cmd in ['subprocess', 'exec', 'system', 'popen', 'spawn']):
            return "command_injection"
        elif any(sql in function_name.lower() for sql in ['execute', 'raw', 'cursor', 'filter']):
            return "sql_injection"
        elif any(xss in function_name.lower() for xss in ['render', 'template', 'safe']):
            return "xss"
        elif any(file_op in function_name.lower() for file_op in ['open', 'write', 'file']):
            return "path_traversal"
        elif any(deser in function_name.lower() for deser in ['pickle', 'yaml', 'marshal']):
            return "deserialization"
        return "unknown"
    
    def _find_taint_source(self, node_id: str) -> Optional[str]:
        """Find the original source of tainted data for a node."""
        visited = set()
        
        def dfs(current_node):
            if current_node in visited:
                return None
                
            visited.add(current_node)
            
            # Check if this is a source
            if self.graph.nodes[current_node].get('is_source'):
                return current_node
                
            # Check incoming edges for taint propagation
            for pred, _, data in self.graph.in_edges(current_node, data=True):
                if data.get('taint_propagated', False):
                    source = dfs(pred)
                    if source:
                        return source
                        
            return None
            
        return dfs(node_id)
    
    def _integrate_cfg_info(self, file_path: str, cfg: nx.DiGraph):
        """
        Integrate control flow graph information into the call graph.
        
        Args:
            file_path: The path to the file
            cfg: The control flow graph for the file
        """
        # Find tainted paths in the CFG
        tainted_paths = self.cfg_builder.find_tainted_paths()
        
        # Add tainted path information to the call graph
        for path_info in tainted_paths:
            source_node = path_info['source']
            sink_node = path_info['sink']
            
            # Map CFG nodes to call graph nodes
            source_data = cfg.nodes[source_node]
            sink_data = cfg.nodes[sink_node]
            
            source_file = source_data.get('file_path')
            sink_file = sink_data.get('file_path')
            
            # Find the corresponding call graph nodes
            source_qname = None
            sink_qname = None
            
            for qname, data in self.graph.nodes(data=True):
                if data.get('file_path') == source_file and data.get('start') == source_data.get('start_point'):
                    source_qname = qname
                if data.get('file_path') == sink_file and data.get('start') == sink_data.get('start_point'):
                    sink_qname = qname
            
            if source_qname and sink_qname:
                # Add a taint flow edge
                self.graph.add_edge(source_qname, sink_qname, type='taint_flow', 
                                   vulnerability_type=path_info['vulnerability_type'],
                                   confidence=path_info['confidence'])
                
                logger.debug(f"Added taint flow edge: {source_qname} -> {sink_qname} ({path_info['vulnerability_type']})")

    def find_taint_flows(self) -> List[Dict[str, Any]]:
        """
        Find taint flows from sources to sinks.
        Enhanced to provide more detailed flow information and implement access path tracking.
        
        Returns:
            List of dictionaries containing taint flows
        """
        taint_flows = []
        
        # First, find sources and sinks
        sources = []
        sinks = []
        
        # Track tainted variables and their access paths
        tainted_vars = {}  # Maps variable name to its taint source and access path
        
        for node_id in self.graph.nodes():
            node_data = self.graph.nodes[node_id]
            
            if node_data.get('is_source', False):
                sources.append(node_id)
                
                # Initialize taint tracking for this source
                var_name = node_data.get('variable_name', '')
                if var_name:
                    tainted_vars[var_name] = {
                        'source': node_id,
                        'access_path': [var_name],
                        'taint_type': node_data.get('source_type', 'unknown')
                    }
                
                # Mark the node as tainted
                self.graph.nodes[node_id]['is_tainted'] = True
            
            if node_data.get('is_sink', False):
                sinks.append(node_id)
        
        logger.info(f"Found {len(sources)} sources and {len(sinks)} sinks")
        
        # For each source-sink pair, find paths
        for source in sources:
            source_data = self.graph.nodes[source]
            source_type = source_data.get('source_type', 'unknown')
            source_var_name = source_data.get('variable_name', '')
            source_method = source_data.get('method', 'unknown')
            source_param_name = source_data.get('parameter_name', 'unknown')
            
            # Extract more specific source details for implicit inputs
            if source_type == 'user_input (implicit)' or source_type == 'django_view_parameter':
                source_snippet = self._get_code_snippet(source)
                code = source_snippet.get('code', '')
                
                # Look for request.GET.get or request.POST.get patterns
                method_match = re.search(r'request\.(GET|POST|COOKIES|FILES)\.get\([\'"]([^\'"]+)[\'"]', code)
                if method_match:
                    source_method = f"request.{method_match.group(1)}.get"
                    source_param_name = method_match.group(2)
                    
                    # Update the node data with this information
                    self.graph.nodes[source]['method'] = source_method
                    self.graph.nodes[source]['parameter_name'] = source_param_name
                
                # Look for variable assignment from request
                var_match = re.search(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*request\.', code)
                if var_match and not source_var_name:
                    source_var_name = var_match.group(1)
                    self.graph.nodes[source]['variable_name'] = source_var_name
                    
                    # Add to tainted variables
                    if source_var_name:
                        tainted_vars[source_var_name] = {
                            'source': source,
                            'access_path': [source_var_name],
                            'taint_type': source_type
                        }
            
            for sink in sinks:
                sink_data = self.graph.nodes[sink]
                sink_type = sink_data.get('sink_type', 'unknown')
                
                # Skip incompatible source-sink pairs
                if not self._is_compatible_source_sink_pair(source_type, sink_type):
                    continue
                
                # Find all simple paths from source to sink
                try:
                    paths = list(nx.all_simple_paths(self.graph, source, sink, cutoff=10))
                    
                    # Check each path for taint propagation
                    for path in paths:
                        is_tainted_path = True
                        tainted_vars_in_path = set()  # Track tainted variables along the path
                        access_paths = []  # Track access paths along the path
                        
                        # Build detailed taint path with variable tracking
                        detailed_taint_path = []
                        
                        # Add source node to detailed path
                        source_snippet = self._get_code_snippet(source)
                        detailed_taint_path.append({
                            'node_id': source,
                            'action': f"User input received from {source_type}. This is the source.",
                            'variable_name': source_var_name,
                            'code_snippet': source_snippet.get('code', ''),
                            'method': source_method,
                            'parameter_name': source_param_name
                        })
                        
                        # Check each edge in the path for taint propagation
                        for i in range(len(path) - 1):
                            source_node = path[i]
                            target_node = path[i + 1]
                            
                            # Get node data
                            source_node_data = self.graph.nodes[source_node]
                            target_node_data = self.graph.nodes[target_node]
                            
                            # Check if taint is propagated through this edge
                            edge_data = self.graph.get_edge_data(source_node, target_node) or {}
                            
                            # Mark edge as propagating taint if appropriate
                            if source_node_data.get('is_tainted', False) or source_node_data.get('is_source', False):
                                # Check if target uses a variable from source
                                source_var = source_node_data.get('variable_name', '')
                                target_text = target_node_data.get('text', '')
                                
                                if source_var and source_var in target_text:
                                    edge_data['taint_propagated'] = True
                                    self.graph.add_edge(source_node, target_node, **edge_data)
                                    
                                    # Mark target as tainted
                                    self.graph.nodes[target_node]['is_tainted'] = True
                                    
                                    # If target is an assignment, track the new tainted variable
                                    if target_node_data.get('type') == 'assignment':
                                        target_var_match = re.search(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*=', target_text)
                                        if target_var_match:
                                            new_var = target_var_match.group(1)
                                            tainted_vars_in_path.add(new_var)
                                            
                                            # Add to tainted variables dictionary
                                            if source_var in tainted_vars:
                                                tainted_vars[new_var] = {
                                                    'source': tainted_vars[source_var]['source'],
                                                    'access_path': [new_var],
                                                    'taint_type': tainted_vars[source_var]['taint_type']
                                                }
                            
                            if not edge_data.get('taint_propagated', False):
                                # Try to find implicit taint propagation
                                if not self._check_implicit_taint_propagation(source_node, target_node, tainted_vars):
                                    is_tainted_path = False
                                    break
                            
                            # Track tainted variables and their access paths
                            var_name = edge_data.get('variable_name', '')
                            if var_name:
                                tainted_vars_in_path.add(var_name)
                                
                                # Update access path tracking
                                if var_name in tainted_vars:
                                    # If this is a field access, append to the access path
                                    if edge_data.get('field_access', False):
                                        field_name = edge_data.get('field_name', '')
                                        if field_name:
                                            new_path = tainted_vars[var_name]['access_path'] + [field_name]
                                            access_paths.append('.'.join(new_path))
                                    else:
                                        access_paths.append('.'.join(tainted_vars[var_name]['access_path']))
                            
                            # Extract variable name from target node if available
                            if not var_name and 'variable_name' in target_node_data:
                                var_name = target_node_data['variable_name']
                                tainted_vars_in_path.add(var_name)
                            
                            # Add intermediate node to detailed path
                            node_type = target_node_data.get('type', 'unknown')
                            action = "Intermediate step"
                            if node_type == 'assignment':
                                action = f"Tainted value assigned to local variable '{var_name}'."
                            elif node_type == 'call_expression':
                                action = f"Function call: {target_node_data.get('function_name', 'unknown')}"
                                if target_node_data.get('is_sink', False):
                                    action = f"Tainted variable '{var_name}' used in {sink_type}. This is the sink."
                            
                            target_snippet = self._get_code_snippet(target_node)
                            detailed_taint_path.append({
                                'node_id': target_node,
                                'action': action,
                                'variable_name': var_name,
                                'code_snippet': target_snippet.get('code', ''),
                                'node_type': node_type
                            })
                        
                        # If this is a valid tainted path
                        if is_tainted_path:
                            # Update the last node in the detailed path to indicate it's a sink
                            if detailed_taint_path:
                                if not "This is the sink" in detailed_taint_path[-1]['action']:
                                    detailed_taint_path[-1]['action'] = f"Tainted data used in {sink_type}. This is the sink."
                            
                            # Get code snippets for each node in the path
                            path_snippets = []
                            for node_id in path:
                                snippet = self._get_code_snippet(node_id)
                                path_snippets.append({
                                    'node_id': node_id,
                                    'snippet': snippet,
                                    'node_type': self.graph.nodes[node_id].get('type', 'unknown'),
                                    'function_name': self.graph.nodes[node_id].get('function_name', ''),
                                    'is_source': self.graph.nodes[node_id].get('is_source', False),
                                    'is_sink': self.graph.nodes[node_id].get('is_sink', False),
                                    'code': snippet.get('code', ''),
                                    'context_before': snippet.get('context_before', ''),
                                    'context_after': snippet.get('context_after', '')
                                })
                            
                            # Extract source details
                            source_details = {
                                'method': source_method if source_method != 'unknown' else self._extract_method_from_node(source),
                                'parameter_name': source_param_name if source_param_name != 'unknown' else self._extract_param_from_node(source)
                            }
                            
                            # Extract sink details
                            sink_details = {
                                'method': sink_data.get('method', 'unknown'),
                                'context_variables': self._extract_template_context_variables(sink) if sink_type == 'template_rendering' else []
                            }
                            
                            # Create flow record with enhanced information
                            flow_record = {
                                'source': source,
                                'source_type': source_type,
                                'source_function': source_data.get('function_name', ''),
                                'source_snippet': self._get_code_snippet(source),
                                'source_details': source_details,
                                'sink': sink,
                                'sink_type': sink_type,
                                'sink_function': sink_data.get('function_name', ''),
                                'sink_snippet': self._get_code_snippet(sink),
                                'sink_details': sink_details,
                                'path': path,
                                'taint_path': detailed_taint_path,  # Detailed taint path with variables
                                'path_snippets': path_snippets,
                                'length': len(path),
                                'tainted_variables': list(tainted_vars_in_path),
                                'access_paths': access_paths,
                                'vulnerability_type': self._determine_vulnerability_type(sink),
                                'confidence': self._calculate_path_confidence(path),
                                'description': self._generate_vulnerability_description(source, sink),
                                'recommendations': self._generate_fix_recommendations(self._determine_vulnerability_type(sink))
                            }
                            
                            # Check path feasibility
                            flow_record['is_feasible'] = self._check_path_feasibility(path)
                            
                            taint_flows.append(flow_record)
                except nx.NetworkXNoPath:
                    continue
                except Exception as e:
                    logger.error(f"Error finding path from {source} to {sink}: {str(e)}")
        
        # Add framework-specific vulnerabilities
        self._detect_framework_specific_vulnerabilities(taint_flows)
        
        # Try to integrate Semgrep findings if available
        self._integrate_semgrep_findings(taint_flows)
        
        return taint_flows
    
    def _extract_method_from_node(self, node_id: str) -> str:
        """Extract method name from node data or code snippet."""
        node_data = self.graph.nodes[node_id]
        code = self._get_code_snippet(node_id).get('code', '')
        
        # Look for common patterns like request.GET.get or request.POST.get
        method_match = re.search(r'request\.(GET|POST|COOKIES|FILES)\.get', code)
        if method_match:
            return f"request.{method_match.group(1)}.get"
        
        return node_data.get('function_name', 'unknown')
    
    def _extract_param_from_node(self, node_id: str) -> str:
        """Extract parameter name from node data or code snippet."""
        code = self._get_code_snippet(node_id).get('code', '')
        
        # Look for parameter in get() call
        param_match = re.search(r'get\([\'"]([^\'"]+)[\'"]', code)
        if param_match:
            return param_match.group(1)
        
        return 'unknown'
    
    def _extract_template_context(self, node_id: str, code_snippet: Dict[str, str]) -> Dict[str, Any]:
        """
        Extract information about template context from a render call.
        
        Args:
            node_id: The ID of the node
            code_snippet: Code snippet dictionary
            
        Returns:
            Dictionary with template context information
        """
        template_context = {
            'template_name': 'unknown',
            'context_variables': []
        }
        
        # Check the code snippet for render call patterns
        code = code_snippet.get('code', '')
        
        # Look for render call with template name
        render_match = re.search(r'render\([^,]+,[\'"]([^\'"]+)[\'"]', code)
        if render_match:
            template_context['template_name'] = render_match.group(1)
        
        # Look for context dictionary
        context_match = re.search(r'render\([^,]+,[^,]+,\s*({[^}]+})', code)
        if context_match:
            context_dict_str = context_match.group(1)
            # Extract variable names from context dictionary
            var_matches = re.findall(r'[\'"]([^\'"]+)[\'"]\s*:\s*([^,}]+)', context_dict_str)
            for var_name, var_value in var_matches:
                template_context['context_variables'].append({
                    'name': var_name,
                    'value': var_value.strip()
                })
        
        return template_context
    
    def _extract_command_execution_details(self, node_id: str, code_snippet: Dict[str, str]) -> Dict[str, Any]:
        """
        Extract information about command execution from a node.
        
        Args:
            node_id: The ID of the node
            code_snippet: Code snippet dictionary
            
        Returns:
            Dictionary with command execution details
        """
        command_details = {
            'function': 'unknown',
            'command': 'unknown',
            'shell': False,
            'uses_user_input': False
        }
        
        # Check the code snippet for command execution patterns
        code = code_snippet.get('code', '')
        
        # Look for subprocess.check_output
        check_output_match = re.search(r'subprocess\.check_output\(([^)]+)\)', code)
        if check_output_match:
            command_details['function'] = 'subprocess.check_output'
            command_details['command'] = check_output_match.group(1).strip()
            command_details['shell'] = True  # subprocess.check_output always uses shell
            command_details['uses_user_input'] = any(param in command_details['command'] for param in ['request.', 'form.', 'GET', 'POST'])
        
        # Look for os.system
        system_match = re.search(r'os\.system\(([^)]+)\)', code)
        if system_match:
            command_details['function'] = 'os.system'
            command_details['command'] = system_match.group(1).strip()
            command_details['shell'] = True  # os.system always uses shell
            command_details['uses_user_input'] = any(param in command_details['command'] for param in ['request.', 'form.', 'GET', 'POST'])
        
        # Look for subprocess.Popen
        popen_match = re.search(r'subprocess\.Popen\(([^)]+)\)', code)
        if popen_match:
            command_details['function'] = 'subprocess.Popen'
            command_details['command'] = popen_match.group(1).strip()
            command_details['shell'] = 'shell=True' in command_details['command']
            command_details['uses_user_input'] = any(param in command_details['command'] for param in ['request.', 'form.', 'GET', 'POST'])
        
        return command_details
    
    def _extract_file_operation_details(self, node_id: str, code_snippet: Dict[str, str]) -> Dict[str, Any]:
        """
        Extract information about file operations from a node.
        
        Args:
            node_id: The ID of the node
            code_snippet: Code snippet dictionary
            
        Returns:
            Dictionary with file operation details
        """
        file_details = {
            'function': 'unknown',
            'path': 'unknown',
            'mode': 'unknown',
            'uses_user_input': False
        }
        
        # Check the code snippet for file operation patterns
        code = code_snippet.get('code', '')
        
        # Look for open() calls
        open_match = re.search(r'open\(([^,)]+)(?:,\s*[\'"]([^\'"]+)[\'"])?\)', code)
        if open_match:
            file_details['function'] = 'open'
            file_details['path'] = open_match.group(1).strip()
            file_details['mode'] = open_match.group(2) if open_match.group(2) else 'r'
            file_details['uses_user_input'] = any(param in file_details['path'] for param in ['request.', 'form.', 'GET', 'POST'])
        
        return file_details

    def _get_code_snippet(self, node_id: str) -> Dict[str, str]:
        """
        Get a code snippet for a node with context.
        
        Args:
            node_id: The ID of the node
            
        Returns:
            Dictionary with code snippet and context
        """
        node_data = self.graph.nodes[node_id]
        
        snippet = {
            'code': '',
            'context_before': '',
            'context_after': '',
            'file_path': '',
            'line_number': 0
        }
        
        if 'file_path' in node_data and 'start' in node_data and node_data['file_path'] != 'external':
            file_path = node_data['file_path']
            snippet['file_path'] = file_path
            
            start_line = node_data['start'][0] if isinstance(node_data['start'], tuple) else 0
            snippet['line_number'] = start_line + 1  # Convert to 1-indexed for display
            
            end_line = node_data['end'][0] if 'end' in node_data and isinstance(node_data['end'], tuple) else start_line + 1
            
            # Try to read the file and extract the code snippet with context
            try:
                with open(file_path, 'r') as f:
                    lines = f.readlines()
                    
                    # Get context before (up to 3 lines)
                    context_start = max(0, start_line - 3)
                    snippet['context_before'] = ''.join(lines[context_start:start_line])
                    
                    # Get the actual code snippet
                    snippet['code'] = ''.join(lines[start_line:end_line+1])
                    
                    # Get context after (up to 3 lines)
                    context_end = min(len(lines), end_line + 4)
                    snippet['context_after'] = ''.join(lines[end_line+1:context_end])
            except Exception as e:
                logger.debug(f"Could not read file for code snippet: {str(e)}")
        
        return snippet
        
    def _create_vulnerability_description(self, source: str, sink: str, source_type: str, 
                                         sink_type: str, vuln_type: str, path: List[str],
                                         is_sanitized: bool, confidence: str) -> str:
        """
        Create a detailed description of the vulnerability for LLM analysis.
        
        Args:
            source: Source node ID
            sink: Sink node ID
            source_type: Type of the source
            sink_type: Type of the sink
            vuln_type: Type of vulnerability
            path: Path from source to sink
            is_sanitized: Whether the path is sanitized
            confidence: Confidence level
            
        Returns:
            A detailed description of the vulnerability
        """
        # Get readable names
        source_name = source.split('.')[-1] if '.' in source else source
        sink_name = sink.split('.')[-1] if '.' in sink else sink
        
        # Create base description
        description = f"A potential {vuln_type.replace('_', ' ')} vulnerability was detected "
        description += f"with {confidence} confidence. "
        
        # Add source information
        description += f"User input from a {source_type} source ({source_name}) "
        
        # Add path information
        if len(path) > 2:
            description += f"flows through {len(path)-2} intermediate steps "
        
        # Add sink information
        description += f"to a {sink_type} sink ({sink_name}) without proper validation. "
        
        # Add sanitization information
        if is_sanitized:
            description += "Some form of sanitization was detected, but it may not be sufficient. "
        else:
            description += "No sanitization was detected in the data flow path. "
        
        # Add vulnerability-specific details
        if vuln_type == 'sql_injection':
            description += "This could allow an attacker to execute arbitrary SQL commands on the database. "
        elif vuln_type == 'xss':
            description += "This could allow an attacker to inject malicious scripts that execute in users' browsers. "
        elif vuln_type == 'command_injection':
            description += "This could allow an attacker to execute arbitrary system commands on the server. "
        elif vuln_type == 'path_traversal':
            description += "This could allow an attacker to access files outside the intended directory. "
        elif vuln_type == 'deserialization':
            description += "This could allow an attacker to execute arbitrary code during deserialization. "
        
        return description
        
    def _generate_fix_recommendations(self, vuln_type: str) -> List[Dict[str, str]]:
        """
        Generate fix recommendations based on vulnerability type.
        
        Args:
            vuln_type: Type of vulnerability
            
        Returns:
            List of recommendation dictionaries
        """
        recommendations = []
        
        if vuln_type == 'sql_injection':
            recommendations.append({
                'title': 'Use parameterized queries',
                'description': 'Replace string concatenation with parameterized queries to prevent SQL injection.',
                'code_example': "cursor.execute('SELECT * FROM users WHERE username = %s', [username])"
            })
            recommendations.append({
                'title': 'Use ORM methods',
                'description': 'Use Django ORM methods like filter() instead of raw() when possible.',
                'code_example': "User.objects.filter(username=username) # Instead of User.objects.raw(f'SELECT * FROM users WHERE username=\"{username}\"')"
            })
            
        elif vuln_type == 'xss':
            recommendations.append({
                'title': 'Use template escaping',
                'description': 'Ensure that user input is properly escaped in templates.',
                'code_example': "{{ user_input|escape }} <!-- In Django templates -->"
            })
            recommendations.append({
                'title': 'Use HTML escape functions',
                'description': 'Use HTML escaping functions when building HTML dynamically.',
                'code_example': "from django.utils.html import escape\nsafe_html = escape(user_input)"
            })
            
        elif vuln_type == 'command_injection':
            recommendations.append({
                'title': 'Use subprocess with shell=False',
                'description': 'Use subprocess module with shell=False and pass arguments as a list.',
                'code_example': "import subprocess\nsubprocess.run(['ping', address], shell=False)"
            })
            recommendations.append({
                'title': 'Validate command input',
                'description': 'Validate and sanitize user input before using it in commands.',
                'code_example': "import shlex\nsafe_args = shlex.quote(user_input)\n# Then use safe_args"
            })
            
        elif vuln_type == 'path_traversal':
            recommendations.append({
                'title': 'Validate file paths',
                'description': 'Validate file paths to ensure they are within allowed directories.',
                'code_example': "import os\nfrom pathlib import Path\n\ndef is_safe_path(basedir, path):\n    return os.path.abspath(path).startswith(basedir)"
            })
            recommendations.append({
                'title': 'Use safe file operations',
                'description': 'Use libraries that handle file operations safely.',
                'code_example': "from django.core.files.storage import default_storage\ndefault_storage.open(file_path, 'r')"
            })
            
        elif vuln_type == 'deserialization':
            recommendations.append({
                'title': 'Avoid unsafe deserialization',
                'description': 'Avoid using pickle or other unsafe deserialization methods.',
                'code_example': "# Use JSON instead of pickle\nimport json\ndata = json.loads(user_input)"
            })
            recommendations.append({
                'title': 'Validate before deserializing',
                'description': 'Validate and sanitize input before deserializing.',
                'code_example': "# Validate input structure before deserializing\ndef is_valid_json_structure(data):\n    try:\n        parsed = json.loads(data)\n        return 'expected_field' in parsed\n    except:\n        return False"
            })
        
        # Add general recommendations
        recommendations.append({
            'title': 'Input validation',
            'description': 'Always validate user input according to expected format and content.',
            'code_example': "def validate_input(user_input):\n    # Implement validation logic\n    return is_valid, sanitized_input"
        })
        
        return recommendations 

    def to_dict(self) -> Dict[str, List[Dict[str, Any]]]:
        """
        Convert the call graph to a dictionary for JSON serialization.
        Enhanced to include detailed taint flow information.
        
        Returns:
            Dictionary representation of the call graph
        """
        nodes = []
        edges = []
        taint_flows = []
        
        # Add nodes
        for node_id, node_data in self.graph.nodes(data=True):
            # Skip nodes without a file path (likely external library nodes)
            if 'file_path' not in node_data or node_data['file_path'] == 'external':
                continue
                
            node_dict = {
                'id': node_id,
                'type': node_data.get('type', 'unknown'),
                'file_path': node_data.get('file_path', ''),
                'function_name': node_data.get('function_name', ''),
                'is_source': node_data.get('is_source', False),
                'is_sink': node_data.get('is_sink', False),
                'is_sanitizer': node_data.get('is_sanitizer', False),
                'is_validator': node_data.get('is_validator', False),
                'is_tainted': node_data.get('is_tainted', False),
                'source_type': node_data.get('source_type', ''),
                'sink_type': node_data.get('sink_type', ''),
                'vulnerability_type': node_data.get('vulnerability_type', ''),
                'line': node_data.get('line', 0),
                'column': node_data.get('column', 0),
                'variable_name': node_data.get('variable_name', '')
            }
            
            # Add code snippet if available
            if 'code_snippet' in node_data:
                node_dict['code_snippet'] = node_data['code_snippet']
            else:
                # Try to get code snippet
                snippet = self._get_code_snippet(node_id)
                if snippet.get('code'):
                    node_dict['code_snippet'] = snippet
            
            nodes.append(node_dict)
        
        # Add edges
        for source, target, edge_data in self.graph.edges(data=True):
            edge_dict = {
                'source': source,
                'target': target,
                'type': edge_data.get('type', 'unknown'),
                'taint_propagated': edge_data.get('taint_propagated', False),
                'variable_name': edge_data.get('variable_name', ''),
                'field_name': edge_data.get('field_name', ''),
                'field_access': edge_data.get('field_access', False),
                'tainted_args': edge_data.get('tainted_args', []),
                'shared_variables': edge_data.get('shared_variables', [])
            }
            edges.append(edge_dict)
        
        # Add taint flows
        taint_flows_data = self.find_taint_flows()
        for flow in taint_flows_data:
            # Extract source details
            source_details = {
                'id': flow['source'],
                'type': flow.get('source_type', ''),
                'function': flow.get('source_function', ''),
                'method': flow.get('source_details', {}).get('method', 'unknown'),
                'parameter_name': flow.get('source_details', {}).get('parameter_name', 'unknown')
            }
            
            # Add source code snippet
            if 'source_snippet' in flow and flow['source_snippet'].get('code'):
                source_details['code_snippet'] = flow['source_snippet']
            
            # Extract sink details
            sink_details = {
                'id': flow['sink'],
                'type': flow.get('sink_type', ''),
                'function': flow.get('sink_function', ''),
                'method': flow.get('sink_details', {}).get('method', 'unknown'),
                'context_variables': flow.get('sink_details', {}).get('context_variables', [])
            }
            
            # Add sink code snippet
            if 'sink_snippet' in flow and flow['sink_snippet'].get('code'):
                sink_details['code_snippet'] = flow['sink_snippet']
            
            # Create flow dictionary
            flow_dict = {
                'id': f"flow_{len(taint_flows)}",
                'vulnerability_type': flow.get('vulnerability_type', 'unknown'),
                'confidence': flow.get('confidence', 'medium'),
                'source': source_details,
                'sink': sink_details,
                'path': flow.get('path', []),
                'taint_path': flow.get('taint_path', []),  # Include detailed taint path
                'tainted_variables': flow.get('tainted_variables', []),
                'access_paths': flow.get('access_paths', []),
                'is_feasible': flow.get('is_feasible', True),
                'description': flow.get('description', ''),
                'recommendations': flow.get('recommendations', [])
            }
            
            taint_flows.append(flow_dict)
        
        return {
            'nodes': nodes,
            'edges': edges,
            'taint_flows': taint_flows
        }

    def to_json(self, output_file: str):
        """
        Convert the graph to JSON and write to a file.
        Enhanced to include taint flows.
        
        Args:
            output_file: Path to the output file
        """
        # Convert the graph to a dictionary
        graph_dict = self.to_dict()
        
        # Find taint flows
        taint_flows = self.find_taint_flows()
        
        # Add taint flows to the dictionary
        graph_dict['taint_flows'] = taint_flows
        
        # Add metadata
        graph_dict['metadata'] = {
            'nodes_count': len(graph_dict['nodes']),
            'edges_count': len(graph_dict['edges']),
            'taint_flows_count': len(taint_flows),
            'generated_at': datetime.datetime.now().isoformat(),
            'version': '2.0.0'  # Updated version to reflect enhanced format
        }
        
        # Write to file
        with open(output_file, 'w') as f:
            json.dump(graph_dict, f, indent=2)
            
        logger.info(f"Wrote call graph with {len(graph_dict['nodes'])} nodes, {len(graph_dict['edges'])} edges, and {len(taint_flows)} taint flows to {output_file}")
        
        return graph_dict

    def save_to_file(self, output_path: str):
        """Save the call graph to a file in JSON format."""
        import json
        graph_dict = self.to_dict()
        with open(output_path, 'w') as f:
            json.dump(graph_dict, f, indent=2)
            
        logger.info(f"Call graph saved to {output_path}")

    def analyze_vulnerability_impact(self, taint_flow: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze the impact of a vulnerability using program slicing.
        
        Args:
            taint_flow: A dictionary representing a taint flow with source, sink, and path
            
        Returns:
            A dictionary with impact analysis results
        """
        logger.info(f"Analyzing impact of vulnerability: {taint_flow['vulnerability_type']}")
        
        # Extract source and sink information
        source = taint_flow['source']
        sink = taint_flow['sink']
        
        # Find the file path for the vulnerability
        file_path = None
        if self.graph.has_node(source):
            file_path = self.graph.nodes[source].get('file_path')
        elif self.graph.has_node(sink):
            file_path = self.graph.nodes[sink].get('file_path')
        
        if not file_path or file_path == 'external':
            logger.warning(f"Could not determine file path for vulnerability: {source} -> {sink}")
            return {
                'error': 'Could not determine file path for vulnerability',
                'source': source,
                'sink': sink
            }
        
        # Find the corresponding CFG
        cfg = None
        for path, cfg_graph in self.control_flow_graphs.items():
            if path == file_path:
                cfg = cfg_graph
                break
        
        if not cfg:
            logger.warning(f"Could not find CFG for file: {file_path}")
            return {
                'error': 'Could not find CFG for file',
                'file_path': file_path
            }
        
        # Find the corresponding CFG nodes for the source and sink
        source_cfg_node = None
        sink_cfg_node = None
        
        for node_id, data in cfg.nodes(data=True):
            # Match based on file path and position
            if self.graph.has_node(source):
                source_data = self.graph.nodes[source]
                if (data.get('file_path') == source_data.get('file_path') and
                    data.get('start_point') == source_data.get('start')):
                    source_cfg_node = node_id
            
            if self.graph.has_node(sink):
                sink_data = self.graph.nodes[sink]
                if (data.get('file_path') == sink_data.get('file_path') and
                    data.get('start_point') == sink_data.get('start')):
                    sink_cfg_node = node_id
        
        if not source_cfg_node or not sink_cfg_node:
            logger.warning(f"Could not find CFG nodes for source/sink: {source} -> {sink}")
            
            # Try to find nodes based on taint information
            for node_id, data in cfg.nodes(data=True):
                if data.get('is_source') and not source_cfg_node:
                    source_cfg_node = node_id
                if data.get('is_sink') and not sink_cfg_node:
                    sink_cfg_node = node_id
            
            if not source_cfg_node or not sink_cfg_node:
                return {
                    'error': 'Could not find CFG nodes for source/sink',
                    'source': source,
                    'sink': sink
                }
        
        # Find a path between source and sink in the CFG
        try:
            cfg_path = nx.shortest_path(cfg, source_cfg_node, sink_cfg_node)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            logger.warning(f"No path found in CFG between source and sink: {source_cfg_node} -> {sink_cfg_node}")
            cfg_path = [source_cfg_node, sink_cfg_node]  # Use just the endpoints
        
        # Use the CFG builder to analyze the vulnerability impact
        impact_analysis = self.cfg_builder.analyze_vulnerability_impact(cfg_path)
        
        # Add call graph information to the impact analysis
        impact_analysis['call_graph_source'] = source
        impact_analysis['call_graph_sink'] = sink
        impact_analysis['vulnerability_type'] = taint_flow['vulnerability_type']
        impact_analysis['confidence'] = taint_flow.get('confidence', 'medium')
        
        # Find affected functions
        affected_functions = set()
        critical_slice = set()
        
        if 'critical_slice' in impact_analysis:
            critical_slice = impact_analysis['critical_slice']
            
            # Map CFG nodes to functions
            for node in critical_slice:
                node_data = cfg.nodes[node]
                file_path = node_data.get('file_path')
                start_point = node_data.get('start_point')
                
                # Find the corresponding function in the call graph
                for func_id in self.graph.nodes():
                    func_data = self.graph.nodes[func_id]
                    if (func_data.get('file_path') == file_path and
                        func_data.get('start') == start_point):
                        affected_functions.add(func_id)
        
        impact_analysis['affected_functions'] = list(affected_functions)
        
        # Generate fix recommendations
        fix_recommendations = []
        
        vuln_type = taint_flow['vulnerability_type']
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
                'example': "import shlex\nsafe_args = shlex.quote(user_input)\nsubprocess.run(['ping', address], shell=False)"
            })
        elif vuln_type == 'path_traversal':
            fix_recommendations.append({
                'type': 'validation',
                'description': 'Validate file paths to prevent directory traversal',
                'example': "import os\nfrom pathlib import Path\n\ndef is_safe_path(basedir, path):\n    return os.path.abspath(path).startswith(basedir)"
            })
        
        impact_analysis['fix_recommendations'] = fix_recommendations
        
        logger.info(f"Completed vulnerability impact analysis for {source} -> {sink}")
        return impact_analysis

    def analyze_all_vulnerabilities(self) -> List[Dict[str, Any]]:
        """
        Analyze the impact of all detected vulnerabilities.
        
        Returns:
            A list of dictionaries with impact analysis results for each vulnerability
        """
        logger.info("Analyzing impact of all detected vulnerabilities...")
        
        # Find all taint flows
        taint_flows = self.find_taint_flows()
        
        # Analyze each taint flow
        impact_analyses = []
        
        for taint_flow in taint_flows:
            impact = self.analyze_vulnerability_impact(taint_flow)
            impact_analyses.append(impact)
        
        logger.info(f"Completed impact analysis for {len(impact_analyses)} vulnerabilities")
        return impact_analyses 

    def _detect_framework_specific_vulnerabilities(self, taint_flows: List[Dict[str, Any]]):
        """
        Detect framework-specific vulnerabilities and add them to taint_flows.
        Enhanced to provide more detailed information about implicit sources and sinks.
        """
        # Django-specific vulnerability patterns
        for node_id in self.graph.nodes():
            node_str = str(node_id).lower()
            node_data = self.graph.nodes[node_id]
            
            # Get code snippet for this node
            code_snippet = self._get_code_snippet(node_id)
            
            # Check for SQL injection in Django views
            if 'views' in node_str and ('raw' in node_str or 'execute' in node_str or 'extra' in node_str):
                # Extract request parameter information if available
                request_param = self._extract_request_parameter_info(node_id, code_snippet)
                
                # This is a view that might have SQL injection
                taint_flows.append({
                    'source': 'user_input (implicit)',
                    'source_type': 'django_view_parameter',
                    'source_details': request_param,
                    'sink': node_id,
                    'sink_type': 'sql_operation',
                    'sink_snippet': code_snippet,
                    'vulnerability_type': 'sql_injection',
                    'path': [node_id],
                    'length': 1,
                    'confidence': 'high',
                    'framework_specific': True,
                    'description': f"A potential SQL injection vulnerability was detected in a Django view. "
                                  f"User input from a request parameter is used in a raw SQL query without proper sanitization. "
                                  f"This could allow an attacker to execute arbitrary SQL commands on the database.",
                    'recommendations': self._generate_fix_recommendations('sql_injection')
                })
                logger.info(f"Found potential SQL injection in Django view: {node_id}")
            
            # Check for XSS in Django templates
            if 'views' in node_str and ('render' in node_str) and not ('escape' in node_str or 'safe' in node_str):
                # Extract template context information
                template_context = self._extract_template_context(node_id, code_snippet)
                
                # This is a view that might have XSS
                taint_flows.append({
                    'source': 'user_input (implicit)',
                    'source_type': 'django_view_parameter',
                    'source_details': request_param if 'request_param' in locals() else self._extract_request_parameter_info(node_id, code_snippet),
                    'sink': node_id,
                    'sink_type': 'template_rendering',
                    'sink_snippet': code_snippet,
                    'sink_details': template_context,
                    'vulnerability_type': 'xss',
                    'path': [node_id],
                    'length': 1,
                    'confidence': 'medium',
                    'framework_specific': True,
                    'description': f"A potential cross-site scripting (XSS) vulnerability was detected in a Django view. "
                                  f"User input may be rendered in a template without proper escaping. "
                                  f"This could allow an attacker to inject malicious scripts that execute in users' browsers.",
                    'recommendations': self._generate_fix_recommendations('xss')
                })
                logger.info(f"Found potential XSS in Django view: {node_id}")
            
            # Check for command injection
            if 'views' in node_str and ('subprocess' in node_str or 'os.system' in node_str or 'popen' in node_str):
                # Extract command execution details
                command_details = self._extract_command_execution_details(node_id, code_snippet)
                
                # This is a view that might have command injection
                taint_flows.append({
                    'source': 'user_input (implicit)',
                    'source_type': 'django_view_parameter',
                    'source_details': request_param if 'request_param' in locals() else self._extract_request_parameter_info(node_id, code_snippet),
                    'sink': node_id,
                    'sink_type': 'command_execution',
                    'sink_snippet': code_snippet,
                    'sink_details': command_details,
                    'vulnerability_type': 'command_injection',
                    'path': [node_id],
                    'length': 1,
                    'confidence': 'high',
                    'framework_specific': True,
                    'description': f"A potential command injection vulnerability was detected in a Django view. "
                                  f"User input is used in a command execution function without proper validation. "
                                  f"This could allow an attacker to execute arbitrary system commands on the server.",
                    'recommendations': self._generate_fix_recommendations('command_injection')
                })
                logger.info(f"Found potential command injection in Django view: {node_id}")
            
            # Check for path traversal
            if 'views' in node_str and ('open(' in node_str or 'file(' in node_str):
                # Extract file operation details
                file_details = self._extract_file_operation_details(node_id, code_snippet)
                
                # This is a view that might have path traversal
                taint_flows.append({
                    'source': 'user_input (implicit)',
                    'source_type': 'django_view_parameter',
                    'source_details': request_param if 'request_param' in locals() else self._extract_request_parameter_info(node_id, code_snippet),
                    'sink': node_id,
                    'sink_type': 'file_operation',
                    'sink_snippet': code_snippet,
                    'sink_details': file_details,
                    'vulnerability_type': 'path_traversal',
                    'path': [node_id],
                    'length': 1,
                    'confidence': 'high',
                    'framework_specific': True,
                    'description': f"A potential path traversal vulnerability was detected in a Django view. "
                                  f"User input is used in a file operation without proper path validation. "
                                  f"This could allow an attacker to access files outside the intended directory.",
                    'recommendations': self._generate_fix_recommendations('path_traversal')
                })
                logger.info(f"Found potential path traversal in Django view: {node_id}")
    
    def _extract_request_parameter_info(self, node_id: str, code_snippet: Dict[str, str]) -> Dict[str, Any]:
        """
        Extract information about request parameters from a node.
        
        Args:
            node_id: The ID of the node
            code_snippet: Code snippet dictionary
            
        Returns:
            Dictionary with request parameter information
        """
        request_param = {
            'method': 'unknown',
            'parameter_name': 'unknown',
            'is_direct_access': False
        }
        
        # Check the code snippet for request parameter access patterns
        code = code_snippet.get('code', '') + code_snippet.get('context_before', '') + code_snippet.get('context_after', '')
        
        # Look for GET parameters
        get_match = re.search(r'request\.GET\.get\([\'"]([^\'"]+)[\'"]', code)
        if get_match:
            request_param['method'] = 'GET'
            request_param['parameter_name'] = get_match.group(1)
            request_param['is_direct_access'] = True
        
        # Look for POST parameters
        post_match = re.search(r'request\.POST\.get\([\'"]([^\'"]+)[\'"]', code)
        if post_match:
            request_param['method'] = 'POST'
            request_param['parameter_name'] = post_match.group(1)
            request_param['is_direct_access'] = True
        
        # Look for direct dictionary access
        direct_get_match = re.search(r'request\.GET\[[\'"]([^\'"]+)[\'"]\]', code)
        if direct_get_match:
            request_param['method'] = 'GET'
            request_param['parameter_name'] = direct_get_match.group(1)
            request_param['is_direct_access'] = True
        
        direct_post_match = re.search(r'request\.POST\[[\'"]([^\'"]+)[\'"]\]', code)
        if direct_post_match:
            request_param['method'] = 'POST'
            request_param['parameter_name'] = direct_post_match.group(1)
            request_param['is_direct_access'] = True
        
        # Check for form data
        form_match = re.search(r'form\.cleaned_data\[[\'"]([^\'"]+)[\'"]\]', code)
        if form_match:
            request_param['method'] = 'FORM'
            request_param['parameter_name'] = form_match.group(1)
            request_param['is_direct_access'] = True
        
        return request_param
    
    def _extract_template_context(self, node_id: str, code_snippet: Dict[str, str]) -> Dict[str, Any]:
        """
        Extract information about template context from a render call.
        
        Args:
            node_id: The ID of the node
            code_snippet: Code snippet dictionary
            
        Returns:
            Dictionary with template context information
        """
        template_context = {
            'template_name': 'unknown',
            'context_variables': []
        }
        
        # Check the code snippet for render call patterns
        code = code_snippet.get('code', '')
        
        # Look for render call with template name
        render_match = re.search(r'render\([^,]+,[\'"]([^\'"]+)[\'"]', code)
        if render_match:
            template_context['template_name'] = render_match.group(1)
        
        # Look for context dictionary
        context_match = re.search(r'render\([^,]+,[^,]+,\s*({[^}]+})', code)
        if context_match:
            context_dict_str = context_match.group(1)
            # Extract variable names from context dictionary
            var_matches = re.findall(r'[\'"]([^\'"]+)[\'"]\s*:\s*([^,}]+)', context_dict_str)
            for var_name, var_value in var_matches:
                template_context['context_variables'].append({
                    'name': var_name,
                    'value': var_value.strip()
                })
        
        return template_context
    
    def _extract_command_execution_details(self, node_id: str, code_snippet: Dict[str, str]) -> Dict[str, Any]:
        """
        Extract information about command execution from a node.
        
        Args:
            node_id: The ID of the node
            code_snippet: Code snippet dictionary
            
        Returns:
            Dictionary with command execution details
        """
        command_details = {
            'function': 'unknown',
            'command': 'unknown',
            'shell': False,
            'uses_user_input': False
        }
        
        # Check the code snippet for command execution patterns
        code = code_snippet.get('code', '')
        
        # Look for subprocess.check_output
        check_output_match = re.search(r'subprocess\.check_output\(([^)]+)\)', code)
        if check_output_match:
            command_details['function'] = 'subprocess.check_output'
            command_details['command'] = check_output_match.group(1).strip()
            command_details['shell'] = True  # subprocess.check_output always uses shell
            command_details['uses_user_input'] = any(param in command_details['command'] for param in ['request.', 'form.', 'GET', 'POST'])
        
        # Look for os.system
        system_match = re.search(r'os\.system\(([^)]+)\)', code)
        if system_match:
            command_details['function'] = 'os.system'
            command_details['command'] = system_match.group(1).strip()
            command_details['shell'] = True  # os.system always uses shell
            command_details['uses_user_input'] = any(param in command_details['command'] for param in ['request.', 'form.', 'GET', 'POST'])
        
        # Look for subprocess.Popen
        popen_match = re.search(r'subprocess\.Popen\(([^)]+)\)', code)
        if popen_match:
            command_details['function'] = 'subprocess.Popen'
            command_details['command'] = popen_match.group(1).strip()
            command_details['shell'] = 'shell=True' in command_details['command']
            command_details['uses_user_input'] = any(param in command_details['command'] for param in ['request.', 'form.', 'GET', 'POST'])
        
        return command_details
    
    def _extract_file_operation_details(self, node_id: str, code_snippet: Dict[str, str]) -> Dict[str, Any]:
        """
        Extract information about file operations from a node.
        
        Args:
            node_id: The ID of the node
            code_snippet: Code snippet dictionary
            
        Returns:
            Dictionary with file operation details
        """
        file_details = {
            'function': 'unknown',
            'path': 'unknown',
            'mode': 'unknown',
            'uses_user_input': False
        }
        
        # Check the code snippet for file operation patterns
        code = code_snippet.get('code', '')
        
        # Look for open() calls
        open_match = re.search(r'open\(([^,)]+)(?:,\s*[\'"]([^\'"]+)[\'"])?\)', code)
        if open_match:
            file_details['function'] = 'open'
            file_details['path'] = open_match.group(1).strip()
            file_details['mode'] = open_match.group(2) if open_match.group(2) else 'r'
            file_details['uses_user_input'] = any(param in file_details['path'] for param in ['request.', 'form.', 'GET', 'POST'])
        
        return file_details

    def _check_implicit_taint_propagation(self, source_node: str, target_node: str, tainted_vars: Dict[str, Dict]) -> bool:
        """
        Check for implicit taint propagation between nodes that isn't captured by explicit edges.
        
        Args:
            source_node: Source node ID
            target_node: Target node ID
            tainted_vars: Dictionary of tainted variables and their access paths
            
        Returns:
            True if taint is implicitly propagated, False otherwise
        """
        source_data = self.graph.nodes[source_node]
        target_data = self.graph.nodes[target_node]
        
        # Check for variable usage overlap
        source_vars_used = source_data.get('variables_used', set())
        target_vars_used = target_data.get('variables_used', set())
        
        # Check if any tainted variable is used in both nodes
        for var_name in tainted_vars:
            if var_name in source_vars_used and var_name in target_vars_used:
                return True
        
        # Check for framework-specific patterns (e.g., Django request handling)
        if source_data.get('type') == 'request_handler' and target_data.get('type') == 'template_render':
            return True
            
        # Check for parameter passing in function calls
        if source_data.get('type') == 'function_call' and target_data.get('type') == 'function_definition':
            # Check if any tainted variable is passed as an argument
            args = source_data.get('arguments', [])
            params = target_data.get('parameters', [])
            
            for var_name in tainted_vars:
                for arg in args:
                    if var_name in arg:
                        return True
        
        return False
        
    def _is_compatible_source_sink_pair(self, source_type: str, sink_type: str) -> bool:
        """
        Check if a source-sink pair is compatible for taint analysis.
        
        Args:
            source_type: Type of the source
            sink_type: Type of the sink
            
        Returns:
            True if the pair is compatible, False otherwise
        """
        # All sources are compatible with all sinks for now
        # In a more sophisticated analysis, we might want to be more selective
        return True
    
    def _check_path_feasibility(self, path: List[str]) -> bool:
        """
        Check if a path is feasible by analyzing constraints.
        
        Args:
            path: List of node IDs in the path
            
        Returns:
            True if the path is feasible, False otherwise
        """
        # This is a simplified feasibility check
        # In a real implementation, we would use constraint solving
        
        # Check for contradictory conditions along the path
        conditions = {}
        
        for node_id in path:
            node_data = self.graph.nodes[node_id]
            
            # Check for conditions in the node
            if 'condition' in node_data:
                condition = node_data['condition']
                var_name = condition.get('variable', '')
                
                if var_name:
                    # Check if we have a contradictory condition
                    if var_name in conditions:
                        prev_value = conditions[var_name]
                        curr_value = condition.get('value')
                        
                        # If values contradict, path is infeasible
                        if prev_value != curr_value:
                            return False
                    
                    # Store the condition
                    conditions[var_name] = condition.get('value')
        
        # By default, assume the path is feasible
        return True
    
    def _calculate_path_confidence(self, path: List[str]) -> str:
        """
        Calculate confidence level for a tainted path.
        
        Args:
            path: List of node IDs in the path
            
        Returns:
            Confidence level (high, medium, low)
        """
        # Check if path contains sanitizers
        has_sanitizer = any(self.graph.nodes[node].get('is_sanitizer', False) for node in path)
        
        # Check if path contains validators
        has_validator = any(self.graph.nodes[node].get('is_validator', False) for node in path)
        
        # Check path length
        path_length = len(path)
        
        if has_sanitizer:
            return "low"  # Sanitizer might prevent the vulnerability
        elif has_validator:
            return "medium"  # Validator might prevent the vulnerability
        elif path_length <= 3:
            return "high"  # Short path, high confidence
        elif path_length <= 6:
            return "medium"  # Medium path, medium confidence
        else:
            return "low"  # Long path, low confidence
    
    def _generate_vulnerability_description(self, source: str, sink: str) -> str:
        """
        Generate a description of the vulnerability.
        
        Args:
            source: Source node ID
            sink: Sink node ID
            
        Returns:
            Vulnerability description
        """
        source_name = self.graph.nodes[source].get('function_name', '')
        sink_name = self.graph.nodes[sink].get('function_name', '')
        vuln_type = self._determine_vulnerability_type(sink)
        
        if vuln_type == "sql_injection":
            return (f"A potential SQL injection vulnerability was detected. "
                   f"User input from {source_name} is used in a SQL operation {sink_name} "
                   f"without proper sanitization. This could allow an attacker to execute "
                   f"arbitrary SQL commands on the database.")
        elif vuln_type == "command_injection":
            return (f"A potential command injection vulnerability was detected. "
                   f"User input from {source_name} is used in a command execution function {sink_name} "
                   f"without proper validation. This could allow an attacker to execute "
                   f"arbitrary system commands on the server.")
        elif vuln_type == "xss":
            return (f"A potential cross-site scripting (XSS) vulnerability was detected. "
                   f"User input from {source_name} is rendered in {sink_name} without proper escaping. "
                   f"This could allow an attacker to inject malicious scripts that execute in users' browsers.")
        elif vuln_type == "path_traversal":
            return (f"A potential path traversal vulnerability was detected. "
                   f"User input from {source_name} is used in a file operation {sink_name} "
                   f"without proper path validation. This could allow an attacker to access "
                   f"files outside the intended directory.")
        elif vuln_type == "deserialization":
            return (f"A potential insecure deserialization vulnerability was detected. "
                   f"User input from {source_name} is deserialized in {sink_name} without proper validation. "
                   f"This could allow an attacker to execute arbitrary code or manipulate application logic.")
        else:
            return (f"A potential security vulnerability was detected. "
                   f"User input from {source_name} flows to {sink_name} without proper validation or sanitization.")
    
    def _generate_fix_recommendations(self, vuln_type: str) -> List[Dict[str, str]]:
        """
        Generate recommendations for fixing a vulnerability.
        
        Args:
            vuln_type: Type of vulnerability
            
        Returns:
            List of recommendations
        """
        recommendations = []
        
        if vuln_type == "sql_injection":
            recommendations = [
                "Use parameterized queries or prepared statements instead of string concatenation",
                "Use an ORM (Object-Relational Mapping) library that handles SQL escaping automatically",
                "Apply input validation to reject potentially malicious input",
                "Use database-specific escaping functions if parameterized queries are not possible"
            ]
        elif vuln_type == "command_injection":
            recommendations = [
                "Avoid using shell=True with subprocess functions",
                "Use subprocess.run with a list of arguments instead of a shell string",
                "Validate and sanitize all user input before using it in command execution",
                "Use a library that provides safe command execution functions",
                "Consider alternatives to command execution, such as using Python libraries directly"
            ]
        elif vuln_type == "xss":
            recommendations = [
                "Use template auto-escaping features (Django templates escape by default)",
                "Explicitly escape user input before rendering with functions like escape() or html.escape()",
                "Use Content-Security-Policy headers to mitigate XSS attacks",
                "Validate user input to reject potentially malicious content",
                "Use safe HTML sanitization libraries like bleach"
            ]
        elif vuln_type == "path_traversal":
            recommendations = [
                "Use os.path.abspath() and os.path.normpath() to normalize paths",
                "Validate file paths against a whitelist of allowed directories",
                "Use os.path.join() to safely construct file paths",
                "Check that the normalized path is within the intended directory",
                "Consider using a file access abstraction layer instead of direct file operations"
            ]
        elif vuln_type == "deserialization":
            recommendations = [
                "Avoid using pickle or other insecure serialization formats for untrusted data",
                "Use safe serialization formats like JSON with strict parsing",
                "Implement integrity checking (e.g., HMAC) to verify data hasn't been tampered with",
                "Consider using serialization libraries with security features"
            ]
        else:
            recommendations = [
                "Validate and sanitize all user input",
                "Implement proper input validation and output encoding",
                "Follow the principle of least privilege",
                "Use security libraries and frameworks that handle common security issues"
            ]
        
        return recommendations
    
    def _integrate_semgrep_findings(self, taint_flows: List[Dict[str, Any]]):
        """
        Integrate Semgrep findings into the taint flows.
        Enhanced to include actual code snippets and better variable tracking.
        
        Args:
            taint_flows: List of taint flows
        """
        # Check if semgrep_results.json exists, if not run Semgrep
        if not os.path.exists('semgrep_results.json'):
            try:
                # Try to import the SemgrepScanner
                from backend.scanner.scanners.semgrep_scanner import SemgrepScanner
                
                # Get the app path from the first node in the graph that has a file_path
                app_path = None
                for node_id, node_data in self.graph.nodes(data=True):
                    if 'file_path' in node_data and node_data['file_path'] != 'external':
                        file_path = node_data['file_path']
                        # Extract the app directory from the file path
                        parts = file_path.split(os.sep)
                        if len(parts) >= 2:
                            # Find the app directory (e.g., 'vulnerable-django-app')
                            for i, part in enumerate(parts):
                                if part.endswith('-app') or 'django' in part.lower():
                                    app_path = os.sep.join(parts[:i+1])
                            break
                
                # If we couldn't find an app path, use the current directory
                if not app_path:
                    app_path = os.getcwd()
                
                logger.info(f"Running Semgrep scan on {app_path}")
                
                # Create scanner and run scan
                scanner = SemgrepScanner()
                scanner.scan(app_path)
                
                # Check if semgrep_results.json was created
                if not os.path.exists('semgrep_results.json'):
                    logger.warning("Semgrep scan did not produce results file")
                    return
            except ImportError:
                logger.warning("Semgrep scanner not available, skipping integration")
                return
            except Exception as e:
                logger.error(f"Error running Semgrep scan: {str(e)}")
                return
        
        try:
            with open('semgrep_results.json', 'r') as f:
                semgrep_results = json.load(f)
                
            if not semgrep_results or 'results' not in semgrep_results:
                return
                
            semgrep_findings = []
            
            # Process Semgrep results
            for result in semgrep_results.get('results', []):
                check_id = result.get('check_id', '')
                path = result.get('path', '')
                start_line = result.get('start', {}).get('line', 0)
                end_line = result.get('end', {}).get('line', 0)
                message = result.get('extra', {}).get('message', '')
                
                # Get actual code from the file
                code_snippet = ""
                if os.path.exists(path):
                    try:
                        with open(path, 'r') as f:
                            file_lines = f.readlines()
                            if start_line <= len(file_lines):
                                # Get a few lines before and after for context
                                start_idx = max(0, start_line - 3)
                                end_idx = min(len(file_lines), end_line + 2)
                                code_snippet = ''.join(file_lines[start_idx:end_idx])
                    except Exception as e:
                        logger.warning(f"Could not read file {path}: {str(e)}")
                        code_snippet = result.get('extra', {}).get('lines', '')
                else:
                    code_snippet = result.get('extra', {}).get('lines', '')
                
                # Map Semgrep rule to vulnerability type
                vuln_type = 'UNKNOWN'
                if 'sql' in check_id.lower() or 'sqli' in check_id.lower():
                    vuln_type = 'SQL_INJECTION'
                elif 'xss' in check_id.lower():
                    vuln_type = 'XSS'
                elif 'csrf' in check_id.lower():
                    vuln_type = 'CSRF'
                elif 'command' in check_id.lower() or 'cmd' in check_id.lower() or 'shell' in check_id.lower() or 'subprocess' in check_id.lower():
                    vuln_type = 'COMMAND_INJECTION'
                elif 'path' in check_id.lower() and 'traversal' in check_id.lower():
                    vuln_type = 'PATH_TRAVERSAL'
                elif 'ssrf' in check_id.lower():
                    vuln_type = 'SSRF'
                elif 'open-redirect' in check_id.lower() or 'redirect' in check_id.lower():
                    vuln_type = 'OPEN_REDIRECT'
                
                # Extract variable names from code
                var_match = re.search(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*request\.(GET|POST)\.get', code_snippet)
                variable_name = var_match.group(1) if var_match else ''
                
                # Extract parameter name if available
                param_match = re.search(r'get\([\'"]([^\'"]+)[\'"]', code_snippet)
                param_name = param_match.group(1) if param_match else ''
                
                # Create taint path with source, sink, and any intermediate steps
                taint_path = []
                
                # Add source step
                source_step = {
                    'node_id': f"semgrep_{check_id}_source",
                    'action': f"Source: User input from {'request parameter' if param_name else 'user input'}",
                    'variable_name': variable_name,
                    'parameter_name': param_name,
                    'code_snippet': code_snippet,
                    'file_path': path,
                    'line': start_line
                }
                taint_path.append(source_step)
                
                # Add intermediate steps based on vulnerability type
                if vuln_type == 'SQL_INJECTION':
                    # Look for SQL query construction
                    sql_match = re.search(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*.*raw\(.*\+\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\+', code_snippet)
                    if sql_match:
                        query_var = sql_match.group(1)
                        tainted_var = sql_match.group(2)
                        
                        sql_step = {
                            'node_id': f"semgrep_{check_id}_intermediate",
                            'action': f"SQL query constructed with tainted variable '{tainted_var}'",
                            'variable_name': query_var,
                            'code_snippet': code_snippet,
                            'file_path': path,
                            'line': start_line + 1
                        }
                        taint_path.append(sql_step)
                
                elif vuln_type == 'COMMAND_INJECTION':
                    # Look for command construction
                    cmd_match = re.search(r'subprocess\.(?:check_output|call|Popen)\(([^)]+)\)', code_snippet)
                    if cmd_match:
                        cmd_args = cmd_match.group(1)
                        
                        cmd_step = {
                            'node_id': f"semgrep_{check_id}_intermediate",
                            'action': f"Command constructed with potentially tainted input: {cmd_args}",
                            'variable_name': variable_name,
                            'code_snippet': code_snippet,
                            'file_path': path,
                            'line': start_line + 1
                        }
                        taint_path.append(cmd_step)
                
                # Add sink step
                sink_step = {
                    'node_id': f"semgrep_{check_id}_sink",
                    'action': f"Sink: Tainted data used in {vuln_type.lower().replace('_', ' ')}",
                    'variable_name': variable_name,
                    'code_snippet': code_snippet,
                    'file_path': path,
                    'line': end_line
                }
                taint_path.append(sink_step)
                
                # Extract source and sink details
                source_details = {
                    'method': var_match.group(2) if var_match else 'unknown',
                    'parameter_name': param_name if param_name else 'unknown'
                }
                
                sink_details = {
                    'method': 'unknown',
                    'context_variables': []
                }
                
                # For XSS, extract template context variables
                if vuln_type == 'XSS':
                    context_match = re.search(r'render\([^,]+,[^,]+,\s*({[^}]+})', code_snippet)
                    if context_match:
                        context_str = context_match.group(1)
                        var_matches = re.findall(r'[\'"]?(\w+)[\'"]?\s*:\s*([^,}]+)', context_str)
                        for name, value in var_matches:
                            is_tainted = variable_name in value if variable_name else False
                            sink_details['context_variables'].append({
                                'name': name,
                                'is_tainted': is_tainted,
                                'value': value.strip()
                            })
                
                # Create a taint flow for this Semgrep finding
                semgrep_flow = {
                    'source': f"semgrep_{check_id}_source",
                    'source_type': 'semgrep_finding',
                    'source_function': check_id,
                    'source_snippet': {
                        'code': code_snippet,
                        'file_path': path,
                        'start_line': start_line
                    },
                    'source_details': source_details,
                    'sink': f"semgrep_{check_id}_sink",
                    'sink_type': 'semgrep_finding',
                    'sink_function': check_id,
                    'sink_snippet': {
                        'code': code_snippet,
                        'file_path': path,
                        'end_line': end_line
                    },
                    'sink_details': sink_details,
                    'path': [f"semgrep_{check_id}"],
                    'taint_path': taint_path,
                    'path_snippets': [{
                        'node_id': f"semgrep_{check_id}",
                        'snippet': {
                            'code': code_snippet,
                            'file_path': path,
                            'start_line': start_line,
                            'end_line': end_line
                        },
                        'node_type': 'semgrep_finding',
                        'function_name': check_id,
                        'is_source': True,
                        'is_sink': True,
                        'code': code_snippet,
                        'context_before': '',
                        'context_after': ''
                    }],
                    'length': 1,
                    'tainted_variables': [variable_name] if variable_name else [],
                    'access_paths': [],
                    'vulnerability_type': vuln_type,
                    'confidence': 'MEDIUM',
                    'description': message,
                    'recommendations': self._generate_fix_recommendations(vuln_type),
                    'is_feasible': True
                }
                
                semgrep_findings.append(semgrep_flow)
            
            # Add Semgrep findings to taint flows
            taint_flows.extend(semgrep_findings)
            
            logger.info(f"Found {len(semgrep_findings)} Semgrep findings to integrate")
                
        except Exception as e:
            logger.error(f"Error integrating Semgrep findings: {str(e)}")
            traceback.print_exc()
    
    def _extract_method_from_node(self, node_id: str) -> str:
        """Extract method name from node data or code snippet."""
        node_data = self.graph.nodes[node_id]
        code = self._get_code_snippet(node_id).get('code', '')
        
        # Look for common patterns like request.GET.get or request.POST.get
        method_match = re.search(r'request\.(GET|POST|COOKIES|FILES)\.get', code)
        if method_match:
            return f"request.{method_match.group(1)}.get"
        
        return node_data.get('function_name', 'unknown')
    
    def _extract_param_from_node(self, node_id: str) -> str:
        """Extract parameter name from node data or code snippet."""
        code = self._get_code_snippet(node_id).get('code', '')
        
        # Look for parameter in get() call
        param_match = re.search(r'get\([\'"]([^\'"]+)[\'"]', code)
        if param_match:
            return param_match.group(1)
        
        return 'unknown'
    
    def _extract_template_context_variables(self, node_id: str) -> List[Dict[str, Any]]:
        """Extract template context variables from a render call."""
        code = self._get_code_snippet(node_id).get('code', '')
        context_vars = []
        
        # Look for render call with context dictionary
        context_match = re.search(r'render\([^,]+,[^,]+,\s*({[^}]+})', code)
        if context_match:
            context_str = context_match.group(1)
            # Extract variable names and values from context dictionary
            var_matches = re.findall(r'[\'"]?(\w+)[\'"]?\s*:\s*([^,}]+)', context_str)
            for name, value in var_matches:
                context_vars.append({
                    'name': name,
                    'is_tainted': self._is_value_tainted(value.strip()),
                    'value': value.strip()
                })
        
        return context_vars
    
    def _is_value_tainted(self, value: str) -> bool:
        """Check if a value expression contains any tainted variables."""
        for node_id in self.graph.nodes():
            node_data = self.graph.nodes[node_id]
            if node_data.get('is_tainted', False) and 'variable_name' in node_data:
                var_name = node_data['variable_name']
                if var_name and var_name in value:
                    return True
        return False