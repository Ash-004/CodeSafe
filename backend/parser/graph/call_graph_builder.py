import logging
import networkx as nx
import os
from typing import Dict, Any, List, Optional, Set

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
        """Add nodes for all symbols in the symbol table."""
        for qname, details in self.ast_parser.symbols.items():
            node_type = details.get('type', 'unknown')
            self.graph.add_node(
                qname,
                type=node_type,
                file_path=details.get('file_path'),
                start=details.get('start'),
                end=details.get('end')
            )
            
            # Add taint information if available
            if 'taint_info' in details:
                self.graph.nodes[qname]['taint_info'] = details['taint_info']
                self.graph.nodes[qname]['is_tainted'] = True

    def _add_data_flow_edges(self):
        """Add data flow edges based on symbol table information."""
        for qname, details in self.ast_parser.symbols.items():
            if 'data_flow_to' in details:
                for target_qname in details['data_flow_to']:
                    if self.graph.has_node(qname) and self.graph.has_node(target_qname):
                        self.graph.add_edge(qname, target_qname, type='data_flow')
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
        """Handles a python call expression by resolving the callee and adding an edge."""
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
            
            # Add nodes for caller and callee if they don't exist
            if not self.graph.has_node(caller_scope):
                self.graph.add_node(
                    caller_scope,
                    type="function_definition",
                    file_path=call_node.file_path,
                    start=call_node.start_point,
                    end=call_node.end_point
                )
                logger.info(f"Added missing caller node: {caller_scope}")
                
            if not self.graph.has_node(resolved_qname):
                # This is likely an external library function
                self.graph.add_node(
                    resolved_qname,
                    type="external_function",
                    file_path="external",
                    is_external=True
                )
                logger.info(f"Added external library node: {resolved_qname}")
            
            # Now add the edge
            self.graph.add_edge(caller_scope, resolved_qname, type='calls')
            
            # Check for taint propagation through function calls
            self._check_call_taint_propagation(call_node, caller_scope, resolved_qname)
        else:
            logger.info(f"Could not resolve call to '{callee_name}' from scope '{caller_scope}'")
    
    def _check_call_taint_propagation(self, call_node: NormalizedASTNode, caller_scope: str, callee_qname: str):
        """Check if taint is propagated through a function call."""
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
            self.graph.edges[caller_scope, callee_qname]['propagates_taint'] = True
            self.graph.edges[caller_scope, callee_qname]['tainted_args'] = [i for i, _ in tainted_args]
            
            # Mark the callee as potentially tainted
            self.graph.nodes[callee_qname]['receives_tainted_input'] = True
            
            logger.debug(f"Taint propagated from {caller_scope} to {callee_qname} through arguments {[i for i, _ in tainted_args]}")
    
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
        Find potential taint flows in the call graph.
        
        Returns:
            A list of dictionaries, each representing a taint flow with source, sink, and path.
        """
        logger.info("Finding potential taint flows...")
        taint_flows = []
        
        # Enhanced sources (user input) with more comprehensive coverage
        sources = {
            # HTTP request parameters
            'request.GET', 'request.POST', 'request.FILES', 'request.body', 
            'request.META', 'request.COOKIES', 'request.session', 'request.user',
            'request.query_params', 'request.data', 'request.parser',
            
            # File operations that can be sources
            'open', 'read', 'readline', 'readlines',
            
            # Database reads that can return untrusted data
            'objects.get', 'objects.filter', 'objects.all', 'objects.raw', 'objects.values',
            
            # Network sources
            'urllib.request.urlopen', 'requests.get', 'requests.post', 'requests.put',
            'http.client', 'socket.recv', 'websocket.receive',
            
            # Command line arguments
            'sys.argv', 'argparse', 'getopt',
            
            # Environment variables
            'os.environ', 'os.getenv',
            
            # Generic input functions
            'input', 'raw_input',
            
            # Django-specific form inputs
            'form.cleaned_data', 'form.data', 'form.files'
        }
        
        # Enhanced sinks (dangerous operations) with more comprehensive coverage
        sinks = {
            # Command execution
            'subprocess.call', 'subprocess.check_call', 'subprocess.check_output', 'subprocess.run',
            'subprocess.Popen', 'os.system', 'os.popen', 'os.exec', 'os.spawn',
            'eval', 'exec', 'execfile',
            
            # SQL operations
            'execute', 'executemany', 'raw', 'cursor.execute', 'connection.execute',
            'objects.raw', 'objects.extra', 'filter', 'exclude', 'annotate',
            
            # File operations
            'open', 'write', 'writelines', 'file',
            
            # Template rendering (XSS)
            'render', 'render_to_string', 'render_to_response', 'template.render',
            'mark_safe', 'format_html', 'SafeString',
            
            # Serialization/Deserialization
            'pickle.loads', 'yaml.load', 'json.loads', 'marshal.loads', 'eval',
            
            # Path traversal
            'os.path.join', 'open', 'os.makedirs', 'os.mkdir', 'shutil.copy',
            'shutil.move', 'os.rename', 'os.replace',
            
            # Network operations
            'redirect', 'HttpResponseRedirect', 'send_file', 'url_for',
            
            # Crypto operations with weak algorithms
            'md5', 'sha1', 'des', 'blowfish',
            
            # XML processing (XXE)
            'xml.etree.ElementTree.parse', 'xml.dom.minidom.parse',
            'xml.sax.parse', 'lxml.etree.parse'
        }
        
        # Find all nodes that might be sources or sinks
        potential_sources = []
        potential_sinks = []
        
        for node_id in self.graph.nodes():
            node_str = str(node_id).lower()
            node_data = self.graph.nodes[node_id]
            
            # Check if this node is a source
            if any(source.lower() in node_str for source in sources) or node_data.get('is_tainted'):
                potential_sources.append(node_id)
                # Add source type metadata to the node
                source_type = next((s for s in sources if s.lower() in node_str), "unknown")
                self.graph.nodes[node_id]['is_source'] = True
                self.graph.nodes[node_id]['source_type'] = source_type
                logger.debug(f"Found potential source: {node_id} (Type: {source_type})")
            
            # Check if this node is a sink
            if any(sink.lower() in node_str for sink in sinks):
                potential_sinks.append(node_id)
                # Add sink type metadata to the node
                sink_type = next((s for s in sinks if s.lower() in node_str), "unknown")
                self.graph.nodes[node_id]['is_sink'] = True
                self.graph.nodes[node_id]['sink_type'] = sink_type
                
                # Classify vulnerability type
                vuln_type = "unknown"
                if any(cmd in sink_type.lower() for cmd in ['subprocess', 'exec', 'system', 'popen', 'spawn']):
                    vuln_type = "command_injection"
                elif any(sql in sink_type.lower() for sql in ['execute', 'raw', 'cursor', 'filter']):
                    vuln_type = "sql_injection"
                elif any(xss in sink_type.lower() for xss in ['render', 'template', 'safe']):
                    vuln_type = "xss"
                elif any(file_op in sink_type.lower() for file_op in ['open', 'write', 'file']):
                    vuln_type = "path_traversal"
                elif any(deser in sink_type.lower() for deser in ['pickle', 'yaml', 'marshal']):
                    vuln_type = "deserialization"
                
                self.graph.nodes[node_id]['vulnerability_type'] = vuln_type
                logger.debug(f"Found potential sink: {node_id} (Type: {sink_type}, Vuln: {vuln_type})")
        
        # Track tainted variables to improve path analysis
        tainted_variables = set()
        for source in potential_sources:
            # Consider variables assigned from sources as tainted
            for _, target, data in self.graph.out_edges(source, data=True):
                if data.get('type') == 'data_flow':
                    tainted_variables.add(target)
                    logger.debug(f"Marked variable as tainted: {target} (from {source})")
        
        # For each potential source, find paths to potential sinks
        for source in potential_sources:
            for sink in potential_sinks:
                try:
                    # Try to find a path from source to sink
                    paths = list(nx.all_simple_paths(self.graph, source, sink, cutoff=10))
                    
                    for path in paths:
                        # Analyze path for sanitization functions
                        is_sanitized = False
                        sanitizer = None
                        
                        # Common sanitization functions
                        sanitizers = ['escape', 'sanitize', 'clean', 'validate', 'bleach', 
                                     'strip_tags', 'html_escape', 'quote_plus', 'urlencode']
                        
                        for node in path:
                            node_str = str(node).lower()
                            if any(san in node_str for san in sanitizers):
                                is_sanitized = True
                                sanitizer = node
                                break
                        
                        # Get source and sink types for better vulnerability classification
                        source_type = self.graph.nodes[source].get('source_type', 'unknown')
                        sink_type = self.graph.nodes[sink].get('sink_type', 'unknown')
                        vuln_type = self.graph.nodes[sink].get('vulnerability_type', 'unknown')
                        
                        # Calculate confidence based on path length and sanitization
                        confidence = "high"
                        if is_sanitized:
                            confidence = "low"  # Sanitized paths are less likely to be vulnerable
                        elif len(path) > 5:
                            confidence = "medium"  # Longer paths are less certain
                        
                        taint_flows.append({
                            'source': source,
                            'source_type': source_type,
                            'sink': sink,
                            'sink_type': sink_type,
                            'vulnerability_type': vuln_type,
                            'path': path,
                            'length': len(path),
                            'is_sanitized': is_sanitized,
                            'sanitizer': sanitizer,
                            'confidence': confidence
                        })
                        
                        logger.info(f"Found taint flow: {source} -> {sink} (Type: {vuln_type}, Confidence: {confidence})")
                        logger.debug(f"Path: {' -> '.join(path)}")
                except nx.NetworkXNoPath:
                    # No path exists
                    continue
                except nx.NodeNotFound:
                    # One of the nodes is not in the graph
                    continue
        
        # If we didn't find any paths with the direct approach, try to find potential flows
        # by looking at data flow edges and tainted variables
        if not taint_flows:
            logger.info("No direct taint flows found. Checking for data flow-based flows...")
            
            # Check if any tainted variables flow into sinks
            for var in tainted_variables:
                for sink in potential_sinks:
                    # Check if there's a data flow from the tainted variable to the sink
                    if self._is_data_flowing(var, sink):
                        # Find the original source that tainted this variable
                        source = self._find_tainting_source(var, potential_sources)
                        if source:
                            source_type = self.graph.nodes[source].get('source_type', 'unknown')
                            sink_type = self.graph.nodes[sink].get('sink_type', 'unknown')
                            vuln_type = self.graph.nodes[sink].get('vulnerability_type', 'unknown')
                            
                            taint_flows.append({
                                'source': source,
                                'source_type': source_type,
                                'sink': sink,
                                'sink_type': sink_type,
                                'vulnerability_type': vuln_type,
                                'path': [source, var, sink],
                                'length': 3,
                                'confidence': 'medium',
                                'data_flow_based': True
                            })
                            
                            logger.info(f"Found data flow-based taint flow: {source} -> {var} -> {sink}")
        
        # Look for known dangerous patterns in Django views
        self._detect_framework_specific_vulnerabilities(taint_flows)
        
        # Add taint flows from control flow analysis with path feasibility checks
        for file_path, cfg in self.control_flow_graphs.items():
            # Use the new path feasibility analysis
            feasible_tainted_paths = self.cfg_builder.find_feasible_tainted_paths()
            
            for path_info in feasible_tainted_paths:
                # Map CFG nodes to call graph nodes
                source_node = path_info['source']
                sink_node = path_info['sink']
                source_data = cfg.nodes[source_node]
                sink_data = cfg.nodes[sink_node]
                
                # Find corresponding call graph nodes
                source_qname = self._find_call_graph_node_for_cfg_node(file_path, source_data)
                sink_qname = self._find_call_graph_node_for_cfg_node(file_path, sink_data)
                
                if source_qname and sink_qname:
                    # Add feasibility information to increase confidence
                    confidence = path_info['confidence']
                    if path_info.get('feasibility', {}).get('feasible', False):
                        # Increase confidence for feasible paths
                        if confidence == 'medium':
                            confidence = 'high'
                    
                    taint_flows.append({
                        'source': source_qname,
                        'source_type': path_info['source_type'],
                        'sink': sink_qname,
                        'sink_type': path_info['sink_type'],
                        'vulnerability_type': path_info['vulnerability_type'],
                        'path': [source_qname, sink_qname],  # Simplified path
                        'length': 2,
                        'confidence': confidence,
                        'cfg_based': True,
                        'feasibility': path_info.get('feasibility')
                    })
                    
                    logger.info(f"Found feasible CFG-based taint flow: {source_qname} -> {sink_qname} ({path_info['vulnerability_type']})")
        
        logger.info(f"Found {len(taint_flows)} potential taint flows")
        return taint_flows
    
    def _find_call_graph_node_for_cfg_node(self, file_path: str, cfg_node_data: Dict[str, Any]) -> Optional[str]:
        """Find the call graph node corresponding to a CFG node."""
        for node_id, data in self.graph.nodes(data=True):
            if (data.get('file_path') == file_path and 
                data.get('start') == cfg_node_data.get('start_point')):
                return node_id
        return None
    
    def _is_data_flowing(self, source_node: str, target_node: str) -> bool:
        """Check if data flows from source_node to target_node through data flow edges."""
        try:
            # Look for direct data flow edges
            for _, v, data in self.graph.out_edges(source_node, data=True):
                if v == target_node and data.get('type') == 'data_flow':
                    return True
            
            # Look for paths with only data flow edges (up to 3 hops)
            paths = list(nx.all_simple_paths(self.graph, source_node, target_node, cutoff=3))
            for path in paths:
                # Check if all edges in this path are data flow edges
                is_data_flow_path = True
                for i in range(len(path) - 1):
                    if self.graph.edges[path[i], path[i+1]].get('type') != 'data_flow':
                        is_data_flow_path = False
                        break
                
                if is_data_flow_path:
                    return True
            
            return False
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return False
    
    def _find_tainting_source(self, tainted_var: str, potential_sources: List[str]) -> Optional[str]:
        """Find the original source that tainted a variable."""
        for source in potential_sources:
            if self._is_data_flowing(source, tainted_var):
                return source
        return None
    
    def _detect_framework_specific_vulnerabilities(self, taint_flows: List[Dict[str, Any]]):
        """Detect framework-specific vulnerabilities and add them to taint_flows."""
        # Django-specific vulnerability patterns
        for node_id in self.graph.nodes():
            node_str = str(node_id).lower()
            node_data = self.graph.nodes[node_id]
            
            # Check for SQL injection in Django views
            if 'views' in node_str and ('raw' in node_str or 'execute' in node_str or 'extra' in node_str):
                # This is a view that might have SQL injection
                taint_flows.append({
                    'source': 'user_input (implicit)',
                    'source_type': 'django_view_parameter',
                    'sink': node_id,
                    'sink_type': 'sql_operation',
                    'vulnerability_type': 'sql_injection',
                    'path': [node_id],
                    'length': 1,
                    'confidence': 'high',
                    'framework_specific': True
                })
                logger.info(f"Found potential SQL injection in Django view: {node_id}")
            
            # Check for XSS in Django templates
            if 'views' in node_str and ('render' in node_str) and not ('escape' in node_str or 'safe' in node_str):
                # This is a view that might have XSS
                taint_flows.append({
                    'source': 'user_input (implicit)',
                    'source_type': 'django_view_parameter',
                    'sink': node_id,
                    'sink_type': 'template_rendering',
                    'vulnerability_type': 'xss',
                    'path': [node_id],
                    'length': 1,
                    'confidence': 'medium',
                    'framework_specific': True
                })
                logger.info(f"Found potential XSS in Django view: {node_id}")
            
            # Check for command injection
            if 'views' in node_str and ('subprocess' in node_str or 'os.system' in node_str or 'popen' in node_str):
                # This is a view that might have command injection
                taint_flows.append({
                    'source': 'user_input (implicit)',
                    'source_type': 'django_view_parameter',
                    'sink': node_id,
                    'sink_type': 'command_execution',
                    'vulnerability_type': 'command_injection',
                    'path': [node_id],
                    'length': 1,
                    'confidence': 'high',
                    'framework_specific': True
                })
                logger.info(f"Found potential command injection in Django view: {node_id}")
            
            # Check for path traversal
            if 'views' in node_str and ('open(' in node_str or 'file(' in node_str):
                # This is a view that might have path traversal
                taint_flows.append({
                    'source': 'user_input (implicit)',
                    'source_type': 'django_view_parameter',
                    'sink': node_id,
                    'sink_type': 'file_operation',
                    'vulnerability_type': 'path_traversal',
                    'path': [node_id],
                    'length': 1,
                    'confidence': 'high',
                    'framework_specific': True
                })
                logger.info(f"Found potential path traversal in Django view: {node_id}")

    def to_dict(self) -> Dict[str, List[Dict[str, Any]]]:
        """Converts the graph to a dictionary for JSON serialization."""
        return {
            "nodes": [
                {"id": n, **self.graph.nodes[n]} for n in self.graph.nodes()
            ],
            "edges": [
                {"source": u, "target": v, **self.graph.edges[u, v]}
                for u, v in self.graph.edges()
            ],
        }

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
                'example': 'cursor.execute("SELECT * FROM users WHERE id = %s", [user_id])'
            })
        elif vuln_type == 'xss':
            fix_recommendations.append({
                'type': 'sanitization',
                'description': 'Use HTML escaping for user-controlled content',
                'example': 'from django.utils.html import escape\noutput = escape(user_input)'
            })
        elif vuln_type == 'command_injection':
            fix_recommendations.append({
                'type': 'sanitization',
                'description': 'Use safe alternatives to os.system or validate command arguments',
                'example': 'import shlex\nsafe_args = shlex.quote(user_input)\nsubprocess.run(["ls", safe_args], shell=False)'
            })
        elif vuln_type == 'path_traversal':
            fix_recommendations.append({
                'type': 'validation',
                'description': 'Validate file paths to prevent directory traversal',
                'example': 'import os\nfrom pathlib import Path\n\ndef is_safe_path(basedir, path):\n    return os.path.abspath(path).startswith(basedir)'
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