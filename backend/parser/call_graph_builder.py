import networkx as nx
import os
import logging
from typing import Dict, Any, List, Set, Optional, Tuple, Union
from .ast_parser import EnhancedASTParser, ASTNode

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s"
)

class CallGraphBuilder:
    """
    Builds a comprehensive call graph from Python ASTs with rich semantic information.
    Integrates with the EnhancedASTParser for accurate symbol resolution.
    """

    def __init__(self):
        self.graph = nx.DiGraph()
        self.ast_parser = EnhancedASTParser()
        self.project_root = None
        self.parsed_files = {}
        self.dependencies = {}  # To store external dependencies
        
        # Store node references for detailed code analysis
        self.ast_nodes: Dict[str, ASTNode] = {}
        
        # Track data flow information
        self.data_dependencies: Dict[str, Set[str]] = {}
        
        # Edge type constants
        self.EDGE_TYPES = {
            "calls": "function_call",         # Function/method invocation
            "inherits": "inheritance",         # Class inheritance
            "reads": "data_dependency_read",   # Variable/attribute read
            "writes": "data_dependency_write", # Variable/attribute write
            "copies_data_from": "data_flow",   # Data copy (x = y)
            "gets_data_from_call": "data_flow_call", # Data from call (x = func())
            "control_dependency": "control_flow", # Control flow dependency
            "taint_source": "security",        # Source of untrusted data
            "taint_sink": "security",          # Sink where untrusted data is used
            "sanitizes": "security",           # Data sanitization
            "uses_dependency": "dependency",   # External dependency usage
        }
        
        # Known taint sources and sinks for security analysis
        self.taint_sources = {
            # Web frameworks
            "request.GET", "request.POST", "request.FILES", "request.body",
            "request.json", "request.params", "request.args", "request.form",
            "request.query_params", "request.data",
            # File and I/O
            "input", "readline", "open",
            # Network
            "urllib.request", "requests.get", "socket.recv", "httpx.get",
            # Environment
            "os.environ", "os.getenv"
        }
        
        self.taint_sinks = {
            # SQL Injection
            "execute", "executemany", "raw", "RawSQL",
            # Command Injection
            "os.system", "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "shell=True",
            # XSS
            "render", "render_to_string", "template", "Response", "HttpResponse", "JsonResponse", "redirect", "send_file",
            "mark_safe",
            # Deserialization
            "pickle.load", "pickle.loads", "yaml.load",
            # Other
            "eval", "exec",
        }

        self.sanitization_functions = {
            "escape", "bleach.clean", "django.utils.html.escape",
            "cgi.escape", "jinja2.escape", "markupsafe.escape",
            "base64.b64encode"
        }

    def is_project_file(self, file_path: Optional[str]) -> bool:
        """Check if a file path belongs to the project being analyzed."""
        if not self.project_root or not file_path or file_path == "unknown":
            return False

        try:
            normalized_project_root = os.path.abspath(os.path.normpath(self.project_root))
            normalized_file_path = os.path.abspath(os.path.normpath(file_path))

            return os.path.commonpath([normalized_project_root]) == os.path.commonpath(
                [normalized_project_root, normalized_file_path]
            )
        except ValueError:
            return False
        except OSError as e:
            logging.warning(
                f"Error normalizing or comparing paths: {e} (root: {self.project_root}, file: {file_path})"
            )
            return False
            
    def build_call_graph(self, directory_path: str) -> nx.DiGraph:
        """
        Build a comprehensive call graph for all Python files in the specified directory.
        
        Args:
            directory_path: Path to the directory containing Python files
            
        Returns:
            nx.DiGraph: The constructed call graph
        """
        self.project_root = os.path.abspath(os.path.normpath(directory_path))
        self.graph = nx.DiGraph()
        
        # Load external dependencies
        self._load_dependencies(directory_path)
        
        # Parse all Python files in the directory
        parsed_results = self.ast_parser.parse_directory(directory_path)
        if not parsed_results:
            logging.warning(f"No Python files found or parsed in {directory_path}")
            return self.graph
            
        # Store parsed results for later use
        for result in parsed_results:
            file_path = result["path"]
            self.parsed_files[file_path] = result
            
        logging.info(f"Starting call graph construction for {len(self.parsed_files)} files")
        
        # Pass 1: Create nodes for all definitions (functions, classes, methods)
        self._create_definition_nodes()
        
        # Pass 2: Create edges for calls and inheritance relationships
        self._create_relationship_edges()
        
        # Pass 3: Enhance with data flow and control flow information
        self._enhance_with_flow_information()
        
        logging.info(f"Call graph construction complete: {self.graph.number_of_nodes()} nodes, {self.graph.number_of_edges()} edges")
        return self.graph
        
    def _load_dependencies(self, directory_path: str):
        """Load dependencies from requirements.txt."""
        logging.info("Loading dependencies from requirements.txt")
        try:
            req_file = os.path.join(directory_path, "requirements.txt")
            if os.path.exists(req_file):
                with open(req_file, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith('#'):
                            # Simple parsing, might need to be more robust for complex cases
                            parts = line.split('==')
                            package = parts[0].strip()
                            version = parts[1].strip() if len(parts) > 1 else "latest"
                            self.dependencies[package] = {"version": version}
                            logging.info(f"Loaded dependency: {package} version {version}")
        except Exception as e:
            logging.warning(f"Could not parse requirements.txt: {e}")
        
    def _create_definition_nodes(self):
        """Create nodes for all definitions in the parsed files."""
        logging.info("Pass 1: Creating definition nodes")
        
        for file_path, parsed_file in self.parsed_files.items():
            # Add a node for the module itself
            module_name = os.path.basename(file_path).replace(".py", "")
            module_node_id = f"{file_path}::<module>"
            
            self.graph.add_node(
                module_node_id,
                type="module",
                file=file_path,
                name=module_name,
                scope="project"
            )
            
            # Add nodes for all symbols in this file
            if file_path in self.ast_parser.global_symbols:
                for symbol_name, symbol_info in self.ast_parser.global_symbols[file_path].items():
                    node_type = symbol_info["type"]
                    node_id = self._get_qualified_node_id(file_path, symbol_name, node_type)
                    
                    # Store AST node for reference
                    if "node" in symbol_info:
                        self.ast_nodes[node_id] = symbol_info["node"]
                    
                    # Add node to graph
                    self.graph.add_node(
                        node_id,
                        type=node_type,
                        file=file_path,
                        name=symbol_name,
                        scope="project",
                        line=symbol_info.get("line", 0),
                        description=symbol_info.get("docstring"),
                        signature=symbol_info.get("signature")
                    )
                    
                    # Add edge from module to this definition
                    self.graph.add_edge(
                        module_node_id,
                        node_id,
                        type="contains",
                        category="contains"
                    )
                    
    def _get_qualified_node_id(self, file_path: str, symbol_name: str, node_type: str) -> str:
        """Generate a qualified node ID for a symbol."""
        if node_type == "module":
            return f"{file_path}::<module>"
        elif "." in symbol_name:  # It's already qualified within the file
            return f"{file_path}::{symbol_name}"
        else:
            return f"{file_path}::{symbol_name}"
            
    def _create_relationship_edges(self):
        """Create edges for calls and inheritance relationships."""
        logging.info("Pass 2: Creating relationship edges")
        
        for file_path, parsed_file in self.parsed_files.items():
            enhanced_ast = parsed_file["enhanced_ast"]
            self._process_node_for_calls(enhanced_ast, file_path)
            
    def _process_node_for_calls(self, node: ASTNode, file_path: str, current_function: Optional[str] = None):
        """Process a node to find function calls and create corresponding edges."""
        # Determine current function context
        if node.is_definition and node.symbol_type == "function" and node.qualified_name:
            current_function = self._get_qualified_node_id(file_path, node.qualified_name, "function")
        
        # Process calls
        if node.is_call and node.qualified_name:
            if current_function:
                # This is a call within a function
                called_name = node.qualified_name
                
                # Try to resolve the call target
                target_node_id = self._resolve_call_target(called_name, file_path)
                
                if target_node_id and self.graph.has_node(target_node_id):
                    # Add call edge
                    self.graph.add_edge(
                        current_function,
                        target_node_id,
                        type="calls",
                        category=self.EDGE_TYPES["calls"],
                        line=node.start_point[0] + 1,
                        code_snippet=node.text.decode('utf-8', 'ignore')
                    )
                    
                    # Check for taint propagation
                    if self._is_taint_source(target_node_id):
                        self.graph.edges[current_function, target_node_id]["taint_source"] = True
                    elif self._is_taint_sink(target_node_id):
                        self.graph.edges[current_function, target_node_id]["taint_sink"] = True
                    elif self._is_sanitizer(called_name):
                        self.graph.edges[current_function, target_node_id]["sanitizer"] = True
        
        # Process inheritance relationships for class definitions
        if node.is_definition and node.symbol_type == "class":
            class_node_id = self._get_qualified_node_id(file_path, node.qualified_name, "class")
            
            # Look for base classes in the node's children
            for child in node.children:
                if child.node_type == "argument_list":
                    for arg_child in child.children:
                        if arg_child.node_type == "identifier":
                            base_class_name = arg_child.text.decode('utf-8')
                            base_class_id = self._resolve_symbol(base_class_name, file_path)
                            
                            if base_class_id and self.graph.has_node(base_class_id):
                                self.graph.add_edge(
                                    class_node_id,
                                    base_class_id,
                                    type="inherits",
                                    category=self.EDGE_TYPES["inherits"]
                                )
        
        # Process children
        for child in node.children:
            self._process_node_for_calls(child, file_path, current_function)
            
    def _resolve_call_target(self, call_name: str, file_path: str) -> Optional[str]:
        """Resolve a call target to a node ID in the graph."""
        # Check if it's a direct function call
        if "." not in call_name:
            # Try to find it in the current file
            direct_target = self._get_qualified_node_id(file_path, call_name, "function")
            if self.graph.has_node(direct_target):
                return direct_target
                
            # Check if it's an imported function
            imported_target = self._resolve_imported_symbol(call_name, file_path)
            if imported_target:
                return imported_target
                
            # It might be a builtin
            if call_name in self.ast_parser.python_builtins:
                builtin_id = f"BUILTIN::{call_name}"
                if not self.graph.has_node(builtin_id):
                    self.graph.add_node(
                        builtin_id,
                        type="builtin",
                        name=call_name,
                        scope="external"
                    )
                return builtin_id
        else:
            # It's a method call (obj.method)
            parts = call_name.split(".")
            obj_name = parts[0]
            
            # Check if it's a known dependency
            if obj_name in self.dependencies:
                dep_id = f"DEP::{call_name}"
                if not self.graph.has_node(dep_id):
                    self.graph.add_node(
                        dep_id,
                        type="dependency",
                        name=call_name,
                        scope="external",
                        version=self.dependencies[obj_name].get("version")
                    )
                return dep_id

            method_name = ".".join(parts[1:])
            
            # Check if obj is 'self' in a method
            if obj_name == "self" and file_path in self.ast_parser.global_symbols:
                # We need to find the class this method belongs to
                for symbol_name, symbol_info in self.ast_parser.global_symbols[file_path].items():
                    if "." in symbol_name and symbol_name.split(".")[-1] == method_name:
                        class_name = symbol_name.split(".")[0]
                        target = self._get_qualified_node_id(file_path, symbol_name, "function")
                        if self.graph.has_node(target):
                            return target
            
            # Check if obj is a known class
            for other_file_path in self.parsed_files:
                if other_file_path in self.ast_parser.global_symbols:
                    for symbol_name, symbol_info in self.ast_parser.global_symbols[other_file_path].items():
                        if symbol_info["type"] == "class" and symbol_name == obj_name:
                            # Check if this class has the method
                            method_full_name = f"{symbol_name}.{method_name}"
                            if method_full_name in self.ast_parser.global_symbols[other_file_path]:
                                return self._get_qualified_node_id(other_file_path, method_full_name, "function")
        
        # Could not resolve the call target
        external_id = f"EXTERNAL::{call_name}"
        if not self.graph.has_node(external_id):
            self.graph.add_node(
                external_id,
                type="external",
                name=call_name,
                scope="external"
            )
        return external_id
        
    def _resolve_imported_symbol(self, symbol_name: str, file_path: str) -> Optional[str]:
        """Resolve an imported symbol to its definition."""
        if file_path in self.ast_parser.imports and symbol_name in self.ast_parser.imports[file_path]:
            import_info = self.ast_parser.imports[file_path][symbol_name]
            module_path = import_info["module"]
            name = import_info["name"]
            
            # Try to find the imported module
            for other_file_path in self.parsed_files:
                if os.path.basename(other_file_path).replace(".py", "") == module_path.split(".")[-1]:
                    # Found potential module
                    if name:
                        # from module import name
                        if other_file_path in self.ast_parser.global_symbols and name in self.ast_parser.global_symbols[other_file_path]:
                            return self._get_qualified_node_id(other_file_path, name, self.ast_parser.global_symbols[other_file_path][name]["type"])
                    else:
                        # import module
                        module_node_id = f"{other_file_path}::<module>"
                        if self.graph.has_node(module_node_id):
                            return module_node_id
        
        return None
        
    def _resolve_symbol(self, symbol_name: str, file_path: str) -> Optional[str]:
        """Resolve a symbol to its node ID in the graph."""
        # Check if it's defined in the current file
        if file_path in self.ast_parser.global_symbols and symbol_name in self.ast_parser.global_symbols[file_path]:
            symbol_info = self.ast_parser.global_symbols[file_path][symbol_name]
            return self._get_qualified_node_id(file_path, symbol_name, symbol_info["type"])
            
        # Check if it's an imported symbol
        imported_target = self._resolve_imported_symbol(symbol_name, file_path)
        if imported_target:
            return imported_target
            
        # Check if it's a builtin
        if symbol_name in self.ast_parser.python_builtins:
            builtin_id = f"BUILTIN::{symbol_name}"
            if not self.graph.has_node(builtin_id):
                self.graph.add_node(
                    builtin_id,
                    type="builtin",
                    name=symbol_name,
                    scope="external"
                )
            return builtin_id
            
        return None
        
    def _enhance_with_flow_information(self):
        """Enhance the call graph with data flow and control flow information."""
        logging.info("Pass 3: Enhancing with flow information")
        
        for file_path, parsed_file in self.parsed_files.items():
            enhanced_ast = parsed_file["enhanced_ast"]
            self._process_node_for_flow(enhanced_ast, file_path)
            
    def _process_node_for_flow(self, node: ASTNode, file_path: str, current_function: Optional[str] = None):
        """Process a node to find data flow and control flow relationships."""
        # Determine current function context
        if node.is_definition and node.symbol_type == "function" and node.qualified_name:
            current_function = self._get_qualified_node_id(file_path, node.qualified_name, "function")
            
        # Process assignments for data flow
        if node.node_type == "assignment" and current_function:
            left_node = None
            right_node = None
            
            for child in node.children:
                if child.node_type == "left":
                    left_node = child.children[0] if child.children else None
                elif child.node_type == "right":
                    right_node = child.children[0] if child.children else None
                    
            if left_node and right_node:
                # Extract variable name from left side
                left_name = self._extract_name_from_node(left_node)
                right_name = self._extract_name_from_node(right_node)
                
                if left_name:
                    # Data from call: x = func()
                    if right_node.is_call and right_node.qualified_name:
                        target_id = self._resolve_call_target(right_node.qualified_name, file_path)
                        if target_id and self.graph.has_node(target_id) and self.graph.has_node(current_function):
                            self.graph.add_edge(
                            target_id,
                                current_function,
                                type="gets_data_from_call",
                                category=self.EDGE_TYPES["gets_data_from_call"],
                                variable=left_name,
                            line=node.start_point[0] + 1,
                            code_snippet=node.text.decode('utf-8', 'ignore')
                        )
                            # Taint propagation is handled in the data flow analysis pass
                    # Data copy: x = y
                    elif right_name:
                        # This creates a data dependency inside a function,
                        # which we can model if we create nodes for variables.
                        # For now, we note the dependency.
                        if current_function in self.data_dependencies:
                            self.data_dependencies[current_function].add((left_name, right_name))
                        else:
                            self.data_dependencies[current_function] = {(left_name, right_name)}
                                    
        # Process if statements for control flow
        if node.node_type in ["if_statement", "for_statement", "while_statement", "try_statement"] and current_function:
            condition_node = None
            if node.node_type == "if_statement":
                for child in node.children:
                    if child.node_type == "condition":
                        condition_node = child
                        break
                    
            if condition_node:
                # Extract variables used in condition
                condition_vars = self._extract_variables_from_node(condition_node)
                
                for var_name in condition_vars:
                    var_id = self._resolve_symbol(var_name, file_path)
                    if var_id and self.graph.has_node(var_id) and self.graph.has_node(current_function):
                        # Add control flow edge
                        self.graph.add_edge(
                            var_id,
                            current_function,
                            type="control_dependency",
                            category=self.EDGE_TYPES["control_dependency"],
                            line=node.start_point[0] + 1
                        )
        
        # Process children
        for child in node.children:
            self._process_node_for_flow(child, file_path, current_function)
            
    def _extract_name_from_node(self, node: ASTNode) -> Optional[str]:
        """Extract a variable or attribute name from a node."""
        if node.node_type == "identifier":
            return node.text.decode('utf-8')
        elif node.node_type == "attribute":
            obj_name = None
            attr_name = None
            
            for child in node.children:
                if child.node_type == "object":
                    obj_name = self._extract_name_from_node(child)
                elif child.node_type == "attribute":
                    attr_name = child.text.decode('utf-8')
                    
            if obj_name and attr_name:
                return f"{obj_name}.{attr_name}"
                
        return None
        
    def _extract_variables_from_node(self, node: ASTNode) -> Set[str]:
        """Extract all variable names used in a node."""
        variables = set()
        
        if node.node_type == "identifier":
            variables.add(node.text.decode('utf-8'))
        
        for child in node.children:
            variables.update(self._extract_variables_from_node(child))
            
        return variables
        
    def _is_taint_source(self, node_id: str) -> bool:
        """Check if a node is a taint source."""
        if not node_id:
            return False
            
        for source in self.taint_sources:
            if source in node_id:
                return True
                
        return False
        
    def _is_taint_sink(self, node_id: str) -> bool:
        """Check if a node is a taint sink."""
        if not node_id:
            return False
            
        for sink in self.taint_sinks:
            if sink in node_id:
                return True
                
        return False
        
    def _is_sanitizer(self, call_name: str) -> bool:
        """Check if a call is to a sanitization function."""
        if not call_name:
            return False
        
        for sanitizer in self.sanitization_functions:
            if sanitizer in call_name:
                return True
                
        return False
        
    def get_function_code(self, node_id: str) -> Optional[str]:
        """Get the source code for a function node."""
        if node_id in self.ast_nodes:
            node = self.ast_nodes[node_id]
            return node.text.decode('utf-8', errors='replace')
        return None
        
    def find_paths(self, source_id: str, target_id: str, max_length: int = 10) -> List[List[str]]:
        """Find all paths from source to target in the call graph."""
        if not self.graph.has_node(source_id) or not self.graph.has_node(target_id):
            return []
            
        try:
            all_paths = []
            for path in nx.all_simple_paths(self.graph, source_id, target_id, cutoff=max_length):
                all_paths.append(path)
            return all_paths
        except nx.NetworkXError:
            return []
            
    def find_entry_points(self) -> List[str]:
        """Find all potential entry points in the call graph."""
        entry_points = []
        
        for node_id, node_data in self.graph.nodes(data=True):
            if node_data.get("type") == "function":
                signature = node_data.get("signature")
                # Check for Django view patterns
                if signature and "request" in signature:
                    entry_points.append(node_id)
                
            # Check for Flask routes
            if node_data.get("type") == "function":
                for pred_id in self.graph.predecessors(node_id):
                    if self.graph.nodes[pred_id].get("name", "").endswith(".route"):
                        entry_points.append(node_id)
                
            # Check for main function
            if node_data.get("type") == "function" and node_data.get("name") == "main":
                entry_points.append(node_id)
                
        return list(set(entry_points))
        
    def find_taint_flows(self) -> List[Dict[str, Any]]:
        """Find potential taint flows from sources to sinks."""
        taint_flows = []
        
        # Find all taint sources
        taint_sources = []
        for u, v, data in self.graph.edges(data=True):
            if data.get("taint_source"):
                taint_sources.append(u) # The function making the tainted call
                
        # Find all taint sinks
        taint_sinks = []
        for u, v, data in self.graph.edges(data=True):
            if data.get("taint_sink"):
                taint_sinks.append(u) # The function making the sink call
                
        # Find paths from sources to sinks
        for source_func in set(taint_sources):
            for sink_func in set(taint_sinks):
                paths = self.find_paths(source_func, sink_func)
                if paths:
                    # Find the specific source and sink calls for context
                    source_call = [v for u, v, data in self.graph.edges(source_func, data=True) if data.get("taint_source")][0]
                    sink_call = [v for u, v, data in self.graph.edges(sink_func, data=True) if data.get("taint_sink")][0]
                    
                    taint_flows.append({
                        "source": source_call,
                        "sink": sink_call,
                        "path": paths[0],  # Just take the first path for now
                        "source_line": self.graph.edges[source_func, source_call].get("line", 0),
                        "sink_line": self.graph.edges[sink_func, sink_call].get("line", 0)
                    })
                    
        return taint_flows
        
    def to_dict(self) -> Dict[str, Any]:
        """Convert the call graph to a dictionary representation."""
        nodes = []
        for node_id in self.graph.nodes:
            node_data = self.graph.nodes[node_id]
            node_dict = {
                "id": node_id,
                "type": node_data.get("type", "unknown"),
                "name": node_data.get("name", node_id.split("::")[-1]),
                "file": node_data.get("file", ""),
                "line": node_data.get("line", 0),
                "scope": node_data.get("scope", "unknown"),
                "description": node_data.get("description"),
                "signature": node_data.get("signature"),
                "code_snippet": self.get_function_code(node_id)
            }
            nodes.append(node_dict)
            
        edges = []
        for u, v, data in self.graph.edges(data=True):
            edge_dict = {
                "source": u,
                "target": v,
                "type": data.get("type", "unknown"),
                "category": data.get("category", "unknown"),
                "line": data.get("line", 0),
                "code_snippet": data.get("code_snippet")
            }
            
            # Add security-related attributes
            for attr in ["taint_source", "taint_sink", "taint_propagation", "sanitizer"]:
                if attr in data:
                    edge_dict[attr] = data[attr]
                    
            edges.append(edge_dict)
            
        return {
            "nodes": nodes,
            "edges": edges,
            "metadata": {
                "project_root": self.project_root,
                "files_analyzed": len(self.parsed_files),
                "dependencies": self.dependencies,
                "entry_points": self.find_entry_points()
            }
        }
        
    def save_to_file(self, output_path: str):
        """Save the call graph to a file in JSON format."""
        import json
        
        graph_dict = self.to_dict()
        
        with open(output_path, 'w') as f:
            json.dump(graph_dict, f, indent=2)
            
        logging.info(f"Call graph saved to {output_path}") 

    @property
    def language(self):
        """Returns the tree-sitter language object."""
        return self.ast_parser.python_parser.language if self.ast_parser.python_parser else None

    def get_ast_node_from_qname(self, qname: str) -> Optional[Any]: # The type is tree_sitter.Node
        """Gets the AST node for a given qualified name."""
        ast_node_wrapper = self.ast_nodes.get(qname)
        if ast_node_wrapper:
            return ast_node_wrapper.node  # Return the raw tree-sitter node
        return None

    def _get_decorators(self, ast_node: Any) -> Dict[str, Any]:
        """
        Finds the decorators for a given function or class node.
        Note: This is a reverse lookup and may not be efficient.
        """
        for file_path, symbols in self.ast_parser.global_symbols.items():
            for symbol_name, symbol_info in symbols.items():
                if "node" in symbol_info and symbol_info["node"].node == ast_node:
                    return symbol_info.get("decorators", {})
        return {}

    def _resolve_module_to_file(self, module_str: str, context_file_path: Optional[str] = None) -> Optional[str]:
        """Resolve a module string like 'my_app.views' to a file path."""
        if not self.project_root:
            return None

        # Convert module string to relative path, e.g., 'my_app.views' -> 'my_app/views.py'
        module_path_suffix = module_str.replace('.', os.sep) + '.py'
        
        # Check against all parsed files first, as it's most reliable
        for file_path in self.parsed_files:
            # Check if a file path ends with the module path structure
            # e.g., /path/to/project/my_app/views.py endswith my_app/views.py
            if file_path.endswith(module_path_suffix):
                return file_path

        # Fallback to checking from project root
        potential_path = os.path.join(self.project_root, module_path_suffix)
        if os.path.exists(potential_path):
            return os.path.abspath(potential_path)
        
        return None

    def _resolve_variable_or_attribute(self, name_info: Union[str, Tuple[str, str]], node: Any, context_file_path: str) -> Optional[str]:
        """Resolves a variable or attribute to its qualified name."""
        if isinstance(name_info, str):
            # It's a simple identifier
            return self._resolve_symbol(name_info, context_file_path)
        
        elif isinstance(name_info, tuple) and len(name_info) == 2:
            # It's an attribute access like (object_qname, attribute_name)
            obj_qname, attr_name = name_info
            
            # This is a simplified resolution.
            # A full implementation would need to trace the type of `obj_qname`.
            # For now, we assume it's a direct method or attribute on a known class/module.
            potential_qname = f"{obj_qname}.{attr_name}"
            if self.graph.has_node(potential_qname):
                return potential_qname
        
        return None

    def _find_qname_for_node(self, node: Any, file_path: str) -> Optional[str]:
        """Finds the Qualified Name for a given tree-sitter node."""
        # This is a reverse lookup, which is not efficient.
        for qname, ast_node_wrapper in self.ast_nodes.items():
            # Check if it's the same file and the same node object
            if qname.startswith(file_path) and ast_node_wrapper.node == node:
                return qname
        return None 