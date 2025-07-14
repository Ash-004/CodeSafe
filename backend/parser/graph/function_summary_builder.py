import os
import json
import logging
from typing import Dict, Any, List, Optional, Set, Tuple
import networkx as nx
from tree_sitter import Node, Tree

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

class FunctionSummaryBuilder:
    """
    Builds inter-procedural context-sensitive function summaries.
    
    Each function summary contains:
    - Sources: Inputs that can introduce tainted data
    - Sinks: Operations that can be vulnerable if tainted data reaches them
    - Sanitizers: Operations that clean or validate tainted data
    - Propagators: Operations that pass tainted data through
    - Side-effects: State mutations that persist beyond function execution
    """
    
    def __init__(self, call_graph=None, data_flow_builder=None):
        """
        Initialize the function summary builder.
        
        Args:
            call_graph: The call graph for the program
            data_flow_builder: The data flow graph builder
        """
        self.call_graph = call_graph
        self.data_flow_builder = data_flow_builder
        self.function_summaries = {}  # Dict to store summaries by function ID
    
    def build_function_summary(self, function_id: str, function_node: Node, file_path: str) -> Dict[str, Any]:
        """
        Build a summary for a function including sources, sinks, sanitizers, etc.
        
        Args:
            function_id: Unique identifier for the function
            function_node: The function AST node
            file_path: Path to the file containing the function
            
        Returns:
            Dict containing function summary information
        """
        logger.debug(f"Building function summary for {function_id}")
        
        # Get or create the DFG for this function
        if self.data_flow_builder and function_node:
            dfg = self.data_flow_builder.build_dfg_for_function(function_node, file_path)
        else:
            dfg = None
        
        # Initialize the summary object
        summary = {
            "function_id": function_id,
            "file_path": file_path,
            "sources": [],
            "sinks": [],
            "sanitizers": [],
            "propagators": [],
            "side_effects": []
        }
        
        if not dfg:
            logger.warning(f"No data flow graph available for {function_id}, producing limited summary")
            return summary
        
        # Analyze the function for sources
        summary["sources"] = self._identify_sources(function_node, dfg)
        
        # Analyze the function for sinks
        summary["sinks"] = self._identify_sinks(function_node, dfg)
        
        # Analyze the function for sanitizers
        summary["sanitizers"] = self._identify_sanitizers(function_node, dfg)
        
        # Analyze the function for propagators
        summary["propagators"] = self._identify_propagators(function_node, dfg)
        
        # Analyze the function for side effects
        summary["side_effects"] = self._identify_side_effects(function_node, dfg)
        
        # Add context sensitivity by object receiver, if applicable
        summary["context_sensitivity"] = self._add_context_sensitivity(function_node)
        
        # Store the summary
        self.function_summaries[function_id] = summary
        
        logger.debug(f"Completed function summary for {function_id}")
        return summary
    
    def build_all_function_summaries(self, call_graph: nx.DiGraph) -> Dict[str, Dict[str, Any]]:
        """
        Build summaries for all functions in the call graph.
        
        Args:
            call_graph: The program's call graph
            
        Returns:
            Dict of function summaries indexed by function ID
        """
        logger.info("Building summaries for all functions in the call graph")
        
        # Store the call graph
        self.call_graph = call_graph
        
        # Identify all function nodes in the call graph
        function_nodes = [
            (node_id, data)
            for node_id, data in call_graph.nodes(data=True)
            if data.get("type") in ("function", "method_definition", "function_definition")
        ]
        
        # Sort functions topologically to process callees before callers
        # This helps with making the summaries more precise
        try:
            sorted_functions = list(nx.topological_sort(call_graph))
            # Filter the sorted list to include only function nodes
            sorted_function_nodes = [
                (node_id, call_graph.nodes[node_id])
                for node_id in sorted_functions
                if call_graph.nodes[node_id].get("type") in ("function", "method_definition", "function_definition")
            ]
        except nx.NetworkXUnfeasible:
            # Fallback if there are cycles in the call graph
            logger.warning("Call graph contains cycles, using unsorted function list")
            sorted_function_nodes = function_nodes
        
        # Build summary for each function
        for node_id, data in sorted_function_nodes:
            # Skip external/builtin functions without AST nodes
            if "ast_node" not in data or not data["ast_node"]:
                logger.debug(f"Skipping summary for external/builtin function: {node_id}")
                continue
                
            file_path = data.get("file_path", "")
            self.build_function_summary(node_id, data["ast_node"], file_path)
        
        # After all individual summaries are built, propagate information through call graph
        self._propagate_taint_through_call_graph()
        
        logger.info(f"Completed building {len(self.function_summaries)} function summaries")
        return self.function_summaries
    
    def _identify_sources(self, function_node: Node, dfg: nx.DiGraph) -> List[Dict[str, Any]]:
        """
        Identify sources (inputs) in a function.
        
        Args:
            function_node: The function AST node
            dfg: Data flow graph for the function
            
        Returns:
            List of sources with metadata
        """
        sources = []
        
        # Look for parameters as potential sources
        param_sources = self._identify_parameter_sources(function_node)
        sources.extend(param_sources)
        
        # Look for read operations as potential sources
        read_sources = self._identify_read_operation_sources(function_node, dfg)
        sources.extend(read_sources)
        
        return sources
    
    def _identify_parameter_sources(self, function_node: Node) -> List[Dict[str, Any]]:
        """
        Identify function parameters as potential sources.
        
        Args:
            function_node: The function AST node
            
        Returns:
            List of parameter sources with metadata
        """
        param_sources = []
        
        # Find the parameters node
        parameters_node = None
        for child in function_node.children:
            if child.type == 'parameters':
                parameters_node = child
                break
        
        if not parameters_node:
            return param_sources
        
        # Extract individual parameters
        for param_node in parameters_node.children:
            if param_node.type == 'identifier':
                param_name = param_node.text.decode('utf-8')
                
                # Add the parameter as a source
                param_sources.append({
                    "type": "parameter",
                    "name": param_name,
                    "location": {
                        "line": param_node.start_point[0] + 1,
                        "column": param_node.start_point[1]
                    }
                })
            elif param_node.type == 'default_parameter':
                # For parameters with default values
                param_name = None
                for child in param_node.children:
                    if child.type == 'identifier':
                        param_name = child.text.decode('utf-8')
                        break
                
                if param_name:
                    param_sources.append({
                        "type": "parameter",
                        "name": param_name,
                        "has_default": True,
                        "location": {
                            "line": param_node.start_point[0] + 1,
                            "column": param_node.start_point[1]
                        }
                    })
        
        return param_sources
    
    def _identify_read_operation_sources(self, function_node: Node, dfg: nx.DiGraph) -> List[Dict[str, Any]]:
        """
        Identify read operations (file, DB, etc.) as potential sources.
        
        Args:
            function_node: The function AST node
            dfg: Data flow graph for the function
            
        Returns:
            List of read operation sources with metadata
        """
        read_sources = []
        
        # Define patterns for common read operations
        read_patterns = [
            {
                "type": "file_read",
                "patterns": ["open", "read", "readline"],
                "description": "File read operation"
            },
            {
                "type": "db_read",
                "patterns": ["query", "execute", "fetch", "get", "filter", "find"],
                "description": "Database read operation"
            },
            {
                "type": "web_input",
                "patterns": ["request", "get_data", "get_json", "form", "args", "params"],
                "description": "Web input read operation"
            }
        ]
        
        def traverse(node):
            if node.type == 'call':
                # Get the function name being called
                func_name = None
                for child in node.children:
                    if child.type == 'identifier':
                        func_name = child.text.decode('utf-8')
                        break
                    elif child.type == 'attribute':
                        # For method calls like obj.method()
                        for attr_child in child.children:
                            if attr_child.type == 'attribute':
                                func_name = attr_child.text.decode('utf-8')
                                break
                
                if func_name:
                    # Check against read patterns
                    for pattern in read_patterns:
                        if any(p in func_name.lower() for p in pattern["patterns"]):
                            read_sources.append({
                                "type": pattern["type"],
                                "name": func_name,
                                "description": pattern["description"],
                                "location": {
                                    "line": node.start_point[0] + 1,
                                    "column": node.start_point[1]
                                }
                            })
                            break
            
            # Recursively traverse children
            for child in node.children:
                traverse(child)
        
        # Start traversal from the function body
        for child in function_node.children:
            if child.type == 'block':
                traverse(child)
        
        return read_sources
    
    def _identify_sinks(self, function_node: Node, dfg: nx.DiGraph) -> List[Dict[str, Any]]:
        """
        Identify sinks (potentially vulnerable operations) in a function.
        
        Args:
            function_node: The function AST node
            dfg: Data flow graph for the function
            
        Returns:
            List of sinks with metadata
        """
        sinks = []
        
        # Define patterns for common sink operations
        sink_patterns = [
            {
                "type": "sql_injection",
                "patterns": ["execute", "raw", "query"],
                "description": "SQL query execution"
            },
            {
                "type": "command_injection",
                "patterns": ["system", "popen", "exec", "subprocess", "shell"],
                "description": "Command execution"
            },
            {
                "type": "xss",
                "patterns": ["render", "template", "html", "mark_safe"],
                "description": "HTML rendering"
            },
            {
                "type": "file_operation",
                "patterns": ["write", "save", "create"],
                "description": "File write operation"
            }
        ]
        
        def traverse(node):
            if node.type == 'call':
                # Get the function name being called
                func_name = None
                for child in node.children:
                    if child.type == 'identifier':
                        func_name = child.text.decode('utf-8')
                        break
                    elif child.type == 'attribute':
                        # For method calls like obj.method()
                        for attr_child in child.children:
                            if attr_child.type == 'attribute':
                                func_name = attr_child.text.decode('utf-8')
                                break
                
                if func_name:
                    # Check against sink patterns
                    for pattern in sink_patterns:
                        if any(p in func_name.lower() for p in pattern["patterns"]):
                            # Create a sink entry
                            sink = {
                                "type": pattern["type"],
                                "name": func_name,
                                "description": pattern["description"],
                                "location": {
                                    "line": node.start_point[0] + 1,
                                    "column": node.start_point[1]
                                }
                            }
                            
                            # Add associated tainted variables from DFG if available
                            tainted_vars = self._find_tainted_variables_at_sink(node, dfg)
                            if tainted_vars:
                                sink["tainted_variables"] = tainted_vars
                            
                            sinks.append(sink)
                            break
            
            # Recursively traverse children
            for child in node.children:
                traverse(child)
        
        # Start traversal from the function body
        for child in function_node.children:
            if child.type == 'block':
                traverse(child)
        
        return sinks
    
    def _find_tainted_variables_at_sink(self, sink_node: Node, dfg: nx.DiGraph) -> List[str]:
        """
        Find variables that might be tainted at a sink location.
        
        Args:
            sink_node: The sink AST node
            dfg: Data flow graph for the function
            
        Returns:
            List of potentially tainted variable names
        """
        tainted_vars = []
        
        # Find call arguments
        arguments_node = None
        for child in sink_node.children:
            if child.type == 'arguments':
                arguments_node = child
                break
        
        if not arguments_node:
            return tainted_vars
        
        # Extract argument variables
        for arg_node in arguments_node.children:
            if arg_node.type == 'identifier':
                var_name = arg_node.text.decode('utf-8')
                tainted_vars.append(var_name)
        
        return tainted_vars
    
    def _identify_sanitizers(self, function_node: Node, dfg: nx.DiGraph) -> List[Dict[str, Any]]:
        """
        Identify sanitization operations in a function.
        
        Args:
            function_node: The function AST node
            dfg: Data flow graph for the function
            
        Returns:
            List of sanitizers with metadata
        """
        sanitizers = []
        
        # Define patterns for common sanitization operations
        sanitizer_patterns = [
            {
                "type": "html_escape",
                "patterns": ["escape", "html.escape", "html_escape"],
                "description": "HTML escaping"
            },
            {
                "type": "sql_sanitize",
                "patterns": ["parameterize", "prepare", "quote"],
                "description": "SQL sanitization"
            },
            {
                "type": "input_validation",
                "patterns": ["validate", "clean", "sanitize", "is_valid"],
                "description": "Input validation"
            }
        ]
        
        def traverse(node):
            if node.type == 'call':
                # Get the function name being called
                func_name = None
                for child in node.children:
                    if child.type == 'identifier':
                        func_name = child.text.decode('utf-8')
                        break
                    elif child.type == 'attribute':
                        # For method calls like obj.method()
                        for attr_child in child.children:
                            if attr_child.type == 'attribute':
                                func_name = attr_child.text.decode('utf-8')
                                break
                
                if func_name:
                    # Check against sanitizer patterns
                    for pattern in sanitizer_patterns:
                        if any(p in func_name.lower() for p in pattern["patterns"]):
                            sanitized_vars = self._find_sanitized_variables(node)
                            
                            sanitizers.append({
                                "type": pattern["type"],
                                "name": func_name,
                                "description": pattern["description"],
                                "sanitized_variables": sanitized_vars,
                                "location": {
                                    "line": node.start_point[0] + 1,
                                    "column": node.start_point[1]
                                }
                            })
                            break
            
            # Recursively traverse children
            for child in node.children:
                traverse(child)
        
        # Start traversal from the function body
        for child in function_node.children:
            if child.type == 'block':
                traverse(child)
        
        return sanitizers
    
    def _find_sanitized_variables(self, sanitizer_node: Node) -> List[str]:
        """
        Find variables that are sanitized by a sanitizer call.
        
        Args:
            sanitizer_node: The sanitizer call AST node
            
        Returns:
            List of sanitized variable names
        """
        sanitized_vars = []
        
        # Find call arguments
        arguments_node = None
        for child in sanitizer_node.children:
            if child.type == 'arguments':
                arguments_node = child
                break
        
        if not arguments_node:
            return sanitized_vars
        
        # Extract argument variables
        for arg_node in arguments_node.children:
            if arg_node.type == 'identifier':
                var_name = arg_node.text.decode('utf-8')
                sanitized_vars.append(var_name)
        
        return sanitized_vars
    
    def _identify_propagators(self, function_node: Node, dfg: nx.DiGraph) -> List[Dict[str, Any]]:
        """
        Identify operations that propagate taint in a function.
        
        Args:
            function_node: The function AST node
            dfg: Data flow graph for the function
            
        Returns:
            List of propagators with metadata
        """
        propagators = []
        
        # Define patterns for common propagation operations
        propagator_patterns = [
            {
                "type": "string_operation",
                "patterns": ["format", "join", "concat"],
                "description": "String operation that propagates taint"
            },
            {
                "type": "container_operation",
                "patterns": ["append", "extend", "update", "add"],
                "description": "Container operation that propagates taint"
            }
        ]
        
        def traverse(node):
            if node.type == 'call':
                # Get the function name being called
                func_name = None
                for child in node.children:
                    if child.type == 'identifier':
                        func_name = child.text.decode('utf-8')
                        break
                    elif child.type == 'attribute':
                        # For method calls like obj.method()
                        for attr_child in child.children:
                            if attr_child.type == 'attribute':
                                func_name = attr_child.text.decode('utf-8')
                                break
                
                if func_name:
                    # Check against propagator patterns
                    for pattern in propagator_patterns:
                        if any(p in func_name.lower() for p in pattern["patterns"]):
                            # Find variables involved in propagation
                            source_vars, target_vars = self._find_propagation_variables(node)
                            
                            propagators.append({
                                "type": pattern["type"],
                                "name": func_name,
                                "description": pattern["description"],
                                "source_variables": source_vars,
                                "target_variables": target_vars,
                                "location": {
                                    "line": node.start_point[0] + 1,
                                    "column": node.start_point[1]
                                }
                            })
                            break
            
            # Check assignments for propagation
            elif node.type == 'assignment':
                left_var = None
                right_vars = []
                
                # Extract left-hand side (target)
                for child in node.children:
                    if child.type == 'identifier':
                        left_var = child.text.decode('utf-8')
                        break
                
                # Extract right-hand side variables (sources)
                right_side = None
                for child in node.children:
                    if child.type == 'right':
                        right_side = child
                        break
                
                if right_side:
                    right_vars = self._extract_variables_from_expression(right_side)
                
                if left_var and right_vars:
                    propagators.append({
                        "type": "assignment",
                        "name": "assignment",
                        "description": "Variable assignment that propagates taint",
                        "source_variables": right_vars,
                        "target_variables": [left_var],
                        "location": {
                            "line": node.start_point[0] + 1,
                            "column": node.start_point[1]
                        }
                    })
            
            # Recursively traverse children
            for child in node.children:
                traverse(child)
        
        # Start traversal from the function body
        for child in function_node.children:
            if child.type == 'block':
                traverse(child)
        
        return propagators
    
    def _find_propagation_variables(self, propagator_node: Node) -> Tuple[List[str], List[str]]:
        """
        Find source and target variables in a propagation operation.
        
        Args:
            propagator_node: The propagator AST node
            
        Returns:
            Tuple of (source_variables, target_variables)
        """
        source_vars = []
        target_vars = []
        
        # For method calls like obj.method(args), obj is the target
        if propagator_node.type == 'call':
            for child in propagator_node.children:
                if child.type == 'attribute':
                    # The object is the target
                    obj_node = child.child_by_field_name('object')
                    if obj_node and obj_node.type == 'identifier':
                        target_vars.append(obj_node.text.decode('utf-8'))
            
            # Arguments are sources
            arguments_node = None
            for child in propagator_node.children:
                if child.type == 'arguments':
                    arguments_node = child
                    break
            
            if arguments_node:
                for arg_node in arguments_node.children:
                    if arg_node.type == 'identifier':
                        source_vars.append(arg_node.text.decode('utf-8'))
        
        return source_vars, target_vars
    
    def _extract_variables_from_expression(self, expr_node: Node) -> List[str]:
        """
        Extract variable names from an expression.
        
        Args:
            expr_node: The expression AST node
            
        Returns:
            List of variable names
        """
        variables = []
        
        def traverse(node):
            if node.type == 'identifier':
                variables.append(node.text.decode('utf-8'))
            
            for child in node.children:
                traverse(child)
        
        traverse(expr_node)
        return variables
    
    def _identify_side_effects(self, function_node: Node, dfg: nx.DiGraph) -> List[Dict[str, Any]]:
        """
        Identify side effects (state mutations) in a function.
        
        Args:
            function_node: The function AST node
            dfg: Data flow graph for the function
            
        Returns:
            List of side effects with metadata
        """
        side_effects = []
        
        # Identify global variable modifications
        global_mods = self._identify_global_modifications(function_node)
        side_effects.extend(global_mods)
        
        # Identify object state mutations
        object_mods = self._identify_object_mutations(function_node)
        side_effects.extend(object_mods)
        
        return side_effects
    
    def _identify_global_modifications(self, function_node: Node) -> List[Dict[str, Any]]:
        """
        Identify modifications to global variables.
        
        Args:
            function_node: The function AST node
            
        Returns:
            List of global modifications with metadata
        """
        global_mods = []
        global_vars = set()
        
        # Find global declarations
        def find_globals(node):
            if node.type == 'global_statement':
                for child in node.children:
                    if child.type == 'identifier':
                        global_vars.add(child.text.decode('utf-8'))
            
            for child in node.children:
                find_globals(child)
        
        # Find assignments to global variables
        def find_global_assignments(node):
            if node.type == 'assignment':
                # Extract the left-hand side variable
                lhs = None
                for child in node.children:
                    if child.type == 'identifier':
                        lhs = child.text.decode('utf-8')
                        break
                
                if lhs and lhs in global_vars:
                    global_mods.append({
                        "type": "global_modification",
                        "variable": lhs,
                        "description": f"Modification of global variable '{lhs}'",
                        "location": {
                            "line": node.start_point[0] + 1,
                            "column": node.start_point[1]
                        }
                    })
            
            for child in node.children:
                find_global_assignments(child)
        
        # Process the function body
        for child in function_node.children:
            if child.type == 'block':
                find_globals(child)
                find_global_assignments(child)
        
        return global_mods
    
    def _identify_object_mutations(self, function_node: Node) -> List[Dict[str, Any]]:
        """
        Identify mutations to object state.
        
        Args:
            function_node: The function AST node
            
        Returns:
            List of object mutations with metadata
        """
        object_mods = []
        
        # Find assignments to object attributes
        def find_attribute_assignments(node):
            if node.type == 'assignment':
                # Check if the left-hand side is an attribute
                lhs_attr = None
                lhs_obj = None
                
                for child in node.children:
                    if child.type == 'attribute':
                        # Extract the object and attribute
                        obj_node = child.child_by_field_name('object')
                        attr_node = child.child_by_field_name('attribute')
                        
                        if obj_node and attr_node:
                            if obj_node.type == 'identifier':
                                lhs_obj = obj_node.text.decode('utf-8')
                            
                            if attr_node.type == 'identifier':
                                lhs_attr = attr_node.text.decode('utf-8')
                        
                        break
                
                if lhs_obj and lhs_attr:
                    # This is an assignment to an object attribute
                    object_mods.append({
                        "type": "attribute_modification",
                        "object": lhs_obj,
                        "attribute": lhs_attr,
                        "description": f"Modification of object attribute '{lhs_obj}.{lhs_attr}'",
                        "location": {
                            "line": node.start_point[0] + 1,
                            "column": node.start_point[1]
                        }
                    })
            
            # Look for calls that might modify object state
            elif node.type == 'call':
                # Check if this is a method call
                for child in node.children:
                    if child.type == 'attribute':
                        obj_node = child.child_by_field_name('object')
                        method_node = child.child_by_field_name('attribute')
                        
                        if obj_node and method_node:
                            if obj_node.type == 'identifier' and method_node.type == 'identifier':
                                obj_name = obj_node.text.decode('utf-8')
                                method_name = method_node.text.decode('utf-8')
                                
                                # Check if method name suggests mutation
                                mutating_patterns = ["set", "update", "add", "remove", "delete", "clear", "insert"]
                                if any(pattern in method_name.lower() for pattern in mutating_patterns):
                                    object_mods.append({
                                        "type": "method_call_modification",
                                        "object": obj_name,
                                        "method": method_name,
                                        "description": f"Potentially mutating method call '{obj_name}.{method_name}()'",
                                        "location": {
                                            "line": node.start_point[0] + 1,
                                            "column": node.start_point[1]
                                        }
                                    })
            
            for child in node.children:
                find_attribute_assignments(child)
        
        # Process the function body
        for child in function_node.children:
            if child.type == 'block':
                find_attribute_assignments(child)
        
        return object_mods
    
    def _add_context_sensitivity(self, function_node: Node) -> Dict[str, Any]:
        """
        Add context sensitivity information to the function summary.
        
        Args:
            function_node: The function AST node
            
        Returns:
            Dict with context sensitivity information
        """
        context = {}
        
        # Check if this is a method
        is_method = False
        method_class = None
        
        # Get function name and try to determine class
        function_name = self._get_function_name(function_node)
        
        # Check the parent node to see if this is a method in a class
        if function_node.parent and function_node.parent.type == 'class_definition':
            is_method = True
            
            # Extract class name
            for child in function_node.parent.children:
                if child.type == 'identifier':
                    method_class = child.text.decode('utf-8')
                    break
        
        # Check for 'self' parameter as another indicator of methods
        parameters_node = None
        for child in function_node.children:
            if child.type == 'parameters':
                parameters_node = child
                break
        
        if parameters_node and parameters_node.children:
            first_param = parameters_node.children[0]
            if first_param.type == 'identifier' and first_param.text.decode('utf-8') == 'self':
                is_method = True
        
        if is_method:
            context["type"] = "method"
            if method_class:
                context["class"] = method_class
            
            # For methods, use object-sensitive context (k=1)
            context["sensitivity"] = "object-sensitive"
            context["k_value"] = 1
        else:
            context["type"] = "function"
            context["sensitivity"] = "caller-sensitive"
        
        return context
    
    def _get_function_name(self, function_node: Node) -> str:
        """Extract the function name from an AST node."""
        for child in function_node.children:
            if child.type == 'identifier':
                return child.text.decode('utf-8')
        
        return "anonymous"
    
    def _propagate_taint_through_call_graph(self):
        """
        Propagate taint information through the call graph.
        
        This updates function summaries to include information from callees.
        """
        if not self.call_graph:
            logger.warning("No call graph available for taint propagation")
            return
        
        # Using a fixed-point algorithm to propagate taint
        changed = True
        iterations = 0
        max_iterations = 10  # Limit iterations to prevent infinite loops with cycles
        
        while changed and iterations < max_iterations:
            changed = False
            iterations += 1
            
            logger.debug(f"Taint propagation iteration {iterations}")
            
            # For each function in the call graph
            for caller_id in self.function_summaries:
                caller_summary = self.function_summaries[caller_id]
                
                # Find its callees
                callees = []
                if self.call_graph.has_node(caller_id):
                    callees = [
                        edge[1] for edge in self.call_graph.out_edges(caller_id)
                        if self.call_graph.edges[edge].get('type') == 'calls'
                    ]
                
                for callee_id in callees:
                    if callee_id in self.function_summaries:
                        callee_summary = self.function_summaries[callee_id]
                        
                        # Propagate taint from callee to caller
                        caller_changed = self._propagate_callee_to_caller(
                            caller_summary, callee_summary
                        )
                        
                        if caller_changed:
                            changed = True
        
        logger.debug(f"Taint propagation completed after {iterations} iterations")
    
    def _propagate_callee_to_caller(self, caller_summary: Dict[str, Any], 
                                   callee_summary: Dict[str, Any]) -> bool:
        """
        Propagate taint information from a callee to its caller.
        
        Args:
            caller_summary: The caller's function summary
            callee_summary: The callee's function summary
            
        Returns:
            bool indicating whether the caller summary was changed
        """
        changed = False
        
        # Helper function to add items uniquely
        def add_uniquely(target_list, items):
            added = False
            for item in items:
                # Check if an equivalent item already exists
                exists = False
                for existing in target_list:
                    if (
                        existing.get("type") == item.get("type")
                        and existing.get("name") == item.get("name")
                        and existing.get("description") == item.get("description")
                    ):
                        exists = True
                        break
                
                if not exists:
                    target_list.append(item)
                    added = True
            
            return added
        
        # Propagate sinks from callee to caller
        if add_uniquely(caller_summary["sinks"], callee_summary["sinks"]):
            changed = True
        
        # Propagate propagators from callee to caller
        if add_uniquely(caller_summary["propagators"], callee_summary["propagators"]):
            changed = True
        
        # Propagate side effects from callee to caller
        if add_uniquely(caller_summary["side_effects"], callee_summary["side_effects"]):
            changed = True
        
        return changed
    
    def get_function_summary(self, function_id: str) -> Dict[str, Any]:
        """
        Get the summary for a specific function.
        
        Args:
            function_id: The function identifier
            
        Returns:
            The function summary or an empty dict if not found
        """
        return self.function_summaries.get(function_id, {})
    
    def export_summaries_to_json(self, output_path: str):
        """
        Export all function summaries to a JSON file.
        
        Args:
            output_path: Path to the output JSON file
        """
        # Prepare the data for serialization
        serializable_summaries = {}
        
        for func_id, summary in self.function_summaries.items():
            serializable_summaries[func_id] = summary
        
        # Write to file
        with open(output_path, 'w') as f:
            json.dump(
                serializable_summaries,
                f,
                indent=2,
                sort_keys=True
            )
        
        logger.info(f"Exported {len(serializable_summaries)} function summaries to {output_path}")
    
    def import_summaries_from_json(self, input_path: str):
        """
        Import function summaries from a JSON file.
        
        Args:
            input_path: Path to the input JSON file
        """
        try:
            with open(input_path, 'r') as f:
                imported_summaries = json.load(f)
            
            self.function_summaries = imported_summaries
            logger.info(f"Imported {len(imported_summaries)} function summaries from {input_path}")
        except Exception as e:
            logger.error(f"Error importing function summaries: {e}")
    
    def get_all_summaries(self) -> Dict[str, Dict[str, Any]]:
        """
        Get all function summaries.
        
        Returns:
            Dict of all function summaries
        """
        return self.function_summaries 