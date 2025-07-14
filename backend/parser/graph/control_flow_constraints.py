import os
import logging
from typing import Dict, Any, List, Optional, Set, Tuple
import networkx as nx
from tree_sitter import Node, Tree

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

class ControlFlowConstraintBuilder:
    """
    Enhances control flow graphs with path conditions, loop bounds, and guard traces.
    
    This implements:
    - Path constraints (SMT-like expressions) on CFG edges
    - Loop bound detection
    - Authentication guard trace tracking
    """
    
    def __init__(self, ast_parser=None):
        """
        Initialize the control flow constraint builder.
        
        Args:
            ast_parser: The AST parser for code analysis
        """
        self.ast_parser = ast_parser
        self.function_cfgs = {}  # Dict to store CFGs by function ID
    
    def enhance_cfg_with_constraints(self, cfg: nx.DiGraph, function_node: Node, file_path: str) -> nx.DiGraph:
        """
        Enhance a control flow graph with path conditions and constraints.
        
        Args:
            cfg: The control flow graph to enhance
            function_node: The function AST node
            file_path: Path to the file containing the function
            
        Returns:
            nx.DiGraph: The enhanced CFG
        """
        logger.debug(f"Enhancing CFG with constraints for function in {file_path}")
        
        # Make a copy to avoid modifying the original
        enhanced_cfg = cfg.copy()
        
        # Extract function name and create a unique identifier
        function_name = self._get_function_name(function_node)
        function_id = f"{file_path}::{function_name}"
        
        # Add function metadata to the graph
        enhanced_cfg.graph['function_id'] = function_id
        enhanced_cfg.graph['file_path'] = file_path
        enhanced_cfg.graph['function_name'] = function_name
        
        # Add path conditions to control flow edges
        self._add_path_conditions(enhanced_cfg, function_node)
        
        # Add loop bounds information
        self._add_loop_bounds(enhanced_cfg, function_node)
        
        # Add authentication and authorization guard traces
        self._add_guard_traces(enhanced_cfg, function_node)
        
        # Store the enhanced CFG
        self.function_cfgs[function_id] = enhanced_cfg
        
        logger.debug(f"Completed CFG enhancement for {function_name}")
        return enhanced_cfg
    
    def _get_function_name(self, function_node: Node) -> str:
        """Extract the function name from an AST node."""
        for child in function_node.children:
            if child.type == 'identifier':
                return child.text.decode('utf-8')
        
        # If no identifier found (anonymous function), generate a placeholder
        return f"anonymous_func_{function_node.start_point[0]+1}"
    
    def _add_path_conditions(self, cfg: nx.DiGraph, function_node: Node):
        """
        Add path conditions to CFG edges.
        
        Args:
            cfg: The control flow graph
            function_node: The function AST node
        """
        # Find all if statements and their condition expressions
        if_conditions = self._find_if_conditions(function_node)
        
        # Find all loop statements and their condition expressions
        loop_conditions = self._find_loop_conditions(function_node)
        
        # Combine all conditions
        all_conditions = {**if_conditions, **loop_conditions}
        
        # Add conditions to the corresponding edges
        for edge in cfg.edges():
            source_node, target_node = edge
            
            # Check if this edge represents a conditional branch
            if source_node in all_conditions:
                condition = all_conditions[source_node]
                
                # For true branches (usually the first successor)
                if cfg.has_edge(source_node, target_node) and 'condition' not in cfg[source_node][target_node]:
                    # Find if this is a true or false branch
                    is_true_branch = self._is_true_branch(cfg, source_node, target_node)
                    
                    if is_true_branch:
                        cfg[source_node][target_node]['condition'] = condition
                        cfg[source_node][target_node]['path_condition_type'] = 'true'
                    else:
                        # For false branch, negate the condition
                        cfg[source_node][target_node]['condition'] = f"NOT({condition})"
                        cfg[source_node][target_node]['path_condition_type'] = 'false'
    
    def _is_true_branch(self, cfg: nx.DiGraph, source_node: str, target_node: str) -> bool:
        """
        Determine if an edge represents a true branch in a conditional.
        
        In most cases, the first successor in the CFG is the true branch.
        
        Args:
            cfg: The control flow graph
            source_node: The source node (if/while statement)
            target_node: The target node
            
        Returns:
            bool: True if this is the true branch, False otherwise
        """
        # Simplistic approach: first successor is usually the true branch
        # A more robust approach would look at the AST structure
        successors = list(cfg.successors(source_node))
        if not successors:
            return False
            
        return successors[0] == target_node
    
    def _find_if_conditions(self, function_node: Node) -> Dict[str, str]:
        """
        Find all if statements and their condition expressions.
        
        Args:
            function_node: The function AST node
            
        Returns:
            Dict mapping if statement node IDs to condition expressions
        """
        conditions = {}
        
        def traverse(node):
            if node.type == 'if_statement':
                # Create a node ID for this if statement
                node_id = f"if_statement_{node.start_point[0]}_{node.start_point[1]}"
                
                # Extract the condition expression
                condition_node = None
                for child in node.children:
                    if child.type == 'condition':
                        condition_node = child
                        break
                
                if condition_node:
                    # Extract the condition text
                    condition_text = self._extract_condition_text(condition_node)
                    if condition_text:
                        conditions[node_id] = condition_text
            
            # Recursively process children
            for child in node.children:
                traverse(child)
        
        # Start traversal from the function body
        for child in function_node.children:
            if child.type == 'block':
                traverse(child)
        
        return conditions
    
    def _find_loop_conditions(self, function_node: Node) -> Dict[str, str]:
        """
        Find all loop statements and their condition expressions.
        
        Args:
            function_node: The function AST node
            
        Returns:
            Dict mapping loop statement node IDs to condition expressions
        """
        conditions = {}
        
        def traverse(node):
            if node.type in ('while_statement', 'for_statement'):
                # Create a node ID for this loop statement
                node_id = f"{node.type}_{node.start_point[0]}_{node.start_point[1]}"
                
                # Extract the condition expression
                condition_node = None
                
                if node.type == 'while_statement':
                    for child in node.children:
                        if child.type == 'condition':
                            condition_node = child
                            break
                elif node.type == 'for_statement':
                    # For loops can have more complex conditions
                    for child in node.children:
                        if child.type == 'condition':
                            condition_node = child
                            break
                
                if condition_node:
                    # Extract the condition text
                    condition_text = self._extract_condition_text(condition_node)
                    if condition_text:
                        conditions[node_id] = condition_text
            
            # Recursively process children
            for child in node.children:
                traverse(child)
        
        # Start traversal from the function body
        for child in function_node.children:
            if child.type == 'block':
                traverse(child)
        
        return conditions
    
    def _extract_condition_text(self, condition_node: Node) -> str:
        """
        Extract a human-readable condition expression from an AST node.
        
        Args:
            condition_node: The condition AST node
            
        Returns:
            str: A string representation of the condition
        """
        if not condition_node:
            return ""
        
        # Get the raw text of the condition
        start_byte = condition_node.start_byte
        end_byte = condition_node.end_byte
        
        # If the condition node has a parent with the source code
        if hasattr(condition_node, 'source_file') and condition_node.source_file:
            with open(condition_node.source_file, 'rb') as f:
                f.seek(start_byte)
                condition_bytes = f.read(end_byte - start_byte)
                return condition_bytes.decode('utf-8').strip()
        
        # Fallback to a simplified representation
        return self._build_condition_from_ast(condition_node)
    
    def _build_condition_from_ast(self, condition_node: Node) -> str:
        """
        Build a condition expression from the AST structure.
        
        Args:
            condition_node: The condition AST node
            
        Returns:
            str: A string representation of the condition
        """
        # This is a simplified implementation
        # A full implementation would recursively build expressions based on AST structure
        
        # Just extract all identifiers and operators as a basic representation
        parts = []
        
        def traverse(node):
            if node.type == 'identifier':
                parts.append(node.text.decode('utf-8'))
            elif node.type in ('==', '!=', '<', '>', '<=', '>=', '&&', '||'):
                parts.append(node.type)
            elif node.type in ('true', 'false'):
                parts.append(node.type)
            
            for child in node.children:
                traverse(child)
        
        traverse(condition_node)
        return ' '.join(parts)
    
    def _add_loop_bounds(self, cfg: nx.DiGraph, function_node: Node):
        """
        Add loop bound information to the CFG.
        
        Args:
            cfg: The control flow graph
            function_node: The function AST node
        """
        # Find all for loops and try to extract their bounds
        loop_bounds = self._find_loop_bounds(function_node)
        
        # Add the bounds to the corresponding nodes
        for node_id, bounds in loop_bounds.items():
            if node_id in cfg.nodes:
                cfg.nodes[node_id]['loop_bounds'] = bounds
    
    def _find_loop_bounds(self, function_node: Node) -> Dict[str, Dict[str, Any]]:
        """
        Find loop bounds for all loop statements.
        
        Args:
            function_node: The function AST node
            
        Returns:
            Dict mapping loop node IDs to bound information
        """
        loop_bounds = {}
        
        def traverse(node):
            if node.type == 'for_statement':
                # Create a node ID for this loop
                node_id = f"for_statement_{node.start_point[0]}_{node.start_point[1]}"
                
                # Try to extract initialization, condition, and update expressions
                init_expr = None
                cond_expr = None
                update_expr = None
                
                for child in node.children:
                    if child.type == 'initializer':
                        init_expr = self._extract_text(child)
                    elif child.type == 'condition':
                        cond_expr = self._extract_text(child)
                    elif child.type == 'update':
                        update_expr = self._extract_text(child)
                
                # Analyze the expressions to determine bounds
                if init_expr and cond_expr:
                    # Try to infer loop bounds
                    bounds = self._infer_loop_bounds(init_expr, cond_expr, update_expr)
                    if bounds:
                        loop_bounds[node_id] = bounds
            
            # Recursively process children
            for child in node.children:
                traverse(child)
        
        # Start traversal from the function body
        for child in function_node.children:
            if child.type == 'block':
                traverse(child)
        
        return loop_bounds
    
    def _extract_text(self, node: Node) -> str:
        """
        Extract the text content of an AST node.
        
        Args:
            node: The AST node
            
        Returns:
            str: The text content of the node
        """
        if not node:
            return ""
        
        # Simplified implementation that just returns the text
        return node.text.decode('utf-8') if hasattr(node, 'text') else ""
    
    def _infer_loop_bounds(self, init_expr: str, cond_expr: str, update_expr: str) -> Dict[str, Any]:
        """
        Infer loop bounds from loop expressions.
        
        Args:
            init_expr: Initialization expression
            cond_expr: Condition expression
            update_expr: Update expression
            
        Returns:
            Dict containing bound information or None if bounds cannot be determined
        """
        # This is a simplified implementation
        # A full implementation would parse and analyze the expressions
        
        # Try to match common patterns like "for(i=0; i<n; i++)"
        bounds = {}
        
        # Extract the loop variable
        loop_var = self._extract_loop_variable(init_expr)
        if loop_var:
            bounds['loop_variable'] = loop_var
        
        # Extract the initial value
        initial_value = self._extract_initial_value(init_expr)
        if initial_value is not None:
            bounds['initial_value'] = initial_value
        
        # Extract the bound expression
        bound_expr = self._extract_bound_expression(cond_expr)
        if bound_expr:
            bounds['bound_expression'] = bound_expr
        
        # Extract the update operation
        update_op = self._extract_update_operation(update_expr)
        if update_op:
            bounds['update_operation'] = update_op
        
        return bounds if bounds else None
    
    def _extract_loop_variable(self, init_expr: str) -> Optional[str]:
        """
        Extract the loop variable from an initialization expression.
        
        Args:
            init_expr: The initialization expression
            
        Returns:
            str: The loop variable name or None if not found
        """
        # Simple pattern matching for "var = value" or "let var = value"
        if '=' in init_expr:
            parts = init_expr.split('=')
            var_part = parts[0].strip()
            
            # Handle declarations like "let i = 0"
            if ' ' in var_part:
                var_parts = var_part.split(' ')
                return var_parts[-1].strip()
            
            return var_part
        
        return None
    
    def _extract_initial_value(self, init_expr: str) -> Optional[int]:
        """
        Extract the initial value from an initialization expression.
        
        Args:
            init_expr: The initialization expression
            
        Returns:
            int: The initial value or None if not a numeric constant
        """
        # Simple pattern matching for "var = value"
        if '=' in init_expr:
            parts = init_expr.split('=')
            if len(parts) > 1:
                value_str = parts[1].strip()
                
                # Try to convert to integer
                try:
                    return int(value_str)
                except ValueError:
                    pass
        
        return None
    
    def _extract_bound_expression(self, cond_expr: str) -> Optional[str]:
        """
        Extract the bound expression from a condition expression.
        
        Args:
            cond_expr: The condition expression
            
        Returns:
            str: The bound expression or None if not found
        """
        # Simple pattern matching for comparison operators
        for op in ['<', '<=', '>', '>=', '==', '!=']:
            if op in cond_expr:
                return cond_expr
        
        return None
    
    def _extract_update_operation(self, update_expr: str) -> Optional[str]:
        """
        Extract the update operation from an update expression.
        
        Args:
            update_expr: The update expression
            
        Returns:
            str: The update operation or None if not recognized
        """
        # Check for increment, decrement, or assignment operations
        if '++' in update_expr:
            return 'increment'
        elif '--' in update_expr:
            return 'decrement'
        elif '+=' in update_expr:
            return 'add_assign'
        elif '-=' in update_expr:
            return 'subtract_assign'
        elif '*=' in update_expr:
            return 'multiply_assign'
        elif '/=' in update_expr:
            return 'divide_assign'
        
        return None
    
    def _add_guard_traces(self, cfg: nx.DiGraph, function_node: Node):
        """
        Add authentication and authorization guard traces to the CFG.
        
        Args:
            cfg: The control flow graph
            function_node: The function AST node
        """
        # Find authentication checks
        auth_checks = self._find_authentication_checks(function_node)
        
        # Find authorization checks
        authz_checks = self._find_authorization_checks(function_node)
        
        # Combine all security checks
        all_checks = {**auth_checks, **authz_checks}
        
        # Add guard trace information to the CFG
        for node_id, check_info in all_checks.items():
            if node_id in cfg.nodes:
                # Add the security check to the node
                if 'security_checks' not in cfg.nodes[node_id]:
                    cfg.nodes[node_id]['security_checks'] = []
                
                cfg.nodes[node_id]['security_checks'].append(check_info)
                
                # Mark true branches as guarded paths
                for succ in cfg.successors(node_id):
                    # Check if this is a true branch
                    if (cfg.has_edge(node_id, succ) and
                        cfg[node_id][succ].get('path_condition_type') == 'true'):
                        
                        cfg[node_id][succ]['guarded_by'] = check_info['type']
    
    def _find_authentication_checks(self, function_node: Node) -> Dict[str, Dict[str, Any]]:
        """
        Find authentication checks in the function.
        
        Args:
            function_node: The function AST node
            
        Returns:
            Dict mapping node IDs to authentication check information
        """
        auth_checks = {}
        
        # Patterns for common authentication checks
        auth_patterns = [
            "is_authenticated",
            "is_logged_in",
            "has_session",
            "check_auth",
            "require_auth",
            "authenticated",
            "login_required"
        ]
        
        def traverse(node):
            if node.type == 'if_statement':
                # Get the condition
                condition_node = None
                for child in node.children:
                    if child.type == 'condition':
                        condition_node = child
                        break
                
                if condition_node:
                    # Extract condition text
                    condition_text = self._extract_condition_text(condition_node)
                    
                    # Check if it matches authentication patterns
                    if any(pattern in condition_text for pattern in auth_patterns):
                        # Create a node ID for this if statement
                        node_id = f"if_statement_{node.start_point[0]}_{node.start_point[1]}"
                        
                        auth_checks[node_id] = {
                            "type": "authentication_check",
                            "condition": condition_text,
                            "location": {
                                "line": node.start_point[0] + 1,
                                "column": node.start_point[1]
                            }
                        }
            
            # Also check for authentication decorator patterns
            elif node.type == 'decorated_definition':
                for child in node.children:
                    if child.type == 'decorator':
                        decorator_text = self._extract_text(child)
                        if any(pattern in decorator_text for pattern in auth_patterns):
                            # Create a node ID for this decorator
                            node_id = f"decorator_{node.start_point[0]}_{node.start_point[1]}"
                            
                            auth_checks[node_id] = {
                                "type": "authentication_decorator",
                                "decorator": decorator_text,
                                "location": {
                                    "line": node.start_point[0] + 1,
                                    "column": node.start_point[1]
                                }
                            }
            
            # Recursively process children
            for child in node.children:
                traverse(child)
        
        # Start traversal from the function body
        for child in function_node.children:
            if child.type == 'block':
                traverse(child)
        
        return auth_checks
    
    def _find_authorization_checks(self, function_node: Node) -> Dict[str, Dict[str, Any]]:
        """
        Find authorization checks in the function.
        
        Args:
            function_node: The function AST node
            
        Returns:
            Dict mapping node IDs to authorization check information
        """
        authz_checks = {}
        
        # Patterns for common authorization checks
        authz_patterns = [
            "has_permission",
            "is_authorized",
            "can_access",
            "has_role",
            "is_admin",
            "permission_required",
            "require_permission"
        ]
        
        def traverse(node):
            if node.type == 'if_statement':
                # Get the condition
                condition_node = None
                for child in node.children:
                    if child.type == 'condition':
                        condition_node = child
                        break
                
                if condition_node:
                    # Extract condition text
                    condition_text = self._extract_condition_text(condition_node)
                    
                    # Check if it matches authorization patterns
                    if any(pattern in condition_text for pattern in authz_patterns):
                        # Create a node ID for this if statement
                        node_id = f"if_statement_{node.start_point[0]}_{node.start_point[1]}"
                        
                        authz_checks[node_id] = {
                            "type": "authorization_check",
                            "condition": condition_text,
                            "location": {
                                "line": node.start_point[0] + 1,
                                "column": node.start_point[1]
                            }
                        }
            
            # Also check for authorization decorator patterns
            elif node.type == 'decorated_definition':
                for child in node.children:
                    if child.type == 'decorator':
                        decorator_text = self._extract_text(child)
                        if any(pattern in decorator_text for pattern in authz_patterns):
                            # Create a node ID for this decorator
                            node_id = f"decorator_{node.start_point[0]}_{node.start_point[1]}"
                            
                            authz_checks[node_id] = {
                                "type": "authorization_decorator",
                                "decorator": decorator_text,
                                "location": {
                                    "line": node.start_point[0] + 1,
                                    "column": node.start_point[1]
                                }
                            }
            
            # Recursively process children
            for child in node.children:
                traverse(child)
        
        # Start traversal from the function body
        for child in function_node.children:
            if child.type == 'block':
                traverse(child)
        
        return authz_checks
    
    def analyze_path_feasibility(self, cfg: nx.DiGraph, path: List[str]) -> Tuple[bool, Dict[str, Any]]:
        """
        Analyze the feasibility of a path through the CFG.
        
        Args:
            cfg: The control flow graph
            path: A list of node IDs representing a path through the graph
            
        Returns:
            Tuple of (is_feasible, constraints)
        """
        if not path or len(path) < 2:
            return True, {}
        
        # Collect all constraints along the path
        constraints = []
        guard_traces = []
        
        for i in range(len(path) - 1):
            source = path[i]
            target = path[i + 1]
            
            # Check if the edge exists
            if not cfg.has_edge(source, target):
                return False, {"error": "Path contains non-existent edge"}
            
            # Add the edge constraint if it exists
            edge_data = cfg[source][target]
            if 'condition' in edge_data:
                constraints.append({
                    "condition": edge_data['condition'],
                    "type": edge_data.get('path_condition_type', 'unknown')
                })
            
            # Add guard trace if it exists
            if 'guarded_by' in edge_data:
                guard_traces.append({
                    "type": edge_data['guarded_by'],
                    "edge": (source, target)
                })
            
            # Check for loop bounds constraints
            if 'loop_bounds' in cfg.nodes[source]:
                constraints.append({
                    "loop_bounds": cfg.nodes[source]['loop_bounds'],
                    "node": source
                })
        
        # Analyze constraints for satisfiability
        # This is a simplified implementation - a full implementation would use an SMT solver
        is_feasible = self._check_constraints_satisfiability(constraints)
        
        return is_feasible, {
            "constraints": constraints,
            "guard_traces": guard_traces
        }
    
    def _check_constraints_satisfiability(self, constraints: List[Dict[str, Any]]) -> bool:
        """
        Check if a set of constraints is satisfiable.
        
        In a full implementation, this would use an SMT solver like Z3.
        Here, we provide a simplified version that just checks for obvious contradictions.
        
        Args:
            constraints: List of constraints
            
        Returns:
            bool: True if constraints appear satisfiable, False otherwise
        """
        # This is a very simplified implementation
        # A real implementation would parse the constraints and use a solver
        
        # Check for obvious contradictions like "x > 0" and "x <= 0"
        conditions = [c.get("condition") for c in constraints if "condition" in c]
        
        # Look for direct contradictions
        for i, c1 in enumerate(conditions):
            for c2 in conditions[i+1:]:
                if c1 and c2:
                    # Simple check for NOT(condition) pattern
                    if c1 == f"NOT({c2})" or c2 == f"NOT({c1})":
                        return False
        
        # No obvious contradictions found
        return True
    
    def get_function_cfg(self, function_id: str) -> Optional[nx.DiGraph]:
        """
        Get the enhanced CFG for a specific function.
        
        Args:
            function_id: The function identifier
            
        Returns:
            The enhanced CFG or None if not found
        """
        return self.function_cfgs.get(function_id) 