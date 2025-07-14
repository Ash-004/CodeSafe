import os
import logging
from typing import Dict, Any, List, Optional, Set, Tuple
import networkx as nx
from tree_sitter import Node, Tree

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

class DataFlowBuilder:
    """
    Builds a precise intra-procedural data flow graph (DFG) for Python functions.
    
    This implements an SSA-like (Static Single Assignment) representation to track
    data flow within functions, including:
    - Variable definitions and uses
    - Field-sensitive access paths
    - Alias tracking
    """
    
    def __init__(self, ast_parser=None):
        """
        Initialize the data flow builder.
        
        Args:
            ast_parser: Parser that provides ASTs for analysis
        """
        self.ast_parser = ast_parser
        self.function_dfgs = {}  # Dictionary to store DFGs for each function
    
    def build_dfg_for_function(self, function_node: Node, file_path: str) -> nx.DiGraph:
        """
        Build a data flow graph for a single function.
        
        Args:
            function_node: The function AST node
            file_path: Path to the file containing the function
            
        Returns:
            nx.DiGraph: The constructed data flow graph
        """
        logger.debug(f"Building DFG for function at {file_path}:{function_node.start_point[0]+1}")
        
        # Create a new directed graph for this function
        dfg = nx.DiGraph()
        
        # Extract function name and create a unique identifier
        function_name = self._get_function_name(function_node)
        function_id = f"{file_path}::{function_name}"
        
        # Add function metadata to the graph
        dfg.graph['function_id'] = function_id
        dfg.graph['file_path'] = file_path
        dfg.graph['function_name'] = function_name
        
        # Initialize variable tracking for SSA conversion
        variables = {}  # Maps variable names to their current SSA version
        defs = {}       # Maps variable SSA versions to their definition nodes
        uses = {}       # Maps variable SSA versions to their use nodes
        phi_nodes = {}  # Maps join points to their φ-nodes
        
        # Generate the CFG for the function first (needed for SSA)
        cfg = self._build_cfg_for_function(function_node)
        
        # Apply SSA conversion using the algorithm from the SSA Book (§12.3)
        self._convert_to_ssa(function_node, cfg, variables, defs, uses, phi_nodes, dfg)
        
        # Build access paths for each variable (user.profile.address.zip)
        access_paths = self._build_access_paths(function_node, variables)
        
        # Track aliases between variables
        aliases = self._analyze_aliases(function_node, variables, defs, dfg)
        
        # Add data flow edges based on def-use chains
        self._add_data_flow_edges(defs, uses, dfg)
        
        # Annotate nodes with access paths and aliases
        self._annotate_nodes_with_metadata(dfg, access_paths, aliases)
        
        # Store the DFG for this function
        self.function_dfgs[function_id] = dfg
        
        logger.debug(f"Completed DFG for function {function_name} with {dfg.number_of_nodes()} nodes")
        return dfg
    
    def _get_function_name(self, function_node: Node) -> str:
        """Extract the function name from an AST node."""
        # Find the identifier node that represents the function name
        for child in function_node.children:
            if child.type == 'identifier':
                return child.text.decode('utf-8')
        
        # If no identifier found (anonymous function), generate a placeholder
        return f"anonymous_func_{function_node.start_point[0]+1}"
    
    def _build_cfg_for_function(self, function_node: Node) -> nx.DiGraph:
        """
        Build a Control Flow Graph (CFG) for a function.
        This is needed as a prerequisite for SSA conversion.
        
        Args:
            function_node: The function AST node
            
        Returns:
            nx.DiGraph: The control flow graph
        """
        cfg = nx.DiGraph()
        
        # Extract the function body
        body_node = None
        for child in function_node.children:
            if child.type == 'block':
                body_node = child
                break
        
        if not body_node:
            logger.warning(f"Could not find function body for function at {function_node.start_point}")
            return cfg
        
        # Create the entry and exit nodes
        entry_node_id = f"ENTRY_{function_node.start_point[0]}"
        exit_node_id = f"EXIT_{function_node.start_point[0]}"
        
        cfg.add_node(entry_node_id, type='entry', ast_node=None)
        cfg.add_node(exit_node_id, type='exit', ast_node=None)
        
        # Process the function body to build the CFG
        current_node_id = entry_node_id
        
        # Process statements in the function body
        for stmt in body_node.children:
            # Skip comments, docstrings, etc.
            if stmt.type in ('comment', 'string'):
                continue
                
            # Create a node for this statement
            stmt_id = f"{stmt.type}_{stmt.start_point[0]}_{stmt.start_point[1]}"
            cfg.add_node(stmt_id, type=stmt.type, ast_node=stmt)
            
            # Connect to the previous statement
            cfg.add_edge(current_node_id, stmt_id)
            
            # Handle control flow statements
            if stmt.type == 'if_statement':
                self._process_if_statement(stmt, stmt_id, cfg, exit_node_id)
            elif stmt.type == 'while_statement' or stmt.type == 'for_statement':
                self._process_loop_statement(stmt, stmt_id, cfg, exit_node_id)
            elif stmt.type == 'return_statement':
                cfg.add_edge(stmt_id, exit_node_id)
            elif stmt.type == 'break_statement':
                # Handle break statements (needs loop context)
                pass
            elif stmt.type == 'continue_statement':
                # Handle continue statements (needs loop context)
                pass
            else:
                # For normal statements, flow continues to next statement
                current_node_id = stmt_id
        
        # If there are no returns at the end, connect the last statement to exit
        if current_node_id != entry_node_id:
            cfg.add_edge(current_node_id, exit_node_id)
        else:
            # Empty function body
            cfg.add_edge(entry_node_id, exit_node_id)
        
        return cfg
    
    def _process_if_statement(self, if_node: Node, if_id: str, cfg: nx.DiGraph, exit_node_id: str):
        """Process an if statement for CFG construction."""
        # Find the condition, then/else blocks
        condition_node = None
        then_block = None
        else_block = None
        
        for child in if_node.children:
            if child.type == 'condition':
                condition_node = child
            elif child.type == 'consequence':
                then_block = child
            elif child.type == 'alternative':
                else_block = child
        
        # Create nodes for then and else branches
        join_node_id = f"JOIN_{if_node.end_point[0]}_{if_node.end_point[1]}"
        cfg.add_node(join_node_id, type='join', ast_node=None)
        
        # Process the then branch
        if then_block:
            then_id = f"THEN_{then_block.start_point[0]}_{then_block.start_point[1]}"
            cfg.add_node(then_id, type='block', ast_node=then_block)
            cfg.add_edge(if_id, then_id, condition=True)
            cfg.add_edge(then_id, join_node_id)
        
        # Process the else branch
        if else_block:
            else_id = f"ELSE_{else_block.start_point[0]}_{else_block.start_point[1]}"
            cfg.add_node(else_id, type='block', ast_node=else_block)
            cfg.add_edge(if_id, else_id, condition=False)
            cfg.add_edge(else_id, join_node_id)
        else:
            # If no else branch, create a direct edge from if to join
            cfg.add_edge(if_id, join_node_id, condition=False)
    
    def _process_loop_statement(self, loop_node: Node, loop_id: str, cfg: nx.DiGraph, exit_node_id: str):
        """Process a loop statement for CFG construction."""
        # Find the condition and body nodes
        condition_node = None
        body_node = None
        
        for child in loop_node.children:
            if child.type == 'condition':
                condition_node = child
            elif child.type == 'block':
                body_node = child
        
        # Create loop header and exit nodes
        loop_header_id = f"LOOP_HEADER_{loop_node.start_point[0]}_{loop_node.start_point[1]}"
        loop_exit_id = f"LOOP_EXIT_{loop_node.end_point[0]}_{loop_node.end_point[1]}"
        
        cfg.add_node(loop_header_id, type='loop_header', ast_node=condition_node)
        cfg.add_node(loop_exit_id, type='loop_exit', ast_node=None)
        
        # Edge from loop node to header
        cfg.add_edge(loop_id, loop_header_id)
        
        # Process the body if it exists
        if body_node:
            body_id = f"LOOP_BODY_{body_node.start_point[0]}_{body_node.start_point[1]}"
            cfg.add_node(body_id, type='block', ast_node=body_node)
            
            # Edge from header to body (condition true)
            cfg.add_edge(loop_header_id, body_id, condition=True)
            
            # Edge from body back to header (loop)
            cfg.add_edge(body_id, loop_header_id)
        
        # Edge from header to exit (condition false)
        cfg.add_edge(loop_header_id, loop_exit_id, condition=False)
    
    def _convert_to_ssa(self, function_node: Node, cfg: nx.DiGraph, variables: Dict, 
                       defs: Dict, uses: Dict, phi_nodes: Dict, dfg: nx.DiGraph):
        """
        Convert the function to SSA form following the algorithm from SSA Book §12.3.
        
        This implementation:
        1. Finds all variable definitions and uses
        2. Inserts φ-nodes at join points
        3. Renames variables to ensure each variable has exactly one definition
        
        Args:
            function_node: The function AST node
            cfg: Control flow graph for the function
            variables: Dict to track current SSA version for each variable
            defs: Dict to track definition nodes for each SSA variable
            uses: Dict to track use nodes for each SSA variable
            phi_nodes: Dict to track φ-nodes at join points
            dfg: Data flow graph being constructed
        """
        # 1. Find all variable definitions in the function
        var_defs = self._find_variable_definitions(function_node)
        
        # 2. Calculate dominance frontiers for the CFG
        dominance_frontiers = self._compute_dominance_frontiers(cfg)
        
        # 3. Insert φ-nodes for variables at join points
        for var_name, def_nodes in var_defs.items():
            # Skip if there's only one definition
            if len(def_nodes) <= 1:
                continue
                
            # Find join points where φ-nodes are needed
            phi_insertion_points = set()
            for def_node in def_nodes:
                if def_node in dominance_frontiers:
                    phi_insertion_points.update(dominance_frontiers[def_node])
            
            # Insert φ-nodes at join points
            for join_point in phi_insertion_points:
                if join_point not in phi_nodes:
                    phi_nodes[join_point] = {}
                    
                phi_nodes[join_point][var_name] = f"{var_name}_phi_{join_point}"
                
                # Add the φ-node to the DFG
                phi_node_id = f"PHI_{var_name}_{join_point}"
                dfg.add_node(phi_node_id, type='phi', variable=var_name)
        
        # 4. Rename variables to create SSA form
        self._rename_variables(cfg.nodes()[0], cfg, variables, defs, uses, phi_nodes, dfg, set())
    
    def _find_variable_definitions(self, function_node: Node) -> Dict[str, List[str]]:
        """Find all variable definitions in a function."""
        var_defs = {}
        
        def traverse(node):
            if node.type == 'assignment':
                # Extract the left-hand side (variable being defined)
                lhs = None
                for child in node.children:
                    if child.type == 'identifier':
                        lhs = child.text.decode('utf-8')
                        break
                
                if lhs:
                    node_id = f"{node.type}_{node.start_point[0]}_{node.start_point[1]}"
                    if lhs not in var_defs:
                        var_defs[lhs] = []
                    var_defs[lhs].append(node_id)
            
            # Recursively process children
            for child in node.children:
                traverse(child)
        
        traverse(function_node)
        return var_defs
    
    def _compute_dominance_frontiers(self, cfg: nx.DiGraph) -> Dict[str, Set[str]]:
        """Compute dominance frontiers for a control flow graph."""
        # Compute dominators
        entry_node = [n for n, d in cfg.in_degree() if d == 0][0]
        dominators = nx.immediate_dominators(cfg, entry_node)
        
        # Compute dominance frontiers
        frontiers = {}
        for node in cfg.nodes():
            frontiers[node] = set()
        
        for node in cfg.nodes():
            # Skip if node has fewer than 2 predecessors
            if len(list(cfg.predecessors(node))) < 2:
                continue
                
            # For each predecessor of node
            for pred in cfg.predecessors(node):
                runner = pred
                while runner != dominators[node]:
                    frontiers[runner].add(node)
                    runner = dominators[runner]
        
        return frontiers
    
    def _rename_variables(self, node: str, cfg: nx.DiGraph, variables: Dict, 
                          defs: Dict, uses: Dict, phi_nodes: Dict, dfg: nx.DiGraph, visited: Set):
        """
        Rename variables to create SSA form (recursive algorithm).
        
        Args:
            node: Current CFG node being processed
            cfg: Control flow graph
            variables: Dict tracking current SSA version for each variable
            defs: Dict tracking definition nodes for each SSA variable
            uses: Dict tracking use nodes for each SSA variable
            phi_nodes: Dict tracking φ-nodes at join points
            dfg: Data flow graph being constructed
            visited: Set of visited nodes to prevent cycles
        """
        if node in visited:
            return
        visited.add(node)
        
        # Process φ-nodes at this node if any
        if node in phi_nodes:
            for var_name, phi_id in phi_nodes[node].items():
                # Create a new version for this variable
                if var_name not in variables:
                    variables[var_name] = 0
                variables[var_name] += 1
                current_version = variables[var_name]
                
                # Record this definition
                ssa_var = f"{var_name}_{current_version}"
                defs[ssa_var] = phi_id
                
                # Add the φ-node to the DFG
                dfg.add_node(phi_id, type='phi', variable=var_name, ssa_variable=ssa_var)
        
        # Process AST node attached to this CFG node
        ast_node = cfg.nodes[node].get('ast_node')
        if ast_node:
            self._process_ast_node_for_ssa(ast_node, variables, defs, uses, dfg)
        
        # Process children in DFS order
        for succ in cfg.successors(node):
            # For φ-nodes in successor, add the current versions as inputs
            if succ in phi_nodes:
                for var_name in phi_nodes[succ]:
                    if var_name in variables:
                        current_version = variables[var_name]
                        ssa_var = f"{var_name}_{current_version}"
                        phi_id = phi_nodes[succ][var_name]
                        
                        # Add edge from current version to φ-node
                        if ssa_var in defs:
                            dfg.add_edge(defs[ssa_var], phi_id, type='phi_input')
            
            # Recursively process successor
            self._rename_variables(succ, cfg, variables.copy(), defs, uses, phi_nodes, dfg, visited)
    
    def _process_ast_node_for_ssa(self, ast_node: Node, variables: Dict, 
                                defs: Dict, uses: Dict, dfg: nx.DiGraph):
        """Process an AST node to update SSA information."""
        # Handle variable definitions (assignments)
        if ast_node.type == 'assignment':
            # Extract the left-hand side (variable being defined)
            lhs = None
            for child in ast_node.children:
                if child.type == 'identifier':
                    lhs = child.text.decode('utf-8')
                    break
            
            if lhs:
                # Create a new version for this variable
                if lhs not in variables:
                    variables[lhs] = 0
                variables[lhs] += 1
                current_version = variables[lhs]
                
                # Record this definition
                node_id = f"{ast_node.type}_{ast_node.start_point[0]}_{ast_node.start_point[1]}"
                ssa_var = f"{lhs}_{current_version}"
                defs[ssa_var] = node_id
                
                # Add the definition node to the DFG
                dfg.add_node(node_id, type='definition', variable=lhs, 
                            ssa_variable=ssa_var, location=ast_node.start_point)
                
                # Process the right-hand side for variable uses
                rhs_node = ast_node.child_by_field_name('right')
                if rhs_node:
                    self._find_variable_uses(rhs_node, variables, uses, dfg, node_id)
        
        # Handle other expressions that may contain variable uses
        elif ast_node.type in ('expression_statement', 'return_statement', 'if_statement', 'while_statement'):
            node_id = f"{ast_node.type}_{ast_node.start_point[0]}_{ast_node.start_point[1]}"
            dfg.add_node(node_id, type='statement', location=ast_node.start_point)
            
            # Process the expression for variable uses
            for child in ast_node.children:
                if child.type not in ('keyword', 'punctuation'):
                    self._find_variable_uses(child, variables, uses, dfg, node_id)
    
    def _find_variable_uses(self, node: Node, variables: Dict, 
                           uses: Dict, dfg: nx.DiGraph, parent_id: str):
        """
        Find variable uses in an expression.
        
        Args:
            node: The expression node to analyze
            variables: Dict tracking current SSA version for each variable
            uses: Dict tracking use nodes for each SSA variable
            dfg: Data flow graph being constructed
            parent_id: ID of the parent node in the DFG
        """
        if node.type == 'identifier':
            var_name = node.text.decode('utf-8')
            if var_name in variables:
                current_version = variables[var_name]
                ssa_var = f"{var_name}_{current_version}"
                
                # Record this use
                if ssa_var not in uses:
                    uses[ssa_var] = []
                uses[ssa_var].append(parent_id)
                
                # Add edge from definition to use if definition exists
                if ssa_var in defs:
                    dfg.add_edge(defs[ssa_var], parent_id, type='data_flow', variable=var_name)
        
        # Recursively process children
        for child in node.children:
            self._find_variable_uses(child, variables, uses, dfg, parent_id)
    
    def _build_access_paths(self, function_node: Node, variables: Dict) -> Dict[str, str]:
        """
        Build access paths for variables (e.g., user.profile.address.zip).
        
        Args:
            function_node: The function AST node
            variables: Dict of variables in the function
            
        Returns:
            Dict mapping variable names to their access paths
        """
        access_paths = {}
        
        def traverse(node, current_path=''):
            if node.type == 'assignment':
                # Extract the left-hand side variable
                lhs = None
                for child in node.children:
                    if child.type == 'identifier':
                        lhs = child.text.decode('utf-8')
                        break
                
                if lhs:
                    # Find the right-hand side
                    rhs_node = node.child_by_field_name('right')
                    if rhs_node and rhs_node.type == 'attribute':
                        # Extract the full access path from the attribute chain
                        path = self._extract_attribute_chain(rhs_node)
                        if path:
                            access_paths[lhs] = path
            
            # Recursively process children
            for child in node.children:
                traverse(child, current_path)
        
        traverse(function_node)
        return access_paths
    
    def _extract_attribute_chain(self, node: Node) -> str:
        """Extract an attribute chain (e.g., user.profile.address) from an attribute node."""
        if node.type != 'attribute':
            return None
        
        # Get the object part of the attribute
        obj_node = node.child_by_field_name('object')
        if not obj_node:
            return None
        
        # Get the attribute part
        attr_node = node.child_by_field_name('attribute')
        if not attr_node:
            return None
        
        attr_name = attr_node.text.decode('utf-8')
        
        # Recursively extract the object part
        if obj_node.type == 'attribute':
            prefix = self._extract_attribute_chain(obj_node)
            if prefix:
                return f"{prefix}.{attr_name}"
        elif obj_node.type == 'identifier':
            obj_name = obj_node.text.decode('utf-8')
            return f"{obj_name}.{attr_name}"
        
        return None
    
    def _analyze_aliases(self, function_node: Node, variables: Dict, defs: Dict, dfg: nx.DiGraph) -> Dict:
        """
        Enhanced SSA-based alias analysis to reduce false positives.
        
        Args:
            function_node: The function AST node
            variables: Dict of variables in the function
            defs: Dict of definitions
            dfg: Data flow graph
            
        Returns:
            Dict of alias information with enhanced analysis
        """
        aliases = {}
        alias_sets = {}  # Equivalence classes of aliased variables
        points_to = {}   # Points-to information for each variable
        
        def add_alias_relationship(lhs: str, rhs: str, alias_type: str = 'direct'):
            """Add an alias relationship and update equivalence classes."""
            aliases[lhs] = {'target': rhs, 'type': alias_type}
            
            # Update equivalence classes
            lhs_set = alias_sets.get(lhs, {lhs})
            rhs_set = alias_sets.get(rhs, {rhs})
            merged_set = lhs_set | rhs_set
            
            for var in merged_set:
                alias_sets[var] = merged_set
        
        def analyze_assignment(node):
            """Analyze assignment for various alias patterns."""
            lhs_node = node.child_by_field_name('left')
            rhs_node = node.child_by_field_name('right')
            
            if not lhs_node or not rhs_node:
                return
            
            lhs = self._extract_variable_name(lhs_node)
            if not lhs:
                return
            
            # Handle different types of assignments
            if rhs_node.type == 'identifier':
                # Direct alias: x = y
                rhs = rhs_node.text.decode('utf-8')
                add_alias_relationship(lhs, rhs, 'direct')
                
            elif rhs_node.type == 'attribute':
                # Field access: x = obj.field
                obj_path = self._extract_attribute_chain(rhs_node)
                if obj_path:
                    points_to[lhs] = obj_path
                    add_alias_relationship(lhs, obj_path, 'field_access')
                    
            elif rhs_node.type == 'subscript':
                # Array/dict access: x = arr[idx]
                obj_node = rhs_node.child_by_field_name('value')
                if obj_node and obj_node.type == 'identifier':
                    obj_name = obj_node.text.decode('utf-8')
                    add_alias_relationship(lhs, obj_name, 'indexed_access')
                    
            elif rhs_node.type == 'call':
                # Function call: x = func()
                # Check for factory methods that create aliases
                func_node = rhs_node.child_by_field_name('function')
                if func_node:
                    func_name = self._extract_function_name(func_node)
                    if func_name in ['copy', 'deepcopy', 'clone']:
                        # These create new objects, not aliases
                        pass
                    else:
                        # Method calls might return references
                        if '.' in func_name:
                            base_obj = func_name.split('.')[0]
                            add_alias_relationship(lhs, base_obj, 'method_result')
        
        def traverse(node):
            if node.type == 'assignment':
                analyze_assignment(node)
            elif node.type == 'augmented_assignment':
                # Handle += -= etc., which modify in place
                lhs_node = node.child_by_field_name('left')
                if lhs_node:
                    lhs = self._extract_variable_name(lhs_node)
                    if lhs in alias_sets:
                        # All variables in the alias set are affected
                        for aliased_var in alias_sets[lhs]:
                            add_alias_relationship(aliased_var, lhs, 'mutation')
            
            # Recursively process children
            for child in node.children:
                traverse(child)
        
        traverse(function_node)
        
        # Update DFG with alias edges
        self._add_alias_edges_to_dfg(aliases, alias_sets, defs, dfg)
        
        return {
            'aliases': aliases,
            'alias_sets': alias_sets,
            'points_to': points_to
        }
    
    def _extract_variable_name(self, node: Node) -> str:
        """Extract variable name from various node types."""
        if node.type == 'identifier':
            return node.text.decode('utf-8')
        elif node.type == 'attribute':
            return self._extract_attribute_chain(node)
        elif node.type == 'subscript':
            value_node = node.child_by_field_name('value')
            if value_node:
                return self._extract_variable_name(value_node)
        return None
    
    def _extract_function_name(self, node: Node) -> str:
        """Extract function name from a function call node."""
        if node.type == 'identifier':
            return node.text.decode('utf-8')
        elif node.type == 'attribute':
            return self._extract_attribute_chain(node)
        return None
    
    def _add_alias_edges_to_dfg(self, aliases: Dict, alias_sets: Dict, defs: Dict, dfg: nx.DiGraph):
        """Add enhanced alias edges to the data flow graph."""
        for var, alias_info in aliases.items():
            target = alias_info['target']
            alias_type = alias_info['type']
            
            # Find all SSA versions of both variables
            var_versions = [k for k in defs.keys() if k.startswith(f"{var}_")]
            target_versions = [k for k in defs.keys() if k.startswith(f"{target}_")]
            
            # Add alias edges between relevant versions
            for var_ssa in var_versions:
                for target_ssa in target_versions:
                    if var_ssa in defs and target_ssa in defs:
                        dfg.add_edge(defs[target_ssa], defs[var_ssa], 
                                   type='alias', alias_type=alias_type,
                                   strength=self._compute_alias_strength(alias_type))
    
    def _compute_alias_strength(self, alias_type: str) -> float:
        """Compute alias strength based on type for precision."""
        strength_map = {
            'direct': 1.0,         # x = y
            'field_access': 0.8,   # x = obj.field
            'indexed_access': 0.6, # x = arr[i]
            'method_result': 0.4,  # x = obj.method()
            'mutation': 0.9        # x += y affects aliases
        }
        return strength_map.get(alias_type, 0.5)
    
    def _add_data_flow_edges(self, defs: Dict, uses: Dict, dfg: nx.DiGraph):
        """
        Add data flow edges based on def-use chains.
        
        Args:
            defs: Dict of definitions
            uses: Dict of uses
            dfg: Data flow graph
        """
        for ssa_var, def_id in defs.items():
            if ssa_var in uses:
                for use_id in uses[ssa_var]:
                    dfg.add_edge(def_id, use_id, type='data_flow', variable=ssa_var)
    
    def _annotate_nodes_with_metadata(self, dfg: nx.DiGraph, access_paths: Dict, aliases: Dict):
        """
        Annotate DFG nodes with metadata like access paths and aliases.
        
        Args:
            dfg: Data flow graph
            access_paths: Dict of access paths for variables
            aliases: Dict of alias information
        """
        for node_id, data in dfg.nodes(data=True):
            if 'variable' in data:
                var_name = data['variable']
                
                # Add access path if available
                if var_name in access_paths:
                    dfg.nodes[node_id]['access_path'] = access_paths[var_name]
                
                # Add alias information if available
                if var_name in aliases:
                    dfg.nodes[node_id]['alias_to'] = aliases[var_name] 