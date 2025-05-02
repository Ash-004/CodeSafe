import networkx as nx
from typing import Dict, Any, List, Tuple, Optional
import logging
from tree_sitter import Node


logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class CallGraphGenerator:
    """Builds a call graph from Abstract Syntax Trees (ASTs)."""
    
    def __init__(self):
        self.graph = nx.DiGraph() 
        self.current_file_path = None
        self.class_context: List[str] = []
        self.defined_functions = set()
    
    def build_from_asts(self, ast_data_list: List[Dict[str, Any]]) -> nx.DiGraph:
        """Build a call graph by processing multiple ASTs."""
        self.graph = nx.DiGraph() 
        self.defined_functions = set() 
        
        
        for ast_data in ast_data_list:
            if not ast_data or 'ast' not in ast_data:
                continue
            language = ast_data.get('language')
            tree = ast_data.get('ast')
            file_path = ast_data.get('path')
            
            if not tree or not language or not file_path:
                continue
                
            logging.debug(f"First pass: Finding definitions in {file_path} ({language})")
            self.current_file_path = file_path
            self._find_definitions(tree.root_node, language)
            
        logging.info(f"Found {len(self.defined_functions)} function/method definitions.")
        
        
        for qualified_name in self.defined_functions:
            
            
            parts = qualified_name.split('::')
            file = parts[0] if len(parts) > 1 else 'unknown'
            
            node_type = 'method' if '.' in parts[-1] else 'function' 
            if not self.graph.has_node(qualified_name):
                self.graph.add_node(qualified_name, file=file, type=node_type)
        
        
        for ast_data in ast_data_list:
            if not ast_data or 'ast' not in ast_data:
                continue
            language = ast_data.get('language')
            tree = ast_data.get('ast')
            file_path = ast_data.get('path')
            
            if not tree or not language or not file_path:
                continue

            logging.debug(f"Second pass: Finding calls in {file_path} ({language})")
            self.current_file_path = file_path
            
            self.class_context = []
            self._process_node(tree.root_node, language, current_func_or_method=None)
            
        return self.graph

    def _qualify_name(self, name: str, is_method: bool = False) -> str:
        """Qualify function/method name with file path and full class context."""
        if is_method and self.class_context:
            full_class_name = '.'.join(self.class_context)
            return f"{self.current_file_path}::{full_class_name}.{name}"
        else:
            return f"{self.current_file_path}::{name}"

    def _find_definitions(self, node: Node, language: str):
        """Recursively traverse the AST to find function and method definitions."""
        node_type = node.type
        is_class_definition = node_type == 'class_definition'
        class_name_added = None

        if language == 'python' and is_class_definition:
            class_name_node = node.child_by_field_name('name')
            if class_name_node:
                class_name_added = class_name_node.text.decode('utf8')
                self.class_context.append(class_name_added)

        if language == 'python':
            if node_type == 'function_definition':
                name_node = node.child_by_field_name('name')
                if name_node:
                    func_name = name_node.text.decode('utf8')
                    parent_type = node.parent.type if node.parent else None
                    is_method = self.class_context and parent_type == 'block' 
                                        
                    qualified_name = self._qualify_name(func_name, is_method=is_method)
                    self.defined_functions.add(qualified_name)
                    logging.debug(f" Found definition: {qualified_name}")
            
        
        for child in node.children:
            self._find_definitions(child, language)
            
        if class_name_added:
            self.class_context.pop()
            
    def _process_node(self, node: Node, language: str, current_func_or_method: Optional[str]):
        """Recursively traverse the AST to find calls and build the graph."""
        node_type = node.type
        new_context = current_func_or_method
        is_class_definition = node_type == 'class_definition'
        class_name_added = None

        if language == 'python' and is_class_definition:
            class_name_node = node.child_by_field_name('name')
            if class_name_node:
                class_name_added = class_name_node.text.decode('utf8')
                self.class_context.append(class_name_added)

        if language == 'python':
            if node_type == 'function_definition':
                name_node = node.child_by_field_name('name')
                if name_node:
                    func_name = name_node.text.decode('utf8')
                    parent_type = node.parent.type if node.parent else None
                    is_method = self.class_context and parent_type == 'block'
                    new_context = self._qualify_name(func_name, is_method=is_method)
                    
                    if not self.graph.has_node(new_context):
                        self.graph.add_node(new_context, file=self.current_file_path, type='function' if not is_method else 'method')
            
            elif node_type == 'call':
                caller_context = current_func_or_method
                if not caller_context:
                    caller_context = f"<module>:{self.current_file_path}" 
                    if not self.graph.has_node(caller_context):
                        self.graph.add_node(caller_context, file=self.current_file_path, type='module')
                
                call_target_node = node.child_by_field_name('function')
                if call_target_node:
                    target = self._extract_call_target_name(call_target_node)
                    if target:
                        qualified_target = None
                        is_constructor = False
                        
                        
                        potential_init_target = None
                        
                        if isinstance(target, tuple):
                            obj_name, class_name = target
                            if obj_name == 'self' and self.class_context:
                                
                                current_context_prefix = '.'.join(self.class_context)
                                potential_init_target = f"{self.current_file_path}::{current_context_prefix}.{class_name}.__init__"
                                
                        elif isinstance(target, str):
                            
                            
                            current_context_prefix = '.'.join(self.class_context) if self.class_context else ''
                            if current_context_prefix:
                                
                                potential_nested_init = f"{self.current_file_path}::{current_context_prefix}.{target}.__init__"
                                if potential_nested_init in self.defined_functions:
                                    potential_init_target = potential_nested_init
                                
                            
                            if not potential_init_target:
                                potential_global_init = f"{self.current_file_path}::{target}.__init__"
                                if potential_global_init in self.defined_functions:
                                     potential_init_target = potential_global_init
                                
                        
                        if potential_init_target and potential_init_target in self.defined_functions:
                            qualified_target = potential_init_target
                            is_constructor = True
                            logging.debug(f" Found constructor call: {caller_context} -> {qualified_target}")
                        

                        
                        
                        if not qualified_target and isinstance(target, tuple):
                        
                            obj_name, method_name = target
                            
                            if obj_name == 'self' and self.class_context:
                                full_class_name = '.'.join(self.class_context)
                                potential_target = f"{self.current_file_path}::{full_class_name}.{method_name}"
                                if potential_target in self.defined_functions:
                                    qualified_target = potential_target

                        
                        if not qualified_target and isinstance(target, str):
                            
                            potential_target_local = f"{self.current_file_path}::{target}"
                            if potential_target_local in self.defined_functions:
                                qualified_target = potential_target_local
                                
                        
                        if qualified_target:
                            if not self.graph.has_node(caller_context): 
                                 self.graph.add_node(caller_context, file=self.current_file_path)
                            if not self.graph.has_node(qualified_target):
                                 
                                 target_file = 'unknown' 
                                 
                                 self.graph.add_node(qualified_target, file=target_file)
                                 
                            logging.debug(f" Adding edge: {caller_context} -> {qualified_target}")
                            self.graph.add_edge(caller_context, qualified_target)
                            
                        
                        else:
                             raw_target_name = None
                             if isinstance(target, str):
                                 raw_target_name = target 
                             elif isinstance(target, tuple):
                                 raw_target_name = f"{target[0]}.{target[1]}" 
                             
                             if raw_target_name:
                                 logging.debug(f" Call to unresolved target '{raw_target_name}' in {caller_context}")
                                 unresolved_target_name = f"UNRESOLVED::{raw_target_name}" 
                                 if not self.graph.has_node(caller_context):
                                     self.graph.add_node(caller_context, file=self.current_file_path)
                                 if not self.graph.has_node(unresolved_target_name):
                                     self.graph.add_node(unresolved_target_name, file='unknown', type='unresolved')
                                 self.graph.add_edge(caller_context, unresolved_target_name)
                             else:
                                 
                                 logging.warning(f" Could not determine raw target name for call in {caller_context}")
                    
        for child in node.children:
            self._process_node(child, language, new_context)
            
        if class_name_added:
            self.class_context.pop()
            
    def _extract_call_target_name(self, node: Node) -> Optional[str | Tuple[str, str]]:
        """Extract the name of the function/method being called."""
        node_type = node.type
        
        if node_type == 'identifier':
            
            return node.text.decode('utf8')
            
        elif node_type == 'attribute': 
            
            obj_node = node.child_by_field_name('object')
            attr_node = node.child_by_field_name('attribute')
            
            if obj_node and attr_node and attr_node.type == 'identifier':
                attr_name = attr_node.text.decode('utf8')
                
                
                if obj_node.type == 'identifier':
                    obj_name = obj_node.text.decode('utf8')
                    
                    return (obj_name, attr_name) 
                
            
                try:
                    obj_text = obj_node.text.decode('utf8')
                    
                    return f"{obj_text}.{attr_name}" 
                except UnicodeDecodeError:
                    return attr_name         
        return None 

    def enrich_graph(self, metadata: Dict[str, Any]):
        logging.warning("enrich_graph is not fully implemented.")
        pass 