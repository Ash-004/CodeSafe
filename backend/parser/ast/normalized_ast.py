from __future__ import annotations
from typing import List, Optional, Dict, Any, Tuple, Generator
from tree_sitter import Node, Tree

# A mapping from language-specific node types to a normalized type.
# This will need to be expanded for more languages and node types.
TYPE_MAPPINGS = {
    'python': {
        'function_definition': 'function_definition',
        'class_definition': 'class_definition',
        'call': 'call_expression',
        'identifier': 'identifier',
        'string': 'string_literal',
        'integer': 'number_literal',
    },
    'javascript': {
        'function_declaration': 'function_definition',
        'class_declaration': 'class_definition',
        'call_expression': 'call_expression',
        'identifier': 'identifier',
        'string': 'string_literal',
        'number': 'number_literal',
    }
}

class NormalizedASTNode:
    """A wrapper around a tree-sitter Node to provide a normalized interface."""

    def __init__(self, ts_node: Node, language: str, parent: Optional[NormalizedASTNode] = None, file_path: str = None):
        self._ts_node = ts_node
        self._language = language
        self.parent = parent
        self._children: Optional[List[NormalizedASTNode]] = None
        self.file_path = file_path
        
        # Enhanced properties for taint analysis
        self.tainted = False
        self.taint_source = None
        self.taint_sink = None
        self.data_dependencies = []
        self.control_dependencies = []

    @property
    def type(self) -> str:
        """Returns the normalized node type."""
        lang_mapping = TYPE_MAPPINGS.get(self._language, {})
        return lang_mapping.get(self._ts_node.type, self._ts_node.type)

    @property
    def children(self) -> List[NormalizedASTNode]:
        """Returns a list of normalized child nodes."""
        if self._children is None:
            self._children = [
                NormalizedASTNode(child, self._language, parent=self, file_path=self.file_path)
                for child in self._ts_node.children
            ]
        return self._children

    @property
    def text(self) -> str:
        """Returns the source text of the node."""
        return self._ts_node.text.decode('utf8')

    @property
    def start_point(self) -> Tuple[int, int]:
        """Returns the start point of the node as (row, column)."""
        return self._ts_node.start_point

    @property
    def end_point(self) -> Tuple[int, int]:
        """Returns the end point of the node as (row, column)."""
        return self._ts_node.end_point
    
    @property
    def is_function_definition(self) -> bool:
        """Returns True if this node defines a function."""
        return self.type == 'function_definition'
    
    @property
    def is_class_definition(self) -> bool:
        """Returns True if this node defines a class."""
        return self.type == 'class_definition'
    
    @property
    def is_call_expression(self) -> bool:
        """Returns True if this node is a function call."""
        return self.type == 'call_expression'
    
    @property
    def is_assignment(self) -> bool:
        """Returns True if this node is an assignment."""
        return self.type == 'assignment'
    
    @property
    def is_identifier(self) -> bool:
        """Returns True if this node is an identifier."""
        return self.type == 'identifier'
    
    @property
    def is_parameter(self) -> bool:
        """Returns True if this node is a function parameter."""
        if not self.parent:
            return False
        return (self.is_identifier and 
                self.parent.type == 'parameters' and 
                self.parent.parent and 
                self.parent.parent.is_function_definition)

    def __repr__(self) -> str:
        return f"NormalizedASTNode(type='{self.type}', text='{self.text[:30]}...')"

    def walk(self) -> Generator[NormalizedASTNode, None, None]:
        """
        Walks the AST subtree starting from this node (depth-first).
        Yields each node.
        """
        yield self
        for child in self.children:
            yield from child.walk()

    def find_all(self, node_type: str) -> Generator[NormalizedASTNode, None, None]:
        """
        Finds all descendant nodes of a given type.
        """
        for node in self.walk():
            if node.type == node_type:
                yield node

    def find(self, node_type: str) -> Optional[NormalizedASTNode]:
        """
        Finds the first descendant node of a given type.
        """
        for node in self.walk():
            if node.type == node_type:
                return node
        return None
    
    def find_parent(self, node_type: str) -> Optional[NormalizedASTNode]:
        """
        Finds the first ancestor node of a given type.
        """
        current = self.parent
        while current:
            if current.type == node_type:
                return current
            current = current.parent
        return None
    
    def get_function_name(self) -> Optional[str]:
        """
        If this node is a function definition, returns the function name.
        """
        if self.is_function_definition:
            for child in self.children:
                if child.is_identifier:
                    return child.text
        return None
    
    def get_class_name(self) -> Optional[str]:
        """
        If this node is a class definition, returns the class name.
        """
        if self.is_class_definition:
            for child in self.children:
                if child.is_identifier:
                    return child.text
        return None
    
    def get_superclass_node(self) -> Optional[NormalizedASTNode]:
        """
        If this node is a class definition, returns the node for the first superclass.
        """
        if self.is_class_definition:
            # The field name for superclasses can vary. 'superclasses' is common in Python.
            superclasses_ts_node = self._ts_node.child_by_field_name('superclasses')
            if superclasses_ts_node and superclasses_ts_node.named_child_count > 0:
                # Return the first superclass for simplicity
                first_superclass_ts = superclasses_ts_node.named_children[0]
                return NormalizedASTNode(first_superclass_ts, self._language, parent=self, file_path=self.file_path)
        return None
    
    def get_call_target(self) -> Optional[str]:
        """
        If this node is a call expression, returns the function being called.
        """
        if self.is_call_expression and self.children:
            return self.children[0].text
        return None
    
    def get_call_arguments(self) -> List[NormalizedASTNode]:
        """
        If this node is a call expression, returns the arguments.
        """
        if self.is_call_expression:
            # Skip the function name (first child)
            return self.children[1:] if len(self.children) > 1 else []
        return []
    
    def get_assignment_target(self) -> Optional[NormalizedASTNode]:
        """
        If this node is an assignment, returns the left-hand side, reusing the
        cached child node object if available.
        """
        if self.is_assignment:
            lhs_ts_node = self._ts_node.child_by_field_name('left')
            if lhs_ts_node:
                for child_node in self.children:
                    if child_node._ts_node == lhs_ts_node:
                        return child_node
                return NormalizedASTNode(lhs_ts_node, self._language, parent=self, file_path=self.file_path)
        return None
    
    def get_assignment_value(self) -> Optional[NormalizedASTNode]:
        """
        If this node is an assignment, returns the right-hand side, reusing the
        cached child node object if available.
        """
        if self.is_assignment:
            rhs_ts_node = self._ts_node.child_by_field_name('right')
            if rhs_ts_node:
                for child_node in self.children:
                    if child_node._ts_node == rhs_ts_node:
                        return child_node
                return NormalizedASTNode(rhs_ts_node, self._language, parent=self, file_path=self.file_path)
        return None
    
    def mark_as_tainted(self, source: str = None):
        """
        Marks this node as tainted from the given source.
        """
        self.tainted = True
        self.taint_source = source
    
    def mark_as_sink(self, sink_type: str = None):
        """
        Marks this node as a sink of the given type.
        """
        self.taint_sink = sink_type
    
    def add_data_dependency(self, node: 'NormalizedASTNode'):
        """
        Adds a data dependency from this node to another node.
        """
        self.data_dependencies.append(node)
    
    def add_control_dependency(self, node: 'NormalizedASTNode'):
        """
        Adds a control dependency from this node to another node.
        """
        self.control_dependencies.append(node)


def normalize_tree(tree: Tree, language: str, file_path: str = None) -> NormalizedASTNode:
    """
    Converts a tree-sitter Tree into a normalized AST.

    Args:
        tree: The input tree-sitter Tree.
        language: The source language of the tree.
        file_path: The path to the file that was parsed.

    Returns:
        The root of the normalized AST.
    """
    return NormalizedASTNode(tree.root_node, language, file_path=file_path)

if __name__ == '__main__':
    # Example usage requires a built language library
    from tree_sitter import Language, Parser
    from ast_generator import ASTGenerator, get_language_for_file

    # Assuming languages are built, see ast_generator.py for instructions
    try:
        generator = ASTGenerator()
        if generator:
            # Create a dummy python file
            file_path = "test_normalization.py"
            with open(file_path, "w") as f:
                f.write("def my_func(a, b):\n    return a + b\n")

            lang = get_language_for_file(file_path)
            parsed_data = generator.parse_file(file_path, lang)
            if parsed_data:
                ts_tree = parsed_data['ast']
                normalized_root = normalize_tree(ts_tree, lang, file_path)

                print("Normalized AST example:")
                print(f"Root node: {normalized_root}")
                print(f"Root node type: {normalized_root.type}")
                
                # explore children
                func_def_node = normalized_root.children[0]
                print(f"Child node: {func_def_node}")
                print(f"Child node type: {func_def_node.type}")
                
                func_name_node = func_def_node.children[1] # 'def' is child 0
                print(f"Function name node: {func_name_node}")
                print(f"Function name text: {func_name_node.text}")

                print("--- Testing Traversal Utilities ---")

                # Test walk()
                all_nodes = list(normalized_root.walk())
                print(f"Total nodes in tree: {len(all_nodes)}")

                # Test find_all() for identifiers
                all_identifiers = list(normalized_root.find_all('identifier'))
                print(f"Found {len(all_identifiers)} identifiers: {[n.text for n in all_identifiers]}")

                # Test find() for function definition
                func_def_node = normalized_root.find('function_definition')
                if func_def_node:
                    print(f"Found function definition: {func_def_node.find('identifier').text}")
                else:
                    print("No function definition found.")


            import os
            os.remove(file_path)

    except Exception as e:
        print(f"Could not run example: {e}")
        print("Please ensure you have built the language libraries (see ast_generator.py)") 