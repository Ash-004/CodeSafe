import ast
import os
from backend.parser.ast.normalized_ast import NormalizedASTNode
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)

class TypeInference:
    """
    A class to infer types of variables and expressions in the AST, with scope awareness.
    """

    def __init__(self, ast_parser):
        """
        Initializes the TypeInference class.

        Args:
            ast_parser: An instance of EnhancedASTParser, which includes the symbol table.
        """
        self.ast_parser = ast_parser
        self.type_map: Dict[str, Dict[str, str]] = {}  # scope -> {var_name -> type}
        self.type_hierarchy = {}
        self.function_return_types = {
            'str': 'str',
            'int': 'int',
            'float': 'float',
            'list': 'list',
            'dict': 'dict',
            'set': 'set',
            'tuple': 'tuple',
            'open': '_io.TextIOWrapper',
            'subprocess.check_output': 'bytes',
            'json.loads': 'dict',
            'requests.get': 'requests.models.Response',
            'django.shortcuts.render': 'django.http.HttpResponse',
            'django.contrib.auth.forms.UserCreationForm': 'django.contrib.auth.forms.UserCreationForm',
        }

    def infer_types(self, node: NormalizedASTNode):
        """
        Infers types for a given AST node and its children, starting from a global scope.

        Args:
            node: The NormalizedASTNode to start inference from.
        """
        self._infer_types_recursive(node, "")

    def _get_new_scope(self, node: NormalizedASTNode) -> str:
        """
        Finds the qualified name for a scope-defining node from the symbol table.
        """
        if node.type in ['function_definition', 'class_definition']:
            for qname, details in self.ast_parser.symbols.items():
                if (details.get('file_path') == node.file_path and
                    details.get('start') == node.start_point):
                    return qname
        return ""

    def _infer_types_recursive(self, node: NormalizedASTNode, scope: str):
        """
        Recursively traverses the AST to infer types using post-order traversal.
        """
        if node is None:
            return
        
        # Determine if the current node defines a new scope
        new_scope = self._get_new_scope(node) or scope

        for child in node.children:
            self._infer_types_recursive(child, new_scope)

        if node.type == 'number':
            node.inferred_type = 'int' if '.' not in node.text else 'float'
        elif node.type in ['string', 'true', 'false']:
            node.inferred_type = 'str' if node.type == 'string' else 'bool'
        elif node.type == 'assignment':
            self._handle_assignment(node, new_scope)
        elif node.type == 'class_definition':
            self._handle_class_definition(node)
        elif node.type == 'call_expression':
            self._handle_call(node, new_scope)
    
    def _handle_assignment(self, node: NormalizedASTNode, scope: str):
        """
        Infers type from an assignment expression.
        """
        target_node = node.get_assignment_target()
        value_node = node.get_assignment_value()

        if not target_node or not value_node:
            return

        if hasattr(value_node, 'inferred_type'):
            inferred_type = value_node.inferred_type
            target_node.inferred_type = inferred_type
            if target_node.type == 'identifier':
                if scope not in self.type_map:
                    self.type_map[scope] = {}
                self.type_map[scope][target_node.text] = inferred_type
        
        self._apply_framework_rules(node, scope)

    def _handle_class_definition(self, node: NormalizedASTNode):
        """
        Handles class definitions to build type hierarchies.
        """
        class_name = node.get_class_name()
        if not class_name:
            return

        # Simplified: assumes single inheritance
        superclass_node = node.get_superclass_node()
        parent_class_name = superclass_node.text if superclass_node else 'object'
        
        self.type_hierarchy[class_name] = parent_class_name
        node.inferred_type = class_name

    def _handle_call(self, node: NormalizedASTNode, scope: str):
        """
        Infers the return type of a function call.
        """
        call_target_name = node.get_call_target()
        if not call_target_name:
            return
        
        # Check if it's a constructor call first (e.g., MyClass())
        if call_target_name in self.type_hierarchy:
            node.inferred_type = call_target_name
            return

        # Check for known function return types
        # Check for a direct match
        if call_target_name in self.function_return_types:
            node.inferred_type = self.function_return_types[call_target_name]
            return
            
        # Check for partial matches (e.g. x.split())
        for func_qname, return_type in self.function_return_types.items():
            if call_target_name.endswith(func_qname):
                 node.inferred_type = return_type
                 return

        # Check for framework-specific rules
        self._apply_framework_rules_to_call(node)
        if hasattr(node, 'inferred_type'):
            return

    def _apply_framework_rules(self, node: NormalizedASTNode, scope: str):
        """
        Applies framework-specific type inference rules to an assignment.
        """
        value_node = node.get_assignment_value()
        if value_node and value_node.type == 'call':
            self._apply_framework_rules_to_call(value_node)
            if hasattr(value_node, 'inferred_type'):
                 target_node = node.get_assignment_target()
                 if target_node and target_node.type == 'identifier':
                    if scope not in self.type_map:
                        self.type_map[scope] = {}
                    self.type_map[scope][target_node.text] = value_node.inferred_type

    def _apply_framework_rules_to_call(self, node: NormalizedASTNode):
        """
        Applies framework-specific type inference rules to a call expression.
        """
        call_target_name = node.get_call_target()
        if not call_target_name:
            return

        # Example for Django HttpResponse
        if call_target_name == 'HttpResponse':
            node.inferred_type = 'django.http.HttpResponse'
        # Example for Flask Response
        elif call_target_name == 'Response':
            node.inferred_type = 'flask.Response'

    def get_type(self, variable_name: str, scope: str) -> str:
        """
        Gets the inferred type of a variable, searching from the current scope up to the global scope.
        """
        # Search current scope
        current_scope_key = scope
        while current_scope_key:
            if current_scope_key in self.type_map and variable_name in self.type_map[current_scope_key]:
                return self.type_map[current_scope_key][variable_name]
            
            if '.' not in current_scope_key:
                break
            current_scope_key = '.'.join(current_scope_key.split('.')[:-1])

        # Check global scope (represented by empty string key)
        if "" in self.type_map and variable_name in self.type_map[""]:
            return self.type_map[""][variable_name]

        return 'any' 