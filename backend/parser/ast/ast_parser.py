import os
import logging
import hashlib
from typing import Dict, Any, Optional, List

from backend.parser.ast.ast_generator import ASTGenerator, get_language_for_file
from backend.parser.ast.normalized_ast import NormalizedASTNode, normalize_tree, Tree
from backend.parser.core.symbol_resolver import SymbolResolver
from backend.parser.utils.language_configs import get_language_config

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


class EnhancedASTParser:
    """
    Enhanced AST parser that produces a normalized AST for various languages.
    This parser is responsible for orchestrating file parsing and symbol analysis.
    """

    def __init__(self):
        self.ast_generator = ASTGenerator()
        self.symbols = {}
        self.imports = {}
        self.resolver = SymbolResolver(self.symbols, self.imports)
        # To keep track of which files have been parsed
        self._parsed_files = {}
        
    @property
    def parsed_files(self):
        """
        Property to access _parsed_files as parsed_files for backward compatibility.
        """
        return self._parsed_files

    def parse_file(self, file_path: str) -> Optional[NormalizedASTNode]:
        """
        Parses a single file, caches the result, and runs symbol analysis.
        Uses content hashing for incremental parsing.
        Returns a normalized AST for the file.
        """
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
            content_hash = hashlib.sha256(content).hexdigest()
        except FileNotFoundError:
            logger.error(f"File not found: {file_path}")
            return None

        # Check cache for hash
        if file_path in self._parsed_files and \
           self._parsed_files[file_path].get("content_hash") == content_hash:
            logger.debug(f"Cache hit for {file_path}. Skipping parsing.")
            return self._parsed_files[file_path].get("normalized_ast")

        logger.debug(f"Cache miss for {file_path}. Parsing file.")
        language = get_language_for_file(file_path)
        if not language:
            logger.debug(f"Language not supported for file: {file_path}")
            return None
        
        lang_config = get_language_config(language)
        if not lang_config:
            logger.debug(f"Language '{language}' not supported.")
            return None
        
        if not self.ast_generator:
            logger.error("ASTGenerator not available.")
            return None

        # Use the content we've already read.
        file_info = self.ast_generator.parse_file_content(file_path, content, language)
        if file_info and "ast" in file_info:
            normalized_root = normalize_tree(file_info["ast"], language, file_path)
            
            # Update cache
            file_info["normalized_ast"] = normalized_root
            file_info["content_hash"] = content_hash
            self._parsed_files[file_path] = file_info

            self.analyze_for_symbols(normalized_root, file_path)
            
            return normalized_root
        return None

    def parse_directory(self, directory_path: str, supported_languages: list = ['python'], exclude_dirs: Optional[List[str]] = None) -> list:
        """Parses all supported files in a directory and returns their normalized ASTs."""
        all_asts = []
        if exclude_dirs is None:
            exclude_dirs = []

        for root, dirs, files in os.walk(directory_path):
            # Modify dirs in-place to prevent os.walk from traversing into excluded directories
            dirs[:] = [d for d in dirs if d not in exclude_dirs]
            
            for file in files:
                file_path = os.path.join(root, file)
                language = get_language_for_file(file_path)
                if language and language in supported_languages:
                    ast = self.parse_file(file_path)
                    if ast:
                        all_asts.append(ast)
        return all_asts

    def analyze_for_symbols(self, node: NormalizedASTNode, file_path: str, scope_prefix: str = ""):
        """
        Recursively walks the normalized AST to identify symbols like functions, classes, and imports.
        Dispatches to language-specific handlers.
        """
        # This logic is python-specific for now and needs to be generalized.
        if node._language == 'python':
            new_scope_prefix = self._analyze_python_node(node, file_path, scope_prefix)
            if new_scope_prefix is not None:
                scope_prefix = new_scope_prefix
        # Add other languages here, e.g., elif node._language == 'javascript':

        for child in node.children:
            self.analyze_for_symbols(child, file_path, scope_prefix)

    def _analyze_python_node(self, node: NormalizedASTNode, file_path: str, scope_prefix: str) -> Optional[str]:
        """
        Analyzes a single python node for symbols.
        Returns a new scope prefix if a new scope is entered, otherwise None.
        """
        node_name = ""
        is_symbol_def = False

        if node.type in ['function_definition', 'class_definition']:
            is_symbol_def = True
            # In Python, function/class name is an identifier child.
            for child in node.children:
                if child.type == 'identifier':
                    node_name = child.text
                    break
            
            # For functions, analyze parameters as potential data flow sources
            if node.type == 'function_definition':
                self._analyze_function_parameters(node, file_path, scope_prefix)
                
        elif node.type == 'import_statement':
            # e.g., import os, sys
            if file_path not in self.imports:
                self.imports[file_path] = {}
            for alias_node in node.find_all('aliased_import'):
                # e.g., import numpy as np
                name_node = alias_node.find('dotted_name')
                alias_identifier_node = alias_node.find('identifier')
                if name_node and alias_identifier_node:
                    full_name = name_node.text
                    alias = alias_identifier_node.text
                    self.imports[file_path][alias] = full_name
            for name_node in node.find_all('dotted_name'):
                # e.g., import os
                if name_node.parent.type != 'aliased_import':
                    full_name = name_node.text
                    alias = full_name.split('.')[0]
                    self.imports[file_path][alias] = full_name
        elif node.type == 'import_from_statement':
            # e.g., from os import path
            if file_path not in self.imports:
                self.imports[file_path] = {}
            
            module_name_node = node.find('dotted_name')
            if not module_name_node:
                return None # Should not happen

            module_name = module_name_node.text
            for name_node in node.find_all('dotted_name'):
                if name_node == module_name_node: continue
                name = name_node.text
                self.imports[file_path][name] = f"{module_name}.{name}"
            
            for alias_node in node.find_all('aliased_import'):
                # In 'from x import y as z', there are two identifiers.
                # The first is the original name, the second is the alias.
                name_nodes = list(alias_node.find_all('identifier'))
                if len(name_nodes) == 2:
                    name = name_nodes[0].text
                    alias = name_nodes[1].text
                    self.imports[file_path][alias] = f"{module_name}.{name}"
                elif len(name_nodes) == 1: # from x import y
                    name = name_nodes[0].text
                    self.imports[file_path][name] = f"{module_name}.{name}"
        elif node.type == 'assignment':
            # Handle variable assignments e.g. x = 1
            # This is a simplification. A full implementation would need to handle
            # tuple unpacking, attribute assignments, etc.
            lhs_node = node._ts_node.child_by_field_name('left')
            if lhs_node and lhs_node.type == 'identifier':
                node_name = lhs_node.text.decode('utf8')
                is_symbol_def = True

                # Data flow analysis for assignments
                rhs_node = node._ts_node.child_by_field_name('right')
                if rhs_node:
                    self._add_data_flow_edge(lhs_node, rhs_node, file_path, scope_prefix)
                    
                    # Track if this assignment is from a potential source of tainted data
                    self._check_for_tainted_source(lhs_node, rhs_node, file_path, scope_prefix)
        elif node.type == 'call_expression':
            # Track function calls that could be sources or sinks
            self._analyze_call_expression(node, file_path, scope_prefix)
        elif node.type == 'binary_operator':
            # Track data flow through binary operations
            self._analyze_binary_operator(node, file_path, scope_prefix)
        elif node.type == 'for_statement' or node.type == 'while_statement':
            # Track loop variables as they can propagate taint
            self._analyze_loop_statement(node, file_path, scope_prefix)
        elif node.type == 'with_statement':
            # Track context managers, especially file operations
            self._analyze_with_statement(node, file_path, scope_prefix)

        if is_symbol_def and node_name:
            module_scope = file_path.replace(os.path.sep, '.').replace('.py', '')
            qname = f"{module_scope}.{scope_prefix}{node_name}"
            
            self.symbols[qname] = {
                'file_path': file_path,
                'type': node.type,
                'start': node.start_point,
                'end': node.end_point
            }
            # For nested symbols, append current symbol's name to the scope.
            if node.type in ['function_definition', 'class_definition']:
                return f"{scope_prefix}{node_name}."
        
        return None

    def _analyze_function_parameters(self, node: NormalizedASTNode, file_path: str, scope_prefix: str):
        """Analyze function parameters for potential data flow sources."""
        # Find the parameter list node
        parameters = node.find('parameters')
        if not parameters:
            return
            
        # Find the function name for creating the full scope
        func_name = ""
        for child in node.children:
            if child.type == 'identifier':
                func_name = child.text
                break
                
        full_scope = f"{scope_prefix}{func_name}."
        
        # Look for parameters that might be sources of tainted data
        for param in parameters.find_all('identifier'):
            param_name = param.text
            module_scope = file_path.replace(os.path.sep, '.').replace('.py', '')
            param_qname = f"{module_scope}.{full_scope}{param_name}"
            
            # Add parameter to symbols
            self.symbols[param_qname] = {
                'file_path': file_path,
                'type': 'parameter',
                'start': param.start_point,
                'end': param.end_point
            }
            
            # Check if this is a common parameter name for HTTP requests in web frameworks
            request_param_names = ['request', 'req', 'context', 'self']
            if param_name in request_param_names:
                # Mark as potential source of tainted data
                self.symbols[param_qname]['is_potential_source'] = True
                self.symbols[param_qname]['source_type'] = 'http_request'
                logger.debug(f"Marked parameter '{param_name}' as potential taint source in {full_scope}")

    def _check_for_tainted_source(self, lhs_node, rhs_node, file_path: str, scope: str):
        """Checks if an assignment is from a known source of tainted data."""
        module_scope = file_path.replace(os.path.sep, '.').replace('.py', '')
        if lhs_node.type == 'identifier':
            lhs_qname = f"{module_scope}.{scope}{lhs_node.text.decode('utf8')}"
        else:
            logger.debug(f"Skipping taint check for complex LHS of type {lhs_node.type}")
            return

        # Ensure the LHS symbol exists before trying to add taint info.
        if lhs_qname not in self.symbols:
            logger.debug(f"LHS symbol '{lhs_qname}' not found. Skipping taint check.")
            return

        rhs_text = rhs_node.text.decode('utf8')
        
        # Common patterns for sources of tainted data
        tainted_source_patterns = [
            'request.GET', 'request.POST', 'request.FILES', 'request.body', 
            'request.META', 'request.COOKIES', 'request.session', 'request.user',
            'request.query_params', 'request.data', 'open(', 'input(', 'sys.argv'
        ]
        
        # Check if the right-hand side matches any tainted source pattern
        for pattern in tainted_source_patterns:
            if pattern in rhs_text:
                # Mark the left-hand side variable as tainted
                if 'taint_info' not in self.symbols[lhs_qname]:
                    self.symbols[lhs_qname]['taint_info'] = []
                    
                self.symbols[lhs_qname]['taint_info'].append({
                    'source_pattern': pattern,
                    'is_tainted': True,
                    'taint_type': self._determine_taint_type(pattern)
                })
                
                logger.debug(f"Marked variable '{lhs_qname}' as tainted from source '{pattern}'")
                break

    def _determine_taint_type(self, source_pattern: str) -> str:
        """Determine the type of taint based on the source pattern."""
        if any(http in source_pattern for http in ['request.GET', 'request.POST', 'request.query_params']):
            return 'http_parameter'
        elif any(file in source_pattern for file in ['open(', 'read(']):
            return 'file_input'
        elif 'input(' in source_pattern:
            return 'user_input'
        elif 'sys.argv' in source_pattern:
            return 'command_line'
        elif any(cookie in source_pattern for cookie in ['COOKIES', 'session']):
            return 'cookie'
        else:
            return 'unknown'

    def _analyze_call_expression(self, node: NormalizedASTNode, file_path: str, scope: str):
        """Analyze a function call for potential sources or sinks."""
        if not node.children:
            return
            
        # Get the function being called
        function_node = node.children[0]
        function_name = function_node.text
        
        # Known dangerous sinks
        dangerous_sinks = {
            'execute': 'sql_injection',
            'raw': 'sql_injection',
            'eval': 'code_injection',
            'exec': 'code_injection',
            'subprocess.call': 'command_injection',
            'os.system': 'command_injection',
            'render': 'xss',
            'render_to_response': 'xss',
            'render_to_string': 'xss',
            'open': 'path_traversal',
            'pickle.loads': 'deserialization',
            'yaml.load': 'deserialization'
        }
        
        # Check if this call is to a known dangerous sink
        for sink_name, vuln_type in dangerous_sinks.items():
            if sink_name in function_name:
                # Find the arguments to this call
                arguments = []
                for i, child in enumerate(node.children):
                    if i > 0:  # Skip the function name
                        arguments.append(child)
                
                # Record this sink in the symbol table
                module_scope = file_path.replace(os.path.sep, '.').replace('.py', '')
                call_qname = f"{module_scope}.{scope}{function_name}_call_{node.start_point[0]}_{node.start_point[1]}"
                
                self.symbols[call_qname] = {
                    'file_path': file_path,
                    'type': 'call',
                    'start': node.start_point,
                    'end': node.end_point,
                    'is_sink': True,
                    'sink_type': sink_name,
                    'vulnerability_type': vuln_type,
                    'arguments': [arg.text for arg in arguments]
                }
                
                logger.debug(f"Recorded dangerous sink call: {call_qname} (Type: {vuln_type})")
                break

    def _analyze_binary_operator(self, node: NormalizedASTNode, file_path: str, scope: str):
        """Track data flow through binary operations like string concatenation."""
        if len(node.children) < 3:  # Need left operand, operator, right operand
            return
            
        left_node = node.children[0]
        operator = node.children[1]
        right_node = node.children[2]
        
        # Focus on string concatenation and addition operations that can propagate taint
        if operator.text in ['+', '+=']:
            # Check if either operand is a known tainted variable
            left_qname = self.resolver.resolve(left_node.text, file_path, scope)
            right_qname = self.resolver.resolve(right_node.text, file_path, scope)
            
            if left_qname and right_qname:
                # If either operand is tainted, the result is tainted
                left_tainted = 'taint_info' in self.symbols.get(left_qname, {})
                right_tainted = 'taint_info' in self.symbols.get(right_qname, {})
                
                if left_tainted or right_tainted:
                    # The left operand gets tainted in += operations
                    if operator.text == '+=' and left_qname:
                        if 'taint_info' not in self.symbols[left_qname]:
                            self.symbols[left_qname]['taint_info'] = []
                            
                        # Determine the source of taint
                        source = right_qname if right_tainted else left_qname
                        taint_type = self.symbols[source].get('taint_info', [{}])[0].get('taint_type', 'unknown')
                        
                        self.symbols[left_qname]['taint_info'].append({
                            'source_qname': source,
                            'is_tainted': True,
                            'taint_type': taint_type,
                            'via_operation': operator.text
                        })
                        
                        logger.debug(f"Propagated taint to '{left_qname}' via '{operator.text}' operation")

    def _analyze_loop_statement(self, node: NormalizedASTNode, file_path: str, scope: str):
        """Analyze loop statements for taint propagation to loop variables."""
        if node.type == 'for_statement':
            # In a for loop, the loop variable can get tainted by the iterable
            target_node = None
            iterable_node = None
            
            # Find the target (loop variable) and iterable
            for i, child in enumerate(node.children):
                if child.type == 'identifier' and i == 1:  # First identifier after 'for'
                    target_node = child
                elif i == 3:  # The iterable expression
                    iterable_node = child
            
            if target_node and iterable_node:
                target_qname = self.resolver.resolve(target_node.text, file_path, scope)
                iterable_qname = self.resolver.resolve(iterable_node.text, file_path, scope)
                
                if target_qname and iterable_qname:
                    # If the iterable is tainted, the loop variable becomes tainted
                    if 'taint_info' in self.symbols.get(iterable_qname, {}):
                        if target_qname not in self.symbols:
                            module_scope = file_path.replace(os.path.sep, '.').replace('.py', '')
                            self.symbols[target_qname] = {
                                'file_path': file_path,
                                'type': 'loop_variable',
                                'start': target_node.start_point,
                                'end': target_node.end_point
                            }
                        
                        if 'taint_info' not in self.symbols[target_qname]:
                            self.symbols[target_qname]['taint_info'] = []
                            
                        taint_type = self.symbols[iterable_qname].get('taint_info', [{}])[0].get('taint_type', 'unknown')
                        
                        self.symbols[target_qname]['taint_info'].append({
                            'source_qname': iterable_qname,
                            'is_tainted': True,
                            'taint_type': taint_type,
                            'via_loop': 'for'
                        })
                        
                        logger.debug(f"Propagated taint to loop variable '{target_qname}' from iterable '{iterable_qname}'")

    def _analyze_with_statement(self, node: NormalizedASTNode, file_path: str, scope: str):
        """Analyze with statements for file operations and other context managers."""
        # Find the context manager expression
        context_expr = None
        for child in node.children:
            if child.type not in ['with', 'as', 'identifier', 'block']:
                context_expr = child
                break
                
        if not context_expr:
            return
            
        # Check if this is a file operation
        context_text = context_expr.text
        if 'open(' in context_text:
            # This is a file operation, which could be a source of tainted data
            
            # Find the target variable if there is an 'as' clause
            target_node = None
            for i, child in enumerate(node.children):
                if child.text == 'as' and i+1 < len(node.children):
                    target_node = node.children[i+1]
                    break
                    
            if target_node and target_node.type == 'identifier':
                target_qname = self.resolver.resolve(target_node.text, file_path, scope)
                
                if target_qname:
                    if target_qname not in self.symbols:
                        module_scope = file_path.replace(os.path.sep, '.').replace('.py', '')
                        self.symbols[target_qname] = {
                            'file_path': file_path,
                            'type': 'file_handle',
                            'start': target_node.start_point,
                            'end': target_node.end_point
                        }
                    
                    # Mark file handles as potential sources of tainted data
                    if 'taint_info' not in self.symbols[target_qname]:
                        self.symbols[target_qname]['taint_info'] = []
                        
                    self.symbols[target_qname]['taint_info'].append({
                        'source_pattern': 'open()',
                        'is_tainted': True,
                        'taint_type': 'file_input'
                    })
                    
                    logger.debug(f"Marked file handle '{target_qname}' as potential source of tainted data")

    def _add_data_flow_edge(self, lhs, rhs, file_path, scope):
        """
        Adds a data flow edge from a right-hand side (RHS) to a left-hand side (LHS) of an assignment.
        LHS and RHS are tree-sitter nodes.
        """
        module_scope = file_path.replace(os.path.sep, '.').replace('.py', '')

        # Get qualified name for LHS
        if lhs.type == 'identifier':
            lhs_qname = f"{module_scope}.{scope}{lhs.text.decode('utf8')}"
        else:
            # For now, we only handle simple identifier assignments.
            # In the future, we can add logic for attribute access, etc.
            logger.debug(f"Skipping data flow for complex LHS of type {lhs.type}")
            return

        # Ensure the LHS symbol exists before trying to add a data flow edge.
        if lhs_qname not in self.symbols:
            logger.debug(f"LHS symbol '{lhs_qname}' not found. Skipping data flow edge.")
            return

        if 'data_flow_to' not in self.symbols[lhs_qname]:
            self.symbols[lhs_qname]['data_flow_to'] = []

        # Get qualified name for RHS
        if rhs.type == 'identifier':
            rhs_qname = f"{module_scope}.{scope}{rhs.text.decode('utf8')}"
            self.symbols[lhs_qname]['data_flow_to'].append(rhs_qname)
            logger.info(f"Data flow: {rhs_qname} -> {lhs_qname}")
        elif rhs.type == 'call_expression':
            # Resolve the called function's qname
            func_name_node = rhs.child_by_field_name('function')
            if func_name_node:
                # This is a simplification. Full resolution is complex.
                func_qname = self.resolver.resolve(func_name_node.text.decode('utf8'), file_path, scope)
                if func_qname:
                    self.symbols[lhs_qname]['data_flow_to'].append(func_qname)
                    logger.info(f"Data flow: {func_qname}() -> {lhs_qname}")
        # Could add more handlers for other RHS types

    def get_ast(self, file_path: str) -> Optional[NormalizedASTNode]:
        """Returns the normalized AST for a given file path."""
        if file_path not in self._parsed_files:
            return self.parse_file(file_path)
        return self._parsed_files.get(file_path, {}).get("normalized_ast")

    def get_raw_ast(self, file_path: str) -> Optional[Tree]:
        """Returns the cached raw tree-sitter AST for a given file path."""
        if file_path not in self._parsed_files:
            self.parse_file(file_path)
        return self._parsed_files.get(file_path, {}).get("ast")

    def get_file_content(self, file_path: str) -> Optional[bytes]:
        """Returns the cached content of a file."""
        if file_path not in self._parsed_files:
            self.parse_file(file_path)
        return self._parsed_files.get(file_path, {}).get("content")

if __name__ == '__main__':
    # This main block is for demonstration and testing purposes.
    if ASTGenerator():
        parser = EnhancedASTParser()
        
        test_dir = "temp_test_code_ast_parser"
        if not os.path.exists(test_dir):
            os.makedirs(test_dir)
        
        file_path = os.path.join(test_dir, "test.py")
        with open(file_path, "w") as f:
            f.write("def my_func():\n    pass\n\nclass MyClass:\n    def method(self):\n        pass\n")

        parser.parse_directory(test_dir)
        
        print("Found Symbols:")
        for qname, details in parser.symbols.items():
            print(f"  - {qname}: type={details['type']} in {details['file_path']}")
        
        import shutil
        shutil.rmtree(test_dir)
    else:
        logger.error("Skipping __main__ example: ASTGenerator could not be initialized.") 