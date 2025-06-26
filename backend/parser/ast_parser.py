import os
import logging
from typing import Dict, Any, Optional, List, Set, Union, Tuple
from tree_sitter import Parser, Language, Tree, Node
import tree_sitter_python as tspython

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s"
)


class ASTNode:
    """Represents a node in the Abstract Syntax Tree with enhanced metadata."""
    
    def __init__(self, node: Node, file_path: str, parent: Optional['ASTNode'] = None):
        self.node = node
        self.file_path = file_path
        self.parent = parent
        self.children: List['ASTNode'] = []
        self.node_type: str = node.type
        self.text: bytes = node.text
        self.start_point: Tuple[int, int] = node.start_point
        self.end_point: Tuple[int, int] = node.end_point
        
        # Enhanced metadata
        self.scope: Optional[str] = None
        self.qualified_name: Optional[str] = None
        self.symbol_type: Optional[str] = None
        self.references: Set[str] = set()
        self.is_definition: bool = False
        self.is_call: bool = False
        self.is_import: bool = False
        
    def add_child(self, child: 'ASTNode'):
        """Add a child node to this node."""
        self.children.append(child)
        
    def to_dict(self) -> Dict[str, Any]:
        """Convert the node to a dictionary representation."""
        return {
            "node_type": self.node_type,
            "text": self.text.decode('utf-8', errors='replace'),
            "start_line": self.start_point[0] + 1,  # 1-indexed for readability
            "start_column": self.start_point[1] + 1,
            "end_line": self.end_point[0] + 1,
            "end_column": self.end_point[1] + 1,
            "qualified_name": self.qualified_name,
            "symbol_type": self.symbol_type,
            "is_definition": self.is_definition,
            "is_call": self.is_call,
            "is_import": self.is_import,
            "children": [child.to_dict() for child in self.children]
        }


class EnhancedASTParser:
    """
    Enhanced AST parser for Python applications using tree-sitter.
    Provides rich semantic information for call graph generation.
    """

    _instance = None
    _initialized = False

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super(EnhancedASTParser, cls).__new__(cls)
        return cls._instance

    def __init__(self):
        if self._initialized:
            return

        try:
            PY_LANGUAGE = Language(tspython.language())
            self.python_parser = Parser(PY_LANGUAGE)
            logging.info("Successfully initialized Python parser.")
        except Exception as e:
            logging.error(f"Failed to initialize Python parser: {e}")
            self.python_parser = None

        # Store parsed files and their ASTs
        self.parsed_files: Dict[str, Dict[str, Any]] = {}
        
        # Symbol tables for cross-referencing
        self.global_symbols: Dict[str, Dict[str, Any]] = {}
        self.imports: Dict[str, Dict[str, str]] = {}
        
        # Common Python built-ins
        self.python_builtins = {
            "print", "len", "open", "range", "str", "int", "float", "list", 
            "dict", "set", "tuple", "type", "id", "super", "object", "bool",
            "Exception", "ValueError", "TypeError", "KeyError", "IndexError"
        }
        
        self._initialized = True

    def parse_file(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Parse a Python file and return its AST with enhanced information."""
        if not os.path.exists(file_path):
            logging.warning(f"File not found: {file_path}")
            return None

        file_ext = os.path.splitext(file_path)[1].lower()
        if file_ext != ".py":
            logging.debug(f"Skipping non-Python file: {file_path}")
            return None

        if not self.python_parser:
            logging.error("Python parser not initialized, cannot parse .py file.")
            return None

        # Check if we've already parsed this file
        if file_path in self.parsed_files:
            return self.parsed_files[file_path]

        try:
            with open(file_path, "rb") as f:
                content = f.read()

            tree = self.python_parser.parse(content)
            
            # Create enhanced AST with our wrapper
            enhanced_ast = self._process_tree(tree, file_path)
            
            # Extract symbols and imports
            self._extract_symbols_and_imports(enhanced_ast, file_path)

            result = {
                "path": file_path,
                "language": "python",
                "content": content,
                "ast": tree,
                "enhanced_ast": enhanced_ast
            }
            
            self.parsed_files[file_path] = result
            logging.info(f"Successfully parsed {file_path}")
            return result
        except Exception as e:
            logging.error(f"Error parsing file {file_path}: {e}")
            return None

    def parse_directory(self, directory_path: str) -> List[Dict[str, Any]]:
        """Parse all Python files in a directory recursively."""
        results = []
        
        if not os.path.exists(directory_path):
            logging.warning(f"Directory not found: {directory_path}")
            return results
            
        for root, _, files in os.walk(directory_path):
            for file in files:
                if file.endswith(".py"):
                    file_path = os.path.join(root, file)
                    result = self.parse_file(file_path)
                    if result:
                        results.append(result)
                        
        return results

    def _process_tree(self, tree: Tree, file_path: str) -> ASTNode:
        """Process the tree-sitter tree into our enhanced AST structure."""
        root_node = tree.root_node
        enhanced_root = self._create_enhanced_node(root_node, file_path)
        self._process_node_recursively(root_node, enhanced_root, file_path)
        return enhanced_root
        
    def _create_enhanced_node(self, node: Node, file_path: str, parent: Optional[ASTNode] = None) -> ASTNode:
        """Create an enhanced AST node from a tree-sitter node."""
        return ASTNode(node, file_path, parent)
        
    def _process_node_recursively(self, node: Node, enhanced_node: ASTNode, file_path: str):
        """Process a node and its children recursively."""
        # Process this node
        self._analyze_node(node, enhanced_node, file_path)
        
        # Process children
        for child in node.children:
            child_enhanced = self._create_enhanced_node(child, file_path, enhanced_node)
            enhanced_node.add_child(child_enhanced)
            self._process_node_recursively(child, child_enhanced, file_path)
            
    def _analyze_node(self, node: Node, enhanced_node: ASTNode, file_path: str):
        """Analyze a node to extract semantic information."""
        node_type = node.type
        
        # Function definitions
        if node_type == "function_definition":
            name_node = node.child_by_field_name("name")
            if name_node:
                func_name = name_node.text.decode('utf-8')
                enhanced_node.qualified_name = func_name
                enhanced_node.symbol_type = "function"
                enhanced_node.is_definition = True
                
        # Class definitions
        elif node_type == "class_definition":
            name_node = node.child_by_field_name("name")
            if name_node:
                class_name = name_node.text.decode('utf-8')
                enhanced_node.qualified_name = class_name
                enhanced_node.symbol_type = "class"
                enhanced_node.is_definition = True
                
        # Import statements
        elif node_type == "import_statement":
            enhanced_node.is_import = True
            
        # Import from statements
        elif node_type == "import_from_statement":
            enhanced_node.is_import = True
            
        # Function/method calls
        elif node_type == "call":
            enhanced_node.is_call = True
            func_node = node.child_by_field_name("function")
            if func_node:
                if func_node.type == "identifier":
                    enhanced_node.qualified_name = func_node.text.decode('utf-8')
                elif func_node.type == "attribute":
                    # Handle method calls (e.g., obj.method())
                    obj_node = func_node.child_by_field_name("object")
                    attr_node = func_node.child_by_field_name("attribute")
                    if obj_node and attr_node:
                        obj_name = obj_node.text.decode('utf-8')
                        attr_name = attr_node.text.decode('utf-8')
                        enhanced_node.qualified_name = f"{obj_name}.{attr_name}"
                        
    def _extract_symbols_and_imports(self, enhanced_ast: ASTNode, file_path: str):
        """Extract symbols and imports from the enhanced AST."""
        # Initialize symbol table for this file
        if file_path not in self.global_symbols:
            self.global_symbols[file_path] = {}
            
        if file_path not in self.imports:
            self.imports[file_path] = {}
            
        # Traverse the AST to find symbols and imports
        self._collect_symbols_and_imports(enhanced_ast, file_path)
        
    def _collect_symbols_and_imports(self, node: ASTNode, file_path: str, current_scope: str = "global"):
        """Collect symbols and imports from the AST."""
        # Handle definitions
        if node.is_definition and node.qualified_name:
            if node.symbol_type == "function":
                # Update scope for function body
                function_scope = f"{current_scope}.{node.qualified_name}" if current_scope != "global" else node.qualified_name
                
                # Extract signature, docstring, and decorators
                details = self._extract_function_details(node.node)

                # Add to global symbols
                self.global_symbols[file_path][node.qualified_name] = {
                    "type": "function",
                    "scope": current_scope,
                    "node": node,
                    "line": node.start_point[0] + 1,
                    "signature": details["signature"],
                    "docstring": details["docstring"],
                    "return_type": details["return_type"],
                    "decorators": details["decorators"],
                }
                
                # Process function body with new scope
                for child in node.children:
                    self._collect_symbols_and_imports(child, file_path, function_scope)
                return
                
            elif node.symbol_type == "class":
                # Update scope for class body
                class_scope = f"{current_scope}.{node.qualified_name}" if current_scope != "global" else node.qualified_name
                
                # Extract docstring and decorators
                details = self._extract_class_details(node.node)

                # Add to global symbols
                self.global_symbols[file_path][node.qualified_name] = {
                    "type": "class",
                    "scope": current_scope,
                    "node": node,
                    "line": node.start_point[0] + 1,
                    "docstring": details["docstring"],
                    "decorators": details["decorators"],
                }
                
                # Process class body with new scope
                for child in node.children:
                    self._collect_symbols_and_imports(child, file_path, class_scope)
                return
        
        # Handle imports
        if node.is_import:
            if node.node_type == "import_statement":
                for child in node.children:
                    if child.node_type == "dotted_name":
                        module_path = child.text.decode('utf-8')
                        alias = module_path.split(".")[-1]
                        self.imports[file_path][alias] = {
                            "module": module_path,
                            "name": None
                        }
                    elif child.node_type == "aliased_import":
                        name_node = None
                        alias_node = None
                        for grandchild in child.children:
                            if grandchild.node_type == "dotted_name":
                                name_node = grandchild
                            elif grandchild.node_type == "identifier":
                                alias_node = grandchild
                        
                        if name_node and alias_node:
                            module_path = name_node.text.decode('utf-8')
                            alias = alias_node.text.decode('utf-8')
                            self.imports[file_path][alias] = {
                                "module": module_path,
                                "name": None
                            }
            
            elif node.node_type == "import_from_statement":
                module_node = None
                names_node = None
                
                for child in node.children:
                    if child.node_type == "dotted_name":
                        module_node = child
                    elif child.node_type in ["import_list", "wildcard_import"]:
                        names_node = child
                
                if module_node and names_node:
                    module_path = module_node.text.decode('utf-8')
                    
                    if names_node.node_type == "wildcard_import":
                        self.imports[file_path]["*"] = {
                            "module": module_path,
                            "name": "*"
                        }
                    else:  # import_list
                        for name_item in names_node.children:
                            if name_item.node_type == "identifier":
                                name = name_item.text.decode('utf-8')
                                self.imports[file_path][name] = {
                                    "module": module_path,
                                    "name": name
                                }
                            elif name_item.node_type == "aliased_import":
                                name_node = None
                                alias_node = None
                                for grandchild in name_item.children:
                                    if grandchild.node_type == "identifier" and not name_node:
                                        name_node = grandchild
                                    elif grandchild.node_type == "identifier" and name_node:
                                        alias_node = grandchild
                                
                                if name_node and alias_node:
                                    name = name_node.text.decode('utf-8')
                                    alias = alias_node.text.decode('utf-8')
                                    self.imports[file_path][alias] = {
                                        "module": module_path,
                                        "name": name
                                    }
        
        # Process remaining children with current scope
        for child in node.children:
            self._collect_symbols_and_imports(child, file_path, current_scope)

    def _extract_function_details(self, func_def_node: Node) -> Dict[str, Any]:
        """Extract details from a function definition node."""
        details = {
            "docstring": None,
            "signature": "()",
            "return_type": None,
            "decorators": [],
        }

        # Extract decorators
        for child in func_def_node.children:
            if child.type == "decorator":
                details["decorators"].append(child.text.decode("utf-8"))

        # Extract signature (parameters)
        params_node = func_def_node.child_by_field_name("parameters")
        if params_node:
            details["signature"] = params_node.text.decode("utf-8")

        # Extract return type
        return_type_node = func_def_node.child_by_field_name("return_type")
        if return_type_node:
            details["return_type"] = return_type_node.text.decode("utf-8")

        # Extract docstring
        body_node = func_def_node.child_by_field_name("body")
        if body_node and body_node.named_child_count > 0:
            first_statement = body_node.named_children[0]
            if first_statement.type == "expression_statement":
                string_node = first_statement.child(0)
                if string_node and string_node.type == "string":
                    docstring_text = string_node.text.decode("utf-8")
                    if docstring_text.startswith(('"""', "'''")):
                        details["docstring"] = docstring_text[3:-3].strip()
                    elif docstring_text.startswith(("'", '"')):
                        details["docstring"] = docstring_text[1:-1].strip()
        return details

    def _extract_class_details(self, class_def_node: Node) -> Dict[str, Any]:
        """Extract details from a class definition node."""
        details = {"docstring": None, "decorators": []}

        # Extract decorators
        for child in class_def_node.children:
            if child.type == "decorator":
                details["decorators"].append(child.text.decode("utf-8"))

        # Extract docstring
        body_node = class_def_node.child_by_field_name("body")
        if body_node and body_node.named_child_count > 0:
            first_statement = body_node.named_children[0]
            if first_statement.type == "expression_statement":
                string_node = first_statement.child(0)
                if string_node and string_node.type == "string":
                    docstring_text = string_node.text.decode("utf-8")
                    if docstring_text.startswith(('"""', "'''")):
                        details["docstring"] = docstring_text[3:-3].strip()
                    elif docstring_text.startswith(("'", '"')):
                        details["docstring"] = docstring_text[1:-1].strip()
        return details

    def get_symbol_references(self, file_path: str) -> Dict[str, List[Dict[str, Any]]]:
        """Get all symbol references in a file."""
        references = {}
        
        if file_path not in self.parsed_files:
            logging.warning(f"File not parsed yet: {file_path}")
            return references
            
        # Traverse the AST to find references
        enhanced_ast = self.parsed_files[file_path]["enhanced_ast"]
        self._find_references(enhanced_ast, file_path, references)
        
        return references
        
    def _find_references(self, node: ASTNode, file_path: str, references: Dict[str, List[Dict[str, Any]]]):
        """Find references to symbols in the AST."""
        # Check for identifier references
        if node.node_type == "identifier":
            symbol_name = node.text.decode('utf-8')
            
            # Skip if it's a definition
            if node.parent and node.parent.is_definition:
                parent_name_node = node.parent.node.child_by_field_name("name")
                if parent_name_node and parent_name_node.text == node.text:
                    pass  # This is the name in a definition, not a reference
            else:
                # It's a reference
                if symbol_name not in references:
                    references[symbol_name] = []
                    
                references[symbol_name].append({
                    "line": node.start_point[0] + 1,
                    "column": node.start_point[1] + 1,
                    "file": file_path
                })
        
        # Process children
        for child in node.children:
            self._find_references(child, file_path, references)

    def resolve_symbol(self, symbol_name: str, file_path: str) -> Optional[Dict[str, Any]]:
        """Resolve a symbol to its definition."""
        # Check if it's defined in the current file
        if file_path in self.global_symbols and symbol_name in self.global_symbols[file_path]:
            return self.global_symbols[file_path][symbol_name]
            
        # Check if it's an import
        if file_path in self.imports and symbol_name in self.imports[file_path]:
            import_info = self.imports[file_path][symbol_name]
            module_path = import_info["module"]
            name = import_info["name"]
            
            # Try to find the imported module
            for other_file in self.parsed_files:
                if os.path.basename(other_file).replace(".py", "") == module_path.split(".")[-1]:
                    # Found potential module
                    if name:
                        # from module import name
                        if other_file in self.global_symbols and name in self.global_symbols[other_file]:
                            return self.global_symbols[other_file][name]
                    else:
                        # import module
                        return {
                            "type": "module",
                            "path": other_file,
                            "name": module_path
                        }
                        
        # Check if it's a builtin
        if symbol_name in self.python_builtins:
            return {
                "type": "builtin",
                "name": symbol_name
            }
            
        return None 