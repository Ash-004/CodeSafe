import networkx as nx
from typing import Dict, Any, List, Tuple, Optional, Set, Union
import logging
import os
from tree_sitter import Node


logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s"
)

# Basic list of known Python built-ins, can be expanded
PYTHON_BUILTINS = set(
    [
        "print",
        "len",
        "open",
        "range",
        "str",
        "int",
        "float",
        "list",
        "dict",
        "set",
        "tuple",
        "type",
        "id",
        "super",
    ]
)


class CallGraphGenerator:
    """Builds a call graph from Abstract Syntax Trees (ASTs) with rich semantic information."""

    def __init__(self):
        self.graph = nx.DiGraph()
        self.current_file_path = None
        self.class_context: List[str] = []
        self.defined_functions = set()
        self.definitions: Dict[str, Dict[str, Any]] = {}
        self.imports: Dict[str, Dict[str, Dict[str, str]]] = {}
        self.project_root: Optional[str] = None

        # Track inferred types for variables and parameters
        self.type_inferences: Dict[str, Dict[str, str]] = {}

        # Store AST node references for detailed code analysis
        self.ast_nodes: Dict[str, Node] = {}

        # Track data flow information
        self.data_dependencies: Dict[str, Set[str]] = {}

        # Edge type constants
        self.EDGE_TYPES = {
            "calls": "function_call",  # Function/method invocation
            "inherits": "inheritance",  # Class inheritance
            "reads": "data_dependency_read",  # Variable/attribute read
            "writes": "data_dependency_write",  # Variable/attribute write
            "copies_data_from": "data_flow",  # Data copy (x = y)
            "gets_data_from_call": "data_flow_call",  # Data from call (x = func())
            "control_dependency": "control_flow",  # Control flow dependency
            "raises": "exception_flow",  # Exception raising
            "catches": "exception_handler",  # Exception handling
            "taint_source": "security",  # Source of untrusted data
            "taint_sink": "security",  # Sink where untrusted data is used
            "sanitizes": "security",  # Data sanitization
        }

    def is_project_file(self, file_path: Optional[str]) -> bool:
        """Check if a file path belongs to the project being analyzed."""
        if not self.project_root or not file_path or file_path == "unknown":
            return False

        try:
            normalized_project_root = os.path.abspath(
                os.path.normpath(self.project_root)
            )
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

    def build_from_asts(
        self, ast_data_list: List[Dict[str, Any]], project_root: str
    ) -> nx.DiGraph:
        """Build a call graph containing only project code interactions."""
        self.graph = nx.DiGraph()
        self.definitions = {}
        self.imports = {}
        self.project_root = os.path.abspath(os.path.normpath(project_root))

        project_asts = [
            ast_data
            for ast_data in ast_data_list
            if ast_data and self.is_project_file(ast_data.get("path"))
        ]

        if not project_asts:
            logging.warning("No project files found to build call graph.")
            return self.graph

        logging.info(
            f"Building call graph for {len(project_asts)} project files within {self.project_root}"
        )

        logging.debug("Starting Pass 0: Parsing imports...")
        for ast_data in project_asts:
            language = ast_data.get("language")
            tree = ast_data.get("ast")
            file_path = ast_data.get("path")
            normalized_file_path = os.path.abspath(os.path.normpath(file_path))

            if not tree or not language or not file_path:
                continue

            logging.debug(f" Finding imports in {normalized_file_path} ({language})")
            self.current_file_path = normalized_file_path
            self._find_imports(tree.root_node, language)
        logging.debug("Finished Pass 0: Parsing imports.")

        logging.debug("Starting Pass 1: Finding definitions...")
        for ast_data in project_asts:
            language = ast_data.get("language")
            tree = ast_data.get("ast")
            file_path = ast_data.get("path")
            normalized_file_path = os.path.abspath(os.path.normpath(file_path))

            if not tree or not language or not file_path:
                continue

            logging.debug(
                f" Finding definitions in {normalized_file_path} ({language})"
            )
            self.current_file_path = normalized_file_path
            self.class_context = []
            self._find_definitions(tree.root_node, language)
        logging.info(
            f"Found {len(self.definitions)} function/method definitions in project files."
        )
        logging.debug("Finished Pass 1: Finding definitions.")

        for qualified_name, data in self.definitions.items():
            if not self.graph.has_node(qualified_name):
                # Pass the entire data dictionary as attributes
                self.graph.add_node(qualified_name, **data)
                # Removed explicit attributes file=data['file'], etc.

        logging.debug("Starting Pass 2: Finding calls and building edges...")
        for ast_data in project_asts:
            language = ast_data.get("language")
            tree = ast_data.get("ast")
            file_path = ast_data.get("path")
            normalized_file_path = os.path.abspath(os.path.normpath(file_path))

            if not tree or not language or not file_path:
                continue

            logging.debug(f" Finding calls in {normalized_file_path} ({language})")
            self.current_file_path = normalized_file_path
            self.class_context = []
            self._process_node(tree.root_node, language, current_func_or_method=None)
        logging.info(
            f"Filtered call graph built: {self.graph.number_of_nodes()} project nodes, {self.graph.number_of_edges()} project edges."
        )
        logging.debug("Finished Pass 2: Finding calls.")

        return self.graph

    def _find_imports(self, node: Node, language: str):
        """Recursively traverse the AST to find import statements."""
        if not self.current_file_path or not os.path.isabs(self.current_file_path):
            logging.error(
                f"_find_imports called with invalid current_file_path: {self.current_file_path}"
            )
            return

        if self.current_file_path not in self.imports:
            self.imports[self.current_file_path] = {}

        if language == "python":
            if node.type == "import_statement":
                name_nodes = [
                    child
                    for child in node.children
                    if child.type == "dotted_name" or child.type == "aliased_import"
                ]
                for name_node in name_nodes:
                    if name_node.type == "dotted_name":
                        module_path = name_node.text.decode("utf8")
                        alias = module_path.split(".")[-1]
                        self.imports[self.current_file_path][alias] = {
                            "module": module_path,
                            "name": None,
                        }
                        logging.debug(
                            f"  Parsed import in {self.current_file_path}: import {module_path} (alias: {alias})"
                        )
                    elif name_node.type == "aliased_import":
                        module_node = name_node.child_by_field_name("name")
                        alias_node = name_node.child_by_field_name("alias")
                        if module_node and alias_node:
                            module_path = module_node.text.decode("utf8")
                            alias = alias_node.text.decode("utf8")
                            self.imports[self.current_file_path][alias] = {
                                "module": module_path,
                                "name": None,
                            }
                            logging.debug(
                                f"  Parsed import in {self.current_file_path}: import {module_path} as {alias}"
                            )

            elif node.type == "import_from_statement":
                module_name_node = node.child_by_field_name("module_name")
                name_nodes = [
                    child
                    for child in node.children
                    if child.type
                    in ("dotted_name", "aliased_import", "wildcard_import")
                    and child.parent == node
                ]

                module_path = ""
                if module_name_node:
                    module_path = module_name_node.text.decode("utf8")

                    if module_path.startswith("."):
                        num_dots = len(module_path) - len(module_path.lstrip("."))
                        base_path = os.path.dirname(self.current_file_path)
                        for _ in range(num_dots - 1):
                            base_path = os.path.dirname(base_path)
                        relative_module = module_path.lstrip(".")
                        module_path = f"RELATIVE({num_dots})::{relative_module}"
                        logging.warning(
                            f"  Relative import '{module_name_node.text.decode('utf8')}' found in {self.current_file_path}. Resolution might be basic."
                        )

                import_list_node = node.children[-1]

                if import_list_node.type == "wildcard_import":
                    self.imports[self.current_file_path]["*"] = {
                        "module": module_path,
                        "name": "*",
                    }
                    logging.debug(
                        f"  Parsed wildcard import in {self.current_file_path}: from {module_path} import *"
                    )
                elif hasattr(import_list_node, "children"):
                    for name_node in import_list_node.children:
                        if name_node.type == "identifier":
                            name = name_node.text.decode("utf8")
                            alias = name
                            self.imports[self.current_file_path][alias] = {
                                "module": module_path,
                                "name": name,
                            }
                            logging.debug(
                                f"  Parsed from import in {self.current_file_path}: from {module_path} import {name} (alias: {alias})"
                            )
                        elif name_node.type == "aliased_import":
                            original_name_node = name_node.child_by_field_name("name")
                            alias_node = name_node.child_by_field_name("alias")
                            if original_name_node and alias_node:
                                name = original_name_node.text.decode("utf8")
                                alias = alias_node.text.decode("utf8")
                                self.imports[self.current_file_path][alias] = {
                                    "module": module_path,
                                    "name": name,
                                }
                                logging.debug(
                                    f"  Parsed from import in {self.current_file_path}: from {module_path} import {name} as {alias}"
                                )

        for child in node.children:
            self._find_imports(child, language)

    def _qualify_name(self, name: str, is_method: bool = False) -> str:
        """Qualify function/method name with absolute, normalized file path and full class context."""
        try:
            # Normalize the file path ONCE here
            # Assume self.current_file_path is already normalized
            if not self.current_file_path or not os.path.isabs(self.current_file_path):
                # Fallback/Error if path is not already normalized absolute
                logging.error(
                    f"_qualify_name called with invalid current_file_path: {self.current_file_path}. Attempting normalization."
                )
                normalized_file_path = os.path.abspath(
                    os.path.normpath(
                        self.current_file_path if self.current_file_path else "."
                    )
                )  # Normalize just in case
            else:
                normalized_file_path = (
                    self.current_file_path
                )  # Trust it's already normalized

        except Exception as e:
            logging.error(
                f"Error normalizing file path '{self.current_file_path}': {e}. Using original path."
            )
            normalized_file_path = self.current_file_path  # Fallback

        if is_method and self.class_context:
            full_class_name = ".".join(self.class_context)
            return f"{normalized_file_path}::{full_class_name}.{name}"
        else:
            return f"{normalized_file_path}::{name}"

    def _find_definitions(self, node: Node, language: str):
        """Recursively traverse the AST to find function and method definitions with enhanced semantic information."""
        # Ensure self.current_file_path is the normalized absolute path
        if not self.current_file_path or not os.path.isabs(self.current_file_path):
            logging.error(
                f"_find_definitions called with invalid current_file_path: {self.current_file_path}"
            )
            return  # Cannot proceed without a valid context path

        node_type = node.type
        is_class_definition = node_type == "class_definition"
        class_name_added = None
        qualified_name = None  # Initialize qualified_name at the top level so it's available to all code branches

        if language == "python" and is_class_definition:
            class_name_node = node.child_by_field_name("name")
            if class_name_node:
                class_name_added = class_name_node.text.decode("utf8")
                self.class_context.append(class_name_added)

                # --- Add Class Node --- (Moved inside if class_name_node)
                qualified_name = self._qualify_name(
                    class_name_added, is_method=False
                )  # Classes are not methods
                if not self.graph.has_node(qualified_name):
                    logging.debug(f" Adding class node: {qualified_name}")
                    class_attrs = {
                        "file": self.current_file_path,
                        "type": "class_definition",  # Changed from 'class'
                        "scope": "project",
                        "ast_node_type": node.type,
                        "ast_node_text": node.text.decode("utf8"),
                        "code_range": {  # <-- Keep this structured dict
                            "start": {
                                "line": node.start_point[0] + 1,
                                "column": node.start_point[1] + 1,
                            },
                            "end": {
                                "line": node.end_point[0] + 1,
                                "column": node.end_point[1] + 1,
                            },
                        },
                        "scope": "project",
                        # Add back other potentially useful attributes if needed
                    }
                    self.graph.add_node(qualified_name, **class_attrs)
                    # Store definition info (can be useful later)
                    self.definitions[qualified_name] = (
                        class_attrs  # Store the full attrs here too
                    )
                    self.ast_nodes[qualified_name] = node  # Store AST node reference
                # --- End Add Class Node ---

                # --- Add Inheritance Edges --- (Moved inside if class_name_node)
                superclasses_node = node.child_by_field_name("superclasses")
                if superclasses_node:
                    for base_class_node in superclasses_node.children:
                        base_name_info = self._extract_call_target_name(base_class_node)
                        if base_name_info:
                            resolved_base_class_qname = self._resolve_call_target(
                                base_name_info, caller_context=qualified_name
                            )
                            if resolved_base_class_qname and self.graph.has_node(
                                resolved_base_class_qname
                            ):
                                logging.debug(
                                    f" Adding inherits edge: {qualified_name} -> {resolved_base_class_qname}"
                                )
                                self.graph.add_edge(
                                    qualified_name,
                                    resolved_base_class_qname,
                                    type="inherits",
                                    category=self.EDGE_TYPES["inherits"],
                                    label="inherits",
                                )
                            elif base_name_info:
                                base_name_str = str(base_name_info)
                                logging.debug(
                                    f" Base class '{base_name_str}' for '{qualified_name}' not resolved to project class."
                                )
                # --- End Inheritance Edges ---

        if language == "python":
            if node_type == "function_definition":
                name_node = node.child_by_field_name("name")
                if name_node:
                    func_name = name_node.text.decode("utf8")
                    parent_type = node.parent.type if node.parent else None
                    is_method = (
                        self.class_context
                        and parent_type == "block"
                        and node.parent.type == "class_definition"
                    )

                    qualified_name = self._qualify_name(func_name, is_method=is_method)

                    # Store AST node for this function definition
                    self.ast_nodes[qualified_name] = node

                    # Extract function parameters and infer types where possible
                    params_node = node.child_by_field_name("parameters")
                    param_info = {}
                    param_types = {}

                    if params_node:
                        for param in params_node.children:
                            if param.type == "identifier":
                                param_name = param.text.decode("utf8")
                                param_info[param_name] = None  # No type annotation
                            elif param.type == "typed_parameter":
                                # Extract parameter name and type annotation
                                param_name_node = param.child_by_field_name("parameter")
                                type_node = param.child_by_field_name("annotation")

                                if (
                                    param_name_node
                                    and param_name_node.type == "identifier"
                                ):
                                    param_name = param_name_node.text.decode("utf8")
                                    param_type = (
                                        type_node.text.decode("utf8")
                                        if type_node
                                        else None
                                    )
                                    param_info[param_name] = param_type
                                    if param_type:
                                        param_types[param_name] = param_type
                            elif param.type == "default_parameter":
                                # Parameter with default value
                                param_name_node = param.child_by_field_name("name")
                                default_node = param.child_by_field_name("value")

                                if (
                                    param_name_node
                                    and param_name_node.type == "identifier"
                                ):
                                    param_name = param_name_node.text.decode("utf8")
                                    default_value = (
                                        default_node.text.decode("utf8")
                                        if default_node
                                        else None
                                    )
                                    param_info[param_name] = (
                                        None  # No type annotation, but has default
                                    )

                                    # Try to infer type from default value
                                    if default_node:
                                        if default_node.type == "string":
                                            param_types[param_name] = "str"
                                        elif default_node.type == "integer":
                                            param_types[param_name] = "int"
                                        elif default_node.type == "float":
                                            param_types[param_name] = "float"
                                        elif (
                                            default_node.type == "true"
                                            or default_node.type == "false"
                                        ):
                                            param_types[param_name] = "bool"
                                        elif default_node.type == "list":
                                            param_types[param_name] = "list"
                                        elif default_node.type == "dictionary":
                                            param_types[param_name] = "dict"
                                        elif default_node.type == "none":
                                            param_types[param_name] = "None"

                    # Store inferred types for this function
                    if param_types:
                        if qualified_name not in self.type_inferences:
                            self.type_inferences[qualified_name] = {}
                        self.type_inferences[qualified_name].update(param_types)

                    # --- DEBUGGING LOG ---
                    # logging.info(f"DEBUG: Adding definition: '{qualified_name}'")
                    # --- END DEBUGGING LOG ---
                    # Ensure qualified_name uses normalized absolute path
                    func_attrs = {
                        "file": self.current_file_path,
                        "type": (
                            "method_definition" if is_method else "function_definition"
                        ),
                        "parameters": param_info,
                        "inferred_types": param_types,
                        "scope": "project",
                        "ast_node_type": node.type,
                        "ast_node_text": node.text.decode("utf8"),
                        "code_range": {  # <-- Keep this structured dict
                            "start": {
                                "line": node.start_point[0] + 1,
                                "column": node.start_point[1] + 1,
                            },
                            "end": {
                                "line": node.end_point[0] + 1,
                                "column": node.end_point[1] + 1,
                            },
                        },
                    }
                    self.definitions[qualified_name] = (
                        func_attrs  # Store the full attrs
                    )
                    self.ast_nodes[qualified_name] = node  # Store AST node reference

                    # Add return type and docstring to func_attrs if extracted
                    body_node = node.child_by_field_name("body")
                    if body_node:
                        return_type = self._extract_return_type_annotation(node)
                        if return_type:
                            func_attrs["return_type"] = return_type  # Add to dict
                        docstring = self._extract_docstring(body_node)
                        if docstring:
                            func_attrs["docstring"] = docstring  # Add to dict
                            # ... security annotation logic ...

                    # Analyze function body for return type hints
                    body_node = node.child_by_field_name("body")
                    if body_node:
                        return_type = self._extract_return_type_annotation(node)
                        if return_type:
                            self.definitions[qualified_name][
                                "return_type"
                            ] = return_type

                    # Extract docstring if present (for additional type hints and security annotations)
                    docstring = self._extract_docstring(body_node)
                    if docstring:
                        self.definitions[qualified_name]["docstring"] = docstring

                        # Look for security annotations in docstring
                        if (
                            "nosec" in docstring
                            or "@safe" in docstring
                            or "@unsafe" in docstring
                        ):
                            security_annotations = []
                            if "nosec" in docstring:
                                security_annotations.append("nosec")
                            if "@safe" in docstring:
                                security_annotations.append("safe")
                            if "@unsafe" in docstring:
                                security_annotations.append("unsafe")
                            self.definitions[qualified_name][
                                "security_annotations"
                            ] = security_annotations
                    # logging.debug(f" Found definition: {qualified_name}") # Replaced by INFO log above

        # Analyze data dependency and control flow for this node and its children
        # Track data dependencies for variables defined in this scope
        for child in node.children:
            if child.type == "assignment":
                left_node = child.child_by_field_name("left")
                right_node = child.child_by_field_name("right")

                if left_node and right_node:
                    # Extract names for data dependency tracking
                    left_name = self._extract_name_from_node(left_node)
                    right_deps = self._extract_dependencies_from_node(right_node)

                    if left_name and right_deps:
                        if left_name not in self.data_dependencies:
                            self.data_dependencies[left_name] = set()
                        self.data_dependencies[left_name].update(right_deps)

                    # Try to infer types from assignments
                    if left_name:
                        inferred_type = self._infer_type_from_node(right_node)
                        if inferred_type:
                            context_key = (
                                ".".join(self.class_context)
                                if self.class_context
                                else self.current_file_path
                            )
                            if context_key not in self.type_inferences:
                                self.type_inferences[context_key] = {}
                            self.type_inferences[context_key][left_name] = inferred_type

        # Use absolute path for module node consistency
        # self.current_file_path should already be normalized absolute
        module_node_name = f"{self.current_file_path}::<module>"
        if not self.graph.has_node(module_node_name):
            logging.debug(
                f" Adding module node during definition pass: {module_node_name}"
            )
            # Store the ORIGINAL path in the node attribute for reference/display if needed
            module_attrs = {
                "file": self.current_file_path,
                "type": "file",  # Changed from 'module'
                "scope": "project",
                "ast_node_type": "module",
                "code_range": (
                    f"1:{node.end_point[0]}" if node else "1:1"
                ),  # Full file range
            }
            self.graph.add_node(module_node_name, **module_attrs)

            # Store the module AST node
            self.ast_nodes[module_node_name] = node

        # --- Detect Class Variable Assignment ---
        elif (
            node_type == "assignment" and self.class_context
        ):  # Inside a class, but not inside a method
            # Potential class variable assignment like ClassVar = 1
            # Or assignment to an attribute? Check left side
            left_node = node.child_by_field_name("left")
            if left_node and left_node.type == "identifier":
                attr_name = left_node.text.decode("utf8")
                full_class_name = ".".join(self.class_context)
                # Use the path of the class definition itself
                # TODO: Need reliable way to get current class's file path here!
                # Assume current_file_path for now, consistent with _resolve_variable_or_attribute fallback
                class_qname_prefix = f"{os.path.abspath(os.path.normpath(self.current_file_path))}::{full_class_name}"
                qualified_attr_name = f"{class_qname_prefix}.{attr_name}"
                if not self.graph.has_node(qualified_attr_name):
                    logging.debug(
                        f" Adding class attribute node (from class-level assignment): {qualified_attr_name}"
                    )
                    attr_attrs = {
                        "file": self.current_file_path,
                        "type": "attribute",
                        "scope": "project",
                        "ast_node_type": left_node.type,
                        "ast_node_text": left_node.text.decode("utf8"),
                        "code_range": f"{left_node.start_point[0]}:{left_node.end_point[0]}",
                    }

                    # Try to infer type from the assignment
                    right_node = node.child_by_field_name("right")
                    if right_node:
                        inferred_type = self._infer_type_from_node(right_node)
                        if inferred_type:
                            attr_attrs["inferred_type"] = inferred_type

                    self.graph.add_node(qualified_attr_name, **attr_attrs)

                    # Store AST node for this attribute
                    self.ast_nodes[qualified_attr_name] = left_node
        # --- End Class Variable Assignment ---

        # --- Detect Decorators ---
        decorators_list = []
        parent_node = node.parent
        if parent_node and parent_node.type == "decorated_definition":
            for child in parent_node.children:
                if child.type == "decorator":
                    decorator_expr_node = (
                        child.children[1] if len(child.children) > 1 else None
                    )
                    if decorator_expr_node:
                        decorator_text = decorator_expr_node.text.decode("utf8")
                        decorators_list.append(f"@{decorator_text}")

                        # Check for security-related decorators - Only if we have a valid qualified_name
                        if qualified_name:  # Add this check to avoid errors
                            security_decorators = [
                                "login_required",
                                "permission_required",
                                "user_passes_test",
                                "csrf_exempt",
                            ]
                            for sec_dec in security_decorators:
                                if sec_dec in decorator_text:
                                    if qualified_name not in self.definitions:
                                        continue  # Skip if qualified_name is not in definitions
                                    if (
                                        "security_decorators"
                                        not in self.definitions[qualified_name]
                                    ):
                                        self.definitions[qualified_name][
                                            "security_decorators"
                                        ] = []
                                    self.definitions[qualified_name][
                                        "security_decorators"
                                    ].append(sec_dec)
        # --- End Decorator Detection ---

        # --- Recursion ---
        for child in node.children:
            self._find_definitions(child, language)

        # --- Pop class context ---
        if class_name_added:
            self.class_context.pop()

    def _process_node(
        self, node: Node, language: str, current_func_or_method: Optional[str]
    ):
        """Recursively traverse the AST to find calls, data flow, and control flow relationships."""
        node_type = node.type
        new_context = current_func_or_method
        is_class_definition = node_type == "class_definition"
        class_name_added = None

        if language == "python" and is_class_definition:
            class_name_node = node.child_by_field_name("name")
            if class_name_node:
                class_name_added = class_name_node.text.decode("utf8")
                self.class_context.append(class_name_added)

        if language == "python":
            if node_type == "function_definition":
                # Function definition handling - mostly unchanged
                name_node = node.child_by_field_name("name")
                if name_node:
                    func_name = name_node.text.decode("utf8")
                    parent_type = node.parent.type if node.parent else None
                    is_method = (
                        self.class_context
                        and parent_type == "block"
                        and node.parent.parent
                        and node.parent.parent.type == "class_definition"
                    )
                    new_context = self._qualify_name(func_name, is_method=is_method)

                    # Store previously implemented attribute handling code
                    # (same as before, no changes needed here)

            elif node_type == "call":
                self._process_call_node(node, current_func_or_method)

            # --- Data Flow: Variable/Attribute Access Tracking ---
            elif node_type == "assignment":
                self._process_assignment_node(node, current_func_or_method)

            # --- NEW: Control Flow Analysis ---
            elif node_type == "if_statement" and current_func_or_method:
                self._process_if_statement(node, current_func_or_method)

            elif node_type == "for_statement" and current_func_or_method:
                self._process_for_loop(node, current_func_or_method)

            elif node_type == "while_statement" and current_func_or_method:
                self._process_while_loop(node, current_func_or_method)

            # --- Generic Read Detection ---
            elif current_func_or_method and node_type not in [
                "call",
                "assignment",
                "function_definition",
                "class_definition",
                "if_statement",
                "for_statement",
                "while_statement",
            ]:
                self._find_reads_in_node(node, current_func_or_method)

            # --- Taint Tracking: Detect potential security-sensitive code patterns ---
            self._detect_taint_patterns(node, current_func_or_method)

            # --- Exception Handling: Detect Raise/Try/Except ---
            # Previously implemented code for exceptions can remain unchanged

        if current_func_or_method is None:
            # Ensure module node exists (no changes needed)
            pass

        for child in node.children:
            self._process_node(child, language, new_context)

        if class_name_added:
            self.class_context.pop()

    def _process_call_node(self, node: Node, current_func_or_method: Optional[str]):
        """Process a function/method call node and add appropriate edges."""
        if not current_func_or_method:
            # Normalize current file path for module context
            try:
                normalized_file_path = os.path.abspath(
                    os.path.normpath(self.current_file_path)
                )
            except Exception as e:
                logging.error(
                    f"Error normalizing file path for caller module '{self.current_file_path}': {e}. Using original path."
                )
                normalized_file_path = self.current_file_path  # Fallback

            current_func_or_method = (
                f"{normalized_file_path}::<module>"  # Use normalized path
            )
            if not self.graph.has_node(current_func_or_method):
                logging.error(
                    f"CRITICAL: Caller module node {current_func_or_method} missing from graph before call processing!"
                )
                # Ensure type matches definition pass
                self.graph.add_node(
                    current_func_or_method,
                    file=self.current_file_path,
                    type="file",
                    scope="project",
                )

        call_target_node = node.child_by_field_name("function")
        if call_target_node:
            target = self._extract_call_target_name(call_target_node)
            if target:
                resolved_target = self._resolve_call_target(
                    target, current_func_or_method
                )

                if resolved_target:
                    # Check if target node exists and create if needed
                    is_implicit_init = resolved_target.endswith(".<implicit_init>")
                    target_in_definitions = resolved_target in self.definitions
                    target_file = None
                    target_type = None
                    is_target_project_file = False

                    if target_in_definitions:
                        target_data = self.definitions[resolved_target]
                        target_file = target_data.get("file")
                        target_type = target_data.get("type")
                        is_target_project_file = self.is_project_file(target_file)
                    elif is_implicit_init:
                        target_file = resolved_target.split("::")[0]
                        target_type = "implicit_init"
                        is_target_project_file = self.is_project_file(target_file)
                        if is_target_project_file and not self.graph.has_node(
                            resolved_target
                        ):
                            logging.debug(
                                f" Adding implicit init node: {resolved_target}"
                            )
                            self.graph.add_node(
                                resolved_target,
                                file=target_file,
                                type=target_type,
                                scope="project",
                            )

                    # Check if the target file is within the project scope
                    if is_target_project_file:
                        if not self.graph.has_node(resolved_target):
                            logging.error(
                                f"CRITICAL: Target project node {resolved_target} missing from graph before adding edge!"
                            )

                        # Add the edge only if both caller and callee are in the graph and callee is project scope
                        if self.graph.has_node(
                            current_func_or_method
                        ) and self.graph.has_node(resolved_target):
                            logging.debug(
                                f" Adding project call edge: {current_func_or_method} -> {resolved_target}"
                            )
                            # Enhanced edge attributes for function calls
                            edge_attrs = {
                                "type": "calls",
                                "category": self.EDGE_TYPES["calls"],
                                "label": "calls",
                                "ast_node_type": node.type,
                                "code_range": f"{node.start_point[0]}:{node.end_point[0]}",
                            }

                            # Extract argument information if available
                            args_node = node.child_by_field_name("arguments")
                            if args_node and hasattr(args_node, "children"):
                                arg_values = []
                                for i, arg in enumerate(args_node.children):
                                    if arg.type not in [
                                        "(",
                                        ")",
                                        ",",
                                    ]:  # Skip punctuation
                                        arg_text = arg.text.decode("utf8")
                                        arg_values.append(arg_text)

                                if arg_values:
                                    edge_attrs["call_arguments"] = arg_values

                            self.graph.add_edge(
                                current_func_or_method, resolved_target, **edge_attrs
                            )

                            # Check for taint propagation through function calls
                            if self._is_taint_sink(resolved_target):
                                logging.info(
                                    f" SECURITY: Potential taint sink called: {resolved_target} from {current_func_or_method}"
                                )
                                # Mark the edge as a security concern
                                nx.set_edge_attributes(
                                    self.graph,
                                    {
                                        (current_func_or_method, resolved_target): {
                                            "taint_sink": True,
                                            "category": self.EDGE_TYPES["taint_sink"],
                                        }
                                    },
                                )
                    else:
                        logging.debug(
                            f" Skipping edge to non-project file: {current_func_or_method} -> {resolved_target}"
                        )
                else:
                    # Handle unresolved targets (similar to before)
                    raw_target_name = self._format_target_name(target)
                    if raw_target_name:
                        is_external = self._is_likely_external(target)
                        if is_external:
                            logging.debug(
                                f" Skipping edge to likely external unresolved target '{raw_target_name}' from {current_func_or_method}"
                            )
                        else:
                            unresolved_node_name = (
                                f"UNRESOLVED_PROJECT::{raw_target_name}"
                            )
                            logging.debug(
                                f" Call to unresolved potential project target '{raw_target_name}' in {current_func_or_method}"
                            )
                            if not self.graph.has_node(unresolved_node_name):
                                self.graph.add_node(
                                    unresolved_node_name,
                                    file="unknown",
                                    type="unresolved_project",
                                    scope="unresolved_project",
                                )
                            if self.graph.has_node(current_func_or_method):
                                edge_attrs = {
                                    "type": "calls",
                                    "category": self.EDGE_TYPES["calls"],
                                    "label": "calls",
                                    "unresolved": True,
                                }
                                self.graph.add_edge(
                                    current_func_or_method,
                                    unresolved_node_name,
                                    **edge_attrs,
                                )
                            else:
                                logging.warning(
                                    f"Caller node {current_func_or_method} not found. Skipping edge to {unresolved_node_name}"
                                )
                    else:
                        logging.warning(
                            f" Could not determine raw target name for unresolved call in {current_func_or_method}"
                        )

    def _format_target_name(
        self, target: Union[str, Tuple[str, str], Tuple[str, str, str]]
    ) -> Optional[str]:
        """Format a target name for display."""
        if isinstance(target, str):
            return target
        elif isinstance(target, tuple):
            if len(target) == 2:
                obj_name, attr_name = target
                return f"{obj_name}.{attr_name}"
            elif len(target) == 3 and target[0] == "ORM_CALL":
                _, model_name, method_name = target
                return f"{model_name}.objects.{method_name}"
        return None

    def _process_assignment_node(
        self, node: Node, current_func_or_method: Optional[str]
    ):
        """Process an assignment node for data flow analysis."""
        if not current_func_or_method:
            return

        # Handle Write
        access_type = "writes"
        accessed_node = node.child_by_field_name("left")
        if accessed_node:
            name_info = self._extract_call_target_name(accessed_node)
            if name_info:
                accessed_qname = self._resolve_variable_or_attribute(
                    name_info, current_func_or_method
                )

                # Special handling for self.attr in __init__ - unchanged
                is_init_method = (
                    current_func_or_method.endswith(".__init__")
                    or ".<implicit_init>" in current_func_or_method
                )
                is_self_attr = isinstance(name_info, tuple) and name_info[0] == "self"
                if (
                    accessed_qname
                    and is_init_method
                    and is_self_attr
                    and not self.graph.has_node(accessed_qname)
                ):
                    logging.debug(
                        f" Adding instance attribute node (from __init__): {accessed_qname}"
                    )
                    file_path = accessed_qname.split("::")[0]
                    self.graph.add_node(
                        accessed_qname,
                        file=file_path,
                        type="attribute",
                        scope="project",
                        ast_node_type=accessed_node.type,
                        code_range=f"{accessed_node.start_point[0]}:{accessed_node.end_point[0]}",
                    )

                # Add the write edge with enhanced attributes
                if accessed_qname and self.graph.has_node(current_func_or_method):
                    # Ensure target node exists
                    if not self.graph.has_node(accessed_qname):
                        parts = accessed_qname.split("::")
                        if len(parts) == 2 and "." in parts[1]:
                            file_path = parts[0]
                            node_type_to_add = "attribute"
                            self.graph.add_node(
                                accessed_qname,
                                file=file_path,
                                type=node_type_to_add,
                                scope="project",
                                ast_node_type=accessed_node.type,
                                code_range=f"{accessed_node.start_point[0]}:{accessed_node.end_point[0]}",
                            )
                            logging.debug(
                                f" Implicitly adding attribute node (from write): {accessed_qname}"
                            )
                        else:
                            logging.warning(
                                f" Variable node '{accessed_qname}' written to before definition?"
                            )
                            accessed_qname = None

                    # Add edge if node exists
                    if accessed_qname and self.graph.has_node(accessed_qname):
                        logging.debug(
                            f" Adding data edge: {current_func_or_method} -{access_type}-> {accessed_qname}"
                        )
                        edge_attrs = {
                            "type": access_type,
                            "category": self.EDGE_TYPES[access_type],
                            "label": access_type,
                            "ast_node_type": node.type,
                            "code_range": f"{node.start_point[0]}:{node.end_point[0]}",
                        }
                        self.graph.add_edge(
                            current_func_or_method, accessed_qname, **edge_attrs
                        )

                # Analyze RHS for Data Flow - unchanged logic but with enhanced edge attributes
                right_node = node.child_by_field_name("right")
                if (
                    right_node
                    and accessed_qname
                    and self.graph.has_node(accessed_qname)
                ):
                    # Case 1: RHS is a call, e.g., x = func()
                    if right_node.type == "call":
                        call_target_node = right_node.child_by_field_name("function")
                        if call_target_node:
                            rhs_target_info = self._extract_call_target_name(
                                call_target_node
                            )
                            if rhs_target_info:
                                resolved_rhs_call = self._resolve_call_target(
                                    rhs_target_info, current_func_or_method
                                )
                                if resolved_rhs_call and self.graph.has_node(
                                    resolved_rhs_call
                                ):
                                    logging.debug(
                                        f" Adding data flow edge: {accessed_qname} -gets_data_from_call-> {resolved_rhs_call}"
                                    )
                                    edge_attrs = {
                                        "type": "gets_data_from_call",
                                        "category": self.EDGE_TYPES[
                                            "gets_data_from_call"
                                        ],
                                        "label": "data from call",
                                        "ast_node_type": right_node.type,
                                        "code_range": f"{right_node.start_point[0]}:{right_node.end_point[0]}",
                                    }
                                    self.graph.add_edge(
                                        accessed_qname, resolved_rhs_call, **edge_attrs
                                    )

                                    # Check for taint source
                                    if self._is_taint_source(resolved_rhs_call):
                                        logging.info(
                                            f" SECURITY: Tainted data from {resolved_rhs_call} assigned to {accessed_qname}"
                                        )
                                        nx.set_edge_attributes(
                                            self.graph,
                                            {
                                                (accessed_qname, resolved_rhs_call): {
                                                    "taint_source": True,
                                                    "category": self.EDGE_TYPES[
                                                        "taint_source"
                                                    ],
                                                }
                                            },
                                        )

                    # Case 2: RHS is an identifier/attribute, e.g., x = y or x = self.y
                    elif right_node.type in ["identifier", "attribute"]:
                        rhs_target_info = self._extract_call_target_name(right_node)
                        if rhs_target_info:
                            resolved_rhs_var = self._resolve_variable_or_attribute(
                                rhs_target_info, current_func_or_method
                            )
                            if resolved_rhs_var and self.graph.has_node(
                                resolved_rhs_var
                            ):
                                logging.debug(
                                    f" Adding data flow edge: {accessed_qname} -copies_data_from-> {resolved_rhs_var}"
                                )
                                edge_attrs = {
                                    "type": "copies_data_from",
                                    "category": self.EDGE_TYPES["copies_data_from"],
                                    "label": "copies from",
                                    "ast_node_type": right_node.type,
                                    "code_range": f"{right_node.start_point[0]}:{right_node.end_point[0]}",
                                }
                                self.graph.add_edge(
                                    accessed_qname, resolved_rhs_var, **edge_attrs
                                )

                                # Propagate taint
                                if self.graph.has_edge(
                                    resolved_rhs_var, accessed_qname
                                ) and self.graph[resolved_rhs_var][accessed_qname].get(
                                    "taint_source"
                                ):
                                    logging.info(
                                        f" SECURITY: Taint propagation from {resolved_rhs_var} to {accessed_qname}"
                                    )
                                    nx.set_edge_attributes(
                                        self.graph,
                                        {
                                            (accessed_qname, resolved_rhs_var): {
                                                "taint_propagation": True
                                            }
                                        },
                                    )

                    # Case 3: RHS is a literal - potentially track value ranges
                    elif right_node.type in [
                        "string",
                        "integer",
                        "float",
                        "true",
                        "false",
                        "none",
                        "list",
                        "dict",
                        "set",
                        "tuple",
                    ]:
                        literal_value = right_node.text.decode("utf8")
                        literal_type = right_node.type

                        # Update node with value information if available
                        if self.graph.has_node(accessed_qname):
                            nx.set_node_attributes(
                                self.graph,
                                {
                                    accessed_qname: {
                                        "assigned_value": literal_value[:100],
                                        "value_type": literal_type,
                                    }
                                },
                            )

                            # For numeric values, try to determine range information
                            if literal_type == "integer":
                                try:
                                    int_value = int(literal_value)
                                    nx.set_node_attributes(
                                        self.graph,
                                        {
                                            accessed_qname: {
                                                "value_range": f"{int_value}:{int_value}"
                                            }
                                        },
                                    )
                                except ValueError:
                                    pass
                            elif literal_type == "float":
                                try:
                                    float_value = float(literal_value)
                                    nx.set_node_attributes(
                                        self.graph,
                                        {
                                            accessed_qname: {
                                                "value_range": f"{float_value}:{float_value}"
                                            }
                                        },
                                    )
                                except ValueError:
                                    pass

                        # Check for security-sensitive string literals (e.g., SQL fragments, credentials)
                        if (
                            literal_type == "string" and len(literal_value) > 2
                        ):  # Skip empty strings
                            content = literal_value.strip("'\"")
                            if (
                                content.lower().startswith("select ")
                                or content.lower().startswith("insert ")
                                or content.lower().startswith("update ")
                                or content.lower().startswith("delete ")
                            ):
                                logging.info(
                                    f" SECURITY: SQL fragment detected in assignment to {accessed_qname}: {content[:30]}..."
                                )
                                nx.set_node_attributes(
                                    self.graph,
                                    {
                                        accessed_qname: {
                                            "contains_sql": True,
                                            "security_sensitive": True,
                                        }
                                    },
                                )

                            if (
                                "password" in content.lower()
                                or "apikey" in content.lower()
                                or "secret" in content.lower()
                                or "token" in content.lower()
                                or "credential" in content.lower()
                            ):
                                logging.info(
                                    f" SECURITY: Potential credential in {accessed_qname}"
                                )
                                nx.set_node_attributes(
                                    self.graph,
                                    {
                                        accessed_qname: {
                                            "contains_credential": True,
                                            "security_sensitive": True,
                                        }
                                    },
                                )

    def _process_if_statement(self, node: Node, current_func_or_method: str):
        """Process an if statement for control flow analysis."""
        if not node or not current_func_or_method:
            return

        # Extract the condition expression
        condition = node.child_by_field_name("condition")
        consequence = node.child_by_field_name("consequence")
        alternative = node.child_by_field_name("alternative")

        if condition:
            # Analyze the condition for reads and dependencies
            self._find_reads_in_node(condition, current_func_or_method)

            # Extract dependencies from the condition
            condition_deps = self._extract_dependencies_from_node(condition)

            # For each dependency, add a control dependency edge
            for dep_name in condition_deps:
                dep_qname = self._resolve_variable_or_attribute(
                    dep_name, current_func_or_method
                )
                if (
                    dep_qname
                    and self.graph.has_node(dep_qname)
                    and self.graph.has_node(current_func_or_method)
                ):
                    edge_attrs = {
                        "type": "control_dependency",
                        "category": self.EDGE_TYPES["control_dependency"],
                        "label": "controls flow",
                        "ast_node_type": "if_condition",
                        "condition": condition.text.decode("utf8"),
                        "code_range": f"{condition.start_point[0]}:{condition.end_point[0]}",
                    }
                    logging.debug(
                        f" Adding control flow edge: {dep_qname} -controls-> {current_func_or_method}"
                    )
                    self.graph.add_edge(dep_qname, current_func_or_method, **edge_attrs)

        # The consequence (true branch) and alternative (false branch) will be handled by recursive traversal

    def _process_for_loop(self, node: Node, current_func_or_method: str):
        """Process a for loop for control flow analysis."""
        if not node or not current_func_or_method:
            return

        # Extract the loop components
        left = node.child_by_field_name("left")  # Loop variable(s)
        right = node.child_by_field_name("right")  # Collection being iterated
        body = node.child_by_field_name("body")  # Loop body

        if right:
            # Analyze the collection for reads and dependencies
            self._find_reads_in_node(right, current_func_or_method)

            # Extract dependencies from the collection
            collection_deps = self._extract_dependencies_from_node(right)

            # For each dependency, add a control dependency edge
            for dep_name in collection_deps:
                dep_qname = self._resolve_variable_or_attribute(
                    dep_name, current_func_or_method
                )
                if (
                    dep_qname
                    and self.graph.has_node(dep_qname)
                    and self.graph.has_node(current_func_or_method)
                ):
                    edge_attrs = {
                        "type": "control_dependency",
                        "category": self.EDGE_TYPES["control_dependency"],
                        "label": "controls iteration",
                        "ast_node_type": "for_loop",
                        "code_range": f"{node.start_point[0]}:{node.end_point[0]}",
                    }
                    logging.debug(
                        f" Adding loop control edge: {dep_qname} -controls_iteration-> {current_func_or_method}"
                    )
                    self.graph.add_edge(dep_qname, current_func_or_method, **edge_attrs)

        # The body will be handled by recursive traversal

    def _process_while_loop(self, node: Node, current_func_or_method: str):
        """Process a while loop for control flow analysis."""
        if not node or not current_func_or_method:
            return

        # Extract the condition expression
        condition = node.child_by_field_name("condition")
        body = node.child_by_field_name("body")

        if condition:
            # Analyze the condition for reads and dependencies
            self._find_reads_in_node(condition, current_func_or_method)

            # Extract dependencies from the condition
            condition_deps = self._extract_dependencies_from_node(condition)

            # For each dependency, add a control dependency edge
            for dep_name in condition_deps:
                dep_qname = self._resolve_variable_or_attribute(
                    dep_name, current_func_or_method
                )
                if (
                    dep_qname
                    and self.graph.has_node(dep_qname)
                    and self.graph.has_node(current_func_or_method)
                ):
                    edge_attrs = {
                        "type": "control_dependency",
                        "category": self.EDGE_TYPES["control_dependency"],
                        "label": "controls loop",
                        "ast_node_type": "while_loop",
                        "condition": condition.text.decode("utf8"),
                        "code_range": f"{condition.start_point[0]}:{condition.end_point[0]}",
                    }
                    logging.debug(
                        f" Adding while loop control edge: {dep_qname} -controls_loop-> {current_func_or_method}"
                    )
                    self.graph.add_edge(dep_qname, current_func_or_method, **edge_attrs)

        # The body will be handled by recursive traversal

    def _detect_taint_patterns(self, node: Node, current_func_or_method: Optional[str]):
        """Detect potential security-sensitive code patterns for taint analysis."""
        if not node or not current_func_or_method:
            return

        # 1. Detect potential taint sources (user input)
        if node.type == "call":
            func_node = node.child_by_field_name("function")
            if func_node:
                call_target = self._extract_call_target_name(func_node)
                if call_target:
                    # Known taint sources, like HTTP request parameters
                    taint_source_patterns = [
                        "request.GET",
                        "request.POST",
                        "request.FILES",
                        "request.body",
                        "request.json",
                        "request.params",
                        "request.args",
                        "request.form",
                        "input",
                        "readline",
                    ]

                    target_str = self._format_target_name(call_target)
                    if target_str and any(
                        pattern in target_str for pattern in taint_source_patterns
                    ):
                        logging.info(
                            f" SECURITY: Potential taint source detected: {target_str} in {current_func_or_method}"
                        )
                        resolved_target = self._resolve_call_target(
                            call_target, current_func_or_method
                        )

                        if (
                            resolved_target
                            and self.graph.has_node(resolved_target)
                            and self.graph.has_node(current_func_or_method)
                        ):
                            nx.set_edge_attributes(
                                self.graph,
                                {
                                    (current_func_or_method, resolved_target): {
                                        "taint_source": True,
                                        "category": self.EDGE_TYPES["taint_source"],
                                    }
                                },
                            )

                        # Try to track the assigned variable (if this is part of an assignment)
                        parent = node.parent
                        if parent and parent.type == "assignment":
                            left_node = parent.child_by_field_name("left")
                            if left_node:
                                name_info = self._extract_call_target_name(left_node)
                                if name_info:
                                    accessed_qname = (
                                        self._resolve_variable_or_attribute(
                                            name_info, current_func_or_method
                                        )
                                    )
                                    if accessed_qname and self.graph.has_node(
                                        accessed_qname
                                    ):
                                        nx.set_node_attributes(
                                            self.graph,
                                            {
                                                accessed_qname: {
                                                    "tainted": True,
                                                    "taint_source": target_str,
                                                }
                                            },
                                        )

        # 2. Detect potential taint sinks (security-sensitive operations)
        # This will be handled in the call processing

    def _is_taint_source(self, call_target: str) -> bool:
        """Check if a function/method is a potential taint source."""
        taint_sources = [
            "request.GET",
            "request.POST",
            "request.FILES",
            "request.body",
            "request.json",
            "request.params",
            "request.args",
            "request.form",
            "input",
            "readline",
            "open",
            "urllib.request",
            "requests.get",
            "socket.recv",
        ]

        for source in taint_sources:
            if source in call_target:
                return True

        return False

    def _is_taint_sink(self, call_target: str) -> bool:
        """Check if a function/method is a potential taint sink."""
        taint_sinks = [
            "execute",
            "executemany",
            "raw",
            "RawSQL",
            "eval",
            "exec",
            "os.system",
            "subprocess",
            "shell",
            "render",
            "render_to_string",
            "template",
            "Response",
            "HttpResponse",
            "JsonResponse",
            "redirect",
            "send_file",
        ]

        for sink in taint_sinks:
            if sink in call_target:
                return True

        return False

    def _resolve_module_to_file(
        self, module_path: str, context_file_path: Optional[str] = None
    ) -> Optional[str]:
        """Resolve a module path (absolute or relative) to a file path within the project."""
        # Use context_file_path if provided, else fallback to instance variable (for internal calls)
        current_file = (
            context_file_path
            if context_file_path is not None
            else self.current_file_path
        )

        if not self.project_root or not module_path:
            logging.debug(
                f"    Cannot resolve module path: Missing project root or module path."
            )
            return None
        if not current_file:
            logging.debug(
                f"    Cannot resolve relative module path '{module_path}': Missing context file path."
            )
            # Allow absolute path resolution to proceed even without context file? Yes.
            if module_path.startswith("."):
                return None  # Cannot resolve relative without context

        potential_paths: List[str] = []
        is_relative = module_path.startswith(".")

        if is_relative:
            # --- Handle Relative Imports ---
            if not current_file:
                return None  # Double check, needed for base_dir
            try:
                num_dots = 0
                temp_path = module_path
                while temp_path.startswith("."):
                    num_dots += 1
                    temp_path = temp_path[1:]

                # Base directory for relative resolution is the directory of the context file
                base_dir = os.path.dirname(current_file)

                # Navigate up the directory tree for each dot beyond the first one
                # ('.' means current dir, '..' means one up, '...' means two up, etc.)
                if num_dots > 1:
                    for _ in range(num_dots - 1):
                        parent_dir = os.path.dirname(base_dir)
                        if parent_dir == base_dir:  # Reached root or error
                            logging.warning(
                                f"    Relative import '{module_path}' attempted to go above project root from {current_file}"
                            )
                            return None  # Cannot go above project root conceptually
                        base_dir = parent_dir

                # The rest of the path after the dots
                relative_module_part = temp_path  # Path components after dots

                if not relative_module_part:  # e.g., "from . import foo"
                    # If no module part, it implies importing from __init__.py in the target dir
                    target_dir = base_dir
                    potential_init_file = os.path.normpath(
                        os.path.join(target_dir, "__init__.py")
                    )
                    potential_paths.append(potential_init_file)
                    logging.debug(
                        f"  Trying to resolve relative import '{module_path}' (from {current_file}) to {potential_init_file}"
                    )
                else:
                    # e.g., "from .bar import foo" or "from ..bar import foo"
                    path_components = relative_module_part.split(".")
                    target_dir = os.path.join(
                        base_dir, *path_components[:-1]
                    )  # Directory containing the final module/package
                    final_component = path_components[-1]

                    # Check for MODULE.py
                    potential_file = os.path.normpath(
                        os.path.join(target_dir, f"{final_component}.py")
                    )
                    potential_paths.append(potential_file)
                    # Check for PACKAGE/__init__.py
                    potential_init = os.path.normpath(
                        os.path.join(target_dir, final_component, "__init__.py")
                    )
                    potential_paths.append(potential_init)
                    logging.debug(
                        f"  Trying to resolve relative import '{module_path}' (from {current_file}) to {potential_file} or {potential_init}"
                    )

            except Exception as e:  # Catch potential errors during path manipulation
                logging.warning(
                    f" Error processing relative import '{module_path}' in context {current_file}: {e}"
                )
                return None
        else:
            # --- Handle Absolute Imports ---
            path_parts = module_path.split(".")
            base_search_dirs = [self.project_root]
            # Optional: Add common src layout support
            src_dir = os.path.join(self.project_root, "src")
            if os.path.isdir(src_dir):
                base_search_dirs.append(src_dir)

            for base_dir in base_search_dirs:
                # Check for myapp/mymodule.py
                potential_file = os.path.normpath(
                    os.path.join(base_dir, *path_parts) + ".py"
                )
                potential_paths.append(potential_file)
                # Check for myapp/mymodule/__init__.py
                potential_init = os.path.normpath(
                    os.path.join(base_dir, *path_parts, "__init__.py")
                )
                potential_paths.append(potential_init)
            logging.debug(
                f"  Trying to resolve absolute import '{module_path}' relative to {base_search_dirs}. Checking paths like {potential_paths}"
            )

        # --- Check Potential Paths against Definitions ---
        # Normalize all potential paths for comparison
        normalized_potential_paths = set(os.path.abspath(p) for p in potential_paths)

        # First, check against known definitions for precise matching
        for defined_qname in self.definitions.keys():
            defined_file = defined_qname.split("::")[0]
            try:
                # Normalize the path from definitions for robust comparison
                normalized_defined_file = os.path.abspath(
                    os.path.normpath(defined_file)
                )

                if normalized_defined_file in normalized_potential_paths:
                    # Found a match! Ensure it's still considered a project file.
                    if self.is_project_file(defined_file):
                        logging.debug(
                            f"    Resolved module '{module_path}' to project file '{defined_file}' via definitions (Normalized: {normalized_defined_file})"
                        )
                        return normalized_defined_file  # Return the ABSOLUTE NORMALIZED path for consistency
                    else:
                        logging.debug(
                            f"    Resolved module '{module_path}' to file '{defined_file}' via definitions, but it's outside project scope."
                        )
                        # If found via definition but outside scope, stop here - don't fallback to file check
                        return None
            except OSError as e:
                logging.warning(
                    f"    Error normalizing/comparing path during definition check: {e} (Defined: {defined_file}, Potentials: {potential_paths})"
                )
                continue  # Skip this definition file if path is invalid

        # --- Fallback: Check if any potential file exists within the project scope ---
        for potential_path in potential_paths:
            try:
                # Normalize for comparison and existence check
                normalized_potential_path = os.path.abspath(
                    os.path.normpath(potential_path)
                )
                if os.path.exists(normalized_potential_path) and self.is_project_file(
                    normalized_potential_path
                ):
                    logging.debug(
                        f"    Resolved module '{module_path}' to project file '{potential_path}' via file existence check (Normalized: {normalized_potential_path})"
                    )
                    return normalized_potential_path  # Return the existing, in-project file path
            except OSError as e:
                logging.warning(
                    f"    Error checking file existence for path: {e} (Path: {potential_path})"
                )
                continue

        logging.debug(
            f"    Could not resolve module '{module_path}' to a known project file (checked definitions and file existence). Checked potential original paths: {potential_paths}"
        )
        return None  # No matching file found

    def _is_likely_external(
        self, target: Union[str, Tuple[str, str], Tuple[str, str, str]]
    ) -> bool:
        """Heuristically determine if an unresolved target is likely external."""
        # --- NEW: Explicitly handle ORM tuple ---
        if isinstance(target, tuple) and len(target) == 3 and target[0] == "ORM_CALL":
            logging.debug(f"    Target {target} identified as external (ORM Call).")
            return True  # ORM calls are considered external by our definition
        # --- END NEW ---

        file_imports = self.imports.get(self.current_file_path, {})
        raw_target_name = None
        base_object = None

        if isinstance(target, str):
            raw_target_name = target
            base_object = target
        elif isinstance(target, tuple):
            if len(target) == 1:
                # Handle single-item tuple (used in _resolve_variable_or_attribute)
                raw_target_name = target[0]
                base_object = target[0]
            elif len(target) == 2:
                obj_name, attr_name = target
                raw_target_name = f"{obj_name}.{attr_name}"
                base_object = obj_name
            else:
                # Unknown tuple format
                logging.warning(
                    f"Unknown target tuple format in _is_likely_external: {target}"
                )
                return False

        if not raw_target_name or not base_object:
            return False

        if isinstance(base_object, str) and base_object in PYTHON_BUILTINS:
            return True

        if base_object in file_imports:
            import_info = file_imports[base_object]
            module_path = import_info.get("module")
            resolved_file = self._resolve_module_to_file(module_path)
            if resolved_file is None:
                return True
            return False

        common_libs = [
            "os",
            "sys",
            "re",
            "json",
            "datetime",
            "requests",
            "django",
            "flask",
            "numpy",
            "pandas",
        ]
        if "." in raw_target_name and raw_target_name.split(".")[0] in common_libs:
            return True

        return False

    def enrich_graph(self, metadata: Dict[str, Any]):
        logging.warning("enrich_graph is not fully implemented.")
        pass

    def _resolve_call_target(
        self,
        target: Union[str, Tuple[str, str], Tuple[str, str, str]],
        caller_context: str,
    ) -> Optional[str]:
        """Attempt to resolve a call target to a qualified name within defined project functions/methods."""
        resolved_qname = None
        file_imports = self.imports.get(self.current_file_path, {})

        # Case 1: Simple function call (string target)
        if isinstance(target, str):
            # ... (keep existing string target logic) ...
            # Example: Check local definitions
            potential_target_local = f"{self.current_file_path}::{target}"
            if potential_target_local in self.definitions:
                resolved_qname = potential_target_local
            # ... (keep rest of string logic: imports, constructors etc.) ...

        # --- Check for ORM Pattern (3-tuple) FIRST ---
        elif isinstance(target, tuple) and len(target) == 3 and target[0] == "ORM_CALL":
            _, model_name, method_name = target
            external_orm_qname = f"EXTERNAL::django.orm.objects.{method_name}"
            if not self.graph.has_node(external_orm_qname):
                logging.info(f" >>> Adding external ORM node: {external_orm_qname}")
                # Explicitly define type for external nodes if needed, or leave generic
                self.graph.add_node(
                    external_orm_qname,
                    file="external",
                    type="external_orm_method",
                    scope="external",
                )
            logging.info(f" >>> Resolving ORM call {target} to: {external_orm_qname}")
            resolved_qname = external_orm_qname  # Assign to be returned at the end

        # Case 2: Standard Attribute/Method call (2-tuple) - Check len==2 explicitly
        elif isinstance(target, tuple) and len(target) == 2:
            obj_name, attr_name = target  # Should be safe now
            # ... (Keep ALL existing logic for handling 2-tuples here) ...
            # Example: Check self method call
            if obj_name == "self" and self.class_context:
                full_class_name = ".".join(self.class_context)
                potential_target_self = (
                    f"{self.current_file_path}::{full_class_name}.{attr_name}"
                )
                if potential_target_self in self.definitions:
                    resolved_qname = potential_target_self
            # ... (Keep rest of 2-tuple logic: imports, static, super, heuristic) ...

        # Return whatever was resolved (or None)
        return resolved_qname

    # --- NEW HELPER FOR LOCAL ASSIGNMENTS ---
    def _find_local_assignments(self, node: Node) -> Set[str]:
        """Find variable names assigned to within this node's scope."""
        assigned_names = set()

        # Skip if node is None
        if not node:
            return assigned_names

        # Process all child nodes that might contain assignments
        if hasattr(node, "children"):
            for child in node.children:
                # 1. Direct assignments: x = value
                if child.type == "assignment":
                    left_node = child.child_by_field_name("left")
                    if left_node:
                        # Simple identifier assignment: x = ...
                        if left_node.type == "identifier":
                            assigned_names.add(left_node.text.decode("utf8"))
                        # Tuple unpacking: a, b = ...
                        elif left_node.type in ["tuple", "list"]:
                            for item in left_node.children:
                                if item.type == "identifier":
                                    assigned_names.add(item.text.decode("utf8"))

                # 2. For loops: for x in ...
                elif child.type == "for_statement":
                    left_node = child.child_by_field_name("left")
                    if left_node:
                        if left_node.type == "identifier":
                            assigned_names.add(left_node.text.decode("utf8"))
                        # Tuple unpacking in loops: for a, b in items...
                        elif left_node.type in ["tuple", "list"]:
                            for item in left_node.children:
                                if item.type == "identifier":
                                    assigned_names.add(item.text.decode("utf8"))

                # 3. With statements: with x as y...
                elif child.type == "with_statement":
                    for with_item in child.children:
                        if with_item.type == "with_item":
                            as_node = with_item.child_by_field_name("alias")
                            if as_node and as_node.type == "identifier":
                                assigned_names.add(as_node.text.decode("utf8"))

                # 4. Exception handling: except Exception as e:
                elif child.type == "try_statement":
                    for except_clause in child.children:
                        if (
                            except_clause.type == "except_clause"
                            and len(except_clause.children) >= 3
                        ):
                            # The third child might be the 'as' target
                            as_var = except_clause.children[2]
                            if as_var.type == "identifier":
                                assigned_names.add(as_var.text.decode("utf8"))

                # 5. List/Dict comprehensions and generators
                elif child.type in [
                    "list_comprehension",
                    "dictionary_comprehension",
                    "generator_expression",
                ]:
                    for comp_child in child.children:
                        if comp_child.type == "for_in_clause":
                            left_node = comp_child.child_by_field_name("left")
                            if left_node and left_node.type == "identifier":
                                assigned_names.add(left_node.text.decode("utf8"))

                # 6. Augmented assignments: x += 1
                elif child.type == "augmented_assignment":
                    left_node = child.child_by_field_name("left")
                    if left_node and left_node.type == "identifier":
                        assigned_names.add(left_node.text.decode("utf8"))

        return assigned_names

    def _extract_call_target_name(
        self, node: Node
    ) -> Optional[str | Tuple[str, str] | Tuple[str, str, str]]:
        """Extract the name of the function/method being called.
        Can return:
         - str: Simple identifier ('my_func')
         - Tuple[str, str]: Regular attribute access ('my_obj', 'my_method')
         - Tuple[str, str, str]: ORM pattern ('ORM_CALL', 'ModelName', 'method_name')
        """
        node_type = node.type

        if node_type == "identifier":
            return node.text.decode("utf8")

        elif node_type == "attribute":
            obj_node = node.child_by_field_name("object")
            attr_node = node.child_by_field_name(
                "attribute"
            )  # This is the final part (e.g., 'filter')

            if obj_node and attr_node:
                final_attr_name = attr_node.text.decode("utf8")

                # --- Check for Model.objects.method pattern ---
                if obj_node.type == "attribute":
                    inner_obj_node = obj_node.child_by_field_name(
                        "object"
                    )  # e.g., ModelName node
                    inner_attr_node = obj_node.child_by_field_name(
                        "attribute"
                    )  # e.g., objects node

                    if (
                        inner_obj_node
                        and inner_attr_node
                        and inner_attr_node.text.decode("utf8") == "objects"
                    ):
                        # Check if the base is a simple identifier (likely Model name)
                        base_model_name = self._extract_base_identifier(inner_obj_node)
                        if base_model_name:
                            logging.debug(
                                f"    Detected ORM pattern: {base_model_name}.objects.{final_attr_name}"
                            )
                            return ("ORM_CALL", base_model_name, final_attr_name)
                # --- End ORM Check ---

                # If not the ORM pattern, proceed with regular attribute extraction
                obj_name = self._extract_base_identifier(
                    obj_node
                )  # Extracts base identifier for obj.attr or obj.objects.attr
                if obj_name:
                    # Return standard tuple for regular attribute access like obj.method or cls.method
                    return (obj_name, final_attr_name)

        return None

    def _extract_base_identifier(self, node: Node) -> Optional[str]:
        """Extract the base identifier from a node."""
        if node.type == "identifier":
            return node.text.decode("utf8")
        elif node.type == "attribute":
            obj_node = node.child_by_field_name("object")
            if obj_node:
                return self._extract_base_identifier(obj_node)
        elif node.type == "call":
            func_node = node.child_by_field_name("function")
            if func_node:
                return None
        return None

    def _resolve_type_name(
        self, type_info: Union[str, Tuple[str, str]]
    ) -> Optional[str]:
        """Resolve an identifier or attribute access to a qualified class name."""
        # This is similar to resolving variables/attributes, but we check the node type is 'class'.
        # Use the variable/attribute resolver first, then check the type.
        # Assume the context is the current file being processed internally

        # Use the context of the current file being processed internally for resolution
        context_file = self.current_file_path
        if not context_file:
            logging.warning(
                "_resolve_type_name called without valid current_file_path context."
            )
            return None

        # For now, use a simplified version that just handles built-in types
        if isinstance(type_info, str) and type_info in [
            "object",
            "type",
            "Exception",
            "BaseException",
            "ValueError",
            "TypeError",
            "KeyError",
            "IndexError",
            "AttributeError",
            "NameError",
            "ImportError",
        ]:
            builtin_qname = f"BUILTIN::{type_info}"
            if not self.graph.has_node(builtin_qname):
                self.graph.add_node(
                    builtin_qname, file="builtin", type="class", scope="external"
                )
            return builtin_qname

        return None

    def _find_reads_in_node(self, node: Node, current_func_or_method: str):
        """Recursively find identifiers/attributes being read within a node."""
        if not node or not current_func_or_method:
            return

        node_type = node.type

        # Base cases for stopping recursion
        if node_type in ["function_definition", "class_definition", "lambda"]:
            return

        # 1. Check if node is an identifier being read (not written to)
        if node_type == "identifier":
            # Skip if this is part of an assignment's LHS
            parent = node.parent
            if parent:
                # Skip if this is the left side of an assignment
                if parent.type == "assignment" and node == parent.child_by_field_name(
                    "left"
                ):
                    return
                # Skip if this is a function/method name in definition
                if (
                    parent.type == "function_definition"
                    and node == parent.child_by_field_name("name")
                ):
                    return
                # Skip if this is a class name in definition
                if (
                    parent.type == "class_definition"
                    and node == parent.child_by_field_name("name")
                ):
                    return
                # Skip if this is a parameter name
                if (
                    parent.type
                    in ["identifier", "typed_parameter", "default_parameter"]
                    and parent.parent
                    and parent.parent.type == "parameters"
                ):
                    return

            # It's a read access - add edge if we can resolve it
            var_name = node.text.decode("utf8")
            resolved_var = self._resolve_variable_or_attribute(
                var_name, current_func_or_method
            )

            if (
                resolved_var
                and self.graph.has_node(resolved_var)
                and self.graph.has_node(current_func_or_method)
            ):
                logging.debug(
                    f"    Adding read edge: {current_func_or_method} -reads-> {resolved_var}"
                )
                self.graph.add_edge(current_func_or_method, resolved_var, type="reads")

        # 2. Check if node is an attribute access for reading
        elif node_type == "attribute":
            # Check if this is part of call (handled elsewhere) or assignment LHS
            parent = node.parent
            if parent:
                # Skip if this is a function in a call (handled by _process_node)
                if parent.type == "call" and node == parent.child_by_field_name(
                    "function"
                ):
                    return
                # Skip if this is the left side of an assignment
                if parent.type == "assignment" and node == parent.child_by_field_name(
                    "left"
                ):
                    return

            # Extract and resolve the attribute access
            attr_info = self._extract_call_target_name(node)
            if attr_info and isinstance(attr_info, tuple) and len(attr_info) == 2:
                resolved_attr = self._resolve_variable_or_attribute(
                    attr_info, current_func_or_method
                )

                if (
                    resolved_attr
                    and self.graph.has_node(resolved_attr)
                    and self.graph.has_node(current_func_or_method)
                ):
                    logging.debug(
                        f"    Adding read edge: {current_func_or_method} -reads-> {resolved_attr}"
                    )
                    self.graph.add_edge(
                        current_func_or_method, resolved_attr, type="reads"
                    )

        # 3. Special case: 'for' loop variable read
        elif node_type == "for_statement":
            # The looped-over collection is read
            right_node = node.child_by_field_name("right")
            if right_node:
                self._find_reads_in_node(right_node, current_func_or_method)

        # 4. Handle list/dict comprehensions and generators
        elif node_type in [
            "list_comprehension",
            "dictionary_comprehension",
            "generator_expression",
        ]:
            # The collection being iterated over is read
            for child in node.children:
                if child.type == "for_in_clause":
                    right_node = child.child_by_field_name("right")
                    if right_node:
                        self._find_reads_in_node(right_node, current_func_or_method)
                    # Also analyze the expression part
                    left_node = child.child_by_field_name("left")
                    if left_node:
                        # Skip the target variable (it's being assigned, not read)
                        pass
                elif child.type != "for_in_clause":  # The expression part
                    self._find_reads_in_node(child, current_func_or_method)

        # 5. Handle subscription expressions like x[y]
        elif node_type == "subscript":
            # Both base and index are read
            base_node = node.child_by_field_name("value")
            index_node = node.child_by_field_name("subscript")

            if base_node:
                self._find_reads_in_node(base_node, current_func_or_method)
            if index_node:
                self._find_reads_in_node(index_node, current_func_or_method)

        # 6. Handle binary operations like a + b
        elif node_type == "binary_operator":
            left_node = node.child_by_field_name("left")
            right_node = node.child_by_field_name("right")

            if left_node:
                self._find_reads_in_node(left_node, current_func_or_method)
            if right_node:
                self._find_reads_in_node(right_node, current_func_or_method)

        # Recursively process all children not already handled
        for child in node.children:
            self._find_reads_in_node(child, current_func_or_method)

    def _resolve_variable_or_attribute(
        self,
        name_info: Union[str, Tuple[str, str]],
        current_func_or_method: Optional[str],
        context_file_path: Optional[str] = None,
    ) -> Optional[str]:
        """Resolve an identifier or attribute access to a qualified name."""
        if not name_info:
            return None

        # If no context file provided, use the current file being processed
        if context_file_path is None:
            context_file_path = self.current_file_path

        if not context_file_path:
            logging.warning(
                "_resolve_variable_or_attribute called without valid file path context."
            )
            return None

        # Case 1: Simple variable name (string)
        if isinstance(name_info, str):
            var_name = name_info

            # Skip resolution for common Python built-ins
            if var_name in PYTHON_BUILTINS:
                return f"BUILTIN::{var_name}"

            # Check if this is a parameter or local variable in the current function
            if current_func_or_method and current_func_or_method in self.definitions:
                func_def = self.definitions[current_func_or_method]
                params = func_def.get("parameters", set())
                local_vars = func_def.get("local_scope", set())

                if var_name in params or var_name in local_vars:
                    # It's local to this function, so it doesn't have a global qualified name
                    return None

            # Check for class context if inside method (self reference)
            if (
                var_name == "self"
                and current_func_or_method
                and "." in current_func_or_method
            ):
                # Extract class name from current_func_or_method (file::Class.method)
                parts = current_func_or_method.split("::")
                if len(parts) == 2 and "." in parts[1]:
                    class_path = parts[1].split(".")[0]  # Get Class from Class.method
                    return f"{context_file_path}::{class_path}"

            # Check imports in the current file
            file_imports = self.imports.get(context_file_path, {})
            if var_name in file_imports:
                import_info = file_imports[var_name]
                module_path = import_info.get("module")
                name = import_info.get("name")

                if name and name != "*":  # from module import name
                    resolved_file = self._resolve_module_to_file(module_path)
                    if resolved_file:
                        return f"{resolved_file}::{name}"
                elif module_path:  # import module
                    resolved_file = self._resolve_module_to_file(module_path)
                    if resolved_file:
                        return f"{resolved_file}::<module>"

            # Check if it's a global module-level variable in the current file
            module_var_name = f"{context_file_path}::{var_name}"
            if self.graph.has_node(module_var_name):
                return module_var_name

            # Check if it's a class defined in the current file
            class_name = f"{context_file_path}::{var_name}"
            if (
                self.graph.has_node(class_name)
                and self.graph.nodes[class_name].get("type") == "class_definition"
            ):  # Check new type
                return class_name

            # Unresolved - in project or potentially external
            if self._is_likely_external(name_info):
                return f"EXTERNAL::{name_info}"
            return f"UNRESOLVED_PROJECT::{name_info}"

        # Case 2: Attribute access (obj.attr tuple)
        elif isinstance(name_info, tuple) and len(name_info) == 2:
            obj_name, attr_name = name_info

            # Special case: self.attr inside a method
            if (
                obj_name == "self"
                and current_func_or_method
                and "." in current_func_or_method
            ):
                parts = current_func_or_method.split("::")
                if len(parts) == 2 and "." in parts[1]:
                    class_path = parts[1].split(".")[0]  # Get Class from Class.method
                    # Check if it's an attribute defined in this class
                    attr_qualified_name = (
                        f"{context_file_path}::{class_path}.{attr_name}"
                    )
                    if self.graph.has_node(attr_qualified_name):
                        return attr_qualified_name
                    # It could be a class-level attribute not yet in the graph
                    return attr_qualified_name

            # Special case: module.attr for imported modules
            file_imports = self.imports.get(context_file_path, {})
            if obj_name in file_imports:
                import_info = file_imports[obj_name]
                module_path = import_info.get("module")
                name = import_info.get("name")

                resolved_file = self._resolve_module_to_file(module_path)
                if resolved_file:
                    # If this is from X import Y as Z, and we're accessing Z.attr
                    if name and name != "*":
                        # First, try to find if it's a class and attr is a class method/attr
                        class_qualified = f"{resolved_file}::{name}"
                        if (
                            self.graph.has_node(class_qualified)
                            and self.graph.nodes[class_qualified].get("type")
                            == "class_definition"
                        ):
                            attr_qualified = f"{resolved_file}::{name}.{attr_name}"
                            if self.graph.has_node(attr_qualified):
                                return attr_qualified
                    # Otherwise it's a module level attribute
                    attr_qualified = f"{resolved_file}::{attr_name}"
                    if self.graph.has_node(attr_qualified):
                        return attr_qualified

            # Try to resolve the object first, then qualify its attribute
            resolved_obj = self._resolve_variable_or_attribute(
                obj_name, current_func_or_method, context_file_path
            )
            if resolved_obj:
                # If the object resolves to a class, look for attribute in that class
                # Use the new types 'class_definition' and 'file'
                if self.graph.has_node(resolved_obj) and self.graph.nodes[
                    resolved_obj
                ].get("type") in ["class_definition", "file"]:
                    obj_parts = resolved_obj.split("::")
                    obj_file = obj_parts[0]
                    obj_name = obj_parts[1]

                    # For class attributes/methods
                    if (
                        obj_name != "<module>"
                    ):  # Check against module literal, not type 'file'
                        attr_qualified = f"{obj_file}::{obj_name}.{attr_name}"
                        if self.graph.has_node(attr_qualified):
                            return attr_qualified
                    # For module attributes/functions
                    else:
                        attr_qualified = f"{obj_file}::{attr_name}"
                        if self.graph.has_node(attr_qualified):
                            return attr_qualified

            # If we got here, we couldn't resolve it precisely
            # Create an unresolved reference
            if self._is_likely_external(name_info):
                return f"EXTERNAL::{name_info}"
            return f"UNRESOLVED_PROJECT::{name_info}"

        return None

    def _extract_return_type_annotation(self, node: Node) -> Optional[str]:
        """Extract return type annotation from a function definition node."""
        if not node or node.type != "function_definition":
            return None

        # Check if there's a return type annotation
        return_node = node.child_by_field_name("return_type")
        if return_node:
            return return_node.text.decode("utf8")

        # No explicit return annotation, try to infer from return statements
        body_node = node.child_by_field_name("body")
        if body_node:
            return_types = set()
            # Look for return statements and their values
            for child in body_node.children:
                if child.type == "return_statement":
                    value_node = child.children[1] if len(child.children) > 1 else None
                    if value_node:
                        inferred_type = self._infer_type_from_node(value_node)
                        if inferred_type:
                            return_types.add(inferred_type)

            # If we found consistent return types, use them
            if len(return_types) == 1:
                return next(iter(return_types))
            elif len(return_types) > 1:
                return f"Union[{', '.join(sorted(return_types))}]"

        return None

    def _extract_docstring(self, body_node: Optional[Node]) -> Optional[str]:
        """Extract docstring from a function/class body node."""
        if not body_node:
            return None

        # Docstrings are typically the first string expression in the body
        for child in body_node.children:
            if child.type == "expression_statement":
                expr_child = child.children[0] if child.children else None
                if expr_child and expr_child.type == "string":
                    return expr_child.text.decode("utf8").strip("\"'")

        return None

    def _extract_name_from_node(self, node: Optional[Node]) -> Optional[str]:
        """Extract variable/attribute name from a node."""
        if not node:
            return None

        if node.type == "identifier":
            return node.text.decode("utf8")
        elif node.type == "attribute":
            obj_node = node.child_by_field_name("object")
            attr_node = node.child_by_field_name("attribute")
            if obj_node and attr_node:
                obj_name = self._extract_name_from_node(obj_node)
                attr_name = attr_node.text.decode("utf8")
                if obj_name:
                    return f"{obj_name}.{attr_name}"

        return None

    def _extract_dependencies_from_node(self, node: Optional[Node]) -> Set[str]:
        """Extract names of variables that a node depends on."""
        dependencies = set()
        if not node:
            return dependencies

        # Direct identifier reference
        if node.type == "identifier":
            dependencies.add(node.text.decode("utf8"))
        # Attribute access like obj.attr
        elif node.type == "attribute":
            obj_node = node.child_by_field_name("object")
            attr_node = node.child_by_field_name("attribute")
            if obj_node:
                # Add the base object as a dependency
                obj_deps = self._extract_dependencies_from_node(obj_node)
                dependencies.update(obj_deps)
        # Function call like func(arg1, arg2)
        elif node.type == "call":
            func_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")

            # Add the function itself as a dependency
            if func_node:
                func_deps = self._extract_dependencies_from_node(func_node)
                dependencies.update(func_deps)

            # Add each argument as a dependency
            if args_node and hasattr(args_node, "children"):
                for arg in args_node.children:
                    arg_deps = self._extract_dependencies_from_node(arg)
                    dependencies.update(arg_deps)
        # Binary operations like a + b
        elif node.type == "binary_operator":
            left_node = node.child_by_field_name("left")
            right_node = node.child_by_field_name("right")

            if left_node:
                left_deps = self._extract_dependencies_from_node(left_node)
                dependencies.update(left_deps)
            if right_node:
                right_deps = self._extract_dependencies_from_node(right_node)
                dependencies.update(right_deps)

        # Add more cases as needed for other node types

        return dependencies

    def _infer_type_from_node(self, node: Optional[Node]) -> Optional[str]:
        """Infer type from an AST node."""
        if not node:
            return None

        # Direct type inference for literals
        if node.type == "string":
            return "str"
        elif node.type == "integer":
            return "int"
        elif node.type == "float":
            return "float"
        elif node.type in ["true", "false"]:
            return "bool"
        elif node.type == "none":
            return "None"
        elif node.type == "list":
            return "list"
        elif node.type == "dictionary":
            return "dict"
        elif node.type == "set":
            return "set"
        elif node.type == "tuple":
            return "tuple"

        # Function calls - try to use return type from definitions
        elif node.type == "call":
            func_node = node.child_by_field_name("function")
            if func_node:
                call_target = self._extract_call_target_name(func_node)
                if call_target:
                    resolved_call = self._resolve_call_target(call_target, None)
                    if resolved_call and resolved_call in self.definitions:
                        return self.definitions[resolved_call].get("return_type")
                    elif isinstance(call_target, str):
                        # Common built-in function return types
                        builtins_return_types = {
                            "str": "str",
                            "int": "int",
                            "float": "float",
                            "bool": "bool",
                            "list": "list",
                            "dict": "dict",
                            "set": "set",
                            "tuple": "tuple",
                            "len": "int",
                            "range": "range",
                            "open": "file",
                            "json.loads": "dict",
                            "json.dumps": "str",
                        }
                        if call_target in builtins_return_types:
                            return builtins_return_types[call_target]

        # Identifier - look up in type inferences
        elif node.type == "identifier":
            var_name = node.text.decode("utf8")
            context_key = (
                ".".join(self.class_context)
                if self.class_context
                else self.current_file_path
            )

            # Check function parameter types first
            if (
                context_key in self.type_inferences
                and var_name in self.type_inferences[context_key]
            ):
                return self.type_inferences[context_key][var_name]

        return None
