import networkx as nx
from typing import Dict, Any, List, Optional, Tuple, Set, TYPE_CHECKING
import logging
import os
import uuid  # Added for unique vulnerability IDs
from tree_sitter import Node, Query
from ..scanner.scanners.semgrep_scanner import SemgrepScanner  # Added import
import time
import platform  # Added for OS check

# For type hinting only
if TYPE_CHECKING:
    from .ast_generator import ASTGenerator
    from .call_graph import CallGraphGenerator

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s"
)


class GraphEnricher:
    """Enriches a call graph with application-level context (endpoints, auth, etc.)."""

    def __init__(
        self,
        graph: nx.DiGraph,
        call_graph_generator,
        asts_absolute,
        project_root=None,
        language=None,
    ):
        """
        Initialize the graph enricher.
        Args:
            graph: The call graph to enrich
            call_graph_generator: The generator instance that created the call graph
            asts_absolute: Dict of ASTs indexed by absolute file paths
            project_root: Path to the project root directory
            language: The tree-sitter language object (e.g., for Python)
        """
        self.graph = graph
        self.call_graph_generator = call_graph_generator
        self.asts_absolute = asts_absolute
        self.middleware_components = (
            {}
        )  # Store middleware components for later connection
        # self.vulnerability_nodes = {}    # Removed, vulnerabilities handled differently now
        self.project_root = (
            project_root or os.getcwd()
        )  # Default to current directory if not provided
        self.language = language  # Store the language object

        # Detect the framework
        self.framework = self._detect_framework() or "unknown"
        logging.info(f"Detected framework: {self.framework}")

    def enrich_graph(self):
        """Enrich the call graph with high-level application information."""
        logging.info("Starting graph enrichment...")
        logging.debug("Framework detected: %s", self.framework)

        # Apply framework-specific enrichment
        if "django" in self.framework.lower():
            logging.debug("Calling Django enrichment...")
            self._enrich_django()
            logging.debug("Django enrichment finished.")
        elif "flask" in self.framework.lower():
            logging.debug("Calling Flask enrichment...")
            self._enrich_flask()
            logging.debug("Flask enrichment finished.")

        # Detect vulnerabilities using Semgrep
        logging.debug("Calling Semgrep integration...")
        self._run_semgrep_and_integrate_findings()  # Changed from _detect_vulnerabilities
        logging.debug("Semgrep integration finished.")

        logging.info("Graph enrichment completed.")

    def _run_semgrep_and_integrate_findings(self):
        """Runs Semgrep scanner and integrates findings into the graph."""
        logging.info("Running Semgrep scanner to detect vulnerabilities...")

        # Skip Semgrep on Windows as it's not natively supported
        # if platform.system() == "Windows":
        #    logging.warning("Skipping Semgrep scan: Native Windows execution is not supported. Use WSL or Linux/macOS.")
        #    return
        # Removed Windows check - will run inside Linux Docker container

        try:  # Added try block for scanner init
            semgrep_scanner = SemgrepScanner()  # Default timeout
            logging.debug("SemgrepScanner instantiated.")
        except Exception as e:
            logging.error(f"Failed to instantiate SemgrepScanner: {e}", exc_info=True)
            return

        # Gather all source file paths from the graph (or ASTs)
        # Prioritize Python files, but could be extended
        source_file_paths = [
            path
            for path, data in self.asts_absolute.items()
            if path.endswith(".py")  # Filter for Python files, adjust if needed
        ]

        if not source_file_paths:
            logging.warning("No source files found to scan with Semgrep.")
            return

        # Run the scan
        # TODO: Consider adding framework-specific configs like ['p/django'] if desired
        findings = []  # Initialize findings
        try:
            logging.debug(
                f"Calling semgrep_scanner.scan_files with {len(source_file_paths)} files..."
            )
            start_time = time.time()  # Added timing
            findings = semgrep_scanner.scan_files(file_paths=source_file_paths)
            duration = time.time() - start_time  # Added timing
            logging.debug(
                f"semgrep_scanner.scan_files completed in {duration:.2f} seconds. Found {len(findings)} findings."
            )  # Added debug timing
        except Exception as e:
            logging.error(
                f"Error during semgrep_scanner.scan_files: {e}", exc_info=True
            )
            # Optionally re-raise or handle differently
            return  # Stop processing if scan fails

        if not findings:
            logging.info("Semgrep scan completed with no findings.")
            return

        logging.info(f"Integrating {len(findings)} Semgrep findings into the graph...")

        for finding in findings:
            file_path = finding.get("file")
            # Assuming SemgrepScanner provides detailed start/end info
            start_line = finding.get(
                "line"
            )  # Default to 'line' if 'start_line' isn't present
            start_col = finding.get("column")
            end_line = finding.get(
                "end_line", start_line
            )  # Default end_line to start_line
            end_col = finding.get("end_column")

            if (
                not file_path or start_line is None
            ):  # start_line can be 0, so check for None
                logging.warning(
                    f"Skipping finding due to missing file path or line number: {finding}"
                )
                continue

            # Ensure file_path is absolute and normalized (Semgrep usually provides absolute if input is absolute)
            abs_file_path = os.path.abspath(os.path.normpath(file_path))

            # 1. Find the most specific node affected by this finding
            # Use start_line for _find_node_by_location as it expects a single line to check containment
            affected_node_id = self._find_node_by_location(abs_file_path, start_line)

            if not affected_node_id:
                logging.warning(
                    f"Could not find a graph node corresponding to finding location: {abs_file_path}:{start_line}. Skipping."
                )
                continue

            # 2. Create a unique vulnerability node ID
            vuln_id = f"vulnerability::{uuid.uuid4()}"

            # 3. Construct detailed code_range
            vuln_code_range = {
                "start": {"line": start_line, "column": start_col},
                "end": {"line": end_line, "column": end_col},
            }
            # Filter out None column values if not provided
            if start_col is None:
                del vuln_code_range["start"]["column"]
            if end_col is None:
                del vuln_code_range["end"]["column"]

            # 3. Create the vulnerability node
            self.graph.add_node(
                vuln_id,
                type="vulnerability",
                scanner=finding.get("scanner", "semgrep"),
                vulnerability_type=finding.get(
                    "check_id", finding.get("type", "N/A")
                ),  # Prefer 'check_id'
                severity=finding.get("severity", "INFO"),
                confidence=finding.get("confidence", "UNKNOWN"),
                description=finding.get("message", "N/A"),
                code_snippet=finding.get("code_snippet", ""),
                code_range=vuln_code_range,  # Use detailed range
                cwe=finding.get("cwe", "N/A"),  # Add CWE if available
                file=abs_file_path,
                line=start_line,  # Keep primary line for quick reference
                framework=self.framework,
                node_scope="internal",
            )

            # 4. Add an edge from the affected node to the vulnerability node
            self.graph.add_edge(
                affected_node_id,
                vuln_id,
                type="affected_by",
                scanner_rule=finding.get("check_id", "N/A"),
            )

            logging.debug(
                f"Added vulnerability node {vuln_id} linked to {affected_node_id} for finding: {finding.get('check_id')}"
            )

        logging.info("Finished integrating Semgrep findings.")

    def _find_node_by_location(
        self, abs_file_path: str, line_number: int
    ) -> Optional[str]:
        """Finds the most specific node in the graph covering the given file and line."""
        candidate_nodes = []

        # Iterate through all nodes in the graph
        nodes_in_target_file_checked = False  # Debug flag
        for node_id, data in self.graph.nodes(data=True):
            node_file = data.get("file")
            node_range = data.get(
                "code_range"
            )  # Expected format: {'start': {'line': X, ...}, 'end': {'line': Y, ...}}

            # --- Debug Print ---
            if (
                node_file
                and node_file.endswith(os.path.basename(abs_file_path))
                and not nodes_in_target_file_checked
            ):
                logging.debug(
                    f"  [_find_node_by_location] Checking node in target file: ID={node_id}, Stored Path={node_file}, Target Path={abs_file_path}, Range={node_range}"
                )
                # Set flag after printing a few examples for the target file
                nodes_in_target_file_checked = True
            # --- End Debug Print ---

            # Check if the node belongs to the target file
            # Make the comparison more robust (e.g., normalize both paths)
            # Use os.path.normpath on both sides for consistent comparison
            if node_file and os.path.normpath(node_file) == os.path.normpath(
                abs_file_path
            ):
                # Check if the node has a valid code range and the line number falls within it
                if (
                    node_range
                    and isinstance(node_range, dict)
                    and "start" in node_range
                    and "end" in node_range
                    and isinstance(node_range["start"], dict)
                    and isinstance(node_range["end"], dict)
                    and "line" in node_range["start"]
                    and "line" in node_range["end"]
                    and node_range["start"]["line"]
                    <= line_number
                    <= node_range["end"]["line"]
                ):

                    # Calculate the size of the range (number of lines)
                    range_size = (
                        node_range["end"]["line"] - node_range["start"]["line"] + 1
                    )
                    candidate_nodes.append((node_id, range_size))

        if not candidate_nodes:
            # If no code range match, check if there's a file node matching the path
            file_node_id = abs_file_path  # Assuming file nodes use path as ID
            if (
                self.graph.has_node(file_node_id)
                and self.graph.nodes[file_node_id].get("type") == "file"
            ):
                logging.debug(
                    f"Found file node '{file_node_id}' as fallback for location {abs_file_path}:{line_number}"
                )
                return file_node_id
            else:
                logging.warning(
                    f"No node found for file {abs_file_path} containing line {line_number}"
                )
                return None  # No suitable node found

        # Sort candidates by range size (smaller range is more specific)
        candidate_nodes.sort(key=lambda x: x[1])

        # Return the ID of the most specific node (smallest range)
        most_specific_node_id = candidate_nodes[0][0]
        logging.debug(
            f"Mapped location {abs_file_path}:{line_number} to node '{most_specific_node_id}'"
        )
        return most_specific_node_id

    def _detect_framework(self) -> Optional[str]:
        # Simple check for Django
        manage_py_path = os.path.join(self.project_root, "manage.py")
        if os.path.exists(manage_py_path):
            return "django"

        # Check for Flask requirements or app pattern
        req_path = os.path.join(self.project_root, "requirements.txt")
        if os.path.exists(req_path):
            try:
                with open(req_path, "r") as f:
                    if "flask" in f.read().lower():
                        return "flask"
            except Exception:
                pass  # Ignore read errors

        for path in self.asts_absolute:
            if path.endswith(".py"):
                try:
                    content = (
                        self.asts_absolute[path]
                        .get("content", b"")
                        .decode("utf-8", errors="ignore")
                    )
                    # Basic checks for Flask app instantiation or imports
                    if (
                        "from flask import Flask" in content
                        or "Flask(__name__)" in content
                    ):
                        return "flask"
                except Exception:
                    pass

        return None

    def _enrich_django(self):
        logging.info("Applying Django enrichment...")
        settings_path = self._find_django_settings()
        if not settings_path:
            logging.warning(
                "Could not find Django settings.py. Django enrichment skipped."
            )
            return

        root_urlconf_module = self._parse_django_root_urlconf(settings_path)
        if not root_urlconf_module:
            logging.warning(
                f"Could not determine ROOT_URLCONF from {settings_path}. Django URL enrichment skipped."
            )
            return

        # Use the call graph generator's resolver for module paths
        root_urlconf_file = self.call_graph_generator._resolve_module_to_file(
            root_urlconf_module
        )
        if not root_urlconf_file or not os.path.exists(root_urlconf_file):
            # Attempt to resolve relative to project root if absolute fails
            potential_path = (
                os.path.join(self.project_root, *root_urlconf_module.split(".")) + ".py"
            )
            if os.path.exists(potential_path):
                root_urlconf_file = potential_path
            else:
                logging.warning(
                    f"Could not resolve or find AST for ROOT_URLCONF module '{root_urlconf_module}' (Resolved: {root_urlconf_file}, Checked: {potential_path}). URL enrichment skipped."
                )
                return
        # Ensure we have the AST for the resolved path
        if root_urlconf_file not in self.asts_absolute:
            logging.warning(
                f"AST not found for resolved ROOT_URLCONF file: {root_urlconf_file}. URL enrichment skipped."
            )
            return

        logging.info(f"Parsing Django URL patterns starting from: {root_urlconf_file}")
        self._parse_django_urlpatterns(root_urlconf_file, current_url_prefix="/")

        # Enhance endpoint attributes
        self._enhance_endpoint_http_methods()
        self._enhance_endpoint_authentication()

        # Middleware detection and connection (assuming middleware logic exists elsewhere)
        # middleware_qnames = self._detect_django_middleware(settings_path) # Assuming this method exists
        # self._connect_middleware_to_endpoints(middleware_qnames) # Assuming this method exists

    def _enrich_flask(self):
        logging.info("Applying Flask enrichment...")
        # Iterate through all files and find @app.route decorators
        for file_path_abs, ast_data in self.asts_absolute.items():
            if not file_path_abs.endswith(".py"):
                continue

            ast_root = ast_data["ast"].root_node
            # Query for function definitions potentially decorated with @app.route or similar
            # This query needs refinement based on actual Flask decorator patterns
            # Example query (adjust capture names):
            query_str = """
            (function_definition
              (decorator
                (call
                  function: (attribute object: (identifier) @app_var attribute: (identifier) @route_attr)
                  arguments: (arguments (string) @route_pattern . *))) @decorator
              name: (identifier) @func_name)
            """
            try:
                query = self.call_graph_generator.language.query(query_str)
                captures = query.captures(ast_root)
            except Exception as e:
                logging.error(
                    f"Failed to execute Flask route query on {file_path_abs}: {e}"
                )
                continue

            func_name_to_route = {}
            current_func_details = None

            for node, capture_name in captures:
                text = node.text.decode("utf8")
                if capture_name == "func_name":
                    current_func_details = {"name": text, "file": file_path_abs}
                elif capture_name == "route_pattern" and current_func_details:
                    route = text.strip("'\"")
                    # TODO: Add more robust Flask app variable detection (e.g., 'app', 'bp')
                    # Find the qualified name for the function
                    func_qname = self.call_graph_generator._find_qname_for_node(
                        node, file_path_abs
                    )  # Assuming _find_qname exists
                    if func_qname:
                        logging.info(f"Found Flask route: '{route}' -> {func_qname}")
                        # Mark the function node as an endpoint
                        if self.graph.has_node(func_qname):
                            self.graph.nodes[func_qname]["is_endpoint"] = True
                            self.graph.nodes[func_qname]["http_route"] = route
                            # Infer methods (default GET, look for methods= argument)
                            methods = self._infer_flask_http_methods(
                                node.parent.parent
                            )  # Pass decorator call node
                            self.graph.nodes[func_qname]["http_methods"] = methods
                        else:
                            logging.warning(
                                f"Flask route found for '{func_qname}', but node not in graph."
                            )
                    else:
                        logging.warning(
                            f"Flask route found for function '{current_func_details['name']}' in {file_path_abs}, but couldn't determine QName."
                        )
                    current_func_details = None  # Reset for next function

        # Enhance auth/middleware later if needed for Flask

    def _infer_flask_http_methods(self, decorator_call_node: Node) -> List[str]:
        """Infers HTTP methods from a Flask @app.route decorator call node."""
        methods = ["GET"]  # Default
        args_node = decorator_call_node.child_by_field_name("arguments")
        if args_node:
            # Look for methods=['POST', 'GET'] keyword argument
            query_str = """
            (keyword_argument
                name: (identifier) @name
                value: (list) @value)
            """
            try:
                query = self.call_graph_generator.language.query(query_str)
                captures = query.captures(args_node)
                for node, name in captures:
                    if name == "name" and node.text.decode("utf8") == "methods":
                        methods_list_node = node.parent.child_by_field_name("value")
                        if methods_list_node and methods_list_node.type == "list":
                            found_methods = []
                            for child in methods_list_node.children:
                                if child.type == "string":
                                    method = (
                                        child.text.decode("utf8").strip("'\"").upper()
                                    )
                                    found_methods.append(method)
                            if found_methods:
                                methods = found_methods
                            break  # Found the methods keyword arg
            except Exception as e:
                logging.error(f"Error querying Flask methods argument: {e}")

        return methods

    def _find_django_settings(self) -> Optional[str]:
        # Look for settings.py using absolute paths from self.asts_absolute
        # Prefer files commonly named settings.py within likely app/project dirs
        potential_settings = []
        for file_path_abs in self.asts_absolute.keys():
            # Check for settings.py OR wsgi.py/asgi.py which often point to settings
            if (
                file_path_abs.endswith(os.path.sep + "settings.py")
                or file_path_abs.endswith(os.path.sep + "wsgi.py")
                or file_path_abs.endswith(os.path.sep + "asgi.py")
            ):

                try:
                    content = (
                        self.asts_absolute[file_path_abs]
                        .get("content", b"")
                        .decode("utf-8", errors="ignore")
                    )
                    # Look for DJANGO_SETTINGS_MODULE or ROOT_URLCONF or import django.conf
                    if (
                        "DJANGO_SETTINGS_MODULE" in content
                        or "ROOT_URLCONF" in content
                        or "django.conf" in content
                        or "get_wsgi_application" in content
                        or "get_asgi_application" in content
                    ):

                        # If it's wsgi/asgi, try to extract the settings module path
                        if file_path_abs.endswith(("wsgi.py", "asgi.py")):
                            import re

                            # Simple regex to find os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'path.to.settings')
                            match = re.search(
                                r'setdefault\(\s*[\'"]DJANGO_SETTINGS_MODULE[\'"]\s*,\s*[\'"]([^\'"]+)[\'"]',
                                content,
                            )
                            if match:
                                settings_module = match.group(1)
                                resolved_settings_file = (
                                    self.call_graph_generator._resolve_module_to_file(
                                        settings_module, context_file_path=file_path_abs
                                    )
                                )
                                if resolved_settings_file and os.path.exists(
                                    resolved_settings_file
                                ):
                                    potential_settings.append(resolved_settings_file)
                                    logging.debug(
                                        f"Found settings file '{resolved_settings_file}' via {file_path_abs}"
                                    )
                                else:
                                    logging.debug(
                                        f"Found settings module '{settings_module}' in {file_path_abs} but couldn't resolve it."
                                    )
                            # Don't add wsgi/asgi file itself unless settings found within
                            continue

                        # Otherwise, it's likely settings.py itself
                        potential_settings.append(file_path_abs)

                except Exception as e:
                    logging.warning(
                        f"Error processing potential settings file {file_path_abs}: {e}"
                    )

        if not potential_settings:
            logging.warning("No potential Django settings files found.")
            return None

        # Deduplicate and prefer shorter paths (heuristic for main settings)
        potential_settings = sorted(list(set(potential_settings)), key=len)

        logging.info(f"Found potential Django settings file: {potential_settings[0]}")
        return potential_settings[0]

    def _parse_django_root_urlconf(self, settings_path_abs: str) -> Optional[str]:
        # Use the same logic as before, AST traversal is fine here
        if settings_path_abs not in self.asts_absolute:
            logging.warning(
                f"AST for settings file {settings_path_abs} not available for ROOT_URLCONF parsing."
            )
            return None

        if not self.language:
            logging.error(
                f"Language object not available in GraphEnricher for settings query in {settings_path_abs}."
            )
            return None

        settings_ast_data = self.asts_absolute[settings_path_abs]
        root_node = settings_ast_data["ast"].root_node

        # Tree-sitter query for ROOT_URLCONF = '...'
        query_str = """
         (expression_statement
           (assignment
             left: (identifier) @name
             right: (string) @value))
         """
        try:
            query = self.language.query(query_str)
            captures = query.captures(root_node)
        except Exception as e:
            logging.error(
                f"Failed to execute settings query on {settings_path_abs}: {e}"
            )
            return None  # Query failed

        # Correctly unpack the captures tuple (node, index, name)
        for capture_tuple in captures:
            node = capture_tuple[0]
            capture_name = capture_tuple[2]  # Name is usually at index 2

            if capture_name == "name" and node.text.decode("utf8") == "ROOT_URLCONF":
                # Find the corresponding value node from the same capture group instance
                # We need to find the 'value' capture associated with the *same* assignment node
                assignment_node = (
                    node.parent
                )  # The (identifier) node's parent is the assignment
                value_node = None
                for val_tuple in captures:
                    val_node = val_tuple[0]
                    val_capture_name = val_tuple[2]
                    # Check if it's the 'value' capture AND belongs to the same assignment
                    if (
                        val_capture_name == "value"
                        and val_node.parent == assignment_node
                    ):
                        value_node = val_node
                        break

                if value_node:
                    string_content = value_node.text.decode("utf8")
                    module_path = string_content.strip("'\"")
                    logging.debug(
                        f"Found ROOT_URLCONF = '{module_path}' in {settings_path_abs}"
                    )
                    return module_path

        logging.warning(f"ROOT_URLCONF assignment not found in {settings_path_abs}")
        return None

    # --- RESOLUTION HELPERS (Delegating to CallGraphGenerator) ---

    def _resolve_module_path(
        self, module_str: str, base_dir_or_file: str
    ) -> Optional[str]:
        """Resolve Python module string to absolute file path using CallGraphGenerator."""
        resolved_path = self.call_graph_generator._resolve_module_to_file(
            module_str, context_file_path=base_dir_or_file
        )
        if not resolved_path:
            logging.warning(
                f"GraphEnricher delegating _resolve_module_path: CallGraphGenerator could not resolve '{module_str}' with context '{base_dir_or_file}'"
            )
        return resolved_path

    def _resolve_identifier_in_scope(
        self, name: str, current_file_abs: str, node: Node
    ) -> Optional[str]:
        """Resolve simple identifier to its definition QName using CallGraphGenerator."""
        # Pass node for better context if available
        resolved_qname = self.call_graph_generator._resolve_variable_or_attribute(
            name, node, context_file_path=current_file_abs
        )
        if not resolved_qname:
            logging.debug(
                f"GraphEnricher delegating _resolve_identifier_in_scope: CallGraphGenerator could not resolve identifier '{name}' in context '{current_file_abs}'"
            )
        return resolved_qname

    def _resolve_attribute_access(
        self, obj_node: Node, attr_name: str, current_file_abs: str
    ) -> Optional[str]:
        """Resolve module.attr or Class.attr to its definition QName using CallGraphGenerator."""
        # Resolve the object part first
        obj_qname = self.call_graph_generator._resolve_node_to_qname(
            obj_node, current_file_abs
        )

        if not obj_qname:
            # If object doesn't resolve to a QName, maybe it's an import or instance we can't track
            # Try direct attribute resolution on the text?
            obj_text = obj_node.text.decode("utf8")
            name_info = (obj_text, attr_name)  # Treat as potentially module.attr
            resolved_qname = self.call_graph_generator._resolve_variable_or_attribute(
                name_info, obj_node, context_file_path=current_file_abs
            )

            if not resolved_qname:
                logging.debug(
                    f"GraphEnricher delegating _resolve_attribute_access: Could not resolve object '{obj_text}' nor attribute '{attr_name}' in '{current_file_abs}'"
                )
                return None
            else:
                return resolved_qname  # Resolved via text fallback
        else:
            # Object resolved, now try resolving the attribute on it
            name_info = (obj_qname, attr_name)
            resolved_qname = self.call_graph_generator._resolve_variable_or_attribute(
                name_info, obj_node.parent, context_file_path=current_file_abs
            )  # Pass attribute node's parent (attribute node)

            if resolved_qname:
                return resolved_qname
            else:
                # Fallback: Check if it's Class.method pattern directly in graph
                potential_method_qname = f"{obj_qname}.{attr_name}"
                if self.graph.has_node(potential_method_qname):
                    return potential_method_qname

                logging.debug(
                    f"GraphEnricher delegating _resolve_attribute_access: CallGraphGenerator resolved object to '{obj_qname}' but could not resolve attribute '{attr_name}'"
                )
                return None

    # --- END RESOLUTION HELPERS ---

    def _parse_django_urlpatterns(self, url_file_path: str, current_url_prefix: str):
        if url_file_path not in self.asts_absolute:
            logging.warning(f"AST not found for URL file: {url_file_path}")
            return
        url_ast_data = self.asts_absolute[url_file_path]
        root_node = url_ast_data["ast"].root_node

        # Query for urlpatterns = [...] assignment
        query_str = """
         (expression_statement
           (assignment
             left: (identifier) @name
             right: (list) @list_node))
         """
        urlpatterns_list_node = None
        try:
            query = self.call_graph_generator.language.query(query_str)
            captures = query.captures(root_node)
            for node, name in captures:
                if name == "name" and node.text.decode("utf8") == "urlpatterns":
                    # Find the list node associated with this name capture
                    list_node = next(
                        (
                            n
                            for n, n_name in captures
                            if n_name == "list_node" and n.parent == node.parent
                        ),
                        None,
                    )
                    if list_node:
                        urlpatterns_list_node = list_node
                        break
        except Exception as e:
            logging.error(
                f"Failed to execute urlpatterns query on {url_file_path}: {e}"
            )

        if not urlpatterns_list_node:
            # If not found as direct assignment, check functions returning lists
            logging.debug(
                f"No direct 'urlpatterns = [...]' assignment found in {url_file_path}. Checking functions."
            )
            urlpatterns_list_node = self._find_urlpatterns_in_function_return(root_node)

        if not urlpatterns_list_node:
            logging.warning(f"Could not find urlpatterns list node in {url_file_path}")
            return

        logging.debug(
            f"Processing urlpatterns in {url_file_path} with prefix '{current_url_prefix}'"
        )

        # Process items in urlpatterns list
        for item_node in urlpatterns_list_node.children:
            if item_node.type == "call":  # e.g., path(...), include(...)
                func_node = item_node.child_by_field_name("function")
                args_node = item_node.child_by_field_name("arguments")
                if not func_node or not args_node:
                    continue

                # Simple text check first for common functions
                func_name_text = func_node.text.decode("utf8")
                is_path_func = func_name_text.endswith(("path", "re_path", "url"))
                is_include_func = func_name_text.endswith("include")

                # Get argument nodes, ignoring commas, parens etc.
                arg_nodes = [
                    arg
                    for arg in args_node.children
                    if arg.type not in ["(", ",", ")", "comment"]
                ]

                if is_path_func and len(arg_nodes) >= 2:
                    route_node = arg_nodes[0]
                    view_arg_node = arg_nodes[1]
                    route_pattern = None

                    # Extract route pattern string
                    if route_node.type == "string":
                        route_pattern = route_node.text.decode("utf8").strip(
                            "'\"r"
                        )  # Handle raw strings too
                    elif (
                        route_node.type == "call"
                        and route_node.child_by_field_name("function").text.decode(
                            "utf8"
                        )
                        == "_"
                    ):  # Handle i18n _() calls
                        i18n_args_node = route_node.child_by_field_name("arguments")
                        i18n_arg_nodes = [
                            arg
                            for arg in i18n_args_node.children
                            if arg.type not in ["(", ",", ")", "comment"]
                        ]
                        if i18n_arg_nodes and i18n_arg_nodes[0].type == "string":
                            route_pattern = (
                                i18n_arg_nodes[0].text.decode("utf8").strip("'\"r")
                            )

                    if route_pattern is None:
                        logging.debug(
                            f"Could not extract route pattern from node type {route_node.type} in {url_file_path}"
                        )
                        continue

                    # Combine with prefix, handling slashes carefully
                    full_route = os.path.join(
                        current_url_prefix, route_pattern.lstrip("/")
                    ).replace("\\", "/")
                    if not full_route.endswith("/") and route_pattern.endswith("/"):
                        full_route += "/"
                    if not full_route.startswith("/"):
                        full_route = "/" + full_route

                    # --- Handle view argument ---
                    # Case 1: include()
                    if view_arg_node.type == "call":
                        nested_func_node = view_arg_node.child_by_field_name("function")
                        if nested_func_node and nested_func_node.text.decode(
                            "utf8"
                        ).endswith("include"):
                            nested_args_node = view_arg_node.child_by_field_name(
                                "arguments"
                            )
                            nested_arg_nodes = [
                                arg
                                for arg in nested_args_node.children
                                if arg.type not in ["(", ",", ")", "comment"]
                            ]
                            if nested_arg_nodes:
                                include_target_node = nested_arg_nodes[0]
                                include_str = None
                                if include_target_node.type == "string":
                                    include_str = include_target_node.text.decode(
                                        "utf8"
                                    ).strip("'\"")
                                elif (
                                    include_target_node.type == "attribute"
                                ):  # e.g., admin.site.urls
                                    include_str = include_target_node.text.decode(
                                        "utf8"
                                    )  # Keep full attribute path
                                    if include_str == "admin.site.urls":
                                        logging.info(
                                            f"  Skipping admin include: {full_route}"
                                        )
                                        continue  # Skip admin

                                if include_str:
                                    # Resolve the included module/urls string
                                    included_file_path = self._resolve_module_path(
                                        include_str, url_file_path
                                    )
                                    if included_file_path:
                                        logging.debug(
                                            f"  Recursing into include: '{include_str}' resolved to {included_file_path} for route {full_route}"
                                        )
                                        self._parse_django_urlpatterns(
                                            included_file_path, full_route
                                        )
                                    else:
                                        logging.warning(
                                            f"  Could not resolve include target '{include_str}' used in {url_file_path} for route {full_route}"
                                        )
                                else:
                                    logging.warning(
                                        f"  Could not extract include string from node type {include_target_node.type} in {url_file_path}"
                                    )
                            continue  # Processed include, move to next item

                    # Case 2: Direct view function/class
                    view_qname = self._resolve_django_view(view_arg_node, url_file_path)
                    if view_qname:
                        logging.info(
                            f"  Found Django route: '{full_route}' -> {view_qname}"
                        )
                        # Mark the view node as an endpoint
                        if self.graph.has_node(view_qname):
                            self.graph.nodes[view_qname]["is_endpoint"] = True
                            self.graph.nodes[view_qname]["http_route"] = full_route
                            # HTTP methods will be enhanced later
                        else:
                            logging.warning(
                                f"  View QName '{view_qname}' found for route '{full_route}', but node does not exist in the graph."
                            )
                    else:
                        logging.warning(
                            f"  Could not resolve view target '{view_arg_node.text.decode('utf8')}' for route '{full_route}' in {url_file_path}"
                        )

                elif is_include_func and len(arg_nodes) >= 1:
                    # Handle top-level include() without path() wrapper (less common)
                    include_target_node = arg_nodes[0]
                    include_str = None
                    if include_target_node.type == "string":
                        include_str = include_target_node.text.decode("utf8").strip(
                            "'\""
                        )
                    elif (
                        include_target_node.type == "attribute"
                    ):  # e.g., admin.site.urls
                        include_str = include_target_node.text.decode("utf8")
                        if include_str == "admin.site.urls":
                            logging.info(f"  Skipping top-level admin include.")
                            continue

                    if include_str:
                        included_file_path = self._resolve_module_path(
                            include_str, url_file_path
                        )
                        if included_file_path:
                            logging.debug(
                                f"  Recursing into top-level include: '{include_str}' resolved to {included_file_path}"
                            )
                            # Prefix remains the same for top-level includes unless specified differently
                            self._parse_django_urlpatterns(
                                included_file_path, current_url_prefix
                            )
                        else:
                            logging.warning(
                                f"  Could not resolve top-level include target '{include_str}' used in {url_file_path}"
                            )
                    else:
                        logging.warning(
                            f"  Could not extract target from top-level include node type {include_target_node.type} in {url_file_path}"
                        )

            # TODO: Handle other URL patterns like URLResolver if needed

    def _resolve_django_view(
        self, view_node: Node, current_file_abs: str
    ) -> Optional[str]:
        """Resolves a Django view argument node (identifier, attribute, call) to its QName."""
        node_type = view_node.type
        node_text = view_node.text.decode("utf8")

        if node_type == "identifier":
            # Simple function name, resolve in current scope
            return self._resolve_identifier_in_scope(
                node_text, current_file_abs, view_node
            )
        elif node_type == "attribute":
            # module.view or Class.method
            obj_node = view_node.child_by_field_name("object")
            attr_node = view_node.child_by_field_name("attribute")
            if obj_node and attr_node:
                attr_name = attr_node.text.decode("utf8")
                return self._resolve_attribute_access(
                    obj_node, attr_name, current_file_abs
                )
            else:
                # Fallback for simple 'module.view' text? Unlikely from AST.
                logging.warning(
                    f"Could not parse attribute node for view '{node_text}'"
                )
                return None
        elif node_type == "call":
            # Class.as_view() pattern
            func_node = view_node.child_by_field_name("function")
            if func_node.type == "attribute":
                obj_node = func_node.child_by_field_name(
                    "object"
                )  # Should be the Class identifier/attribute
                attr_node = func_node.child_by_field_name(
                    "attribute"
                )  # Should be 'as_view'
                if (
                    obj_node
                    and attr_node
                    and attr_node.text.decode("utf8") == "as_view"
                ):
                    # Resolve the class itself
                    class_qname = self._resolve_django_view(
                        obj_node, current_file_abs
                    )  # Recursive call for class
                    if class_qname:
                        # Conventionally, the class itself represents the CBV endpoint
                        # Mark the class node as a view_class endpoint
                        if self.graph.has_node(class_qname):
                            self.graph.nodes[class_qname][
                                "type"
                            ] = "view_class"  # Be specific
                            return class_qname
                        else:
                            logging.warning(
                                f"Resolved CBV class '{class_qname}' but node not found."
                            )
                            return None
                    else:
                        logging.warning(
                            f"Could not resolve class '{obj_node.text.decode('utf8')}' for as_view() call."
                        )
                        return None
            logging.warning(f"Unhandled call node type for view: {node_text}")
            return None
        else:
            logging.warning(
                f"Unhandled node type '{node_type}' for Django view resolution: {node_text}"
            )
            return None

    # --- Removed Vulnerability Detection/Connection Methods ---
    # _detect_vulnerabilities
    # _detect_sql_injection_vulnerabilities
    # _detect_xss_vulnerabilities
    # _detect_csrf_vulnerabilities
    # _detect_insecure_deserialization
    # _detect_insecure_file_operations
    # _connect_vulnerabilities
    # _connect_sql_injection_vulnerability
    # _connect_xss_vulnerability
    # _connect_csrf_vulnerability

    def _enhance_endpoint_http_methods(self):
        """Enhances endpoint nodes with inferred HTTP methods, especially for Django CBVs."""
        logging.debug("Enhancing endpoint HTTP methods...")
        for node_id, data in list(self.graph.nodes(data=True)):  # Iterate over copy
            if data.get("is_endpoint"):
                if (
                    "http_methods" not in data
                ):  # If not already set (e.g., by Flask logic)
                    methods = self._infer_http_methods(node_id, data)
                    if methods:
                        self.graph.nodes[node_id]["http_methods"] = methods

    def _infer_http_methods(self, node_id: str, node_data: Dict[str, Any]) -> List[str]:
        """Infers HTTP methods allowed by an endpoint node."""
        node_type = node_data.get("type")
        methods = []

        if node_type == "view_function":
            # Django function views default to all methods unless decorated otherwise
            # Basic assumption: If not explicitly restricted, allow common methods.
            # More accurate detection would require parsing decorators (@require_http_methods etc.)
            methods = [
                "GET",
                "POST",
                "PUT",
                "DELETE",
                "PATCH",
                "HEAD",
                "OPTIONS",
            ]  # Default broad assumption
            # TODO: Parse decorators like @require_http_methods(['GET', 'POST'])
            logging.debug(f"Assigning default methods to function view: {node_id}")

        elif node_type == "view_class":
            # Django Class-Based Views: Check for implemented method handlers
            potential_methods = [
                "get",
                "post",
                "put",
                "delete",
                "patch",
                "head",
                "options",
                "trace",
            ]
            defined_methods = []
            # Look for child nodes (methods) of this class node in the graph
            for neighbor in self.graph.successors(
                node_id
            ):  # Check nodes called BY the class? No, members OF the class.
                # Need to find methods defined WITHIN the class scope.
                # This requires graph structure linking class to its methods, or AST lookup.
                # Let's assume the QName convention ClassName.methodName exists:
                for method_name in potential_methods:
                    method_qname = f"{node_id}.{method_name}"
                    if self.graph.has_node(method_qname):
                        # Check if it's actually a method definition? Type info helps.
                        if (
                            self.graph.nodes[method_qname].get("type")
                            == "method_definition"
                        ):
                            defined_methods.append(method_name.upper())

            if defined_methods:
                methods = defined_methods
                # Django also adds HEAD if GET exists and OPTIONS if any exist.
                if "GET" in methods and "HEAD" not in methods:
                    methods.append("HEAD")
                if methods and "OPTIONS" not in methods:
                    methods.append("OPTIONS")
                logging.debug(f"Inferred methods for CBV {node_id}: {methods}")
            else:
                # If no methods found, maybe it delegates? Hard to tell without deeper analysis.
                logging.debug(
                    f"Could not infer specific methods for CBV {node_id}, leaving empty."
                )
                methods = []  # Or assign a default? Empty seems safer.
        elif "flask" in self.framework.lower() and "http_methods" in node_data:
            # Methods likely already set by Flask enrichment
            methods = node_data["http_methods"]
        else:
            # Fallback for other endpoint types or frameworks
            logging.debug(
                f"No specific HTTP method inference logic for node type {node_type} ({node_id})"
            )
            # Default to GET if it's an endpoint?
            methods = ["GET"]

        return methods

    def _enhance_endpoint_authentication(self):
        """Enhances endpoint nodes with inferred authentication/authorization requirements."""
        logging.info("Enhancing endpoint authentication requirements...")
        # This requires parsing decorators (@login_required, @permission_required)
        # and checking Django REST framework authentication_classes/permission_classes

        for node_id, data in list(self.graph.nodes(data=True)):
            if data.get("is_endpoint"):
                auth_info = {"required": False, "permissions": [], "classes": []}

                # --- Django Specific ---
                if "django" in self.framework.lower():
                    ast_node = self.call_graph_generator.get_ast_node_from_qname(
                        node_id
                    )
                    if ast_node:
                        # Check decorators on function/method/class
                        decorators = self.call_graph_generator._get_decorators(ast_node)
                        if decorators:
                            logging.debug(
                                f"Decorators found for {node_id}: {decorators}"
                            )
                            if "login_required" in decorators:
                                auth_info["required"] = True
                            if "permission_required" in decorators:
                                auth_info["required"] = True
                                # TODO: Extract permission names from decorator args
                                auth_info["permissions"].append(
                                    decorators["permission_required"]
                                )  # Placeholder
                            if "csrf_exempt" in decorators:
                                # This isn't strictly auth, but related to security context
                                data["csrf_exempt"] = True  # Add flag directly

                        # Check DRF classes (if it's a DRF ViewSet/APIView)
                        # This requires knowing if it inherits from DRF base classes
                        # And parsing class attributes `authentication_classes`, `permission_classes`
                        if data.get("type") == "view_class":  # CBV might be DRF
                            class_node = (
                                ast_node  # Assuming ast_node is the class definition
                            )
                            drf_auth_classes = self._parse_drf_class_attribute(
                                class_node, "authentication_classes"
                            )
                            drf_perm_classes = self._parse_drf_class_attribute(
                                class_node, "permission_classes"
                            )
                            if drf_auth_classes:
                                auth_info["required"] = (
                                    True  # Assume auth required if classes are set
                                )
                                auth_info["classes"].extend(drf_auth_classes)
                            if drf_perm_classes:
                                auth_info["required"] = True
                                auth_info["permissions"].extend(
                                    drf_perm_classes
                                )  # Add as permissions for simplicity

                    # Add collected info if auth seems required
                    if (
                        auth_info["required"]
                        or auth_info["permissions"]
                        or auth_info["classes"]
                    ):
                        self.graph.nodes[node_id]["authentication"] = auth_info
                        logging.debug(f"Auth info for {node_id}: {auth_info}")
                    else:
                        # Check if it's under an authenticated URL path (e.g., /api/v1/...)
                        # Basic check - could be improved
                        if data.get("http_route", "").startswith("/api/"):
                            logging.debug(
                                f"Marking {node_id} as likely requiring auth due to route prefix."
                            )
                            self.graph.nodes[node_id]["authentication"] = {
                                "required": True,
                                "permissions": ["implicit_api"],
                                "classes": [],
                            }

                # --- Flask Specific ---
                elif "flask" in self.framework.lower():
                    # Look for @login_required decorator from Flask-Login or similar libs
                    ast_node = self.call_graph_generator.get_ast_node_from_qname(
                        node_id
                    )
                    if ast_node:
                        decorators = self.call_graph_generator._get_decorators(
                            ast_node
                        )  # Reuse utility
                        if decorators and (
                            "login_required" in decorators
                            or "auth.login_required" in decorators
                        ):  # Example checks
                            auth_info["required"] = True
                            self.graph.nodes[node_id]["authentication"] = auth_info
                            logging.debug(f"Flask auth info for {node_id}: {auth_info}")

    def _parse_drf_class_attribute(self, class_node: Node, attr_name: str) -> List[str]:
        """Parses simple list/tuple assignments like authentication_classes = [Class1, Class2]"""
        results = []
        if not class_node or class_node.type not in ["class_definition"]:
            return results

        # Query for direct assignments within the class body
        query_str = f"""
        (expression_statement
          (assignment
            left: (identifier) @name
            right: [(list) (tuple)] @value)) @assignment
        """
        try:
            # Find class body node
            class_body_node = next(
                (child for child in class_node.children if child.type == "block"), None
            )
            if not class_body_node:
                return results

            query = self.call_graph_generator.language.query(query_str)
            captures = query.captures(class_body_node)  # Search only within class body

            for node, capture_name in captures:
                if capture_name == "name" and node.text.decode("utf8") == attr_name:
                    value_node = next(
                        (
                            n
                            for n, name in captures
                            if name == "value" and n.parent == node.parent
                        ),
                        None,
                    )
                    if value_node:
                        # Extract identifiers/attributes from the list/tuple elements
                        for element in value_node.children:
                            if element.type in ["identifier", "attribute"]:
                                # Try to resolve the class name (basic)
                                resolved_name = element.text.decode(
                                    "utf8"
                                )  # Use text as fallback
                                # TODO: Could try resolving QName for better accuracy
                                results.append(resolved_name)
                        break  # Found the attribute
        except Exception as e:
            logging.error(f"Error querying DRF attribute '{attr_name}' in class: {e}")

        return results

    def _find_urlpatterns_in_function_return(self, node: Node) -> Optional[Node]:
        """Tries to find a list node returned by a function definition (experimental)."""
        # Query for function definitions
        query_str = """
        (function_definition
          body: (block . (return_statement value: (list) @return_list))?) @func_def
        """
        try:
            query = self.call_graph_generator.language.query(query_str)
            captures = query.captures(node)  # Search within the file's root node
            for n, name in captures:
                if name == "return_list":
                    # Check if this function is maybe called and assigned to urlpatterns? Very complex.
                    # Simplification: If a function returns a list, assume it *might* be urlpatterns.
                    logging.debug(
                        f"Found function returning a list, potentially urlpatterns: {n.text.decode('utf8')}"
                    )
                    # This is highly heuristic and likely needs refinement or removal.
                    # For now, return the first list found in a return statement.
                    return n
        except Exception as e:
            logging.error(f"Error querying for function returning list: {e}")

        return None

    def enrich(self) -> nx.DiGraph:
        """Alias for enrich_graph for compatibility."""
        self.enrich_graph()
        return self.graph
