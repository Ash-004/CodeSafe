import networkx as nx
from typing import Dict, Any, List, Optional, Tuple, Set, TYPE_CHECKING
import logging
import os
import json  # Added for JSON processing
import uuid  # Added for unique vulnerability IDs
from tree_sitter import Node, Query
# Comment out the scanner import for now
# from ..scanner.scanners.semgrep_scanner import SemgrepScanner  # Added import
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
        asts_absolute,
        project_root=None,
        language=None,
    ):
        """
        Initialize the graph enricher.
        Args:
            graph: The call graph to enrich
            asts_absolute: Dict of ASTs indexed by absolute file paths
            project_root: Path to the project root directory
            language: The tree-sitter language object (e.g., for Python)
        """
        self.graph = graph
        self.asts_absolute = asts_absolute
        self.middleware_components = (
            {}
        )  # Store middleware components for later connection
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
        
        try:
            # Import the scanner functionality from main.py
            from backend.parser.main import run_semgrep_scan
            
            # Generate Semgrep results file path
            semgrep_output = f"{os.path.splitext(self.project_root)[0]}_semgrep_enricher.json"
            
            # Run the scan
            semgrep_results_file = run_semgrep_scan(self.project_root, semgrep_output)
            
            if semgrep_results_file and os.path.exists(semgrep_results_file):
                logging.info(f"Semgrep scan completed. Integrating {semgrep_results_file} into graph...")
                self._integrate_semgrep_findings(semgrep_results_file)
            else:
                logging.warning("Semgrep scan failed or no results file generated")
                
        except Exception as e:
            logging.error(f"Error running Semgrep scan: {e}")
            logging.warning("Continuing without Semgrep enrichment")
        
    def _integrate_semgrep_findings(self, semgrep_results_path: str):
        """Integrate Semgrep findings into the graph."""
        try:
            with open(semgrep_results_path, 'r') as f:
                semgrep_data = json.load(f)
                
            findings = semgrep_data.get("results", [])
            logging.info(f"Integrating {len(findings)} Semgrep findings into taint flows...")
            
            for finding in findings:
                # Extract file path and normalize it
                finding_path = finding.get("path", "")
                if finding_path.startswith("/"):
                    # Convert absolute path to relative
                    try:
                        finding_path = os.path.relpath(finding_path, os.getcwd())
                    except ValueError:
                        # Keep absolute path if relpath fails
                        pass
                
                # Find nodes that match this file and location
                start_line = finding.get("start", {}).get("line", 0)
                end_line = finding.get("end", {}).get("line", 0)
                check_id = finding.get("check_id", "unknown")
                
                for node_id, node_data in self.graph.nodes(data=True):
                    node_file = node_data.get("file_path", "")
                    node_line = node_data.get("line", 0)
                    
                    # Check if this node matches the finding location
                    if (node_file == finding_path and 
                        start_line <= node_line <= end_line):
                        
                        # Add Semgrep finding to node
                        if "semgrep_findings" not in node_data:
                            node_data["semgrep_findings"] = []
                        
                        node_data["semgrep_findings"].append({
                            "check_id": check_id,
                            "message": finding.get("extra", {}).get("message", ""),
                            "severity": finding.get("extra", {}).get("severity", ""),
                            "confidence": finding.get("extra", {}).get("metadata", {}).get("confidence", ""),
                            "type": "semgrep_finding"
                        })
                        
                        logging.debug(f"Added Semgrep finding to node {node_id}: {check_id}")
            
            logging.info("Successfully integrated Semgrep findings into taint flows.")
            
        except Exception as e:
            logging.error(f"Error integrating Semgrep findings: {e}")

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
        root_urlconf_file = self._resolve_module_to_file(
            root_urlconf_module, self.project_root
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
                query = self.language.query(query_str)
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
                    func_qname = self._find_qname_for_node(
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
                query = self.language.query(query_str)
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
                                    self._resolve_module_to_file(
                                        settings_module, base_dir_or_file=file_path_abs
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
        """Parses the settings file to find the ROOT_URLCONF variable."""
        if settings_path_abs not in self.asts_absolute:
            logging.warning(
                f"Could not find AST for settings file: {settings_path_abs}"
            )
            return None

        ast_data = self.asts_absolute.get(settings_path_abs)
        if not ast_data or "ast" not in ast_data:
            logging.warning(f"AST data is invalid for settings file: {settings_path_abs}")
            return None

        root_node = ast_data["ast"].root_node
        
        # First, let's try a direct approach - search for the content
        if "content" in ast_data:
            content = ast_data["content"].decode('utf-8', errors='ignore')
            import re
            match = re.search(r"ROOT_URLCONF\s*=\s*['\"]([^'\"]+)['\"]", content)
            if match:
                root_urlconf = match.group(1)
                logging.info(f"Found ROOT_URLCONF via regex: {root_urlconf}")
                return root_urlconf
        
        # If regex fails, try with tree-sitter
        # A more robust query to find assignment to a string, then filter in Python
        query_str = """
         (expression_statement
           (assignment
             left: (identifier) @name
             right: (string) @value))
         """
        
        try:
            query = self.language.query(query_str)
            captures = query.captures(root_node)
            
            logging.debug(f"Found {len(captures)} assignment captures in {settings_path_abs}.")
            
            # Process captures as a flat list and look for ROOT_URLCONF
            name_nodes = {}
            value_nodes = {}
            
            # First pass: collect all name and value nodes
            for capture in captures:
                # Each capture is a tuple (node, capture_name, start_byte, end_byte)
                # We only need the first two elements
                node = capture[0]
                capture_name = capture[1]
                
                if capture_name == 'name':
                    node_text = node.text.decode('utf8')
                    name_nodes[node.parent] = node_text
                elif capture_name == 'value':
                    value_nodes[node.parent] = node
            
            # Second pass: find ROOT_URLCONF assignment
            for parent_node, name in name_nodes.items():
                if name == 'ROOT_URLCONF' and parent_node in value_nodes:
                    value_node = value_nodes[parent_node]
                    root_urlconf_module = value_node.text.decode("utf8").strip("'\"")
                    logging.info(f"Found ROOT_URLCONF via tree-sitter: {root_urlconf_module}")
                    return root_urlconf_module
                            
        except Exception as e:
            logging.error(f"Failed to execute or process settings query on {settings_path_abs}: {e}", exc_info=True)

        logging.warning(f"Could not determine ROOT_URLCONF from {settings_path_abs}. Django URL enrichment will be limited.")
        return None

    def _resolve_module_to_file(
        self, module_str: str, base_dir_or_file: str
    ) -> Optional[str]:
        """Resolve Python module string to absolute file path."""
        if not module_str:
            return None
            
        # Special case for Django built-in modules
        if module_str.startswith("django.contrib"):
            logging.info(f"Detected Django built-in module: {module_str}")
            # For built-in Django modules, we can't resolve to a file path
            # but we can return a placeholder path to avoid warnings
            return f"<django-builtin>/{module_str.replace('.', '/')}.py"
            
        # If base_dir_or_file is a file, get its directory
        base_dir = base_dir_or_file
        if os.path.isfile(base_dir):
            base_dir = os.path.dirname(base_dir)
            
        # Handle absolute imports (from project root)
        module_parts = module_str.split('.')
        potential_path = os.path.join(self.project_root, *module_parts) + '.py'
        if os.path.exists(potential_path):
            return potential_path
            
        # Handle relative imports (from current directory)
        potential_path = os.path.join(base_dir, *module_parts) + '.py'
        if os.path.exists(potential_path):
            return potential_path
            
        # Try to find the module in parent directories
        current_dir = base_dir
        while current_dir and current_dir != os.path.dirname(current_dir):
            potential_path = os.path.join(current_dir, *module_parts) + '.py'
            if os.path.exists(potential_path):
                return potential_path
            current_dir = os.path.dirname(current_dir)
            
        # If we can't find the module, log a debug message
        logging.debug(f"Could not resolve module '{module_str}' to a file path")
        return None

    def _find_qname_for_node(self, node: Node, file_path_abs: str) -> Optional[str]:
        """Find the qualified name for a given node."""
        # Implementation details omitted for brevity
        pass

    def _parse_django_urlpatterns(self, url_file_path: str, current_url_prefix: str):
        if url_file_path.startswith("<django-builtin>"):
            # Handle Django built-in URL modules
            module_path = url_file_path.replace("<django-builtin>/", "").replace("/", ".").replace(".py", "")
            logging.info(f"Processing Django built-in URL module: {module_path}")
            
            # For django.contrib.auth.urls, we can add known endpoints
            if module_path == "django.contrib.auth.urls":
                self._add_django_auth_endpoints(current_url_prefix)
            return
            
        if url_file_path not in self.asts_absolute:
            logging.warning(f"AST not found for URL file: {url_file_path}")
            return
        url_ast_data = self.asts_absolute[url_file_path]
        
        # First try a direct approach with regex
        if "content" in url_ast_data:
            content = url_ast_data["content"].decode('utf-8', errors='ignore')
            if "urlpatterns" in content:
                logging.debug(f"Found urlpatterns in {url_file_path}")
                
                # Look for path('...', ...) patterns
                import re
                path_patterns = re.findall(r"path\(['\"]([^'\"]*)['\"],\s*([^,)]+)", content)
                
                for route, view in path_patterns:
                    full_route = os.path.join(current_url_prefix, route.lstrip("/")).replace("\\", "/")
                    if not full_route.startswith("/"):
                        full_route = "/" + full_route
                    
                    # Handle include() patterns
                    if "include" in view:
                        include_match = re.search(r"include\(['\"]([^'\"]+)['\"]", view)
                        if include_match:
                            include_target = include_match.group(1)
                            included_file_path = self._resolve_module_path(include_target, url_file_path)
                            if included_file_path:
                                logging.debug(f"  Recursing into include: '{include_target}' resolved to {included_file_path} for route {full_route}")
                                self._parse_django_urlpatterns(included_file_path, full_route)
                            else:
                                logging.warning(f"  Could not resolve include target '{include_target}' used in {url_file_path} for route {full_route}")
                        continue
                    
                    # Handle direct views
                    logging.info(f"  Found Django route: '{full_route}' -> {view}")
                    
                    # Extract the view function name
                    # Handle patterns like:
                    # - views.function_name
                    # - app.views.function_name
                    # - ClassName.as_view()
                    view_parts = view.strip().split('.')
                    
                    # Get the actual function/method name
                    if len(view_parts) > 1:
                        view_name = view_parts[-1]  # Last part is the function name
                        # Remove any parameters if it's a method call
                        if '(' in view_name:
                            view_name = view_name.split('(')[0]
                    else:
                        view_name = view.strip()
                        if '(' in view_name:
                            view_name = view_name.split('(')[0]
                    
                    # Try to find the specific view function in the graph
                    endpoint_found = False
                    for node_id, node_data in self.graph.nodes(data=True):
                        # Check if this is a function definition that matches our view name
                        if (node_data.get("type") in ["function", "function_definition", "method"] and 
                            (node_id.endswith(f"::{view_name}") or 
                             f".{view_name}" in node_id or 
                             node_id.split("::")[-1] == view_name)):
                            
                            self.graph.nodes[node_id]["is_endpoint"] = True
                            self.graph.nodes[node_id]["http_route"] = full_route
                            self.graph.nodes[node_id]["endpoint_type"] = "django_view"
                            
                            # Infer HTTP methods based on view name or function
                            http_methods = ["GET"]  # Default to GET
                            if any(method in view_name.lower() for method in ["post", "create", "update", "delete"]):
                                if "post" in view_name.lower() or "create" in view_name.lower():
                                    http_methods.append("POST")
                                if "update" in view_name.lower() or "put" in view_name.lower():
                                    http_methods.append("PUT")
                                if "delete" in view_name.lower():
                                    http_methods.append("DELETE")
                            
                            self.graph.nodes[node_id]["http_methods"] = http_methods
                            logging.info(f"  Marked {node_id} as endpoint for route {full_route} with methods {http_methods}")
                            endpoint_found = True
                            break
                    
                    if not endpoint_found:
                        # Create a dummy node for the endpoint
                        dummy_node_id = f"ENDPOINT::{view}"
                        http_methods = ["GET"]  # Default to GET
                        
                        # Try to infer HTTP methods from view name
                        if any(method in view.lower() for method in ["post", "create", "update", "delete"]):
                            if "post" in view.lower() or "create" in view.lower():
                                http_methods.append("POST")
                            if "update" in view.lower() or "put" in view.lower():
                                http_methods.append("PUT")
                            if "delete" in view.lower():
                                http_methods.append("DELETE")
                        
                        self.graph.add_node(
                            dummy_node_id,
                            is_endpoint=True,
                            http_route=full_route,
                            http_methods=http_methods,
                            endpoint_type="django_view",
                            type="endpoint",
                            name=view
                        )
                        logging.info(f"  Created dummy endpoint node {dummy_node_id} for route {full_route} with methods {http_methods}")
                
                return  # Skip the tree-sitter approach if regex worked
        
        # If regex approach failed, try with tree-sitter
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
            query = self.language.query(query_str)
            captures = query.captures(root_node)
            
            # Process captures as a flat list
            name_nodes = {}
            list_nodes = {}
            
            for capture in captures:
                node = capture[0]
                capture_name = capture[1]
                
                if capture_name == 'name':
                    name_nodes[node.parent] = node.text.decode('utf8')
                elif capture_name == 'list_node':
                    list_nodes[node.parent] = node
            
            # Find urlpatterns assignment
            for parent_node, name in name_nodes.items():
                if name == 'urlpatterns' and parent_node in list_nodes:
                    urlpatterns_list_node = list_nodes[parent_node]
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
            try:
                urlpatterns_list_node = self._find_urlpatterns_in_function_return(root_node)
            except Exception as e:
                logging.error(f"Error querying for function returning list: {e}")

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

    def _enhance_endpoint_http_methods(self):
        """Enhances endpoint attributes with HTTP methods."""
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
        """Enhances endpoint attributes with inferred authentication/authorization requirements."""
        logging.info("Enhancing endpoint authentication requirements...")
        # This requires parsing decorators (@login_required, @permission_required)
        # and checking Django REST framework authentication_classes/permission_classes

        for node_id, data in list(self.graph.nodes(data=True)):
            if data.get("is_endpoint"):
                auth_info = {"required": False, "permissions": [], "classes": []}

                # For now, we'll use a simplified approach since we don't have access to the AST node directly
                # Check if the route or node name suggests authentication
                route = data.get("http_route", "")
                if "admin" in route or "login" in route or "auth" in route:
                    auth_info["required"] = True
                    auth_info["permissions"].append("implicit_from_route")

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

    def _find_urlpatterns_in_function_return(self, node: Node) -> Optional[Node]:
        """Tries to find a list node returned by a function definition (experimental)."""
        # Query for function definitions
        query_str = """
        (function_definition
          name: (identifier) @func_name
          body: (block) @func_body)
        """
        try:
            query = self.language.query(query_str)
            captures = query.captures(node)  # Search within the file's root node
            
            # Process captures as a flat list
            func_bodies = {}
            func_names = {}
            
            for capture in captures:
                node = capture[0]
                capture_name = capture[1]
                
                if capture_name == 'func_name':
                    func_names[node.parent] = node.text.decode('utf8')
                elif capture_name == 'func_body':
                    func_bodies[node.parent] = node
            
            # Look for a return statement with a list in each function body
            for func_node, body_node in func_bodies.items():
                # Simple approach: look for return statements with lists
                for child in body_node.children:
                    if child.type == "return_statement":
                        for grandchild in child.children:
                            if grandchild.type == "list":
                                func_name = func_names.get(func_node, "unknown")
                                logging.debug(f"Found function '{func_name}' returning a list, potentially urlpatterns")
                                return grandchild
        except Exception as e:
            logging.error(f"Error querying for function returning list: {e}")

        return None

    def _resolve_module_path(
        self, module_str: str, current_file_path: str
    ) -> Optional[str]:
        """Resolves a module path string to a file path."""
        # Delegate to _resolve_module_to_file for consistency
        return self._resolve_module_to_file(module_str, current_file_path)

    def _add_django_auth_endpoints(self, prefix: str):
        """
        Add known Django auth endpoints to the graph.
        These are the standard URLs provided by django.contrib.auth.urls.
        """
        logging.info(f"Adding Django auth endpoints with prefix: {prefix}")
        
        # Standard Django auth URLs
        auth_endpoints = [
            {"route": "login/", "view": "django.contrib.auth.views.LoginView", "methods": ["GET", "POST"]},
            {"route": "logout/", "view": "django.contrib.auth.views.LogoutView", "methods": ["GET", "POST"]},
            {"route": "password_change/", "view": "django.contrib.auth.views.PasswordChangeView", "methods": ["GET", "POST"]},
            {"route": "password_change/done/", "view": "django.contrib.auth.views.PasswordChangeDoneView", "methods": ["GET"]},
            {"route": "password_reset/", "view": "django.contrib.auth.views.PasswordResetView", "methods": ["GET", "POST"]},
            {"route": "password_reset/done/", "view": "django.contrib.auth.views.PasswordResetDoneView", "methods": ["GET"]},
            {"route": "reset/<uidb64>/<token>/", "view": "django.contrib.auth.views.PasswordResetConfirmView", "methods": ["GET", "POST"]},
            {"route": "reset/done/", "view": "django.contrib.auth.views.PasswordResetCompleteView", "methods": ["GET"]},
        ]
        
        for endpoint in auth_endpoints:
            full_route = os.path.join(prefix, endpoint["route"]).replace("\\", "/")
            if not full_route.startswith("/"):
                full_route = "/" + full_route
                
            node_id = f"ENDPOINT::{endpoint['view']}"
            
            # Add the endpoint to the graph
            self.graph.add_node(
                node_id,
                is_endpoint=True,
                http_route=full_route,
                http_methods=endpoint["methods"],
                endpoint_type="django_auth_view",
                type="endpoint",
                name=endpoint["view"],
                is_external=True,
                framework="django"
            )
            
            logging.info(f"  Added Django auth endpoint: {full_route} -> {endpoint['view']}")

    def enrich(self) -> nx.DiGraph:
        """Alias for enrich_graph for compatibility."""
        self.enrich_graph()
        return self.graph
