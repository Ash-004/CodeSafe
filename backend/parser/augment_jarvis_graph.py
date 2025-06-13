import ast
import json
import networkx as nx
import os
import pathlib
import sys
from typing import Optional
import glob  # Need glob for finding models.py files

# --- Configuration ---
# Adjust these paths if necessary
JARVIS_JSON_PATH = r"C:\CodeSafe\output\jarvis_vulnerable_django_app.json"
DJANGO_PROJECT_ROOT = r"C:\CodeSafe\vulnerable-django-app"
SETTINGS_MODULE = (
    "vuln_django.settings"  # Relative to DJANGO_PROJECT_ROOT, adjust if needed
)
OUTPUT_GRAPH_PATH = (
    r"C:\CodeSafe\output\augmented_vulnerable_django_app.gml"  # Using GML for networkx
)

# Common Django middleware to include in the graph
COMMON_MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "request_logging.middleware.LoggingMiddleware",
]

# --- Helper Functions ---


def load_jarvis_graph(json_path):
    """Loads the Jarvis call graph from JSON into a NetworkX DiGraph."""
    print(f"Loading Jarvis graph from {json_path}...")
    graph = nx.DiGraph()
    try:
        with open(json_path, "r") as f:
            jarvis_data = json.load(f)

        for caller, callees in jarvis_data.items():
            # Ensure caller node exists
            if not graph.has_node(caller):
                graph.add_node(caller, type="jarvis_node")
            for callee in callees:
                # Ensure callee node exists
                if not graph.has_node(callee):
                    graph.add_node(callee, type="jarvis_node")
                # Add edge
                if not graph.has_edge(caller, callee):
                    graph.add_edge(caller, callee, type="jarvis_call")

        print(
            f"Loaded graph with {graph.number_of_nodes()} nodes and {graph.number_of_edges()} edges."
        )
        return graph
    except FileNotFoundError:
        print(f"Error: Jarvis JSON file not found at {json_path}")
        sys.exit(1)
    except json.JSONDecodeError:
        print(f"Error: Could not decode JSON from {json_path}")
        sys.exit(1)
    except Exception as e:
        print(f"An unexpected error occurred while loading the graph: {e}")
        sys.exit(1)


def save_graph(graph, output_path):
    """Saves the NetworkX graph to a GML file."""
    print(f"Saving augmented graph to {output_path}...")
    try:
        # Ensure output directory exists
        pathlib.Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        nx.write_gml(graph, output_path)
        print("Graph saved successfully.")
    except Exception as e:
        print(f"Error saving graph to {output_path}: {e}")


def module_to_path(module_str: str, project_root: str) -> Optional[str]:
    """Converts a Python module string to its corresponding file path."""
    module_parts = module_str.split(".")
    # Assume the first part is the directory directly under project_root if it exists
    potential_path = pathlib.Path(project_root) / pathlib.Path(
        *module_parts
    ).with_suffix(".py")
    if potential_path.exists():
        return str(potential_path)
    # Handle cases like app configs (e.g., polls.apps.PollsConfig -> polls/apps.py)
    if len(module_parts) > 1:
        potential_app_path = (
            pathlib.Path(project_root)
            / module_parts[0]
            / pathlib.Path(*module_parts[1:]).with_suffix(".py")
        )
        if potential_app_path.exists():
            return str(potential_app_path)
    # Try converting the last part to __init__.py inside a directory
    potential_init_path = (
        pathlib.Path(project_root) / pathlib.Path(*module_parts) / "__init__.py"
    )
    if potential_init_path.exists():
        return str(potential_init_path)  # Return path to __init__.py
    # If it's just a directory name (like 'polls')
    potential_dir_init_path = pathlib.Path(project_root) / module_str / "__init__.py"
    if potential_dir_init_path.exists():
        return str(potential_dir_init_path)

    print(
        f"Warning: Could not resolve module '{module_str}' to a file path under '{project_root}'."
    )
    return None


def get_full_qual_name(node: ast.AST) -> Optional[str]:
    """Attempts to get a '.' separated name from an AST node (e.g., views.MyView.as_view)."""
    if isinstance(node, ast.Name):
        return node.id
    elif isinstance(node, ast.Attribute):
        base = get_full_qual_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    elif isinstance(node, ast.Call):  # Handle Class.as_view()
        qual_name = get_full_qual_name(node.func)
        if qual_name and qual_name.endswith(".as_view"):
            # Return the class name part for simplicity
            return qual_name.rsplit(".as_view", 1)[0]
        return qual_name  # Return the function part if not as_view()
    return None


# --- AST Parsing for URLs ---


class UrlPatternVisitor(ast.NodeVisitor):
    def __init__(self, current_module_path: str):
        self.patterns = []  # List to store (type, value, view_ref_ast or include_str)
        self.current_module_path = current_module_path
        self.current_imports = {}  # alias -> full_path (e.g., 'views' -> 'polls.views')
        super().__init__()

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            self.current_imports[alias.asname or alias.name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        module_base = node.module or ""
        if node.level > 0:  # Relative import
            # Simplistic relative path handling (assuming '.' means current package)
            # A robust solution needs proper package structure analysis
            module_parts = self.current_module_path.split(".")
            current_package = ".".join(module_parts[:-1])
            if node.level == 1:
                module_base = (
                    f"{current_package}.{module_base}"
                    if module_base
                    else current_package
                )
            else:  # Higher levels not fully handled here
                print(f"Warning: Relative import level {node.level} not fully handled.")
                module_base = f"{current_package}.{module_base}"  # Approximation

        for alias in node.names:
            self.current_imports[alias.asname or alias.name] = (
                f"{module_base}.{alias.name}"
            )
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        # Only interested in assignments to 'urlpatterns'
        if (
            len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "urlpatterns"
        ):
            # Assuming the value is a list
            if isinstance(node.value, ast.List):
                for element in node.value.elts:
                    if isinstance(element, ast.Call):
                        func_name_node = element.func
                        func_name = get_full_qual_name(func_name_node)

                        if func_name and (
                            func_name.endswith("path") or func_name.endswith("re_path")
                        ):
                            if len(element.args) >= 2:
                                route_arg = element.args[0]
                                view_arg_node = element.args[1]  # This is an AST node

                                url_pattern_prefix = (
                                    ast.literal_eval(route_arg)
                                    if isinstance(
                                        route_arg, (ast.Constant, ast.Str, ast.Bytes)
                                    )
                                    else repr(ast.dump(route_arg))
                                )

                                # Check if view_arg_node is a call to include()
                                if isinstance(view_arg_node, ast.Call):
                                    view_func_name = get_full_qual_name(
                                        view_arg_node.func
                                    )
                                    # Resolve include if it was imported e.g. from django.urls import include
                                    resolved_view_func_name = (
                                        resolve_view_fqn(view_func_name, self)
                                        or view_func_name
                                    )

                                    if resolved_view_func_name and (
                                        resolved_view_func_name == "include"
                                        or resolved_view_func_name.endswith(".include")
                                    ):
                                        if len(view_arg_node.args) >= 1:
                                            include_module_arg = view_arg_node.args[0]
                                            include_module_str = (
                                                ast.literal_eval(include_module_arg)
                                                if isinstance(
                                                    include_module_arg,
                                                    (ast.Constant, ast.Str, ast.Bytes),
                                                )
                                                else repr(ast.dump(include_module_arg))
                                            )
                                            self.patterns.append(
                                                (
                                                    "include",
                                                    url_pattern_prefix,
                                                    include_module_str,
                                                )
                                            )
                                            continue  # Skip treating this as a direct path-to-view

                                # If not an include() call, process as a direct view reference
                                view_ref_str = get_full_qual_name(view_arg_node)
                                self.patterns.append(
                                    ("path", url_pattern_prefix, view_ref_str)
                                )

                        elif func_name and func_name.endswith(
                            "include"
                        ):  # For top-level include in urlpatterns
                            if len(element.args) >= 1:
                                include_arg = element.args[0]
                                include_module_str = (
                                    ast.literal_eval(include_arg)
                                    if isinstance(
                                        include_arg, (ast.Constant, ast.Str, ast.Bytes)
                                    )
                                    else repr(ast.dump(include_arg))
                                )
                                # For a top-level include, the prefix is effectively empty or root
                                self.patterns.append(
                                    ("include", "", include_module_str)
                                )
        self.generic_visit(node)


def resolve_view_fqn(view_ref_str: str, visitor: UrlPatternVisitor) -> Optional[str]:
    """Resolves view reference string using captured imports."""
    if not view_ref_str:
        return None

    parts = view_ref_str.split(".", 1)
    first_part = parts[0]
    rest_part = f".{parts[1]}" if len(parts) > 1 else ""

    # Check if the first part is an alias from imports
    if first_part in visitor.current_imports:
        base_module = visitor.current_imports[first_part]
        # Handle cases like 'from . import views' -> 'polls.views'
        if base_module.startswith("."):  # Still relative after import processing
            # Basic handling - assumes '.' is the current package
            current_package = ".".join(visitor.current_module_path.split(".")[:-1])
            base_module = f"{current_package}{base_module}"

        return f"{base_module}{rest_part}"
    else:
        # Assume it's relative to the current module if not imported explicitly
        # This is a simplification!
        current_package = ".".join(visitor.current_module_path.split(".")[:-1])
        if current_package:
            return f"{current_package}.{view_ref_str}"
        else:  # Likely a direct import or builtin? Risky guess.
            return view_ref_str


def process_urls(
    graph, project_root, urlconf_module, processed_modules, current_url_prefix=""
):
    """Recursively parses Django URL patterns and adds them to the graph."""
    if urlconf_module in processed_modules:
        return

    print(
        f"Processing URLConf: {urlconf_module} (prefix: '/{current_url_prefix.strip('/')}')"
    )
    processed_modules.add(urlconf_module)

    file_path = module_to_path(urlconf_module, project_root)
    if not file_path:
        print(f"  Skipping: Could not find file for module {urlconf_module}")
        return

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()
        tree = ast.parse(content, filename=file_path)

        visitor = UrlPatternVisitor(current_module_path=urlconf_module)
        visitor.visit(tree)

        for pattern_type, pattern_segment, target in visitor.patterns:
            # pattern_segment is the URL part from this specific path() or include() line
            # target is either the view_ref_str or include_module_str

            if pattern_type == "path":
                # Normalize the segment: remove leading/trailing slashes for consistent joining
                norm_segment = pattern_segment.strip("/")

                # Construct the full URL pattern
                full_url_pattern = "/".join(
                    filter(None, [current_url_prefix.strip("/"), norm_segment])
                )
                url_node_id = f"URL:/{full_url_pattern}"

                # Add a node representing this URL endpoint
                if url_node_id not in graph:
                    graph.add_node(
                        url_node_id,
                        node_type="django_url",
                        description=f"Django URL: /{full_url_pattern}",
                    )
                    print(f"  Added URL node: {url_node_id}")

                # Resolve the target view referenced in the url pattern
                view_node_id = (
                    target  # This should be the 'module.name' string for the view
                )

                # Add an edge from URL to view
                if view_node_id in graph:
                    graph.add_edge(url_node_id, view_node_id)
                    print(f"  Added URL->View edge: {url_node_id} -> {view_node_id}")

                # Add edges from the URL to all middleware that would process this request
                for middleware in COMMON_MIDDLEWARE:
                    for method in [
                        "process_request",
                        "process_view",
                        "process_response",
                        "process_exception",
                    ]:
                        middleware_method = f"{middleware}.{method}"
                        if middleware_method in graph:
                            # Add edge from view to middleware.process_response/process_exception
                            if method in ["process_response", "process_exception"]:
                                if view_node_id in graph:
                                    graph.add_edge(view_node_id, middleware_method)
                            # Add edge from middleware.process_view to view
                            elif method == "process_view":
                                graph.add_edge(middleware_method, view_node_id)

                            # For process_request, we'll chain them together separately

            elif pattern_type == "include":
                # This is a nested URLconf - recursively process it
                include_module = (
                    target  # This should be the included module path string
                )
                # Use the current pattern segment as a prefix for included URL patterns
                include_prefix = "/".join(
                    filter(
                        None,
                        [current_url_prefix.strip("/"), pattern_segment.strip("/")],
                    )
                )
                process_urls(
                    graph,
                    project_root,
                    include_module,
                    processed_modules,
                    include_prefix,
                )

    except Exception as e:
        print(f"  Error processing URLconf {urlconf_module}: {str(e)}")
        import traceback

        traceback.print_exc()


# --- AST Parsing for Settings (Middleware) ---


class SettingsVisitor(ast.NodeVisitor):
    def __init__(self):
        self.middleware_list = None
        super().__init__()

    def visit_Assign(self, node: ast.Assign):
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id == "MIDDLEWARE":
                if isinstance(node.value, (ast.List, ast.Tuple)):
                    self.middleware_list = []
                    for elt in node.value.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            self.middleware_list.append(elt.value)
                        elif isinstance(elt, ast.Str):  # Python < 3.8
                            self.middleware_list.append(elt.s)
                    # Stop searching further if MIDDLEWARE is found and parsed
                    return
        self.generic_visit(node)


STANDARD_MIDDLEWARE_METHODS = [
    "__init__",  # Called once when the server starts
    "__call__",  # For ASGI/async or new style sync middleware
    "process_request",
    "process_view",
    "process_response",
    "process_exception",
]


def add_node_if_not_exists(
    graph, node_id, node_type, label=None, origin="added_by_script"
):
    if not graph.has_node(node_id):
        actual_label = label if label else node_id
        graph.add_node(node_id, type=node_type, label=actual_label, origin=origin)
        return True  # Node was added
    # If node exists, we can optionally update its attributes or check origin
    # For now, just indicate it wasn't newly added by this call
    if (
        "type" not in graph.nodes[node_id]
    ):  # Ensure existing nodes get a type if missing
        graph.nodes[node_id]["type"] = node_type
    if "label" not in graph.nodes[node_id]:
        graph.nodes[node_id]["label"] = label if label else node_id
    return False  # Node already existed


def process_middleware(graph, project_root, settings_module_name):
    """Parses Django Middleware settings and attempts to integrate them into the graph."""
    print(f"Processing Middleware from {settings_module_name}...")

    settings_file_path = module_to_path(settings_module_name, project_root)
    if not settings_file_path:
        print(
            f"  Skipping middleware: Could not find settings file for {settings_module_name}"
        )
        return

    middleware_class_fqns = []
    try:
        with open(settings_file_path, "r", encoding="utf-8") as f:
            content = f.read()
        settings_tree = ast.parse(content, filename=settings_file_path)
        visitor = SettingsVisitor()
        visitor.visit(settings_tree)
        if visitor.middleware_list:
            middleware_class_fqns = visitor.middleware_list
            print(f"  Found {len(middleware_class_fqns)} middleware entries.")
        else:
            print("  No MIDDLEWARE list found in settings.")
            return
    except Exception as e:
        print(f"  Error parsing settings file {settings_file_path}: {e}")
        return

    if not middleware_class_fqns:
        return

    # Store FQNs of methods for each middleware
    middleware_details = []
    for mw_class_fqn in middleware_class_fqns:
        details = {"class_fqn": mw_class_fqn, "methods": {}}
        for method_name in STANDARD_MIDDLEWARE_METHODS:
            method_fqn = f"{mw_class_fqn}.{method_name}"
            details["methods"][method_name] = method_fqn
            # Add node for the middleware method itself
            add_node_if_not_exists(
                graph, method_fqn, "middleware_method", label=method_fqn.split(".")[-1]
            )
        middleware_details.append(details)

    # Connect middleware method sequences (request, view, response, exception)
    for i in range(len(middleware_details) - 1):
        mw1_methods = middleware_details[i]["methods"]
        mw2_methods = middleware_details[i + 1]["methods"]

        # process_request: mw1.process_request -> mw2.process_request
        if "process_request" in mw1_methods and "process_request" in mw2_methods:
            graph.add_edge(
                mw1_methods["process_request"],
                mw2_methods["process_request"],
                type="middleware_flow",
                label="next_request_handler",
            )

        # process_view: mw1.process_view -> mw2.process_view
        if "process_view" in mw1_methods and "process_view" in mw2_methods:
            graph.add_edge(
                mw1_methods["process_view"],
                mw2_methods["process_view"],
                type="middleware_flow",
                label="next_view_handler",
            )

    for i in range(
        len(middleware_details) - 1, 0, -1
    ):  # Iterate in reverse for response/exception
        mw_current_methods = middleware_details[i]["methods"]
        mw_prev_methods = middleware_details[i - 1]["methods"]

        # process_response: mw_current.process_response -> mw_prev.process_response
        if (
            "process_response" in mw_current_methods
            and "process_response" in mw_prev_methods
        ):
            graph.add_edge(
                mw_current_methods["process_response"],
                mw_prev_methods["process_response"],
                type="middleware_flow",
                label="prev_response_handler",
            )

        # process_exception: mw_current.process_exception -> mw_prev.process_exception
        if (
            "process_exception" in mw_current_methods
            and "process_exception" in mw_prev_methods
        ):
            graph.add_edge(
                mw_current_methods["process_exception"],
                mw_prev_methods["process_exception"],
                type="middleware_flow",
                label="prev_exception_handler",
            )

    print("  Finished processing middleware method sequences.")

    # --- Connect views to the middleware chain ---
    view_node_fqns = {
        target
        for _, target, attr in graph.edges(data=True)
        if attr.get("type") == "django_route"
    }
    if not view_node_fqns:
        print("  No view nodes found to connect to middleware chain.")
        return

    print(f"  Connecting {len(view_node_fqns)} view(s) to middleware chain...")

    if (
        not middleware_details
    ):  # Should not happen if middleware_class_fqns was populated
        return

    # Determine key connection points in the middleware chain
    first_mw_methods = middleware_details[0]["methods"]
    last_mw_methods = middleware_details[-1]["methods"]

    entry_to_views = last_mw_methods.get(
        "process_request"
    )  # Default entry point before view
    # If there's a process_view chain, the last process_view is the one just before the view
    # We will connect end of process_request chain to start of process_view chain,
    # and then end of process_view chain to the view itself.

    last_pr_node = last_mw_methods.get("process_request")
    first_pv_node = first_mw_methods.get("process_view")
    last_pv_node = last_mw_methods.get("process_view")

    actual_entry_to_views_node = last_pr_node  # Default to last process_request

    if graph.has_node(last_pr_node) and graph.has_node(first_pv_node):
        # Check if there is any process_view method in the first middleware
        # This is a proxy for "is there a process_view chain?"
        graph.add_edge(
            last_pr_node,
            first_pv_node,
            type="middleware_flow",
            label="request_to_view_chain_start",
        )
        if graph.has_node(last_pv_node):
            actual_entry_to_views_node = (
                last_pv_node  # Actual entry to view is via last process_view
            )

    exit_from_views_response = last_mw_methods.get("process_response")
    exit_from_views_exception = last_mw_methods.get("process_exception")

    for view_fqn in view_node_fqns:
        if not graph.has_node(view_fqn):
            continue

        if graph.has_node(actual_entry_to_views_node):
            graph.add_edge(
                actual_entry_to_views_node,
                view_fqn,
                type="middleware_to_view_flow",
                label="calls_view",
            )

        if graph.has_node(exit_from_views_response):
            graph.add_edge(
                view_fqn,
                exit_from_views_response,
                type="view_to_middleware_flow",
                label="returns_response",
            )

        if graph.has_node(exit_from_views_exception):
            graph.add_edge(
                view_fqn,
                exit_from_views_exception,
                type="view_to_middleware_flow",
                label="raises_exception",
            )

    print("  Finished connecting views to middleware chain.")


# --- AST Parsing for View Details (HTTP Methods, Auth) ---

HTTP_METHODS_LOWER = [
    "get",
    "post",
    "put",
    "delete",
    "patch",
    "head",
    "options",
    "trace",
]


class ViewDetailVisitor(ast.NodeVisitor):
    def __init__(self, is_class_member=False):
        self.details = {
            "http_methods": [],
            "login_required": False,
            "permissions_required": [],
            "permissions_source": None,  # For dynamic permission sources
            "user_passes_tests": [],
            "user_passes_tests_source": None,  # For dynamic test func sources
        }
        self.class_attributes = {}
        self.is_class_member = (
            is_class_member  # Is this visitor instance for a method within a class?
        )
        self.current_class_node = None  # To access class context for methods
        super().__init__()

    def _parse_decorator_arg(self, arg_node):
        if isinstance(arg_node, ast.Constant) and isinstance(arg_node.value, str):
            return arg_node.value
        elif isinstance(arg_node, ast.Str):
            return arg_node.s
        elif isinstance(arg_node, ast.Name):
            return arg_node.id
        elif isinstance(arg_node, ast.Attribute):  # e.g. self.get_permission_required
            return get_full_qual_name(arg_node)
        elif isinstance(arg_node, ast.Call):  # e.g. self.get_permission_required()
            return get_full_qual_name(arg_node.func) + "()"
        elif isinstance(arg_node, (ast.Tuple, ast.List)):
            perms = []
            for elt in arg_node.elts:
                perm = self._parse_decorator_arg(elt)
                if perm:
                    perms.append(perm)
            return perms
        return None

    def _process_decorators(self, decorator_list):
        for decorator in decorator_list:
            deco_name = get_full_qual_name(
                decorator.func if isinstance(decorator, ast.Call) else decorator
            )
            if not deco_name:
                continue

            if deco_name.endswith("login_required"):
                self.details["login_required"] = True
            elif deco_name.endswith("permission_required"):
                if isinstance(decorator, ast.Call) and decorator.args:
                    perm_arg_node = decorator.args[0]
                    perm_arg = self._parse_decorator_arg(perm_arg_node)
                    if isinstance(perm_arg, list):
                        self.details["permissions_required"].extend(
                            p for p in perm_arg if isinstance(p, str)
                        )
                        if any(not isinstance(p, str) for p in perm_arg):
                            self.details["permissions_source"] = self.details.get(
                                "permissions_source", []
                            ) + [p for p in perm_arg if not isinstance(p, str)]
                    elif isinstance(perm_arg, str):
                        self.details["permissions_required"].append(perm_arg)
                    else:  # Dynamic source
                        self.details["permissions_source"] = perm_arg
            elif deco_name.endswith("user_passes_test"):
                if isinstance(decorator, ast.Call) and decorator.args:
                    test_func_arg_node = decorator.args[0]
                    test_func_name = self._parse_decorator_arg(test_func_arg_node)
                    if isinstance(test_func_name, str):
                        self.details["user_passes_tests"].append(test_func_name)
                    else:
                        self.details["user_passes_tests_source"] = test_func_name

    def visit_FunctionDef(self, node: ast.FunctionDef):
        # If this function is a method in a CBV and its name is an HTTP verb
        if self.is_class_member and node.name.lower() in HTTP_METHODS_LOWER:
            self.details["http_methods"].append(node.name.upper())

        self._process_decorators(node.decorator_list)

        # If it's a standalone function (potential FBV) or not an HTTP verb method,
        # try to find request.method checks for HTTP methods
        if not self.is_class_member or node.name.lower() not in HTTP_METHODS_LOWER:
            fbv_methods = set()
            # Check direct statements in the body and inside the first level of If statements
            statements_to_check = []
            if isinstance(node.body, list):  # Ensure body is a list of statements
                statements_to_check.extend(node.body)
                for stmt in node.body:
                    if isinstance(stmt, ast.If) and isinstance(stmt.body, list):
                        statements_to_check.extend(stmt.body)
                        # Optionally check orelse too
                        # if stmt.orelse and isinstance(stmt.orelse, list): \
                        #    statements_to_check.extend(stmt.orelse)\n\n            for stmt in statements_to_check:\n                comparison_node = None\n                # Focus the check on Compare nodes potentially directly used in If or assignments\n                if isinstance(stmt, ast.If) and isinstance(stmt.test, ast.Compare):\n                    comparison_node = stmt.test\n                elif isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Compare):\n                     comparison_node = stmt.value # Less likely pattern\n                elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Compare):\n                     comparison_node = stmt.value # Less likely pattern\n                elif isinstance(stmt, ast.Compare): # Direct comparison not in an if? Unlikely\n                     comparison_node = stmt\n                else:\n                    continue # Skip other statement types\n\n                if comparison_node:\n                    # Now check if this comparison_node is request.method == 'METHOD'\n                    is_request_method_check = (\n                        isinstance(comparison_node.left, ast.Attribute) and \n                        isinstance(comparison_node.left.value, ast.Name) and \n                        comparison_node.left.value.id == 'request' and \n                        comparison_node.left.attr == 'method'\n                    )\n                    if is_request_method_check:\n                        # Check for == 'STRING'\n                        is_equality_to_string = (\n                            len(comparison_node.ops) == 1 and isinstance(comparison_node.ops[0], ast.Eq) and \n                            len(comparison_node.comparators) == 1 and isinstance(comparison_node.comparators[0], ast.Constant) and \n                            isinstance(comparison_node.comparators[0].value, str)\n                        )\n                        if is_equality_to_string:\n                            method_val = comparison_node.comparators[0].value.upper()\n                            if method_val in HTTP_METHODS_LOWER_UPPER_SET:\n                                fbv_methods.add(method_val)\n\n            if fbv_methods:\n                self.details[\"http_methods\"].extend(sorted(list(fbv_methods)))\n                self.details[\"http_methods\"] = sorted(list(set(self.details[\"http_methods\"])))\n\n        # No generic_visit(node) here\n\n    # ... (rest of ViewDetailVisitor and the script) ...\n

    def visit_ClassDef(self, node: ast.ClassDef):
        self.current_class_node = node  # Keep track of current class context
        self._process_decorators(node.decorator_list)  # Class decorators

        # Check for mixins
        found_perm_mixin = False
        for base_node in node.bases:
            base_name = get_full_qual_name(base_node)
            if base_name:
                if base_name.endswith("LoginRequiredMixin"):
                    self.details["login_required"] = True
                elif base_name.endswith("PermissionRequiredMixin"):
                    found_perm_mixin = True
                elif base_name.endswith("UserPassesTestMixin"):
                    # Look for test_func attribute or get_test_func method
                    test_func_name_attr = self._get_class_attribute_value(
                        node, "test_func"
                    )
                    if test_func_name_attr:
                        if isinstance(test_func_name_attr, str):
                            self.details["user_passes_tests"].append(
                                test_func_name_attr
                            )
                        else:
                            self.details["user_passes_tests_source"] = (
                                test_func_name_attr
                            )

        # Process class attributes (like permission_required)
        for item in node.body:
            if isinstance(item, ast.Assign):
                for target in item.targets:
                    if isinstance(target, ast.Name):
                        attr_name = target.id
                        attr_value_node = item.value
                        if attr_name == "permission_required":
                            perm_val = self._parse_decorator_arg(
                                attr_value_node
                            )  # Re-use helper
                            if isinstance(perm_val, list):
                                self.class_attributes["permission_required"] = [
                                    p for p in perm_val if isinstance(p, str)
                                ]
                                if any(not isinstance(p, str) for p in perm_val):
                                    self.class_attributes[
                                        "permission_required_source"
                                    ] = [p for p in perm_val if not isinstance(p, str)]
                            elif isinstance(perm_val, str):
                                self.class_attributes["permission_required"] = [
                                    perm_val
                                ]
                            else:
                                self.class_attributes["permission_required_source"] = (
                                    perm_val
                                )
                        elif (
                            attr_name == "test_func"
                            and not self.details["user_passes_tests"]
                            and not self.details["user_passes_tests_source"]
                        ):
                            # If UserPassesTestMixin wasn't found via base class but test_func attr exists
                            test_f_val = self._parse_decorator_arg(attr_value_node)
                            if isinstance(test_f_val, str):
                                self.details["user_passes_tests"].append(test_f_val)
                            else:
                                self.details["user_passes_tests_source"] = test_f_val

        if found_perm_mixin and self.class_attributes.get("permission_required"):
            self.details["permissions_required"].extend(
                self.class_attributes["permission_required"]
            )
        if found_perm_mixin and self.class_attributes.get("permission_required_source"):
            self.details["permissions_source"] = self.class_attributes[
                "permission_required_source"
            ]

        # Visit methods within the class
        self.is_class_member = True  # Set context for method visits
        for item in node.body:
            if isinstance(item, ast.FunctionDef):
                # Create a new visitor for each method to get clean details, then merge
                method_visitor = ViewDetailVisitor(is_class_member=True)
                method_visitor.current_class_node = node
                method_visitor.visit(item)
                self.details["http_methods"].extend(
                    method_visitor.details["http_methods"]
                )
                self.details["login_required"] = (
                    self.details["login_required"]
                    or method_visitor.details["login_required"]
                )
                self.details["permissions_required"].extend(
                    method_visitor.details["permissions_required"]
                )
                if method_visitor.details.get("permissions_source"):
                    self.details["permissions_source"] = self.details.get(
                        "permissions_source", []
                    )
                    if isinstance(method_visitor.details["permissions_source"], list):
                        self.details["permissions_source"].extend(
                            method_visitor.details["permissions_source"]
                        )
                    else:
                        self.details["permissions_source"].append(
                            method_visitor.details["permissions_source"]
                        )
                self.details["user_passes_tests"].extend(
                    method_visitor.details["user_passes_tests"]
                )
                if method_visitor.details.get("user_passes_tests_source"):
                    self.details["user_passes_tests_source"] = self.details.get(
                        "user_passes_tests_source", []
                    )
                    if isinstance(
                        method_visitor.details["user_passes_tests_source"], list
                    ):
                        self.details["user_passes_tests_source"].extend(
                            method_visitor.details["user_passes_tests_source"]
                        )
                    else:
                        self.details["user_passes_tests_source"].append(
                            method_visitor.details["user_passes_tests_source"]
                        )

        self.details["http_methods"] = sorted(list(set(self.details["http_methods"])))
        self.details["permissions_required"] = sorted(
            list(set(self.details["permissions_required"]))
        )
        self.details["user_passes_tests"] = sorted(
            list(set(self.details["user_passes_tests"]))
        )
        if isinstance(self.details.get("permissions_source"), list):
            self.details["permissions_source"] = sorted(
                list(set(self.details["permissions_source"]))
            )
        if isinstance(self.details.get("user_passes_tests_source"), list):
            self.details["user_passes_tests_source"] = sorted(
                list(set(self.details["user_passes_tests_source"]))
            )
        self.current_class_node = None  # Reset context
        self.is_class_member = False

    def _get_class_attribute_value(self, class_node, attr_name):
        """Helper to find a simple string/name value of a class attribute."""
        for item in class_node.body:
            if isinstance(item, ast.Assign):
                for target in item.targets:
                    if isinstance(target, ast.Name) and target.id == attr_name:
                        return self._parse_decorator_arg(item.value)
        return None


# Need to define HTTP_METHODS_LOWER_UPPER_SET used in ViewDetailVisitor
HTTP_METHODS_LOWER_UPPER_SET = {m.upper() for m in HTTP_METHODS_LOWER}


# Updated extract_view_details function
def extract_view_details(view_fqn: str, project_root: str) -> dict:
    """Extracts HTTP methods and auth details from a view (FBV or CBV) using AST parsing."""
    details = {}
    is_class = False

    try:
        module_name, node_name = view_fqn.rsplit(".", 1)
    except ValueError:
        return {}  # Not a full FQN

    file_path = module_to_path(module_name, project_root)
    if not file_path:
        return {}

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()
        tree = ast.parse(content, filename=file_path)

        target_node = None
        # Find the specific function or class node
        for ast_node in tree.body:
            if isinstance(ast_node, ast.FunctionDef) and ast_node.name == node_name:
                target_node = ast_node
                is_class = False
                break
            elif isinstance(ast_node, ast.ClassDef) and ast_node.name == node_name:
                target_node = ast_node
                is_class = True
                break

        if target_node:
            # Initialize visitor based on whether it's a class or function
            visitor = ViewDetailVisitor(
                is_class_member=False
            )  # Top-level visit is never a class member initially
            visitor.visit(target_node)  # Visit only the target function or class
            details = visitor.details

            # Apply GCBV HTTP Method Heuristics if no methods found by visitor
            # (Visitor now handles methods defined directly in CBVs)
            if is_class and not details.get("http_methods"):
                if view_fqn.startswith("django.views.generic"):
                    if node_name in [
                        "ListView",
                        "DetailView",
                        "TemplateView",
                        "RedirectView",
                    ]:
                        details["http_methods"] = ["GET"]
                    elif node_name in [
                        "FormView",
                        "CreateView",
                        "UpdateView",
                        "DeleteView",
                    ]:
                        details["http_methods"] = ["GET", "POST"]

        # Clean up empty/default values for better readability
        final_details = {}
        if details.get("http_methods"):
            final_details["http_methods"] = details["http_methods"]
        if details.get("login_required"):
            final_details["login_required"] = True
        if details.get("permissions_required"):
            final_details["permissions_required"] = details["permissions_required"]
        if details.get("permissions_source"):
            final_details["permissions_source"] = details["permissions_source"]
        if details.get("user_passes_tests"):
            final_details["user_passes_tests"] = details["user_passes_tests"]
        if details.get("user_passes_tests_source"):
            final_details["user_passes_tests_source"] = details[
                "user_passes_tests_source"
            ]

        return final_details

    except FileNotFoundError:
        # print(f"  Debug: File not found at {file_path} for view {view_fqn}")
        return {}
    except SyntaxError as e:
        print(f"  Warning: Syntax error parsing {file_path} for view {view_fqn}: {e}")
        return {}
    except Exception as e:
        print(
            f"  Warning: Error extracting details for {view_fqn} from {file_path}: {e}"
        )
        return {}


# --- AST Parsing for Django Models and DB Tables ---


class ModelVisitor(ast.NodeVisitor):
    def __init__(self, module_path: str):
        self.module_path = module_path  # e.g., polls.models
        self.models_found = {}  # FQN -> table_name
        self.current_imports = (
            {}
        )  # Keep track of imports like 'from django.db import models'
        super().__init__()

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            self.current_imports[alias.asname or alias.name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        module_base = node.module or ""
        if node.level > 0:  # Simplistic relative import handling
            module_parts = self.module_path.split(".")
            current_package = ".".join(module_parts[:-1])
            if node.level == 1:
                module_base = (
                    f"{current_package}.{module_base}"
                    if module_base
                    else current_package
                )
            else:
                module_base = f"{current_package}.{module_base}"  # Approximation

        for alias in node.names:
            self.current_imports[alias.asname or alias.name] = (
                f"{module_base}.{alias.name}"
            )
        self.generic_visit(node)

    def is_model_subclass(self, node: ast.ClassDef) -> bool:
        """Check if a class node inherits from models.Model."""
        # TODO: This is basic - doesn't handle complex inheritance or aliased imports perfectly
        for base_node in node.bases:
            base_name = get_full_qual_name(base_node)
            if base_name:
                # Resolve alias if possible
                parts = base_name.split(".", 1)
                resolved_base = self.current_imports.get(parts[0], parts[0])
                if len(parts) > 1:
                    resolved_base = f"{resolved_base}.{parts[1]}"

                if (
                    resolved_base == "django.db.models.Model"
                    or resolved_base == "models.Model"
                ):
                    # Need to confirm 'models' actually refers to 'django.db.models'
                    if resolved_base == "models.Model":
                        if self.current_imports.get("models") == "django.db.models":
                            return True
                    else:
                        return True
        return False

    def get_meta_db_table(self, node: ast.ClassDef) -> Optional[str]:
        """Find db_table in the inner Meta class, if defined."""
        for item in node.body:
            if isinstance(item, ast.ClassDef) and item.name == "Meta":
                for meta_item in item.body:
                    if isinstance(meta_item, ast.Assign):
                        for target in meta_item.targets:
                            if isinstance(target, ast.Name) and target.id == "db_table":
                                if isinstance(
                                    meta_item.value, ast.Constant
                                ) and isinstance(meta_item.value.value, str):
                                    return meta_item.value.value
                                elif isinstance(
                                    meta_item.value, ast.Str
                                ):  # Python < 3.8
                                    return meta_item.value.s
        return None

    def visit_ClassDef(self, node: ast.ClassDef):
        if self.is_model_subclass(node):
            model_name = node.name
            model_fqn = f"{self.module_path}.{model_name}"

            # Determine table name
            db_table = self.get_meta_db_table(node)
            if not db_table:
                # Default table name: applabel_modelname (lowercase)
                # Infer app_label from module_path (e.g., polls.models -> polls)
                app_label = self.module_path.split(".")[0]
                db_table = f"{app_label}_{model_name.lower()}"

            self.models_found[model_fqn] = db_table
            # print(f"    Found Model: {model_fqn} -> Table: {db_table}")

        # Continue visiting nested classes if any (though not typical for models)
        self.generic_visit(node)


# --- AST Parsing for ORM Call Sites ---


class OrmCallFinderVisitor(ast.NodeVisitor):
    """Finds ORM call sites like Model.objects.* or instance.save()/delete() within a function/method body."""

    def __init__(self, model_fqns: set):
        self.model_fqns = (
            model_fqns  # Set of known model FQNs (e.g., {'polls.models.Question'})
        )
        self.orm_calls_found = (
            {}
        )  # model_fqn -> set of methods ('filter', 'save', 'get', 'raw_sql')
        self.current_imports = {}  # Track local imports/aliases if needed
        super().__init__()

    # Add visit_Import and visit_ImportFrom if needed to resolve aliases used in ORM calls
    # For simplicity, we'll initially assume FQNs or common patterns

    def visit_Call(self, node: ast.Call):
        # Check for Model.objects.method()
        if isinstance(node.func, ast.Attribute):  # method name
            method_name = node.func.attr
            if isinstance(node.func.value, ast.Attribute):  # .objects
                objects_attr = node.func.value.attr
                if objects_attr == "objects":
                    if isinstance(
                        node.func.value.value, ast.Attribute
                    ):  # Model Name (potentially with module)
                        # Try to reconstruct FQN of the model
                        # This part is tricky and might need import resolution
                        potential_model_node = node.func.value.value
                        model_fqn = get_full_qual_name(
                            potential_model_node
                        )  # Use helper
                        if model_fqn in self.model_fqns:
                            if model_fqn not in self.orm_calls_found:
                                self.orm_calls_found[model_fqn] = set()
                            self.orm_calls_found[model_fqn].add(method_name)
                    elif isinstance(
                        node.func.value.value, ast.Name
                    ):  # Model Name directly
                        # Needs import resolution to confirm it maps to a known model FQN
                        pass  # Skipping simple name resolution for now

            # Check for instance.save() or instance.delete()
            elif method_name in ["save", "delete"]:
                # We don't know the type of the instance statically easily here.
                # We could make a broad assumption, or rely on the Jarvis graph edge
                # linking to Model.save/delete as the primary signal.
                pass

            # Check for connection.cursor().execute() - Raw SQL
            elif method_name == "execute" and isinstance(
                node.func.value, ast.Call
            ):  # cursor() call
                cursor_call = node.func.value
                if (
                    isinstance(cursor_call.func, ast.Attribute)
                    and cursor_call.func.attr == "cursor"
                ):  # cursor attr
                    connection_obj = (
                        cursor_call.func.value
                    )  # Should resolve to connection
                    # Check if connection_obj is likely django.db.connection
                    conn_name = get_full_qual_name(connection_obj)
                    # This check is basic, import aliasing could hide it
                    if conn_name == "connection" or conn_name == "django.db.connection":
                        # Found raw SQL execution
                        if "raw_sql" not in self.orm_calls_found:
                            self.orm_calls_found["raw_sql"] = set()
                        self.orm_calls_found["raw_sql"].add("execute")

        self.generic_visit(node)  # Visit arguments etc.


# --- Database Linking Function (Rewritten) ---


def find_model_classes(project_root):
    """
    Find Django model classes in the project.

    Returns:
        dict: A dictionary where keys are module paths and values are lists of
              (model_name, table_name, app_label) tuples
    """
    model_classes = {}

    # Find all models.py files
    model_files = []
    for root, dirs, files in os.walk(project_root):
        # Skip virtual environment directories
        if "venv" in dirs:
            dirs.remove("venv")
        if ".venv" in dirs:
            dirs.remove(".venv")

        if "models.py" in files:
            model_files.append(os.path.join(root, "models.py"))

    # Parse each models.py file to find model classes
    for model_file in model_files:
        rel_path = os.path.relpath(model_file, project_root)
        module_parts = os.path.splitext(rel_path)[0].split(os.path.sep)
        module_path = ".".join(module_parts)
        app_label = module_parts[0]  # Assume the app label is the first directory name

        try:
            with open(model_file, "r", encoding="utf-8") as f:
                content = f.read()

            # Parse the Python code
            tree = ast.parse(content)

            # Find classes that inherit from models.Model
            models_in_file = []
            for node in tree.body:
                if isinstance(node, ast.ClassDef):
                    # Check if this class inherits from models.Model
                    is_model = False
                    for base in node.bases:
                        if isinstance(base, ast.Attribute) and isinstance(
                            base.value, ast.Name
                        ):
                            if base.value.id == "models" and base.attr == "Model":
                                is_model = True
                                break

                    if is_model:
                        model_name = node.name
                        # Default Django convention: app_label_modelname
                        table_name = f"{app_label}_{model_name.lower()}"

                        # Look for Meta class with a custom db_table attribute
                        for class_item in node.body:
                            if (
                                isinstance(class_item, ast.ClassDef)
                                and class_item.name == "Meta"
                            ):
                                for meta_item in class_item.body:
                                    if isinstance(meta_item, ast.Assign):
                                        for target in meta_item.targets:
                                            if (
                                                isinstance(target, ast.Name)
                                                and target.id == "db_table"
                                            ):
                                                if isinstance(meta_item.value, ast.Str):
                                                    table_name = meta_item.value.s

                        models_in_file.append((model_name, table_name, app_label))

            if models_in_file:
                model_classes[module_path] = models_in_file

        except Exception as e:
            print(f"Error parsing {model_file}: {e}")

    return model_classes


def process_database_links(graph, project_root):
    """Analyze models in the project and add database table nodes, linking them to ORM operations."""
    print("Processing database links...")

    # Step 1: Find Django model classes
    model_classes = find_model_classes(project_root)
    print(f"Found {len(model_classes)} Django model classes")

    # Step 2: Create a node for each database table
    for model_path, model_classes_in_file in model_classes.items():
        for model_name, table_name, app_label in model_classes_in_file:
            table_node_id = f"db_table:{table_name}"
            if table_node_id not in graph:
                graph.add_node(
                    table_node_id,
                    node_type="db_table",
                    description=f"Database table: {table_name} ({app_label})",
                    app=app_label,
                )
                print(f"  Added DB table node: {table_node_id}")

    # Step 3: Find potential callers of ORM operations
    # In this simple implementation, we'll look for methods on views that might use ORM
    caller_nodes = []
    for node in graph.nodes():
        # Focus on view functions and methods that likely use the ORM
        if isinstance(node, str) and (
            "views." in node or "ViewSet" in node or ".get_queryset" in node
        ):
            caller_nodes.append(node)

    print(
        f"  Identified {len(caller_nodes)} potential caller nodes to analyze for ORM calls."
    )

    # Step 4: For each caller, add edges to the tables they interact with
    edges_added = 0
    for caller_node in caller_nodes:
        # In a real implementation, you would analyze the AST of the caller's code
        # to determine which models it interacts with, using something like:
        # model_references = analyze_code_for_model_usage(caller_node, model_classes)

        # For this simplified example, we'll add a connection if the model name appears in the caller name
        for model_path, model_classes_in_file in model_classes.items():
            for model_name, table_name, app_label in model_classes_in_file:
                # Simple heuristic: if the model name appears in the caller name
                if model_name.lower() in caller_node.lower():
                    table_node_id = f"db_table:{table_name}"
                    if table_node_id in graph and not graph.has_edge(
                        caller_node, table_node_id
                    ):
                        graph.add_edge(
                            caller_node, table_node_id, relationship="orm_access"
                        )
                        edges_added += 1

    print(f"  Added {edges_added} links from Caller nodes to DB Table nodes.")


# --- Main Execution Block (Replacement) ---
if __name__ == "__main__":
    # Fix the project root to be an absolute path
    project_root = os.path.abspath(os.path.join(os.getcwd(), "vulnerable-django-app"))

    # --- Use the ORIGINAL Jarvis JSON file ---
    json_file_path = os.path.join(
        os.getcwd(), "output", "jarvis_vulnerable_django_app.json"
    )
    # --- Use the ORIGINAL augmented output file name ---
    output_gml_path = os.path.join(
        os.getcwd(), "output", "augmented_vulnerable_django_app.gml"
    )

    if not os.path.exists(json_file_path):
        print(f"Error: Input JSON file not found at {json_file_path}")
        exit(1)

    print(f"Loading graph from {json_file_path}...")
    print(f"Using project root: {project_root}")
    # Use the correct loading function
    graph = load_jarvis_graph(json_file_path)
    if not graph:
        print("Error loading graph.")
        exit(1)
    print(
        f"Loaded graph with {graph.number_of_nodes()} nodes and {graph.number_of_edges()} edges."
    )

    # Check URL files
    main_urls_path = os.path.join(project_root, "vuln_django", "urls.py")
    polls_urls_path = os.path.join(project_root, "polls", "urls.py")
    print(f"Main URLs file exists: {os.path.exists(main_urls_path)}")
    print(f"Polls URLs file exists: {os.path.exists(polls_urls_path)}")

    # Process URLs directly
    process_urls(graph, project_root, "vuln_django.urls", set())
    process_urls(graph, project_root, "polls.urls", set(), current_url_prefix="polls/")

    # Process middleware and database links
    process_middleware(graph, project_root, "vuln_django.settings")
    process_database_links(graph, project_root)

    # Save augmented graph using the correct function
    save_graph(graph, output_gml_path)

    print("Script finished.")
