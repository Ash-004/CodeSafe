import os
import logging
from typing import Dict, Any, List, Optional, Set, Tuple
import networkx as nx
from tree_sitter import Node, Tree

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

class WebFrameworkAnalyzer:
    """
    Analyzes web frameworks to expand the attack surface with implicit sources, sinks,
    and middleware security controls.
    
    Currently supports:
    - Django
    - Flask
    - FastAPI
    """
    
    def __init__(self, call_graph=None, ast_parser=None):
        """
        Initialize the web framework analyzer.
        
        Args:
            call_graph: The program call graph
            ast_parser: The AST parser for code analysis
        """
        self.call_graph = call_graph
        self.ast_parser = ast_parser
        self.framework = None
        self.framework_configs = {
            "django": self._get_django_config(),
            "flask": self._get_flask_config(),
            "fastapi": self._get_fastapi_config()
        }
    
    def analyze(self, call_graph: nx.DiGraph) -> nx.DiGraph:
        """
        Analyze the call graph to identify web framework usage and expand the attack surface.
        
        Args:
            call_graph: The program call graph
            
        Returns:
            nx.DiGraph: The enriched call graph with expanded attack surface
        """
        # Store the call graph
        self.call_graph = call_graph
        
        # Detect the framework used in the project
        self.framework = self._detect_framework()
        logger.info(f"Detected web framework: {self.framework}")
        
        if self.framework:
            # Get the appropriate configuration for the detected framework
            config = self.framework_configs.get(self.framework)
            
            if config:
                # Add implicit sources
                self._add_implicit_sources(config["sources"])
                
                # Add implicit sinks
                self._add_implicit_sinks(config["sinks"])
                
                # Add middleware nodes
                self._add_middleware_nodes(config["middleware"])
        
        return self.call_graph
    
    def _detect_framework(self) -> Optional[str]:
        """
        Detect which web framework is used in the project.
        
        Returns:
            str: The detected framework name or None if not detected
        """
        # Count imports of each framework
        framework_imports = {
            "django": 0,
            "flask": 0,
            "fastapi": 0
        }
        
        # Check for import patterns in the call graph nodes
        for node_id, node_data in self.call_graph.nodes(data=True):
            if "ast_node" not in node_data or not node_data["ast_node"]:
                continue
                
            ast_node = node_data["ast_node"]
            
            # Check if this is an import statement
            if ast_node.type == 'import_statement':
                import_text = self._extract_text(ast_node)
                
                # Count imports for each framework
                if 'django' in import_text:
                    framework_imports['django'] += 1
                elif 'flask' in import_text:
                    framework_imports['flask'] += 1
                elif 'fastapi' in import_text:
                    framework_imports['fastapi'] += 1
        
        # Find the most commonly imported framework
        max_imports = 0
        detected_framework = None
        
        for framework, count in framework_imports.items():
            if count > max_imports:
                max_imports = count
                detected_framework = framework
        
        # Check additional framework-specific patterns for confirmation
        if detected_framework == "django" and self._confirm_django_framework():
            return "django"
        elif detected_framework == "flask" and self._confirm_flask_framework():
            return "flask"
        elif detected_framework == "fastapi" and self._confirm_fastapi_framework():
            return "fastapi"
        
        # Fallback to most imported if no confirmation
        if max_imports > 0:
            return detected_framework
            
        return None
    
    def _confirm_django_framework(self) -> bool:
        """
        Confirm Django framework usage by looking for Django-specific patterns.
        
        Returns:
            bool: True if Django usage is confirmed, False otherwise
        """
        # Look for Django-specific files and patterns
        django_patterns = [
            'settings.py',
            'urls.py',
            'views.py',
            'models.py',
            'from django',
            'django.db.models',
            'django.views',
            'django.contrib'
        ]
        
        return self._check_framework_patterns(django_patterns)
    
    def _confirm_flask_framework(self) -> bool:
        """
        Confirm Flask framework usage by looking for Flask-specific patterns.
        
        Returns:
            bool: True if Flask usage is confirmed, False otherwise
        """
        # Look for Flask-specific patterns
        flask_patterns = [
            'from flask import',
            'Flask(__name__)',
            '@app.route',
            'flask.request',
            'render_template'
        ]
        
        return self._check_framework_patterns(flask_patterns)
    
    def _confirm_fastapi_framework(self) -> bool:
        """
        Confirm FastAPI framework usage by looking for FastAPI-specific patterns.
        
        Returns:
            bool: True if FastAPI usage is confirmed, False otherwise
        """
        # Look for FastAPI-specific patterns
        fastapi_patterns = [
            'from fastapi import',
            'FastAPI()',
            '@app.get',
            '@app.post',
            'from fastapi.responses'
        ]
        
        return self._check_framework_patterns(fastapi_patterns)
    
    def _check_framework_patterns(self, patterns: List[str]) -> bool:
        """
        Check for framework-specific patterns in the call graph nodes.
        
        Args:
            patterns: List of framework-specific patterns to check
            
        Returns:
            bool: True if any pattern is found, False otherwise
        """
        for node_id, node_data in self.call_graph.nodes(data=True):
            # Check file path for specific files
            if "file_path" in node_data:
                file_path = node_data["file_path"]
                for pattern in patterns:
                    if pattern in os.path.basename(file_path):
                        return True
            
            # Check AST nodes for import patterns
            if "ast_node" in node_data and node_data["ast_node"]:
                ast_node = node_data["ast_node"]
                node_text = self._extract_text(ast_node)
                
                for pattern in patterns:
                    if pattern in node_text:
                        return True
        
        return False
    
    def _extract_text(self, node: Node) -> str:
        """
        Extract the text content of an AST node.
        
        Args:
            node: The AST node
            
        Returns:
            str: The text content of the node
        """
        if not node:
            return ""
        
        # Simplified implementation that just returns the text
        return node.text.decode('utf-8') if hasattr(node, 'text') else ""
    
    def _get_django_config(self) -> Dict[str, Any]:
        """
        Get the Django-specific configuration for attack surface expansion.
        
        Returns:
            Dict containing Django sources, sinks, and middleware information
        """
        return {
            "sources": [
                {
                    "name": "request.GET",
                    "type": "user_input",
                    "description": "Django GET query parameters"
                },
                {
                    "name": "request.POST",
                    "type": "user_input",
                    "description": "Django POST form data"
                },
                {
                    "name": "request.POST.getlist",
                    "type": "user_input",
                    "description": "Django POST form data as list"
                },
                {
                    "name": "request.FILES",
                    "type": "user_input",
                    "description": "Django file uploads"
                },
                {
                    "name": "request.COOKIES",
                    "type": "user_input",
                    "description": "Django cookie data"
                },
                {
                    "name": "request.META",
                    "type": "user_input",
                    "description": "Django HTTP headers and environment"
                },
                {
                    "name": "request.body",
                    "type": "user_input",
                    "description": "Django raw request body"
                },
                {
                    "name": "request.data",
                    "type": "user_input",
                    "description": "Django REST framework request data"
                },
                {
                    "name": "request.query_params",
                    "type": "user_input",
                    "description": "Django REST framework query parameters"
                }
            ],
            "sinks": [
                {
                    "name": "filter",
                    "type": "sql_injection",
                    "parameters": ["raw"],
                    "description": "Django ORM raw SQL query"
                },
                {
                    "name": "raw",
                    "type": "sql_injection",
                    "description": "Django ORM raw SQL query"
                },
                {
                    "name": "extra",
                    "type": "sql_injection",
                    "description": "Django ORM extra SQL parameters"
                },
                {
                    "name": "mark_safe",
                    "type": "xss",
                    "description": "Django template HTML safe marking"
                },
                {
                    "name": "render",
                    "type": "xss",
                    "description": "Django template rendering"
                },
                {
                    "name": "render_to_string",
                    "type": "xss",
                    "description": "Django template rendering to string"
                },
                {
                    "name": "redirect",
                    "type": "open_redirect",
                    "description": "Django redirect response"
                },
                {
                    "name": "eval",
                    "type": "code_execution",
                    "description": "Python code execution"
                },
                {
                    "name": "exec",
                    "type": "code_execution",
                    "description": "Python code execution"
                }
            ],
            "middleware": [
                {
                    "name": "CsrfViewMiddleware",
                    "type": "security",
                    "protection": "csrf",
                    "blocks": True,
                    "description": "Django CSRF protection middleware"
                },
                {
                    "name": "AuthenticationMiddleware",
                    "type": "security",
                    "protection": "authentication",
                    "blocks": False,
                    "description": "Django authentication middleware"
                },
                {
                    "name": "SecurityMiddleware",
                    "type": "security",
                    "protection": "multiple",
                    "blocks": True,
                    "description": "Django security middleware (XSS, HSTS, etc.)"
                },
                {
                    "name": "CORSMiddleware",
                    "type": "security",
                    "protection": "cors",
                    "blocks": True,
                    "description": "Django CORS middleware"
                }
            ]
        }
    
    def _get_flask_config(self) -> Dict[str, Any]:
        """
        Get the Flask-specific configuration for attack surface expansion.
        
        Returns:
            Dict containing Flask sources, sinks, and middleware information
        """
        return {
            "sources": [
                {
                    "name": "request.args",
                    "type": "user_input",
                    "description": "Flask GET query parameters"
                },
                {
                    "name": "request.form",
                    "type": "user_input",
                    "description": "Flask POST form data"
                },
                {
                    "name": "request.files",
                    "type": "user_input",
                    "description": "Flask file uploads"
                },
                {
                    "name": "request.cookies",
                    "type": "user_input",
                    "description": "Flask cookie data"
                },
                {
                    "name": "request.headers",
                    "type": "user_input",
                    "description": "Flask HTTP headers"
                },
                {
                    "name": "request.data",
                    "type": "user_input",
                    "description": "Flask raw request body"
                },
                {
                    "name": "request.get_json",
                    "type": "user_input",
                    "description": "Flask JSON request data"
                },
                {
                    "name": "request.values",
                    "type": "user_input",
                    "description": "Flask combined GET/POST parameters"
                }
            ],
            "sinks": [
                {
                    "name": "render_template_string",
                    "type": "ssti",
                    "description": "Flask template string injection"
                },
                {
                    "name": "render_template",
                    "type": "xss",
                    "description": "Flask template rendering"
                },
                {
                    "name": "send_file",
                    "type": "path_traversal",
                    "description": "Flask file serving"
                },
                {
                    "name": "redirect",
                    "type": "open_redirect",
                    "description": "Flask redirect response"
                },
                {
                    "name": "jsonify",
                    "type": "xss",
                    "description": "Flask JSON response generation"
                },
                {
                    "name": "db.engine.execute",
                    "type": "sql_injection",
                    "description": "Flask SQLAlchemy raw SQL execution"
                },
                {
                    "name": "eval",
                    "type": "code_execution",
                    "description": "Python code execution"
                },
                {
                    "name": "exec",
                    "type": "code_execution",
                    "description": "Python code execution"
                }
            ],
            "middleware": [
                {
                    "name": "CSRFProtect",
                    "type": "security",
                    "protection": "csrf",
                    "blocks": True,
                    "description": "Flask-WTF CSRF protection"
                },
                {
                    "name": "LoginManager",
                    "type": "security",
                    "protection": "authentication",
                    "blocks": False,
                    "description": "Flask-Login authentication manager"
                },
                {
                    "name": "CORS",
                    "type": "security",
                    "protection": "cors",
                    "blocks": True,
                    "description": "Flask-CORS middleware"
                },
                {
                    "name": "Talisman",
                    "type": "security",
                    "protection": "multiple",
                    "blocks": True,
                    "description": "Flask-Talisman security headers middleware"
                }
            ]
        }
    
    def _get_fastapi_config(self) -> Dict[str, Any]:
        """
        Get the FastAPI-specific configuration for attack surface expansion.
        
        Returns:
            Dict containing FastAPI sources, sinks, and middleware information
        """
        return {
            "sources": [
                {
                    "name": "query",
                    "type": "user_input",
                    "description": "FastAPI query parameters"
                },
                {
                    "name": "path",
                    "type": "user_input",
                    "description": "FastAPI path parameters"
                },
                {
                    "name": "body",
                    "type": "user_input",
                    "description": "FastAPI request body"
                },
                {
                    "name": "form",
                    "type": "user_input",
                    "description": "FastAPI form data"
                },
                {
                    "name": "file",
                    "type": "user_input",
                    "description": "FastAPI file uploads"
                },
                {
                    "name": "cookie",
                    "type": "user_input",
                    "description": "FastAPI cookie parameters"
                },
                {
                    "name": "header",
                    "type": "user_input",
                    "description": "FastAPI header parameters"
                },
                {
                    "name": "request.cookies",
                    "type": "user_input",
                    "description": "FastAPI cookie access via request object"
                },
                {
                    "name": "request.headers",
                    "type": "user_input",
                    "description": "FastAPI headers access via request object"
                }
            ],
            "sinks": [
                {
                    "name": "Response",
                    "type": "xss",
                    "description": "FastAPI generic response"
                },
                {
                    "name": "HTMLResponse",
                    "type": "xss",
                    "description": "FastAPI HTML response"
                },
                {
                    "name": "FileResponse",
                    "type": "path_traversal",
                    "description": "FastAPI file serving"
                },
                {
                    "name": "RedirectResponse",
                    "type": "open_redirect",
                    "description": "FastAPI redirect response"
                },
                {
                    "name": "JSONResponse",
                    "type": "xss",
                    "description": "FastAPI JSON response"
                },
                {
                    "name": "database.execute",
                    "type": "sql_injection",
                    "description": "FastAPI database query execution"
                },
                {
                    "name": "templates.TemplateResponse",
                    "type": "ssti",
                    "description": "FastAPI template response"
                }
            ],
            "middleware": [
                {
                    "name": "CORSMiddleware",
                    "type": "security",
                    "protection": "cors",
                    "blocks": True,
                    "description": "FastAPI CORS middleware"
                },
                {
                    "name": "HTTPSRedirectMiddleware",
                    "type": "security",
                    "protection": "https",
                    "blocks": False,
                    "description": "FastAPI HTTPS redirect middleware"
                },
                {
                    "name": "TrustedHostMiddleware",
                    "type": "security",
                    "protection": "host_validation",
                    "blocks": True,
                    "description": "FastAPI trusted host validation middleware"
                },
                {
                    "name": "HTTPBearer",
                    "type": "security",
                    "protection": "authentication",
                    "blocks": True,
                    "description": "FastAPI bearer token authentication"
                }
            ]
        }
    
    def _add_implicit_sources(self, sources: List[Dict[str, Any]]):
        """
        Add implicit sources to the call graph based on framework-specific patterns.
        
        Args:
            sources: List of framework-specific source definitions
        """
        logger.info(f"Adding implicit sources for {self.framework} framework")
        
        # Scan the call graph for source patterns
        for node_id, node_data in self.call_graph.nodes(data=True):
            if "ast_node" not in node_data or not node_data["ast_node"]:
                continue
                
            ast_node = node_data["ast_node"]
            node_text = self._extract_text(ast_node)
            
            # Check for source patterns
            for source in sources:
                source_name = source["name"]
                
                if source_name in node_text:
                    logger.debug(f"Found implicit source: {source_name} in {node_id}")
                    
                    # Mark the node as an implicit source
                    if "sources" not in node_data:
                        self.call_graph.nodes[node_id]["sources"] = []
                    
                    self.call_graph.nodes[node_id]["sources"].append({
                        "type": "implicit",
                        "framework": self.framework,
                        "source": source
                    })
                    
                    # Add a custom "tainted" attribute for data flow tracking
                    self.call_graph.nodes[node_id]["tainted"] = True
    
    def _add_implicit_sinks(self, sinks: List[Dict[str, Any]]):
        """
        Add implicit sinks to the call graph based on framework-specific patterns.
        
        Args:
            sinks: List of framework-specific sink definitions
        """
        logger.info(f"Adding implicit sinks for {self.framework} framework")
        
        # Scan the call graph for sink patterns
        for node_id, node_data in self.call_graph.nodes(data=True):
            if "ast_node" not in node_data or not node_data["ast_node"]:
                continue
                
            ast_node = node_data["ast_node"]
            
            # Check if this is a function call
            if ast_node.type == 'call':
                # Get the function name being called
                func_name = self._get_function_call_name(ast_node)
                
                # Check against sink patterns
                for sink in sinks:
                    sink_name = sink["name"]
                    
                    if sink_name in func_name:
                        logger.debug(f"Found implicit sink: {sink_name} in {node_id}")
                        
                        # Check if any parameters are specified
                        if "parameters" in sink and ast_node.children:
                            # Try to find the arguments node
                            args_node = None
                            for child in ast_node.children:
                                if child.type == 'arguments':
                                    args_node = child
                                    break
                            
                            # Check if the specified parameter exists
                            if args_node:
                                # Just mark as a sink for now - a full implementation would check parameter names
                                self._mark_as_sink(node_id, node_data, sink)
                        else:
                            # No specific parameters required
                            self._mark_as_sink(node_id, node_data, sink)
    
    def _get_function_call_name(self, call_node: Node) -> str:
        """
        Extract the name of a function call.
        
        Args:
            call_node: The function call AST node
            
        Returns:
            str: The function name being called
        """
        # Get the function name being called
        func_name = ""
        for child in call_node.children:
            if child.type == 'identifier':
                func_name = child.text.decode('utf-8')
                break
            elif child.type == 'attribute':
                # For method calls like obj.method()
                attr_name = self._extract_attribute_chain(child)
                if attr_name:
                    func_name = attr_name
                    break
        
        return func_name
    
    def _extract_attribute_chain(self, node: Node) -> str:
        """
        Extract an attribute chain (e.g., obj.method) from an attribute node.
        
        Args:
            node: The attribute AST node
            
        Returns:
            str: The full attribute chain
        """
        if node.type != 'attribute':
            return ""
            
        # Extract object and attribute parts
        obj_part = ""
        attr_part = ""
        
        for child in node.children:
            if child.type == 'identifier' and not attr_part:
                attr_part = child.text.decode('utf-8')
            elif child.type == 'identifier' and not obj_part:
                obj_part = child.text.decode('utf-8')
            elif child.type == 'attribute':
                obj_part = self._extract_attribute_chain(child)
        
        if obj_part and attr_part:
            return f"{obj_part}.{attr_part}"
        elif attr_part:
            return attr_part
            
        return ""
    
    def _mark_as_sink(self, node_id: str, node_data: Dict, sink: Dict):
        """
        Mark a node as an implicit sink in the call graph.
        
        Args:
            node_id: The ID of the node to mark
            node_data: The node data
            sink: The sink definition
        """
        # Add sink information to the node
        if "sinks" not in node_data:
            self.call_graph.nodes[node_id]["sinks"] = []
        
        self.call_graph.nodes[node_id]["sinks"].append({
            "type": "implicit",
            "framework": self.framework,
            "sink": sink
        })
        
        # Add vulnerability information
        if "vulnerability_type" not in node_data:
            self.call_graph.nodes[node_id]["vulnerability_type"] = sink["type"]
    
    def _add_middleware_nodes(self, middleware_list: List[Dict[str, Any]]):
        """
        Add middleware nodes to the call graph to model security controls.
        
        Args:
            middleware_list: List of middleware definitions
        """
        logger.info(f"Adding middleware nodes for {self.framework} framework")
        
        # Find all endpoint handlers in the call graph
        endpoint_nodes = self._find_endpoint_handlers()
        
        if not endpoint_nodes:
            logger.warning(f"No endpoint handlers found for {self.framework} framework")
            return
        
        # For each middleware, add a node and connect it to relevant endpoints
        for middleware in middleware_list:
            # Create a middleware node ID
            middleware_id = f"middleware::{self.framework}::{middleware['name']}"
            
            # Add the middleware node to the graph
            self.call_graph.add_node(
                middleware_id,
                type="middleware",
                framework=self.framework,
                name=middleware["name"],
                protection=middleware["protection"],
                blocks=middleware["blocks"],
                description=middleware["description"]
            )
            
            # Connect the middleware to endpoints
            for endpoint_id in endpoint_nodes:
                # Determine if this middleware applies to this endpoint
                if self._middleware_applies_to_endpoint(middleware, endpoint_id):
                    # Create an edge from middleware to endpoint
                    self.call_graph.add_edge(
                        middleware_id,
                        endpoint_id,
                        type="middleware_flow",
                        action="blocks" if middleware["blocks"] else "forwards"
                    )
                    
                    logger.debug(f"Connected middleware {middleware['name']} to endpoint {endpoint_id}")
    
    def _find_endpoint_handlers(self) -> List[str]:
        """
        Find all endpoint handler functions in the call graph.
        
        Returns:
            List of node IDs for endpoint handlers
        """
        endpoint_nodes = []
        
        # Framework-specific patterns for endpoint handlers
        endpoint_patterns = {
            "django": [
                "views.py",  # Django views are typically in views.py
                "@api_view",  # Django REST framework decorator
                "class-based view"  # Django class-based views
            ],
            "flask": [
                "@app.route",  # Flask route decorator
                "@app.get",    # Flask route decorator
                "@app.post"    # Flask route decorator
            ],
            "fastapi": [
                "@app.get",    # FastAPI route decorator
                "@app.post",   # FastAPI route decorator
                "@router.get", # FastAPI router decorator
                "@router.post" # FastAPI router decorator
            ]
        }
        
        # Get the patterns for the detected framework
        patterns = endpoint_patterns.get(self.framework, [])
        
        # Scan the call graph for endpoint patterns
        for node_id, node_data in self.call_graph.nodes(data=True):
            # Only consider function nodes
            if node_data.get("type") not in ("function", "method_definition", "function_definition"):
                continue
            
            is_endpoint = False
            
            # Check file path
            if "file_path" in node_data:
                file_path = node_data["file_path"]
                for pattern in patterns:
                    if pattern in os.path.basename(file_path):
                        is_endpoint = True
                        break
            
            # Check for decorator patterns
            if "ast_node" in node_data and node_data["ast_node"]:
                ast_node = node_data["ast_node"]
                parent_node = ast_node.parent
                
                if parent_node and parent_node.type == 'decorated_definition':
                    for child in parent_node.children:
                        if child.type == 'decorator':
                            decorator_text = self._extract_text(child)
                            
                            for pattern in patterns:
                                if pattern in decorator_text:
                                    is_endpoint = True
                                    break
            
            if is_endpoint:
                endpoint_nodes.append(node_id)
                
                # Mark the node as an endpoint
                self.call_graph.nodes[node_id]["is_endpoint"] = True
                self.call_graph.nodes[node_id]["framework"] = self.framework
        
        logger.info(f"Found {len(endpoint_nodes)} endpoint handlers for {self.framework} framework")
        return endpoint_nodes
    
    def _middleware_applies_to_endpoint(self, middleware: Dict[str, Any], endpoint_id: str) -> bool:
        """
        Determine if a middleware applies to a specific endpoint.
        
        Args:
            middleware: The middleware definition
            endpoint_id: The ID of the endpoint node
            
        Returns:
            bool: True if the middleware applies to the endpoint, False otherwise
        """
        # Get the endpoint data
        endpoint_data = self.call_graph.nodes[endpoint_id]
        
        # Check for middleware-specific application rules
        
        # For Django, check if the middleware is in the settings
        if self.framework == "django":
            # In a full implementation, we would parse settings.py to get the middleware list
            # For now, assume all middleware applies to all endpoints
            return True
        
        # For Flask, check for explicit middleware usage
        if self.framework == "flask":
            # In a full implementation, we would check if the middleware is registered
            # For now, assume all middleware applies to all endpoints
            return True
        
        # For FastAPI, check for middleware in the app definition
        if self.framework == "fastapi":
            # In a full implementation, we would check if the middleware is added to the app
            # For now, assume all middleware applies to all endpoints
            return True
        
        # Default: assume middleware applies
        return True
    
    def get_framework(self) -> Optional[str]:
        """
        Get the detected web framework.
        
        Returns:
            str: The framework name or None if not detected
        """
        return self.framework 