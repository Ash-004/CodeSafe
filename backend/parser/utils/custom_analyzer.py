import logging
import networkx as nx
from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional, Set

logger = logging.getLogger(__name__)

class CustomAnalyzer(ABC):
    """
    Base class for custom analyzers that can be registered with the CallGraphBuilder.
    Custom analyzers can extend the call graph analysis with specialized logic.
    """
    
    def __init__(self, name: str, description: str):
        """
        Initialize the custom analyzer.
        
        Args:
            name: A name for the analyzer
            description: A description of what the analyzer does
        """
        self.name = name
        self.description = description
        self.results = {}
    
    @abstractmethod
    def analyze(self, graph: nx.DiGraph, ast_parser: Any) -> Dict[str, Any]:
        """
        Analyze the call graph and return results.
        
        Args:
            graph: The call graph as a NetworkX DiGraph
            ast_parser: The AST parser used to build the call graph
            
        Returns:
            A dictionary with analysis results
        """
        pass
    
    def get_results(self) -> Dict[str, Any]:
        """
        Get the results of the analysis.
        
        Returns:
            A dictionary with analysis results
        """
        return self.results

class FrameworkDetectionAnalyzer(CustomAnalyzer):
    """
    Custom analyzer for detecting web frameworks and their usage patterns.
    """
    
    def __init__(self):
        super().__init__(
            name="FrameworkDetectionAnalyzer",
            description="Detects web frameworks and their usage patterns"
        )
        
        # Define known frameworks and their signature patterns
        self.frameworks = {
            "django": {
                "imports": ["django", "from django"],
                "classes": ["View", "APIView", "ModelViewSet"],
                "functions": ["render", "redirect", "get_object_or_404"],
                "modules": ["django.http", "django.views", "django.urls"]
            },
            "flask": {
                "imports": ["flask", "from flask"],
                "classes": ["Flask", "Blueprint"],
                "functions": ["render_template", "jsonify", "make_response"],
                "modules": ["flask.views", "flask.blueprints"]
            },
            "fastapi": {
                "imports": ["fastapi", "from fastapi"],
                "classes": ["FastAPI", "APIRouter"],
                "functions": ["Depends", "HTTPException"],
                "modules": ["fastapi.routing", "fastapi.responses"]
            }
        }
    
    def analyze(self, graph: nx.DiGraph, ast_parser: Any) -> Dict[str, Any]:
        """
        Analyze the call graph to detect web frameworks and their usage patterns.
        
        Args:
            graph: The call graph
            ast_parser: The AST parser
            
        Returns:
            A dictionary with framework detection results
        """
        logger.info("Running framework detection analysis...")
        
        # Initialize results
        detected_frameworks = {}
        
        # Check for framework imports and usage
        for framework_name, signatures in self.frameworks.items():
            framework_score = 0
            framework_evidence = []
            
            # Check nodes for framework signatures
            for node_id, data in graph.nodes(data=True):
                node_str = str(node_id).lower()
                
                # Check for imports
                for import_pattern in signatures["imports"]:
                    if import_pattern.lower() in node_str:
                        framework_score += 2
                        framework_evidence.append({
                            "type": "import",
                            "node": node_id,
                            "pattern": import_pattern
                        })
                
                # Check for classes
                for class_pattern in signatures["classes"]:
                    if class_pattern.lower() in node_str:
                        framework_score += 3
                        framework_evidence.append({
                            "type": "class",
                            "node": node_id,
                            "pattern": class_pattern
                        })
                
                # Check for functions
                for func_pattern in signatures["functions"]:
                    if func_pattern.lower() in node_str:
                        framework_score += 2
                        framework_evidence.append({
                            "type": "function",
                            "node": node_id,
                            "pattern": func_pattern
                        })
                
                # Check for modules
                for module_pattern in signatures["modules"]:
                    if module_pattern.lower() in node_str:
                        framework_score += 1
                        framework_evidence.append({
                            "type": "module",
                            "node": node_id,
                            "pattern": module_pattern
                        })
            
            # If we found evidence of this framework, add it to the results
            if framework_score > 0:
                confidence = "low"
                if framework_score >= 10:
                    confidence = "high"
                elif framework_score >= 5:
                    confidence = "medium"
                
                detected_frameworks[framework_name] = {
                    "score": framework_score,
                    "confidence": confidence,
                    "evidence": framework_evidence
                }
                
                logger.info(f"Detected framework: {framework_name} (confidence: {confidence})")
        
        # Store the results
        self.results = {
            "detected_frameworks": detected_frameworks,
            "primary_framework": self._determine_primary_framework(detected_frameworks)
        }
        
        return self.results
    
    def _determine_primary_framework(self, detected_frameworks: Dict[str, Any]) -> Optional[str]:
        """Determine the primary framework based on scores."""
        if not detected_frameworks:
            return None
            
        # Find the framework with the highest score
        max_score = 0
        primary_framework = None
        
        for framework, data in detected_frameworks.items():
            if data["score"] > max_score:
                max_score = data["score"]
                primary_framework = framework
        
        return primary_framework

class SecurityControlAnalyzer(CustomAnalyzer):
    """
    Custom analyzer for detecting security controls and authentication flows.
    """
    
    def __init__(self):
        super().__init__(
            name="SecurityControlAnalyzer",
            description="Detects security controls and authentication flows"
        )
        
        # Define security control patterns
        self.security_controls = {
            "authentication": [
                "authenticate", "login", "logout", "auth", "password", "token",
                "session", "jwt", "oauth", "permission", "access_token"
            ],
            "authorization": [
                "authorize", "permission", "role", "access", "allowed", "forbidden",
                "denied", "grant", "require_", "has_perm"
            ],
            "input_validation": [
                "validate", "sanitize", "clean", "escape", "strip_tags", "bleach",
                "filter", "check", "is_valid"
            ],
            "csrf_protection": [
                "csrf", "cross-site", "token", "csrf_exempt", "csrf_protect"
            ],
            "secure_headers": [
                "content_security_policy", "x_frame_options", "strict_transport_security",
                "x_content_type_options", "secure_headers"
            ],
            "encryption": [
                "encrypt", "decrypt", "hash", "pbkdf2", "bcrypt", "scrypt",
                "aes", "rsa", "cipher"
            ]
        }
    
    def analyze(self, graph: nx.DiGraph, ast_parser: Any) -> Dict[str, Any]:
        """
        Analyze the call graph to detect security controls and authentication flows.
        
        Args:
            graph: The call graph
            ast_parser: The AST parser
            
        Returns:
            A dictionary with security control detection results
        """
        logger.info("Running security control analysis...")
        
        # Initialize results
        detected_controls = {}
        
        # Check for security control patterns
        for control_type, patterns in self.security_controls.items():
            control_nodes = []
            
            # Check nodes for security control patterns
            for node_id, data in graph.nodes(data=True):
                node_str = str(node_id).lower()
                
                for pattern in patterns:
                    if pattern.lower() in node_str:
                        control_nodes.append({
                            "node": node_id,
                            "pattern": pattern,
                            "file_path": data.get("file_path", "unknown"),
                            "type": data.get("type", "unknown")
                        })
                        break
            
            # If we found evidence of this security control, add it to the results
            if control_nodes:
                detected_controls[control_type] = {
                    "count": len(control_nodes),
                    "nodes": control_nodes
                }
                
                logger.info(f"Detected security control: {control_type} ({len(control_nodes)} instances)")
        
        # Detect authentication flows
        auth_flows = self._detect_authentication_flows(graph, detected_controls)
        
        # Store the results
        self.results = {
            "detected_controls": detected_controls,
            "authentication_flows": auth_flows,
            "security_score": self._calculate_security_score(detected_controls)
        }
        
        return self.results
    
    def _detect_authentication_flows(self, graph: nx.DiGraph, detected_controls: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Detect authentication flows in the call graph."""
        auth_flows = []
        
        # If we detected authentication controls
        if "authentication" in detected_controls:
            auth_nodes = [node["node"] for node in detected_controls["authentication"]["nodes"]]
            
            # For each authentication node, try to find a path to authorization nodes
            for auth_node in auth_nodes:
                if "authorization" in detected_controls:
                    for authz_node in [node["node"] for node in detected_controls["authorization"]["nodes"]]:
                        try:
                            # Find a path from auth to authz
                            path = nx.shortest_path(graph, auth_node, authz_node)
                            
                            if path and len(path) <= 5:  # Limit to reasonable path lengths
                                auth_flows.append({
                                    "type": "auth_to_authz",
                                    "path": path,
                                    "length": len(path),
                                    "source": auth_node,
                                    "target": authz_node
                                })
                        except (nx.NetworkXNoPath, nx.NodeNotFound):
                            continue
        
        return auth_flows
    
    def _calculate_security_score(self, detected_controls: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate a security score based on detected controls."""
        # Define weights for different control types
        weights = {
            "authentication": 3,
            "authorization": 3,
            "input_validation": 2,
            "csrf_protection": 2,
            "secure_headers": 1,
            "encryption": 2
        }
        
        # Calculate weighted score
        total_possible = sum(weights.values()) * 10  # Maximum possible score
        actual_score = 0
        
        for control_type, weight in weights.items():
            if control_type in detected_controls:
                count = detected_controls[control_type]["count"]
                # Cap the count at 10 to avoid skewing the score
                capped_count = min(count, 10)
                actual_score += weight * capped_count
        
        # Calculate percentage and rating
        percentage = (actual_score / total_possible) * 100 if total_possible > 0 else 0
        
        rating = "poor"
        if percentage >= 80:
            rating = "excellent"
        elif percentage >= 60:
            rating = "good"
        elif percentage >= 40:
            rating = "fair"
        elif percentage >= 20:
            rating = "needs improvement"
        
        return {
            "score": actual_score,
            "total_possible": total_possible,
            "percentage": percentage,
            "rating": rating
        } 