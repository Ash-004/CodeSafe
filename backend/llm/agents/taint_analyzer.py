import logging
import json
import re
import os
import asyncio
from typing import Dict, Any, Optional, List

from backend.llm.agents.base import BaseAgent
from backend.llm.agents.knowledge_repository import KnowledgeRepository
from backend.llm.agents.ifds_solver_enhanced import EnhancedIFDSSolver
from backend.llm.utils.json_utils import robust_json_parse, safe_json_parse
from backend.llm.utils.error_handling import safe_get_response_text, handle_llm_response_error

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class DjangoSanitizerAnalyzer:
    """Context-specific sanitizer analysis for Django applications."""
    
    def __init__(self):
        self.rules = self._load_django_rules()
    
    def _load_django_rules(self) -> Dict:
        """Load Django-specific sanitizer rules."""
        rules_path = os.path.join(os.path.dirname(__file__), 'django_sanitizer_rules.json')
        try:
            with open(rules_path, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            logger.warning(f"Django sanitizer rules not found at {rules_path}")
            return {"django_orm_safety_rules": {"safe_patterns": [], "unsafe_patterns": []}}
    
    def analyze_django_safety(self, code_snippet: str, vulnerability_type: str) -> Dict[str, Any]:
        """
        Analyze Django code for context-specific safety patterns.
        
        Args:
            code_snippet: Code to analyze
            vulnerability_type: Type of vulnerability to check
            
        Returns:
            Dict with safety analysis results
        """
        rules = self.rules.get("django_orm_safety_rules", {})
        
        # Check safe patterns
        safe_matches = []
        for pattern_info in rules.get("safe_patterns", []):
            if vulnerability_type in pattern_info.get("applies_to", []):
                if self._matches_pattern(code_snippet, pattern_info):
                    safe_matches.append(pattern_info)
        
        # Check unsafe patterns
        unsafe_matches = []
        for pattern_info in rules.get("unsafe_patterns", []):
            if vulnerability_type in pattern_info.get("applies_to", []):
                if self._matches_pattern(code_snippet, pattern_info):
                    unsafe_matches.append(pattern_info)
        
        # Check sanitization functions
        sanitizer_matches = []
        for sanitizer_type, sanitizer_info in rules.get("sanitization_functions", {}).items():
            if vulnerability_type in sanitizer_info.get("applies_to", []):
                for func in sanitizer_info.get("functions", []):
                    if func in code_snippet:
                        sanitizer_matches.append({
                            'type': sanitizer_type,
                            'function': func,
                            'safety_level': sanitizer_info.get('safety_level', 'medium')
                        })
        
        # Compute overall safety score
        safety_score = self._compute_safety_score(safe_matches, unsafe_matches, sanitizer_matches)
        
        return {
            'is_safe': safety_score > 0.7,
            'safety_score': safety_score,
            'safe_patterns': safe_matches,
            'unsafe_patterns': unsafe_matches,
            'sanitizers': sanitizer_matches,
            'recommendation': self._generate_recommendation(safe_matches, unsafe_matches, sanitizer_matches)
        }
    
    def _matches_pattern(self, code: str, pattern_info: Dict) -> bool:
        """Check if code matches a specific pattern."""
        pattern = pattern_info.get("pattern", "")
        
        # Convert pattern to regex for flexible matching
        # Handle Django ORM patterns
        if "Model.objects." in pattern:
            # Extract the method name
            method = pattern.split(".")[-1].split("(")[0]
            django_pattern = rf"[\w\.]+\.objects\.{method}\s*\("
            return bool(re.search(django_pattern, code))
        
        # Handle function call patterns
        if "(" in pattern:
            func_name = pattern.split("(")[0]
            func_pattern = rf"{re.escape(func_name)}\s*\("
            return bool(re.search(func_pattern, code))
        
        # Simple substring match for other patterns
        return pattern in code
    
    def _compute_safety_score(self, safe_matches: List, unsafe_matches: List, sanitizer_matches: List) -> float:
        """Compute overall safety score based on matches."""
        score = 0.5  # neutral baseline
        
        # Add points for safe patterns
        for match in safe_matches:
            level = match.get('safety_level', 'medium')
            if level == 'high':
                score += 0.3
            elif level == 'medium':
                score += 0.2
            else:
                score += 0.1
        
        # Subtract points for unsafe patterns
        for match in unsafe_matches:
            score -= 0.4
        
        # Add points for sanitizers
        for match in sanitizer_matches:
            level = match.get('safety_level', 'medium')
            if level == 'high':
                score += 0.25
            elif level == 'medium':
                score += 0.15
            else:
                score += 0.1
        
        return max(0.0, min(1.0, score))
    
    def _generate_recommendation(self, safe_matches: List, unsafe_matches: List, sanitizer_matches: List) -> str:
        """Generate security recommendation based on analysis."""
        if unsafe_matches:
            return f"Security risk detected: {unsafe_matches[0].get('description', 'Unknown pattern')}. Use parameterized queries or ORM methods."
        
        if not safe_matches and not sanitizer_matches:
            return "No Django safety patterns detected. Consider using Django ORM methods or explicit sanitization."
        
        if safe_matches:
            return f"Good: Using safe Django pattern - {safe_matches[0].get('description', 'Safe pattern detected')}"
        
        return "Sanitization detected but verify it's appropriate for the context."


class TaintAnalyzerAgent(BaseAgent):
    """
    A specialized agent for detecting taint-style vulnerabilities by analyzing data flows.
    """

    def __init__(self,
                 llm_client=None,
                 knowledge_repository: Optional[KnowledgeRepository] = None,
                 callgraph_client=None,
                 temperature: float = 0.3,
                 max_tokens: int = 65536,
                 project_root: Optional[str] = None):
        """
        Initializes the TaintAnalyzerAgent.
        
        Args:
            llm_client: LLM client for agent reasoning.
            knowledge_repository: Shared knowledge repository.
            callgraph_client: Client for accessing the callgraph.
            temperature: Temperature for LLM generation.
            max_tokens: Maximum tokens for LLM generation.
            project_root: Root directory of the project.
        """
        system_prompt = """
        You are the Taint Analysis Agent, a specialized security agent focused on detecting data flow vulnerabilities.
        Your expertise includes:

        1. Identifying sources of untrusted input
        2. Tracking data flow through the application
        3. Detecting points where untrusted data reaches sensitive sinks
        4. Analyzing sanitization and validation mechanisms
        5. Determining if proper encoding or escaping is applied

        You specialize in detecting vulnerabilities such as:
        - SQL Injection
        - Cross-Site Scripting (XSS)
        - Command Injection
        - Path Traversal
        - Server-Side Request Forgery (SSRF)
        - XML External Entity (XXE) Injection

        When analyzing code, you should:
        1. Identify potential sources of untrusted input
        2. Trace the flow of this input through the application
        3. Identify sensitive sinks where the data is used
        4. Evaluate any sanitization or validation applied to the data
        5. Determine if the data flow represents a vulnerability
        6. Provide concrete evidence with code references

        Always think step by step and justify your conclusions with specific code references.
        """
        super().__init__(
            llm_client=llm_client,
            system_prompt=system_prompt,
            knowledge_base=knowledge_repository,
            temperature=temperature,
            max_tokens=max_tokens
        )
        self.knowledge_repository = knowledge_repository
        self.callgraph_client = callgraph_client
        self.project_root = project_root
        self.django_analyzer = DjangoSanitizerAnalyzer()  # Add Django-specific analyzer
        
        self.sanitization_keywords = {
            "SQL Injection": [
                "parameterize", "prepared statement", "escape_string", "quote_plus", "sanitize",
                "mogrify", "execute", "executemany", "placeholder", "bind", "param"
            ],
            "Cross-Site Scripting (XSS)": [
                "escape", "sanitize", "encode", "htmlspecialchars", "html.escape", "cgi.escape",
                "encodeURIComponent", "DOMPurify", "bleach", "strip_tags", "safe", "autoescape"
            ],
            "Command Injection": [
                "shlex.quote", "pipes.quote", "escapeshellarg", "escapeshellcmd", "validate",
                "whitelist", "shell=False"
            ],
            "Path Traversal": [
                "os.path.normpath", "os.path.abspath", "realpath", "canonicalize", 
                "pathlib", "safe_join", "validate_path"
            ],
            "Server-Side Request Forgery (SSRF)": [
                "whitelist", "allowed_hosts", "validate_url", "parse_url", "urllib.parse"
            ],
            "XML External Entity (XXE) Injection": [
                "disable_external_entities", "no_network", "XMLReader.setFeature",
                "FEATURE_SECURE_PROCESSING", "DISALLOW_DOCTYPE_DECL"
            ]
        }
        self._initialize_tools()

    def _initialize_tools(self):
        """Initialize tools for the taint analysis agent."""
        # Tools will be defined as methods and can be registered here if needed.
        # For now, methods are called directly by the agent's logic.
        pass

    def analyze(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze code for data flow vulnerabilities. This is the main entry point for the agent.

        Args:
            input_data: A dictionary containing 'source', 'sink', 'code', and 'context'.

        Returns:
            A dictionary with the analysis results.
        """
        source = input_data.get("source")
        sink = input_data.get("sink")
        code = input_data.get("code")
        context = input_data.get("context", {})

        if not all([source, sink, code]):
            return self._generate_default_analysis(source, sink, code, "Missing source, sink, or code.")

        prompt = self._get_data_flow_analysis_prompt(source, sink, code, context)
        
        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": prompt}
        ]

        try:
            response = self._call_llm(messages, response_format={"type": "json_object"})
            result = robust_json_parse(response.text)
            if result is None:
                logger.warning("Failed to parse data flow analysis response")
                return self._generate_default_analysis(source, sink, code, "JSON parsing failed")
            return result
        except (AttributeError, Exception) as e:
            logger.error(f"Failed to get or parse LLM response for data flow analysis: {e}")
            return self._generate_default_analysis(source, sink, code, str(e))

    def _get_data_flow_analysis_prompt(self, source: str, sink: str, code: str, context: Dict[str, Any]) -> str:
        """Constructs the prompt for data flow vulnerability analysis."""
        return f"""
        You are a security expert analyzing code for data flow vulnerabilities.

        Analyze the following code for potential data flow vulnerabilities from the specified source to the sink.

        Source: {source}
        Sink: {sink}

        Code to analyze:
        ```
        {code}
        ```

        Additional context:
        {json.dumps(context, indent=2)}

        Analyze the code to determine:
        1. If there is a data flow vulnerability from the source to the sink
        2. The specific vulnerability type (e.g., SQL injection, XSS, path traversal)
        3. The specific vulnerable functions and code paths
        4. The severity of the vulnerability
        5. How the vulnerability could be exploited
        6. How the vulnerability could be remediated

        Return your analysis as a JSON object with the following structure:
        {{
            "vulnerability_detected": true,
            "vulnerability_type": "SQL_INJECTION",
            "severity": "HIGH",
            "confidence": 0.8,
            "description": "Detailed description of the vulnerability",
            "vulnerable_functions": ["function1", "function2"],
            "vulnerable_paths": ["path1", "path2"],
            "exploitation": "Description of how the vulnerability could be exploited",
            "remediation": "Description of how the vulnerability could be remediated",
            "code_snippet": "Relevant code snippet showing the vulnerability"
        }}

        IMPORTANT: Return ONLY the JSON object. Start with a single curly brace and end with a single curly brace. Do not wrap the JSON in code blocks, quotes, or extra braces.
        """

    def analyze_sanitization(self, path_nodes: List[Dict], vulnerability_type: str, full_path_code: str) -> Dict[str, Any]:
        """
        Enhanced sanitization analysis with Django-specific context.

        Args:
            path_nodes: List of nodes in the callgraph path.
            vulnerability_type: Type of vulnerability to check for.
            full_path_code: The concatenated code snippets along the path.

        Returns:
            Dictionary with enhanced sanitization analysis.
        """
        # First, use Django-specific analysis
        django_analysis = self.django_analyzer.analyze_django_safety(full_path_code, vulnerability_type)
        
        # If Django analysis is confident, use it
        if django_analysis['safety_score'] > 0.8 or django_analysis['safety_score'] < 0.3:
            return {
                'is_sanitized': django_analysis['is_safe'],
                'reason': django_analysis['recommendation'],
                'confidence': django_analysis['safety_score'],
                'analysis_type': 'django_specific',
                'safe_patterns': django_analysis['safe_patterns'],
                'sanitizers': django_analysis['sanitizers']
            }
        
        # Fallback to LLM analysis with Django context
        prompt = f"""
        Analyze the following code path to determine if it contains adequate sanitization or validation
        to prevent a {vulnerability_type} vulnerability. The data flows from the first snippet to the last.

        Code Path:
        {full_path_code}

        Django-specific analysis found:
        - Safety score: {django_analysis['safety_score']:.2f}
        - Safe patterns: {len(django_analysis['safe_patterns'])}
        - Sanitizers: {django_analysis['sanitizers']}
        - Recommendation: {django_analysis['recommendation']}

        Based on the code and Django context, is the input properly sanitized or validated for {vulnerability_type}?
        Consider Django ORM safety, form validation, and framework-specific sanitization.
        
        Provide a direct 'true' or 'false' answer for 'is_sanitized', a brief 'reason' for your conclusion,
        and a 'confidence' score (0.0 to 1.0).
        
        Return ONLY a JSON object in this format:
        {{
            "is_sanitized": true,
            "reason": "Brief explanation",
            "confidence": 0.8
        }}
        """
        messages = [{"role": "user", "content": prompt}]
        try:
            response = self._call_llm(messages, response_format={"type": "json_object"})
            llm_result = robust_json_parse(response.text)
            if llm_result is None:
                logger.warning("Failed to parse sanitization analysis response")
                llm_result = {'is_sanitized': False, 'reason': 'JSON parsing failed', 'confidence': 0.3}
            
            # Combine Django and LLM analysis
            combined_confidence = (django_analysis['safety_score'] + llm_result.get('confidence', 0.5)) / 2
            
            return {
                'is_sanitized': llm_result.get('is_sanitized', False),
                'reason': llm_result.get('reason', 'Unknown'),
                'confidence': combined_confidence,
                'analysis_type': 'combined',
                'django_analysis': django_analysis,
                'llm_analysis': llm_result
            }
        except (AttributeError, Exception) as e:
            logger.error(f"Failed to get or parse LLM response for sanitization analysis: {e}")
            return {
                'is_sanitized': django_analysis['is_safe'],
                'reason': django_analysis['recommendation'],
                'confidence': django_analysis['safety_score'],
                'analysis_type': 'django_fallback'
            }

    def generate_exploit_payload(self, vulnerability_type: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate an exploit payload for a vulnerability.

        Args:
            vulnerability_type: Type of vulnerability.
            context: Context information for payload generation.

        Returns:
            Dictionary with exploit payload.
        """
        prompt = f"""
        Generate an exploit payload for a {vulnerability_type} vulnerability with the following context:

        {json.dumps(context, indent=2)}

        Please provide:
        1. A basic payload that demonstrates the vulnerability
        2. An explanation of how the payload works
        3. Any variations that might be needed to bypass different types of sanitization

        Return ONLY a JSON object with this structure:
        {{
          "basic_payload": "Payload string",
          "explanation": "Explanation of how the payload works",
          "variations": [
            {{
              "payload": "Variation 1",
              "bypass_type": "Type of sanitization this bypasses",
              "notes": "Additional notes"
            }}
          ],
          "detection_difficulty": "easy",
          "impact": "Description of potential impact"
        }}
        """
        messages = [{"role": "user", "content": prompt}]
        try:
            response = self._call_llm(messages, response_format={"type": "json_object"})
            result = robust_json_parse(response.text)
            if result is None:
                logger.warning("Failed to parse exploit generation response")
                return {"error": "Failed to generate exploit - JSON parsing failed."}
            return result
        except (AttributeError, Exception) as e:
            logger.error(f"Failed to get or parse LLM response for exploit generation: {e}")
            return {"error": "Failed to generate exploit."}

    def _generate_default_analysis(self, source: str, sink: str, code: str, error_message: str) -> Dict[str, Any]:
        """
        Generate a default analysis when LLM fails.

        Args:
            source: Source of the data flow.
            sink: Sink of the data flow.
            code: Code being analyzed.
            error_message: The error that occurred.

        Returns:
            Default analysis result.
        """
        return {
            "vulnerability_detected": False,
            "vulnerability_type": "ANALYSIS_FAILED",
            "severity": "UNKNOWN",
            "confidence": 0.0,
            "description": f"The analysis could not be completed due to an error: {error_message}",
            "vulnerable_functions": [],
            "vulnerable_paths": [],
            "exploitation": "N/A",
            "remediation": "N/A",
            "code_snippet": code
        }

    def analyze_with_ifds(self, call_graph, data_flow_graph) -> Dict[str, Any]:
        """
        Enhanced taint analysis using IFDS solver with complete path tracing.
        
        Args:
            call_graph: Program call graph
            data_flow_graph: Combined data flow graph
            
        Returns:
            Dict with detailed IFDS analysis results
        """
        logger.info("Starting enhanced IFDS-based taint analysis")
        
        # Initialize IFDS solver
        ifds_solver = EnhancedIFDSSolver(call_graph, data_flow_graph)
        
        # Extract and mark sources in the call graph (not data flow graph)
        sources = self._extract_and_mark_sources(call_graph)
        for source in sources:
            ifds_solver.add_source(
                variable=source['variable'],
                node=source['node_id'],
                source_type=source['taint_type']
            )
        
        # Extract and mark sinks in the call graph (not data flow graph)
        sinks = self._extract_and_mark_sinks(call_graph)
        for sink in sinks:
            ifds_solver.add_sink(
                variable=sink['variable'],
                node=sink['node_id'],
                sink_type=sink['taint_type']
            )
            
        # Extract sanitizers for statistics
        sanitizers = self._extract_sanitizers(call_graph)
        
        # Run enhanced IFDS analysis
        flows = ifds_solver.solve()
        
        # Mark all nodes involved in taint flows
        self._mark_tainted_nodes_in_graph(call_graph, flows)
        
        # Convert flows to detailed vulnerability reports
        vulnerabilities = []
        for flow in flows:
            # Get detailed path information
            source_info = flow.get('source', {})
            sink_info = flow.get('sink', {})
            
            path_analysis = self._trace_complete_path(call_graph, source_info, sink_info)
            
            # Enhanced vulnerability report with complete path information
            vulnerability = {
                'id': f"vuln_{len(vulnerabilities)}",
                'vulnerability_type': sink_info.get('type', 'unknown'),
                'severity': self._compute_enhanced_severity(flow),
                'confidence': 0.8,  # High confidence from IFDS
                'description': self._generate_detailed_description(flow),
                'source': source_info,
                'sink': sink_info,
                'complete_path': flow.get('path', []),
                'path_snippets': path_analysis.get('path_snippets', []),
                'tainted_variables': [source_info.get('variable', '')],
                'intermediate_functions': [],
                'data_transformations': [],
                'sanitization_attempts': [],
                'attack_surface': self._analyze_attack_surface(flow),
                'is_feasible': True,
                'analysis_method': 'Enhanced_IFDS',
                'cwe_id': self._get_cwe_id(sink_info.get('type', 'unknown')),
                'recommendations': self._generate_specific_recommendations(flow),
                'path_complexity': {
                    'length': flow.get('path_length', 0),
                    'alternative_paths': 0,
                    'transformation_count': 0
                }
            }
            vulnerabilities.append(vulnerability)
        
        logger.info(f"Enhanced IFDS analysis found {len(vulnerabilities)} detailed vulnerabilities")
        
        return {
            'vulnerabilities': vulnerabilities,
            'total_flows': len(flows),
            'sources_analyzed': len(sources),
            'sinks_analyzed': len(sinks),
            'sanitizers_found': len(sanitizers),
            'detailed_analysis': True,
            'analysis_statistics': {
                'nodes_marked_as_sources': len([n for n, d in call_graph.nodes(data=True) if d.get('is_source')]),
                'nodes_marked_as_sinks': len([n for n, d in call_graph.nodes(data=True) if d.get('is_sink')]),
                'nodes_marked_as_tainted': len([n for n, d in call_graph.nodes(data=True) if d.get('is_tainted')]),
                'functions_in_taint_paths': len(set().union(*[v.get('intermediate_functions', []) for v in vulnerabilities]))
            }
        }
    
    def _extract_and_mark_sources(self, call_graph) -> List[Dict[str, Any]]:
        """Extract taint sources and properly mark them in the graph."""
        sources = []
        
        for node_id, node_data in call_graph.nodes(data=True):
            # Identify sources based on patterns
            if self._is_taint_source(node_id, node_data):
                # Mark the node as a source
                call_graph.nodes[node_id]['is_source'] = True
                call_graph.nodes[node_id]['is_tainted'] = True
                call_graph.nodes[node_id]['source_type'] = self._classify_source_type(node_id)
                
                source_info = {
                    'function': node_data.get('function_name', 'unknown'),
                    'variable': self._extract_variable_name(node_id),
                    'taint_type': self._infer_taint_type(node_id, node_data),
                    'line': node_data.get('line', 0),
                    'file': node_data.get('file_path', ''),
                    'node_id': node_id
                }
                sources.append(source_info)
                logger.debug(f"Marked source: {node_id}")
        
        logger.info(f"Found and marked {len(sources)} taint sources")
        return sources
    
    def _extract_and_mark_sinks(self, call_graph) -> List[Dict[str, Any]]:
        """Extract taint sinks and properly mark them in the graph."""
        sinks = []
        
        for node_id, node_data in call_graph.nodes(data=True):
            # Debug: Log all nodes being checked
            logger.debug(f"Checking node for sink: {node_id}")
            
            # Identify sinks based on patterns
            if self._is_taint_sink(node_id, node_data):
                # Mark the node as a sink
                call_graph.nodes[node_id]['is_sink'] = True
                call_graph.nodes[node_id]['sink_type'] = self._classify_detailed_sink_type(node_id)
                
                sink_info = {
                    'function': node_data.get('function_name', 'unknown'),
                    'variable': self._extract_variable_name(node_id),
                    'taint_type': self._infer_sink_vulnerability_type(node_id, node_data),
                    'line': node_data.get('line', 0),
                    'file': node_data.get('file_path', ''),
                    'node_id': node_id,
                    'operation': self._extract_sink_operation(node_id)
                }
                sinks.append(sink_info)
                logger.debug(f"Marked sink: {node_id}")
            else:
                # Debug: Log why this node wasn't considered a sink
                if node_id and 'execute' in node_id.lower():
                    logger.debug(f"Node with 'execute' not detected as sink: {node_id}")
        
        logger.info(f"Found and marked {len(sinks)} taint sinks")
        return sinks
    
    def _extract_sanitizers(self, call_graph) -> List[Dict[str, Any]]:
        """Extract sanitizer functions from the call graph."""
        sanitizers = []
        
        sanitizer_patterns = [
            r'escape\s*\(',
            r'quote\s*\(',
            r'html\.escape',
            r'shlex\.quote'
        ]
        
        for node_id, node_data in call_graph.nodes(data=True):
            node_code = node_data.get('code', '')
            
            for pattern in sanitizer_patterns:
                if re.search(pattern, node_code, re.IGNORECASE):
                    sanitizers.append({
                        'node_id': node_id,
                        'sanitizer_type': 'sanitizer',
                        'function_name': node_data.get('function_name', 'unknown')
                    })
                    call_graph.nodes[node_id]['is_sanitizer'] = True
                    break
                    
        return sanitizers
    
    def _extract_and_mark_sanitizers(self, call_graph) -> List[Dict[str, Any]]:
        """Extract taint sinks and properly mark them in the graph."""
        sanitizers = []
        
        for node_id, node_data in call_graph.nodes(data=True):
            # Identify sinks based on patterns
            if self._is_sanitizer(node_id, node_data):
                # Mark the node as a sink
                call_graph.nodes[node_id]['is_sanitizer'] = True
                call_graph.nodes[node_id]['sanitizer_type'] = self._classify_sanitizer_type(node_id)
                
                sanitizer_info = {
                    'function': node_data.get('function_name', 'unknown'),
                    'variable': self._extract_variable_name(node_id),
                    'taint_type': self._infer_sanitizer_target_type(node_id, node_data),
                    'line': node_data.get('line', 0),
                    'file': node_data.get('file_path', ''),
                    'node_id': node_id,
                    'effectiveness': self._assess_sanitizer_effectiveness_detailed(node_id)
                }
                sanitizers.append(sanitizer_info)
                logger.debug(f"Marked sanitizer: {node_id}")
        
        logger.info(f"Found and marked {len(sanitizers)} sanitizers")
        return sanitizers
    
    def _extract_sanitizers(self, call_graph) -> List[Dict[str, Any]]:
        """Extract sanitizer functions from the call graph."""
        sanitizers = []
        
        # Define common sanitizer patterns
        sanitizer_patterns = [
            r'escape\s*\(',
            r'quote\s*\(',
            r'html\.escape',
            r'django\.utils\.html\.escape',
            r'django\.db\.connection\.ops\.quote_name',
            r'shlex\.quote',
            r'html\.escape',
            r'urllib\.parse\.quote',
            r're\.escape'
        ]
        
        for node_id, node_data in call_graph.nodes(data=True):
            node_code = node_data.get('code', '')
            
            for pattern in sanitizer_patterns:
                if re.search(pattern, node_code, re.IGNORECASE):
                    sanitizers.append({
                        'node_id': node_id,
                        'sanitizer_type': self._classify_sanitizer_type(pattern),
                        'function_name': node_data.get('function_name', 'unknown'),
                        'line': node_data.get('line', 0),
                        'code': node_code
                    })
                    # Mark node as sanitizer
                    call_graph.nodes[node_id]['is_sanitizer'] = True
                    break
                    
        return sanitizers
        
    def _classify_sanitizer_type(self, pattern: str) -> str:
        """Classify the type of sanitizer function."""
        if not pattern:
            return 'unknown_sanitizer'
        pattern_lower = pattern.lower()
        if 'html' in pattern_lower:
            return 'html_sanitizer'
        elif 'quote' in pattern_lower:
            return 'sql_sanitizer'
        elif 'escape' in pattern_lower:
            return 'general_sanitizer'
        else:
            return 'unknown_sanitizer'
    
    def _mark_tainted_nodes_in_graph(self, call_graph, flows: List[Dict[str, Any]]):
        """Mark all nodes involved in taint flows as tainted with comprehensive information."""
        tainted_nodes = set()
        
        for flow in flows:
            flow_id = flow.get('id', 'unknown')
            vuln_type = flow.get('vulnerability_type', 'unknown')
            
            # Mark source nodes
            source_info = flow.get('source', {})
            source_node_id = source_info.get('node_id', '')
            if source_node_id and source_node_id in call_graph.nodes:
                call_graph.nodes[source_node_id]['is_source'] = True
                call_graph.nodes[source_node_id]['is_tainted'] = True
                call_graph.nodes[source_node_id]['source_type'] = source_info.get('type', 'unknown')
                call_graph.nodes[source_node_id]['taint_flows'] = call_graph.nodes[source_node_id].get('taint_flows', [])
                call_graph.nodes[source_node_id]['taint_flows'].append(flow_id)
                tainted_nodes.add(source_node_id)
            
            # Mark sink nodes
            sink_info = flow.get('sink', {})
            sink_node_id = sink_info.get('node_id', '')
            if sink_node_id and sink_node_id in call_graph.nodes:
                call_graph.nodes[sink_node_id]['is_sink'] = True
                call_graph.nodes[sink_node_id]['sink_type'] = sink_info.get('type', self._classify_detailed_sink_type(sink_node_id))
                call_graph.nodes[sink_node_id]['vulnerability_type'] = vuln_type
                call_graph.nodes[sink_node_id]['taint_flows'] = call_graph.nodes[sink_node_id].get('taint_flows', [])
                call_graph.nodes[sink_node_id]['taint_flows'].append(flow_id)
                tainted_nodes.add(sink_node_id)
            
            # Mark nodes in complete path
            complete_path = flow.get('complete_path', [])
            for step in complete_path:
                node_id = step.get('node_id', '')
                if not node_id:
                    continue
                
                # Find exact or similar nodes in the graph
                matching_nodes = []
                if node_id in call_graph.nodes:
                    matching_nodes.append(node_id)
                else:
                    # Try to find similar nodes
                    for graph_node_id in call_graph.nodes:
                        if (self._nodes_are_similar(node_id, graph_node_id) or 
                            self._extract_variable_name(node_id) in graph_node_id):
                            matching_nodes.append(graph_node_id)
                
                # Mark all matching nodes
                for match_node_id in matching_nodes:
                    call_graph.nodes[match_node_id]['is_tainted'] = True
                    call_graph.nodes[match_node_id]['taint_flows'] = call_graph.nodes[match_node_id].get('taint_flows', [])
                    call_graph.nodes[match_node_id]['taint_flows'].append(flow_id)
                    call_graph.nodes[match_node_id]['step_in_flow'] = step.get('step', -1)
                    call_graph.nodes[match_node_id]['node_type_in_flow'] = step.get('node_type', 'intermediate')
                    
                    # Mark specific properties based on node type
                    node_type = step.get('node_type', 'intermediate')
                    if node_type == 'sanitizer':
                        call_graph.nodes[match_node_id]['is_sanitizer'] = True
                        call_graph.nodes[match_node_id]['sanitizer_type'] = self._classify_sanitizer_type(match_node_id)
                    
                    tainted_nodes.add(match_node_id)
            
            # Mark tainted variables more precisely
            tainted_variables = flow.get('tainted_variables', [])
            for var in tainted_variables:
                for node_id, node_data in call_graph.nodes(data=True):
                    # More precise variable matching
                    if (var == self._extract_variable_name(node_id) or 
                        var in node_id or 
                        node_id.startswith(var + '.')):
                        call_graph.nodes[node_id]['is_tainted'] = True
                        call_graph.nodes[node_id]['tainted_variable'] = var
                        call_graph.nodes[node_id]['taint_flows'] = call_graph.nodes[node_id].get('taint_flows', [])
                        call_graph.nodes[node_id]['taint_flows'].append(flow_id)
                        tainted_nodes.add(node_id)
        
        # Post-processing: ensure all nodes in taint flows have correct flags
        self._ensure_consistent_node_flags(call_graph, tainted_nodes)
        
        logger.info(f"Marked {len(tainted_nodes)} nodes as tainted in graph")
    
    def _nodes_are_similar(self, node1: str, node2: str) -> bool:
        """Check if two node IDs represent similar operations."""
        # Remove line numbers and normalize
        clean1 = re.sub(r':\d+', '', node1).strip()
        clean2 = re.sub(r':\d+', '', node2).strip()
        
        # Check for similar function calls
        if '(' in clean1 and '(' in clean2:
            func1 = clean1.split('(')[0]
            func2 = clean2.split('(')[0]
            return func1 == func2
        
        # Check for similar variable names
        var1 = self._extract_variable_name(clean1)
        var2 = self._extract_variable_name(clean2)
        return var1 == var2 and var1 != 'unknown'
    
    def _ensure_consistent_node_flags(self, call_graph, tainted_nodes: set):
        """Ensure all nodes have consistent flags based on their content."""
        for node_id in tainted_nodes:
            node_data = call_graph.nodes.get(node_id, {})
            
            # Ensure source nodes are marked correctly
            if self._is_taint_source(node_id, node_data) and not node_data.get('is_source', False):
                call_graph.nodes[node_id]['is_source'] = True
                call_graph.nodes[node_id]['source_type'] = self._classify_source_type(node_id)
            
            # Ensure sink nodes are marked correctly
            if self._is_taint_sink(node_id, node_data) and not node_data.get('is_sink', False):
                call_graph.nodes[node_id]['is_sink'] = True
                call_graph.nodes[node_id]['sink_type'] = self._classify_detailed_sink_type(node_id)
            
            # Ensure sanitizer nodes are marked correctly
            if self._is_sanitizer(node_id, node_data) and not node_data.get('is_sanitizer', False):
                call_graph.nodes[node_id]['is_sanitizer'] = True
                call_graph.nodes[node_id]['sanitizer_type'] = self._classify_sanitizer_type(node_id)
    
    def _is_taint_source(self, node_id: str, node_data: Dict[str, Any]) -> bool:
        """Check if a node represents a taint source."""
        if not node_id:
            return False
        node_lower = node_id.lower()
        return any(pattern in node_lower for pattern in [
            'request.get', 'request.post', 'request.files', 'request.headers',
            'input(', 'sys.argv', 'os.environ', 'request.form',
            'request.json', 'request.data', 'request.cookies'
        ])
    
    def _is_taint_sink(self, node_id: str, node_data: Dict[str, Any]) -> bool:
        """Check if a node represents a taint sink."""
        if not node_id:
            return False
        node_lower = node_id.lower()
        return any(pattern in node_lower for pattern in [
            'raw(', 'execute(', 'execute_call', 'cursor.execute', 'render(', 
            'eval(', 'exec(', 'system(', 'subprocess.', 'open(', 'file(',
            'response.write', 'print(', 'format(', 'httpresponse'
        ])
    
    def _is_sanitizer(self, node_id: str, node_data: Dict[str, Any]) -> bool:
        """Check if a node represents a sanitizer."""
        if not node_id:
            return False
        node_lower = node_id.lower()
        return any(pattern in node_lower for pattern in [
            'escape(', 'clean(', 'sanitize(', 'validate(',
            'filter(', 'strip(', 'bleach.', 'html.escape'
        ])
    
    def _classify_detailed_sink_type(self, node_id: str) -> str:
        """Classify sink into detailed type with comprehensive patterns."""
        if not node_id:
            return "unknown"
        node_lower = node_id.lower()
        
        # SQL-related sinks
        if any(pattern in node_lower for pattern in [
            'raw(', 'execute(', 'cursor.execute', 'query(', 'sql',
            'connection.execute', 'db.execute', '.execute_sql'
        ]):
            return 'sql_execution'
        
        # Template/HTML rendering sinks
        elif any(pattern in node_lower for pattern in [
            'render(', 'render_template', 'template.render', 'html',
            'response.write', 'httpresponse', 'render_to_response'
        ]):
            return 'template_rendering'
        
        # Code execution sinks
        elif any(pattern in node_lower for pattern in [
            'eval(', 'exec(', 'compile(', 'execfile('
        ]):
            return 'code_execution'
        
        # Command execution sinks
        elif any(pattern in node_lower for pattern in [
            'system(', 'subprocess', 'popen(', 'call(', 'run(',
            'os.system', 'commands.', 'shell=true'
        ]):
            return 'command_execution'
        
        # File operation sinks
        elif any(pattern in node_lower for pattern in [
            'open(', 'file(', 'writefile', 'readfile', 'os.path',
            'pathlib', 'copyfile', 'movefile'
        ]):
            return 'file_operation'
        
        # HTTP response sinks
        elif any(pattern in node_lower for pattern in [
            'response.write', 'print(', 'output', 'echo',
            'response.content', 'httpresponse'
        ]):
            return 'http_response'
        
        # URL/Redirect sinks
        elif any(pattern in node_lower for pattern in [
            'redirect(', 'url_for', 'reverse(', 'location',
            'httpresponseredirect'
        ]):
            return 'url_redirect'
        
        # Cookie sinks
        elif any(pattern in node_lower for pattern in [
            'set_cookie', 'cookie', 'session['
        ]):
            return 'cookie_sink'
        
        # Log sinks
        elif any(pattern in node_lower for pattern in [
            'log(', 'logger.', 'logging.', 'print('
        ]):
            return 'logging_sink'
        
        # Email sinks
        elif any(pattern in node_lower for pattern in [
            'send_mail', 'email', 'smtp', 'message.send'
        ]):
            return 'email_sink'
        
        # LDAP sinks
        elif any(pattern in node_lower for pattern in [
            'ldap', 'search_s', 'bind'
        ]):
            return 'ldap_sink'
        
        # XML sinks
        elif any(pattern in node_lower for pattern in [
            'xml', 'parse(', 'etree', 'dom'
        ]):
            return 'xml_sink'
        
        else:
            # Try to infer from context
            if 'format(' in node_lower or '%' in node_id:
                return 'string_formatting'
            elif '+' in node_id and any(term in node_lower for term in ['query', 'sql', 'select']):
                return 'sql_concatenation'
            else:
                return 'unknown_sink'
    
    def _extract_sink_operation(self, node_id: str) -> str:
        """Extract the specific operation from sink node ID."""
        # Extract the operation name from the node ID
        if '.' in node_id:
            parts = node_id.split('.')
            return parts[-1] if parts else 'unknown'
        return node_id
    
    def _compute_enhanced_severity(self, flow: Dict[str, Any]) -> str:
        """Compute severity based on enhanced flow analysis."""
        vuln_type = flow.get('vulnerability_type', 'unknown')
        confidence = flow.get('confidence', 0.5)
        has_sanitization = len(flow.get('sanitization_attempts', [])) > 0
        
        # Base severity by vulnerability type
        base_severity = {
            'sql_injection': 'critical',
            'command_injection': 'critical',
            'xss': 'medium',
            'path_traversal': 'high'
        }.get(vuln_type, 'medium')
        
        # Adjust based on sanitization and confidence
        if has_sanitization and confidence < 0.7:
            severity_map = {'critical': 'high', 'high': 'medium', 'medium': 'low', 'low': 'info'}
            return severity_map.get(base_severity, base_severity)
        
        return base_severity
    
    def _generate_detailed_description(self, flow: Dict[str, Any]) -> str:
        """Generate detailed description for the vulnerability."""
        vuln_type = flow.get('vulnerability_type', 'unknown')
        source = flow.get('source', {})
        sink = flow.get('sink', {})
        path_length = len(flow.get('complete_path', []))
        
        descriptions = {
            'sql_injection': f"SQL injection vulnerability detected: User input from {source.get('type', 'unknown source')} flows through {path_length} intermediate steps to a SQL execution sink ({sink.get('type', 'unknown')}). This could allow an attacker to execute arbitrary SQL commands.",
            'xss': f"Cross-site scripting (XSS) vulnerability detected: User input from {source.get('type', 'unknown source')} flows through {path_length} steps to HTML output ({sink.get('type', 'unknown')}). This could allow script injection in user browsers.",
            'command_injection': f"Command injection vulnerability detected: User input from {source.get('type', 'unknown source')} flows through {path_length} steps to command execution ({sink.get('type', 'unknown')}). This could allow arbitrary command execution.",
            'path_traversal': f"Path traversal vulnerability detected: User input from {source.get('type', 'unknown source')} flows through {path_length} steps to file system operation ({sink.get('type', 'unknown')}). This could allow unauthorized file access."
        }
        
        return descriptions.get(vuln_type, f"Potential {vuln_type} vulnerability detected with {path_length} intermediate steps.")
    
    def _get_cwe_id(self, vuln_type: str) -> str:
        """Get CWE ID for vulnerability type."""
        cwe_map = {
            'sql_injection': 'CWE-89',
            'xss': 'CWE-79',
            'command_injection': 'CWE-78',
            'path_traversal': 'CWE-22',
            'xxe': 'CWE-611',
            'ssrf': 'CWE-918'
        }
        return cwe_map.get(vuln_type, 'CWE-20')
    
    def _generate_specific_recommendations(self, flow: Dict[str, Any]) -> List[Dict[str, str]]:
        """Generate specific recommendations based on flow analysis."""
        vuln_type = flow.get('vulnerability_type', 'unknown')
        
        recommendations = {
            'sql_injection': [
                {
                    'title': 'Use parameterized queries',
                    'description': 'Replace raw SQL with parameterized queries or ORM methods',
                    'code_example': 'User.objects.filter(username=username)  # Instead of raw SQL'
                },
                {
                    'title': 'Input validation',
                    'description': 'Validate and sanitize all user input',
                    'code_example': 'from django.core.validators import validate_slug'
                }
            ],
            'xss': [
                {
                    'title': 'Use template auto-escaping',
                    'description': 'Ensure Django template auto-escaping is enabled',
                    'code_example': '{{ user_input|escape }} or use |safe only for trusted content'
                },
                {
                    'title': 'Content Security Policy',
                    'description': 'Implement CSP headers to prevent script injection',
                    'code_example': "response['Content-Security-Policy'] = \"default-src 'self'\""
                }
            ]
        }
        
        return recommendations.get(vuln_type, [
            {
                'title': 'Input validation and sanitization',
                'description': 'Validate and sanitize all user input before use',
                'code_example': 'Always validate user input according to expected format'
            }
        ])
    
    def _extract_variable_name(self, node_id: str) -> str:
        """Extract variable name from node ID."""
        # Handle various node ID formats
        if '=' in node_id:
            # Assignment node: "var = expression"
            return node_id.split('=')[0].strip()
        elif '.' in node_id:
            # Method call or attribute access
            parts = node_id.split('.')
            # Return the object being accessed
            return parts[0] if parts else 'unknown'
        elif '(' in node_id:
            # Function call - extract variable if it's an assignment target
            if '=' in node_id:
                return node_id.split('=')[0].strip()
            # Otherwise return the function name
            return node_id.split('(')[0].strip()
        else:
            # Simple variable name
            return node_id
    
    def _infer_taint_type(self, node_id: str, node_data: Dict[str, Any]) -> str:
        """Infer the type of taint from node information."""
        if not node_id:
            return "unknown"
        node_lower = node_id.lower()
        
        # Check for specific input sources
        if any(pattern in node_lower for pattern in ['request.get', 'request.post']):
            return 'user_input'
        elif 'request.files' in node_lower:
            return 'file_upload'
        elif 'request.headers' in node_lower:
            return 'http_headers'
        elif 'request.cookies' in node_lower:
            return 'cookies'
        elif any(pattern in node_lower for pattern in ['sys.argv', 'os.environ']):
            return 'environment'
        else:
            return 'generic_input'
    
    def _classify_source_type(self, node_id: str) -> str:
        """Classify the type of taint source."""
        if not node_id:
            return "unknown"
        node_lower = node_id.lower()
        
        if 'request.get' in node_lower:
            return 'http_get_parameter'
        elif 'request.post' in node_lower:
            return 'http_post_parameter'
        elif 'request.files' in node_lower:
            return 'file_upload'
        elif 'request.json' in node_lower:
            return 'json_input'
        elif 'request.headers' in node_lower:
            return 'http_headers'
        elif 'request.cookies' in node_lower:
            return 'http_cookies'
        elif 'sys.argv' in node_lower:
            return 'command_line_argument'
        elif 'os.environ' in node_lower:
            return 'environment_variable'
        else:
            return 'unknown_source'
    
    def _infer_sink_vulnerability_type(self, node_id: str, node_data: Dict[str, Any]) -> str:
        """Infer vulnerability type from sink node."""
        if not node_id:
            return "unknown"
        node_lower = node_id.lower()
        
        if any(pattern in node_lower for pattern in ['raw(', 'execute(', 'cursor.execute']):
            return 'sql_injection'
        elif any(pattern in node_lower for pattern in ['render(', 'response.write', 'print(']):
            return 'xss'
        elif any(pattern in node_lower for pattern in ['eval(', 'exec(', 'system(', 'subprocess']):
            return 'command_injection'
        elif any(pattern in node_lower for pattern in ['open(', 'file(', 'os.path']):
            return 'path_traversal'
        else:
            return 'unknown_vulnerability'
    
    def _classify_sanitizer_type(self, node_id: str) -> str:
        """Classify the type of sanitizer."""
        if not node_id:
            return "unknown"
        node_lower = node_id.lower()
        
        if any(pattern in node_lower for pattern in ['escape(', 'html.escape']):
            return 'html_escape'
        elif 'bleach' in node_lower:
            return 'html_sanitizer'
        elif any(pattern in node_lower for pattern in ['validate(', 'clean(']):
            return 'input_validator'
        elif 'strip(' in node_lower:
            return 'string_sanitizer'
        else:
            return 'unknown_sanitizer'
    
    def _infer_sanitizer_target_type(self, node_id: str, node_data: Dict[str, Any]) -> str:
        """Infer what type of vulnerability the sanitizer targets."""
        if not node_id:
            return "unknown"
        node_lower = node_id.lower()
        
        if any(pattern in node_lower for pattern in ['html', 'escape', 'bleach']):
            return 'xss'
        elif any(pattern in node_lower for pattern in ['sql', 'quote', 'param']):
            return 'sql_injection'
        elif any(pattern in node_lower for pattern in ['shell', 'command']):
            return 'command_injection'
        elif any(pattern in node_lower for pattern in ['path', 'file']):
            return 'path_traversal'
        else:
            return 'generic'
    
    def _assess_sanitizer_effectiveness_detailed(self, node_id: str) -> Dict[str, Any]:
        """Assess the effectiveness of a sanitizer in detail."""
        node_lower = node_id.lower()
        
        # High effectiveness sanitizers
        if any(pattern in node_lower for pattern in ['bleach.clean', 'html.escape', 'django.utils.html.escape']):
            return {'level': 'high', 'confidence': 0.9, 'reason': 'Well-known effective sanitizer'}
        
        # Medium effectiveness sanitizers
        elif any(pattern in node_lower for pattern in ['strip(', 'replace(', 'filter(']):
            return {'level': 'medium', 'confidence': 0.6, 'reason': 'Basic sanitization, may have bypasses'}
        
        # Low effectiveness or unknown
        else:
            return {'level': 'low', 'confidence': 0.3, 'reason': 'Unknown or potentially ineffective sanitizer'}
    
    def _trace_complete_path(self, call_graph, source_node: str, sink_node: str) -> Dict[str, Any]:
        """
        Trace the complete path from source to sink with detailed information.
        """
        import networkx as nx
        
        try:
            # Find all simple paths from source to sink
            paths = list(nx.all_simple_paths(call_graph, source_node, sink_node, cutoff=10))
            
            if not paths:
                return {'complete_path': [], 'path_found': False}
            
            # Use the shortest path for analysis (can be extended to analyze all paths)
            shortest_path = min(paths, key=len)
            
            complete_path = []
            path_snippets = []
            tainted_variables = set()
            intermediate_functions = set()
            data_transformations = []
            
            for i, node_id in enumerate(shortest_path):
                node_data = call_graph.nodes.get(node_id, {})
                
                step_info = {
                    'step': i,
                    'node_id': node_id,
                    'function': node_data.get('function_name', 'unknown'),
                    'file': node_data.get('file_path', ''),
                    'line': node_data.get('line', 0),
                    'statement_id': node_data.get('statement_id', ''),
                    'node_type': self._classify_node_type(node_id, node_data),
                    'code_snippet': node_data.get('code', ''),
                    'variables': self._extract_variables_from_node(node_id)
                }
                
                complete_path.append(step_info)
                
                # Collect code snippets
                if step_info['code_snippet']:
                    path_snippets.append({
                        'step': i,
                        'code': step_info['code_snippet'],
                        'location': f"{step_info['file']}:{step_info['line']}"
                    })
                
                # Track tainted variables
                tainted_variables.update(step_info['variables'])
                
                # Track intermediate functions
                if step_info['function'] != 'unknown':
                    intermediate_functions.add(step_info['function'])
                
                # Detect data transformations
                if i > 0:
                    transformation = self._detect_data_transformation(
                        shortest_path[i-1], node_id, call_graph
                    )
                    if transformation:
                        data_transformations.append(transformation)
            
            return {
                'complete_path': complete_path,
                'path_found': True,
                'path_length': len(shortest_path),
                'path_snippets': path_snippets,
                'tainted_variables': list(tainted_variables),
                'intermediate_functions': list(intermediate_functions),
                'data_transformations': data_transformations,
                'alternative_paths_count': len(paths) - 1
            }
            
        except Exception as e:
            logger.error(f"Error tracing path from {source_node} to {sink_node}: {e}")
            return {'complete_path': [], 'path_found': False, 'error': str(e)}
    
    def _classify_node_type(self, node_id: str, node_data: Dict[str, Any]) -> str:
        """Classify the type of node in the data flow."""
        if self._is_taint_source(node_id, node_data):
            return 'source'
        elif self._is_taint_sink(node_id, node_data):
            return 'sink'
        elif self._is_sanitizer(node_id, node_data):
            return 'sanitizer'
        elif '=' in node_id:
            return 'assignment'
        elif '(' in node_id:
            return 'function_call'
        elif any(op in node_id for op in ['+', '-', '*', '/', '%']):
            return 'arithmetic_operation'
        elif any(op in node_id for op in ['==', '!=', '<', '>', '<=', '>=']):
            return 'comparison'
        else:
            return 'intermediate'
    
    def _extract_variables_from_node(self, node_id: str) -> List[str]:
        """Extract all variables referenced in a node."""
        variables = []
        
        # Handle assignment statements
        if '=' in node_id:
            parts = node_id.split('=')
            # Left side - assigned variable
            left_side = parts[0].strip()
            variables.append(left_side)
            
            # Right side - used variables (simplified extraction)
            right_side = parts[1].strip() if len(parts) > 1 else ''
            # Extract simple variable names (could be enhanced with AST parsing)
            import re
            var_pattern = r'\b[a-zA-Z_][a-zA-Z0-9_]*\b'
            right_vars = re.findall(var_pattern, right_side)
            variables.extend([v for v in right_vars if not v in ['True', 'False', 'None']])
        
        # Handle function calls
        elif '(' in node_id:
            # Extract variables passed as arguments (simplified)
            import re
            var_pattern = r'\b[a-zA-Z_][a-zA-Z0-9_]*\b'
            vars_in_call = re.findall(var_pattern, node_id)
            variables.extend([v for v in vars_in_call if not v in ['True', 'False', 'None']])
        
        return list(set(variables))  # Remove duplicates
    
    def _detect_data_transformation(self, prev_node: str, curr_node: str, call_graph) -> Optional[Dict[str, Any]]:
        """Detect if data is transformed between two nodes."""
        prev_data = call_graph.nodes.get(prev_node, {})
        curr_data = call_graph.nodes.get(currNode, {})
        
        # Look for common transformation patterns
        if any(op in curr_node for op in ['+', 'format(', 'join(', 'replace(']):
            return {
                'type': 'string_manipulation',
                'operation': self._extract_operation(curr_node),
                'from_node': prev_node,
                'to_node': curr_node,
                'potentially_safe': self._is_safe_transformation(curr_node)
            }
        elif any(func in curr_node for func in ['encode(', 'decode(', 'escape(', 'unescape(']):
            return {
                'type': 'encoding_transformation',
                'operation': self._extract_operation(curr_node),
                'from_node': prev_node,
                'to_node': curr_node,
                'potentially_safe': True
            }
        elif any(func in curr_node for func in ['strip(', 'clean(', 'sanitize(']):
            return {
                'type': 'sanitization_attempt',
                'operation': self._extract_operation(curr_node),
                'from_node': prev_node,
                'to_node': curr_node,
                'potentially_safe': True
            }
        
        return None
    
    def _extract_operation(self, node_id: str) -> str:
        """Extract the main operation from a node ID."""
        if '(' in node_id:
            return node_id.split('(')[0].split('.')[-1]
        elif any(op in node_id for op in ['+', '-', '*', '/']):
            for op in ['+', '-', '*', '/']:
                if op in node_id:
                    return f"arithmetic_{op}"
        return 'unknown_operation'
    
    def _is_safe_transformation(self, node_id: str) -> bool:
        """Check if a transformation is potentially safe."""
        if not node_id:
            return False
        safe_operations = ['escape(', 'encode(', 'sanitize(', 'clean(', 'validate(']
        return any(op in node_id.lower() for op in safe_operations)
    
    def _analyze_sanitization_in_path(self, path_analysis: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze sanitization attempts found in the complete path."""
        sanitization_attempts = []
        
        complete_path = path_analysis.get('complete_path', [])
        for step in complete_path:
            if step.get('node_type') == 'sanitizer':
                sanitization_attempts.append({
                    'step': step.get('step', 0),
                    'function': step.get('function', 'unknown'),
                    'line': step.get('line', 0),
                    'operation': self._extract_operation(step.get('node_id', '')),
                    'effectiveness': self._assess_sanitizer_effectiveness_detailed(step.get('node_id', '')),
                    'code_snippet': step.get('code_snippet', '')
                })
        
        # Also check data transformations for sanitization
        transformations = path_analysis.get('data_transformations', [])
        for transform in transformations:
            if transform.get('type') == 'sanitization_attempt':
                sanitization_attempts.append({
                    'step': -1,  # Not directly mapped to a step
                    'function': 'transformation',
                    'operation': transform.get('operation', 'unknown'),
                    'effectiveness': {'level': 'medium', 'confidence': 0.6},
                    'potentially_safe': transform.get('potentially_safe', False)
                })
        
        return sanitization_attempts
    
    def _analyze_attack_surface(self, path_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze the attack surface based on the complete path."""
        complete_path = path_analysis.get('complete_path', [])
        
        if not complete_path:
            return {'accessible': False, 'entry_points': [], 'complexity': 'unknown'}
        
        # Analyze entry points
        entry_points = []
        for step in complete_path:
            if step.get('node_type') == 'source':
                entry_points.append({
                    'type': self._classify_source_type(step.get('node_id', '')),
                    'location': f"{step.get('file', '')}:{step.get('line', 0)}",
                    'function': step.get('function', 'unknown')
                })
        
        # Assess complexity
        path_length = len(complete_path)
        transformation_count = len(path_analysis.get('data_transformations', []))
        
        if path_length <= 2:
            complexity = 'low'
        elif path_length <= 5:
            complexity = 'medium'
        else:
            complexity = 'high'
        
        # Check if publicly accessible
        publicly_accessible = any(
            'request.' in step.get('node_id', '').lower() or 
            'http' in step.get('node_id', '').lower()
            for step in complete_path[:2]  # Check first two steps
        )
        
        return {
            'accessible': publicly_accessible,
            'entry_points': entry_points,
            'complexity': complexity,
            'path_length': path_length,
            'transformation_count': transformation_count,
            'requires_authentication': self._check_authentication_requirement(complete_path)
        }
    
    def _check_authentication_requirement(self, complete_path: List[Dict[str, Any]]) -> bool:
        """Check if the vulnerability path requires authentication."""
        # Look for authentication-related patterns in the path
        auth_patterns = ['login', 'authenticate', 'session', 'token', 'permission']
        
        for step in complete_path:
            node_id = step.get('node_id', '').lower()
            function_name = step.get('function', '').lower()
            
            if any(pattern in node_id or pattern in function_name for pattern in auth_patterns):
                return True
        
        return False

    async def analyze_taint_flow_async(self, taint_flow: Dict[str, Any], code_context: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """
        Asynchronous version of taint flow analysis for enhanced performance.
        """
        # Get source and sink information
        source = taint_flow.get("source", {})
        sink = taint_flow.get("sink", {})
        
        source_code = code_context.get(source.get("id", ""), "No source code available")
        sink_code = code_context.get(sink.get("id", ""), "No sink code available")
        
        # Use async LLM call for faster processing
        messages = [
            {
                "role": "system",
                "content": "You are an expert security analyzer specializing in taint flow analysis. Analyze the provided source and sink for potential vulnerabilities."
            },
            {
                "role": "user", 
                "content": self._get_data_flow_analysis_prompt(
                    source.get("id", ""), 
                    sink.get("id", ""), 
                    f"Source: {source_code}\n\nSink: {sink_code}",
                    {"source": source, "sink": sink}
                )
            }
        ]
        
        try:
            # Use async LLM call
            response = await self.async_call_llm(messages, response_format={"type": "json_object"})
            
            # Enhanced response debugging
            logger.debug(f"Async LLM response type: {type(response)}")
            
            # Use safe response text extraction
            response_text = safe_get_response_text(response)
            
            if response_text is None:
                logger.warning("Could not extract text from async LLM response (likely blocked by safety filters)")
                return self.analyze_taint_flow(taint_flow, code_context)
            
            response_text = response_text.strip()
            logger.debug(f"Async response text length: {len(response_text)}")
            logger.debug(f"Async response text preview: {response_text[:200]}...")
            
            if not response_text:
                logger.warning("Empty response from async LLM call, falling back to sync method")
                return self.analyze_taint_flow(taint_flow, code_context)
            
            # Try to parse JSON response using robust parser
            try:
                logger.warning(f"DEBUG: Attempting to parse async response: {response_text[:200]}...")
                result = robust_json_parse(response_text)
                if result is None:
                    logger.warning("Robust JSON parsing failed for async response")
                    logger.warning(f"DEBUG: Full raw response: {response_text}")
                    # Try manual JSON extraction as last resort
                    result = self._extract_json_manually(response_text)
                    if result is None:
                        # Fallback to sync method
                        return self.analyze_taint_flow(taint_flow, code_context)
                else:
                    logger.warning("DEBUG: Robust JSON parsing succeeded for async response")
            except Exception as json_err:
                logger.warning(f"JSON parsing failed for async response: {json_err}")
                logger.warning(f"DEBUG: Full raw response: {response_text}")
                # Try manual JSON extraction as last resort
                result = self._extract_json_manually(response_text)
                if result is None:
                    # Fallback to sync method
                    return self.analyze_taint_flow(taint_flow, code_context)
                
            # Add taint flow ID and context
            result["taint_flow_id"] = taint_flow.get("id", "")
            result["source"] = source
            result["sink"] = sink
            
            return result
            
        except Exception as e:
            logger.error(f"Async taint flow analysis failed: {e}")
            # Fallback to sync method
            return self.analyze_taint_flow(taint_flow, code_context)
    
    def analyze_taint_flow(self, taint_flow: Dict[str, Any], code_context: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """
        Original synchronous taint flow analysis method.
        """
        # Get source and sink information  
        source = taint_flow.get("source", {})
        sink = taint_flow.get("sink", {})
        
        source_code = code_context.get(source.get("id", ""), "No source code available")
        sink_code = code_context.get(sink.get("id", ""), "No sink code available")
        
        messages = [
            {
                "role": "system",
                "content": "You are an expert security analyzer specializing in taint flow analysis. Analyze the provided source and sink for potential vulnerabilities."
            },
            {
                "role": "user", 
                "content": self._get_data_flow_analysis_prompt(
                    source.get("id", ""), 
                    sink.get("id", ""), 
                    f"Source: {source_code}\n\nSink: {sink_code}",
                    {"source": source, "sink": sink}
                )
            }
        ]
        
        try:
            response = self._call_llm(messages, response_format={"type": "json_object"})
            
            # Enhanced response debugging
            logger.debug(f"Sync LLM response type: {type(response)}")
            
            # Use safe response text extraction
            response_text = safe_get_response_text(response)
            
            if response_text is None:
                logger.warning("Could not extract text from sync LLM response (likely blocked by safety filters)")
                return {
                    "vulnerability_detected": False,
                    "vulnerability_type": "BLOCKED",
                    "severity": "LOW",
                    "confidence": 0.0,
                    "description": "Response blocked by safety filters",
                    "taint_flow_id": taint_flow.get("id", ""),
                    "source": source,
                    "sink": sink
                }
            
            response_text = response_text.strip()
            logger.debug(f"Sync response text length: {len(response_text)}")
            logger.debug(f"Sync response text preview: {response_text[:200]}...")
            
            if not response_text:
                logger.warning("Empty response from sync LLM call")
                return {
                    "vulnerability_detected": False,
                    "vulnerability_type": "UNKNOWN",
                    "severity": "LOW",
                    "confidence": 0.0,
                    "description": "No response from LLM analysis",
                    "taint_flow_id": taint_flow.get("id", ""),
                    "source": source,
                    "sink": sink
                }
            
            # Try to parse JSON response using robust parser
            try:
                logger.warning(f"DEBUG: Attempting to parse sync response: {response_text[:200]}...")
                result = robust_json_parse(response_text)
                if result is None:
                    logger.warning("Robust JSON parsing failed for sync response")
                    logger.warning(f"DEBUG: Full raw sync response: {response_text}")
                    # Try manual JSON extraction as last resort
                    result = self._extract_json_manually(response_text)
                    if result is None:
                        return {
                            "vulnerability_detected": False,
                            "vulnerability_type": "PARSE_ERROR",
                            "severity": "LOW", 
                            "confidence": 0.0,
                            "description": "Failed to parse LLM response",
                            "taint_flow_id": taint_flow.get("id", ""),
                            "source": source,
                            "sink": sink
                        }
                else:
                    logger.warning("DEBUG: Robust JSON parsing succeeded for sync response")
            except Exception as json_err:
                logger.warning(f"JSON parsing failed for sync response: {json_err}")
                logger.warning(f"DEBUG: Full raw sync response: {response_text}")
                # Try manual JSON extraction as last resort
                result = self._extract_json_manually(response_text)
                if result is None:
                    return {
                        "vulnerability_detected": False,
                        "vulnerability_type": "PARSE_ERROR",
                        "severity": "LOW", 
                        "confidence": 0.0,
                        "description": f"Failed to parse LLM response: {json_err}",
                        "taint_flow_id": taint_flow.get("id", ""),
                        "source": source,
                        "sink": sink
                    }
                
            # Add taint flow ID and context
            result["taint_flow_id"] = taint_flow.get("id", "")
            result["source"] = source
            result["sink"] = sink
            
            return result
            
        except Exception as e:
            logger.error(f"Taint flow analysis failed: {e}")
            return {
                "vulnerability_detected": False,
                "vulnerability_type": "ANALYSIS_ERROR",
                "severity": "LOW",
                "confidence": 0.0,
                "description": f"Analysis failed with error: {e}",
                "taint_flow_id": taint_flow.get("id", ""),
                "source": source,
                "sink": sink
            }
    
    def _extract_json_manually(self, response_text: str) -> Optional[Dict[str, Any]]:
        """
        Manual JSON extraction as a last resort when robust parsing fails.
        
        Args:
            response_text: Raw response text from LLM
            
        Returns:
            Parsed JSON object or None if extraction fails
        """
        try:
            import json
            import re
            
            logger.warning(f"DEBUG: Manual extraction attempting to parse: {response_text[:300]}...")
            
            # Remove markdown code blocks if present
            cleaned = re.sub(r'```(?:json|python|javascript)?\s*', '', response_text)
            cleaned = re.sub(r'```\s*$', '', cleaned)
            
            logger.warning(f"DEBUG: After cleaning markdown: {cleaned[:200]}...")
            
            # Try to find JSON object boundaries
            brace_count = 0
            start_idx = -1
            
            for i, char in enumerate(cleaned):
                if char == '{':
                    if start_idx == -1:
                        start_idx = i
                    brace_count += 1
                elif char == '}':
                    brace_count -= 1
                    if brace_count == 0 and start_idx != -1:
                        # Found complete JSON object
                        json_str = cleaned[start_idx:i+1]
                        try:
                            return json.loads(json_str)
                        except json.JSONDecodeError:
                            continue
            
            # If no complete object found, try the entire cleaned text
            try:
                return json.loads(cleaned.strip())
            except json.JSONDecodeError:
                pass
                
            # Final attempt: extract everything between first { and last }
            first_brace = cleaned.find('{')
            last_brace = cleaned.rfind('}')
            
            if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
                json_str = cleaned[first_brace:last_brace+1]
                try:
                    return json.loads(json_str)
                except json.JSONDecodeError:
                    pass
            
            logger.warning("Manual JSON extraction failed - no valid JSON found")
            return None
            
        except Exception as e:
            logger.warning(f"Manual JSON extraction failed with error: {e}")
            return None
    
    async def async_call_llm(self, messages: List[Dict[str, str]], **kwargs) -> Any:
        """
        Asynchronous LLM call for concurrent processing.
        
        Args:
            messages: List of message dictionaries
            **kwargs: Additional parameters for LLM call
            
        Returns:
            LLM response
        """
        # If the LLM client has async support, use it
        if hasattr(self.llm_client, 'generate_content_async'):
            return await self.llm_client.generate_content_async(messages, **kwargs)
        elif hasattr(self.llm_client, 'async_generate'):
            return await self.llm_client.async_generate(messages, **kwargs)
        else:
            # Fallback to sync call in thread pool
            loop = asyncio.get_event_loop()
            return await loop.run_in_executor(None, self._call_llm, messages, kwargs.get('response_format'))

def create_taint_analyzer(
    llm_client=None,
    knowledge_repository: Optional[KnowledgeRepository] = None,
    callgraph_client=None,
    project_root: Optional[str] = None,
    temperature: float = 0.2,
    max_tokens: int = 65535
):
    """
    Create a TaintAnalyzerAgent instance.
    
    Args:
        llm_client: LLM client for agent reasoning
        knowledge_repository: Repository to store and retrieve knowledge
        callgraph_client: Client for accessing callgraph data
        project_root: Root directory of the project
        temperature: Temperature for LLM generation
        max_tokens: Maximum tokens for LLM generation
        
    Returns:
        TaintAnalyzerAgent instance
    """
    return TaintAnalyzerAgent(
        llm_client=llm_client,
        knowledge_repository=knowledge_repository,
        callgraph_client=callgraph_client,
        project_root=project_root,
        temperature=temperature,
        max_tokens=max_tokens
    )