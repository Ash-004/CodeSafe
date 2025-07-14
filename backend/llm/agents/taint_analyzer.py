import logging
import json
from typing import Dict, Any, Optional, List

from backend.llm.agents.base import BaseAgent
from backend.llm.agents.knowledge_repository import KnowledgeRepository

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


class TaintAnalyzerAgent(BaseAgent):
    """
    A specialized agent for detecting taint-style vulnerabilities by analyzing data flows.
    """

    def __init__(self,
                 llm_client=None,
                 knowledge_repository: Optional[KnowledgeRepository] = None,
                 callgraph_client=None,
                 temperature: float = 0.3,
                 max_tokens: int = 4096,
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
            return json.loads(response.text)
        except (json.JSONDecodeError, AttributeError) as e:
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
            "vulnerability_detected": true/false,
            "vulnerability_type": "Type of vulnerability (e.g., SQL_INJECTION, XSS, PATH_TRAVERSAL)",
            "severity": "HIGH/MEDIUM/LOW",
            "confidence": 0.8, // Value between 0 and 1
            "description": "Detailed description of the vulnerability",
            "vulnerable_functions": ["function1", "function2"], // List of vulnerable function names
            "vulnerable_paths": ["path1", "path2"], // List of vulnerable paths (e.g., "file.py:function:line")
            "exploitation": "Description of how the vulnerability could be exploited",
            "remediation": "Description of how the vulnerability could be remediated",
            "code_snippet": "Relevant code snippet showing the vulnerability"
        }}

        Your response must be valid JSON. Do not include any explanations or text outside the JSON object.
        """

    def analyze_sanitization(self, path_nodes: List[Dict], vulnerability_type: str, full_path_code: str) -> Dict[str, Any]:
        """
        Analyze a callgraph path for sanitization.

        Args:
            path_nodes: List of nodes in the callgraph path.
            vulnerability_type: Type of vulnerability to check for.
            full_path_code: The concatenated code snippets along the path.

        Returns:
            Dictionary with sanitization analysis.
        """
        prompt = f"""
        Analyze the following code path to determine if it contains adequate sanitization or validation
        to prevent a {vulnerability_type} vulnerability. The data flows from the first snippet to the last.

        Code Path:
        {full_path_code}

        Based on the code, is the input properly sanitized or validated for {vulnerability_type}?
        Provide a direct 'true' or 'false' answer for 'is_sanitized', a brief 'reason' for your conclusion,
        and a 'confidence' score (0.0 to 1.0).
        Format your response as a JSON object.
        """
        messages = [{"role": "user", "content": prompt}]
        try:
            response = self._call_llm(messages, response_format={"type": "json_object"})
            return json.loads(response.text)
        except (json.JSONDecodeError, AttributeError) as e:
            logger.error(f"Failed to get or parse LLM response for sanitization analysis: {e}")
            return {"is_sanitized": False, "reason": "Failed to analyze sanitization.", "confidence": 0.0}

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

        Format your response as JSON with the following structure:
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
          "detection_difficulty": "easy/medium/hard",
          "impact": "Description of potential impact"
        }}
        """
        messages = [{"role": "user", "content": prompt}]
        try:
            response = self._call_llm(messages, response_format={"type": "json_object"})
            return json.loads(response.text)
        except (json.JSONDecodeError, AttributeError) as e:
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

def create_taint_analyzer(
    llm_client,
    knowledge_repository: Optional[KnowledgeRepository] = None,
    callgraph_client=None,
    project_root: Optional[str] = None
) -> TaintAnalyzerAgent:
    """
    Factory function to create a TaintAnalyzerAgent.
    
    Args:
        llm_client: LLM client for agent reasoning.
        knowledge_repository: Shared knowledge repository.
        callgraph_client: Client for accessing the callgraph.
        project_root: Root directory of the project.
        
    Returns:
        An instance of TaintAnalyzerAgent.
    """
    return TaintAnalyzerAgent(
        llm_client=llm_client,
        knowledge_repository=knowledge_repository,
        callgraph_client=callgraph_client,
        project_root=project_root,
    ) 