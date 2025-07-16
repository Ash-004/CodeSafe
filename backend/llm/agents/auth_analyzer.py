import logging
from typing import Dict, Any, Optional
from backend.llm.agents.base import BaseAgent
from backend.llm.agents.knowledge_repository import KnowledgeRepository
import datetime
import json

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class AuthAnalyzerAgent(BaseAgent):
    """
    Agent responsible for analyzing authentication and authorization aspects of code
    to identify security vulnerabilities related to access control.
    """

    def __init__(self, 
                 llm_client=None,
                 knowledge_repository: Optional[KnowledgeRepository] = None,
                 callgraph_client=None,
                 temperature: float = 0.2,
                 max_tokens: int = 65535,
                 project_root: Optional[str] = None):
        """
        Initialize the authentication analyzer agent.
        
        Args:
            llm_client: LLM client for generating analysis
            knowledge_repository: Repository to store and retrieve knowledge
            callgraph_client: Client to interact with the code callgraph
            temperature: Temperature setting for LLM generation
            max_tokens: Maximum tokens for LLM generation
            project_root: Root directory of the project being analyzed
        """
        super().__init__(llm_client=llm_client, temperature=temperature, max_tokens=max_tokens)
        self.knowledge_repository = knowledge_repository
        self.callgraph_client = callgraph_client
        self.project_root = project_root
        
        system_prompt = """
        You are the Authentication and Authorization Analysis Agent. Your mission is to
        identify security flaws related to access control in web applications.

        Your areas of expertise include:
        - Broken Authentication: Weak password policies, session hijacking, etc.
        - Missing Authorization Checks: Failure to verify user permissions.
        - Insecure Direct Object References (IDOR): Accessing data without proper ownership checks.
        - Privilege Escalation: Gaining higher-level permissions improperly.
        - Cross-Site Request Forgery (CSRF): Forcing users to execute unwanted actions.

        When analyzing a piece of code or a vulnerability hypothesis, you must:
        1.  Scrutinize the code for authentication decorators (e.g., @login_required).
        2.  Verify that authorization checks are performed before accessing sensitive data or functions.
        3.  Look for patterns where user-supplied IDs are used in database queries without checking ownership.
        4.  Assess the application's session management and CSRF protection.
        
        Always provide clear, evidence-based reasoning for your findings.
        """
        self.system_prompt = system_prompt
        
        self.add_tool({
            "name": "find_auth_decorators",
            "description": "Finds authentication-related decorators for a given function node in the callgraph.",
            "parameters": {
                "node_id": "The ID of the function node to inspect."
            },
            "function": self._find_auth_decorators
        })

    def _find_auth_decorators(self, node_id: str) -> Dict[str, Any]:
        """
        Find authentication-related decorators for a specified function node.
        
        Args:
            node_id: The ID of the function node to inspect
            
        Returns:
            Dictionary with status and found decorators or error message
        """
        if not self.callgraph_client:
            return {"status": "error", "message": "Callgraph client is not available."}
            
        try:
            decorators = self.callgraph_client.get_decorators(node_id)
            auth_decorators = [
                d for d in decorators 
                if "login_required" in d or "permission_required" in d
            ]
            
            if not auth_decorators:
                return {"status": "success", "found": False, "message": "No authentication decorators found."}
                
            return {
                "status": "success",
                "found": True,
                "decorators": auth_decorators
            }
        except Exception as e:
            logger.error(f"Error finding decorators for node {node_id}: {e}")
            return {"status": "error", "message": str(e)}

    def analyze(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze code for authentication and authorization issues.
        
        Args:
            input_data: Dictionary containing at minimum a hypothesis_id to analyze
            
        Returns:
            Dictionary with analysis results
        """
        hypothesis_id = input_data.get("hypothesis_id")
        if not hypothesis_id or not self.knowledge_repository:
            return {"status": "error", "message": "Missing hypothesis_id or knowledge repository."}

        hypothesis = self.knowledge_repository.get_hypothesis(hypothesis_id)
        if not hypothesis:
            return {"status": "error", "message": f"Hypothesis {hypothesis_id} not found."}

        # For now, we'll just use the tool on the first piece of evidence's code reference
        # A more robust implementation would iterate or reason about which node to check
        if not hypothesis.evidence:
            return {"status": "info", "message": "Hypothesis has no evidence to analyze."}
            
        first_evidence = hypothesis.evidence[0]
        if not first_evidence.code_references:
            return {"status": "info", "message": "Evidence has no code references to analyze."}

        node_id = first_evidence.code_references[0].get("node_id")
        if not node_id:
            return {"status": "info", "message": "Code reference does not contain a node_id."}

        decorator_info = self._find_auth_decorators(node_id)
        
        # Here, you would typically use the LLM to reason about the decorator_info
        # and update the hypothesis. For now, we'll just return the findings.
        
        return {
            "status": "success",
            "analysis_summary": f"Analyzed node {node_id} for auth decorators.",
            "findings": decorator_info
        }

    async def analyze_async(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Asynchronous version of analyze method for enhanced performance.
        
        Args:
            input_data: Dictionary containing at minimum a hypothesis_id to analyze
            
        Returns:
            Dictionary with analysis results
        """
        hypothesis_id = input_data.get("hypothesis_id")
        if not hypothesis_id or not self.knowledge_repository:
            return {"status": "error", "message": "Missing hypothesis_id or knowledge repository."}

        hypothesis = self.knowledge_repository.get_hypothesis(hypothesis_id)
        if not hypothesis:
            return {"status": "error", "message": f"Hypothesis {hypothesis_id} not found."}

        # For now, we'll just use the tool on the first piece of evidence's code reference
        # A more robust implementation would iterate or reason about which node to check
        if not hypothesis.evidence:
            return {"status": "info", "message": "Hypothesis has no evidence to analyze."}
            
        first_evidence = hypothesis.evidence[0]
        if not first_evidence.code_references:
            return {"status": "info", "message": "Evidence has no code references to analyze."}

        node_id = first_evidence.code_references[0].get("node_id")
        if not node_id:
            return {"status": "info", "message": "Code reference does not contain a node_id."}

        # Use async LLM to analyze authentication and authorization patterns
        try:
            # Get decorator info
            decorator_info = self._find_auth_decorators(node_id)
            
            # Use async LLM call for deeper analysis
            prompt = f"""
            Analyze this authentication/authorization information for security vulnerabilities:
            
            Hypothesis: {hypothesis.title}
            Description: {hypothesis.description}
            
            Node ID: {node_id}
            Decorator Information: {json.dumps(decorator_info, indent=2)}
            
            Look for:
            1. Missing authentication checks
            2. Inadequate authorization controls
            3. Insecure Direct Object References (IDOR)
            4. Privilege escalation opportunities
            5. CSRF protection gaps
            6. Session management issues
            
            Provide a detailed analysis in JSON format:
            {{
                "vulnerabilities": [
                    {{
                        "type": "vulnerability_type",
                        "severity": "HIGH/MEDIUM/LOW",
                        "description": "Detailed description",
                        "evidence": "Supporting evidence",
                        "remediation": "Suggested fix"
                    }}
                ],
                "summary": "Overall security assessment",
                "confidence": "confidence_score_0_to_1"
            }}
            """
            
            messages = [
                {"role": "system", "content": self.system_prompt},
                {"role": "user", "content": prompt}
            ]
            
            response = await self.async_call_llm(messages, response_format={"type": "json_object"})
            response_text = response.text if hasattr(response, 'text') else str(response)
            
            try:
                result = json.loads(response_text)
                return {
                    "status": "success",
                    "analysis_type": "authentication_authorization",
                    "node_id": node_id,
                    "decorator_info": decorator_info,
                    "llm_analysis": result,
                    "timestamp": datetime.datetime.now().isoformat()
                }
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse async auth analysis JSON: {e}")
                # Fallback to sync method
                return self.analyze(input_data)
                
        except Exception as e:
            logger.error(f"Error in async auth analysis: {e}")
            # Fallback to sync method
            return self.analyze(input_data)

def create_auth_analyzer(llm_client=None, knowledge_repository=None, callgraph_client=None, project_root=None):
    """
    Factory function to create an AuthAnalyzerAgent instance.
    
    Args:
        llm_client: LLM client for generating analysis
        knowledge_repository: Repository to store and retrieve knowledge
        callgraph_client: Client to interact with the code callgraph
        project_root: Root directory of the project being analyzed
        
    Returns:
        Configured AuthAnalyzerAgent instance
    """
    return AuthAnalyzerAgent(
        llm_client=llm_client,
        knowledge_repository=knowledge_repository,
        callgraph_client=callgraph_client,
        project_root=project_root
    )