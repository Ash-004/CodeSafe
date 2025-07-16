import logging
from typing import Dict, Any, Optional, List
from backend.llm.agents.base import BaseAgent
from backend.llm.agents.knowledge_repository import KnowledgeRepository
import datetime
import json

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class BusinessLogicAgent(BaseAgent):
    """
    Agent responsible for analyzing business logic vulnerabilities in code.
    Focuses on identifying ways to abuse application features for unintended purposes.
    """

    def __init__(self, 
                 llm_client=None,
                 knowledge_repository: Optional[KnowledgeRepository] = None,
                 temperature: float = 0.3,  # Higher temperature for more creative reasoning
                 max_tokens: int = 65535,
                 project_root: Optional[str] = None):
        """
        Initialize the business logic analyzer agent.
        
        Args:
            llm_client: LLM client for generating analysis
            knowledge_repository: Repository to store and retrieve knowledge
            temperature: Temperature setting for LLM generation (higher for more creative reasoning)
            max_tokens: Maximum tokens for LLM generation
            project_root: Root directory of the project being analyzed
        """
        super().__init__(llm_client=llm_client, temperature=temperature, max_tokens=max_tokens)
        self.knowledge_repository = knowledge_repository
        self.project_root = project_root
        
        system_prompt = """
        You are the Business Logic Analysis Agent. Your purpose is to uncover security flaws
        in the fundamental business logic of an application. You think like a creative attacker
        trying to abuse features for unintended purposes.

        Your areas of expertise include:
        - Feature Abuse: Exploiting features for purposes they were not designed for (e.g., using a discount code multiple times).
        - State Machine Flaws: Bypassing required steps or manipulating state transitions (e.g., completing an order without payment).
        - Race Conditions: Exploiting timing windows to perform duplicate actions.
        - Unforeseen Economic Consequences: Identifying ways to manipulate pricing, inventory, or rewards.

        When analyzing a piece of code, you should:
        1.  First, infer the intended business purpose of the function.
        2.  Brainstorm ways this purpose could be subverted by a malicious user.
        3.  Consider edge cases and unexpected user inputs.
        4.  Formulate concrete, testable hypotheses about potential business logic flaws.
        
        Think outside the box. These are not simple injection flaws; they are about twisting the application's features against itself.
        """
        self.system_prompt = system_prompt
        
        self.add_tool({
            "name": "identify_business_logic_flaws",
            "description": "Analyzes a code snippet to brainstorm potential business logic vulnerabilities.",
            "parameters": {
                "code_snippet": "The code of the function to analyze.",
                "context": "Additional context, such as the function's purpose or related data models."
            },
            "function": self._identify_business_logic_flaws
        })

    def _identify_business_logic_flaws(self, code_snippet: str, context: str) -> Dict[str, Any]:
        """
        Identify potential business logic flaws in a code snippet.
        
        Args:
            code_snippet: The code to analyze
            context: Additional context about the code's purpose
            
        Returns:
            Dictionary with potential business logic vulnerabilities
        """
        if not self.llm_client:
            return {"status": "error", "message": "LLM client is not available."}
            
        prompt = f"""
        Given the following code snippet and its context, brainstorm potential business logic vulnerabilities.
        Focus on how a malicious user could abuse the intended functionality.

        Context: {context}

        Code:
        ```
        {code_snippet}
        ```

        List 1-3 potential, specific business logic hypotheses. For each, describe the flaw and how it might be exploited.
        Format your response as a list of strings.
        """
        
        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": prompt}
        ]
        
        try:
            response = self._call_llm(messages)
            response_text = getattr(response, "text", "")
            
            # Parse the response text to extract hypotheses
            # This is a simple implementation - in a real system, you might want more robust parsing
            hypotheses = []
            lines = response_text.split("\n")
            current_hypothesis = ""
            
            for line in lines:
                line = line.strip()
                if line.startswith("- ") or line.startswith("1. ") or line.startswith("2. ") or line.startswith("3. "):
                    if current_hypothesis:
                        hypotheses.append(current_hypothesis.strip())
                    current_hypothesis = line[2:] if line.startswith("- ") else line[3:]
                elif current_hypothesis:
                    current_hypothesis += " " + line
            
            if current_hypothesis:
                hypotheses.append(current_hypothesis.strip())
            
            if not hypotheses:
                # If we couldn't parse hypotheses, just return the raw response
                return {
                    "status": "success",
                    "raw_analysis": response_text,
                    "hypotheses": [response_text]
                }
                
            return {
                "status": "success",
                "hypotheses": hypotheses
            }
            
        except Exception as e:
            logger.error(f"Error identifying business logic flaws: {e}")
            return {"status": "error", "message": str(e)}

    def analyze(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        The main analysis method for the Business Logic Agent.
        
        Args:
            input_data: Dictionary containing at minimum code_snippet and context keys
            
        Returns:
            Dictionary with analysis results
        """
        code_snippet = input_data.get("code_snippet")
        context = input_data.get("context", "No additional context provided.")
        
        if not code_snippet:
            return {"status": "error", "message": "Missing code_snippet in input data."}
            
        # If we have a hypothesis_id, we should update an existing hypothesis
        hypothesis_id = input_data.get("hypothesis_id")
        
        analysis_result = self._identify_business_logic_flaws(code_snippet, context)
        
        # If we have a knowledge repository and a hypothesis_id, update the hypothesis
        if hypothesis_id and self.knowledge_repository and analysis_result.get("status") == "success":
            hypothesis = self.knowledge_repository.get_hypothesis(hypothesis_id)
            if hypothesis:
                # Update the hypothesis with our findings
                # This is a simplified implementation - in a real system, you might want more sophisticated updates
                hypothesis.update_with_findings(analysis_result.get("hypotheses", []))
                self.knowledge_repository.update_hypothesis(hypothesis)
                
                return {
                    "status": "success",
                    "message": f"Updated hypothesis {hypothesis_id} with business logic analysis.",
                    "analysis_result": analysis_result
                }
        
        # If we don't have a hypothesis_id or knowledge repository, just return the analysis
        return analysis_result

    async def analyze_async(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Asynchronous version of analyze method for enhanced performance.
        
        Args:
            input_data: Dictionary containing code_snippet and context
            
        Returns:
            Dictionary with analysis results
        """
        code_snippet = input_data.get("code_snippet", "")
        context = input_data.get("context", "")
        
        if not code_snippet:
            return {"status": "error", "message": "Missing code snippet for business logic analysis."}
        
        # Use async LLM call for business logic analysis
        try:
            prompt = f"""
            Analyze the following code for potential business logic vulnerabilities:
            
            Code:
            {code_snippet}
            
            Context:
            {context}
            
            Look for:
            1. Feature abuse opportunities (e.g., using discount codes multiple times)
            2. State machine flaws (e.g., bypassing required steps)
            3. Race conditions (e.g., timing windows for duplicate actions)
            4. Economic consequences (e.g., manipulating pricing, inventory)
            5. Business rule violations (e.g., unauthorized access to resources)
            
            For each potential vulnerability found, provide:
            - A clear description of the flaw
            - The potential impact
            - How an attacker might exploit it
            - Suggested remediation
            
            Format your response as a JSON object with the following structure:
            {{
                "vulnerabilities": [
                    {{
                        "title": "Brief title",
                        "description": "Detailed description of the vulnerability",
                        "impact": "Potential impact on the business",
                        "exploitation": "How this could be exploited",
                        "remediation": "Suggested fix"
                    }}
                ],
                "summary": "Overall assessment summary"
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
                    "analysis_type": "business_logic",
                    "findings": result,
                    "timestamp": datetime.datetime.now().isoformat()
                }
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse async business logic analysis JSON: {e}")
                # Fallback to sync method
                return self.analyze(input_data)
                
        except Exception as e:
            logger.error(f"Error in async business logic analysis: {e}")
            # Fallback to sync method
            return self.analyze(input_data)

def create_business_logic_analyzer(llm_client=None, knowledge_repository=None, project_root=None):
    """
    Create a business logic analyzer agent.
    
    Args:
        llm_client: LLM client for agent reasoning
        knowledge_repository: Shared knowledge repository
        project_root: Root directory of the project
        
    Returns:
        BusinessLogicAgent instance
    """
    return BusinessLogicAgent(
        llm_client=llm_client,
        knowledge_repository=knowledge_repository,
        project_root=project_root
    )