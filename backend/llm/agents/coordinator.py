import logging
import time
import json
from typing import Dict, List, Optional, Any

from .base import BaseAgent
from ..knowledge_repository import KnowledgeRepository, Hypothesis, Evidence

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class CoordinatorAgent(BaseAgent):
    """
    Coordinator Agent that orchestrates a team of specialized security agents
    to detect vulnerabilities in code.
    """
    
    def __init__(self, 
                 llm_client=None,
                 knowledge_repository: Optional[KnowledgeRepository] = None,
                 specialized_agents: Optional[Dict[str, BaseAgent]] = None,
                 temperature: float = 0.2,
                 max_tokens: int = 65535,
                 project_root: Optional[str] = None):
        """
        Create a CoordinatorAgent instance.
        
        Args:
            llm_client: LLM client for agent reasoning
            knowledge_repository: Shared knowledge repository
            specialized_agents: Dictionary of specialized agents
            temperature: Temperature for LLM generation
            max_tokens: Maximum tokens for LLM generation
            project_root: Root directory of the project
            
        Returns:
            CoordinatorAgent instance
        """
        # Define system prompt for coordinator agent
        system_prompt = """
        You are the Coordinator Agent, responsible for orchestrating a team of specialized security agents
        to detect vulnerabilities in code. Your role includes:
        
        1. Distributing tasks to specialized agents based on their expertise
        2. Aggregating and synthesizing findings from different agents
        3. Resolving contradictions and conflicts between agent findings
        4. Making final decisions on vulnerability confirmation
        5. Prioritizing vulnerabilities based on severity and confidence
        
        You have access to the following specialized agents:
        - Taint Analysis Agent: Focuses on data flow vulnerabilities
        - Authentication/Authorization Agent: Focuses on access control issues
        - Business Logic Agent: Focuses on application-specific flaws
        - Configuration Agent: Focuses on security misconfigurations
        - Exploit Simulation Agent: Validates vulnerability exploitability
        
        For each potential vulnerability, you should:
        1. Create an initial hypothesis
        2. Assign investigation tasks to appropriate specialized agents
        3. Collect and evaluate evidence from the agents
        4. Resolve any contradictions in the evidence
        5. Make a final determination on the vulnerability
        6. Provide a comprehensive report with evidence and recommendations
        
        Always think step by step and justify your decisions with clear reasoning.
        """
        
        super().__init__(
            agent_name="CoordinatorAgent",
            llm_client=llm_client,
            system_prompt=system_prompt,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        
        self.knowledge_repository = knowledge_repository
        self.specialized_agents = specialized_agents or {}
        self.project_root = project_root
        self.active_investigations = {}
        
        # Tool to create a new hypothesis
        self.add_tool({
            "name": "create_hypothesis",
            "description": "Create a new vulnerability hypothesis",
            "parameters": {
                "title": "Title of the hypothesis",
                "description": "Detailed description of the hypothesis",
                "vulnerability_type": "Type of vulnerability (e.g., 'SQL_INJECTION', 'XSS')",
                "file_path": "(Optional) Relative file path where the potential vulnerability is located",
                "line_number": "(Optional) Line number within the file where the vulnerability starts",
                "function_name": "(Optional) Function or method name containing the vulnerability"
            },
            "function": self._create_hypothesis
        })
        
        # Tool to assign a task to a specialized agent
        self.add_tool({
            "name": "assign_task",
            "description": "Assign a task to a specialized agent",
            "parameters": {
                "agent_type": "Type of agent to assign the task to",
                "hypothesis_id": "ID of the hypothesis to investigate",
                "task_description": "Description of the task to perform"
            },
            "function": self._assign_task
        })
        
        # Tool to get investigation status
        self.add_tool({
            "name": "get_investigation_status",
            "description": "Get the status of an investigation",
            "parameters": {
                "hypothesis_id": "ID of the hypothesis to check"
            },
            "function": self._get_investigation_status
        })
        
        # Tool to update hypothesis status
        self.add_tool({
            "name": "update_hypothesis_status",
            "description": "Update the status of a hypothesis",
            "parameters": {
                "hypothesis_id": "ID of the hypothesis to update",
                "status": "New status (proposed, investigating, confirmed, rejected)"
            },
            "function": self._update_hypothesis_status
        })
        
        # Tool to resolve contradictions
        self.add_tool({
            "name": "resolve_contradictions",
            "description": "Resolve contradictions in evidence for a hypothesis",
            "parameters": {
                "hypothesis_id": "ID of the hypothesis to check for contradictions"
            },
            "function": self._resolve_contradictions
        })
        
        # Tool to generate final report
        self.add_tool({
            "name": "generate_final_report",
            "description": "Generate a final report for a confirmed vulnerability",
            "parameters": {
                "hypothesis_id": "ID of the confirmed hypothesis"
            },
            "function": self._generate_final_report
        })
    
    def _create_hypothesis(
        self,
        title: str,
        description: str,
        vulnerability_type: str,
        file_path: Optional[str] = None,
        line_number: Optional[int] = None,
        function_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Create a new vulnerability hypothesis.
        
        Args:
            title: Title of the hypothesis
            description: Detailed description of the hypothesis
            vulnerability_type: Type of vulnerability
            file_path: Relative file path where the potential vulnerability is located
            line_number: Line number within the file where the vulnerability starts
            function_name: Function or method name containing the vulnerability
            
        Returns:
            Dictionary with hypothesis information
        """
        # Build metadata with precise location information if provided
        metadata: Dict[str, Any] = {}
        if file_path is not None:
            metadata["file_path"] = file_path
        if line_number is not None:
            metadata["line_number"] = line_number
        if function_name is not None:
            metadata["function_name"] = function_name

        hypothesis = Hypothesis(
            title=title,
            description=description,
            vulnerability_type=vulnerability_type,
            creator=self.agent_name,
            status="proposed",
            metadata=metadata,
        )
        
        hypothesis_id = self.knowledge_repository.add_hypothesis(hypothesis)
        
        # Subscribe to the hypothesis
        self.knowledge_repository.subscribe_to_hypothesis(self.agent_name, hypothesis_id)
        
        # Build response dictionary, including location metadata when available
        response: Dict[str, Any] = {
            "hypothesis_id": hypothesis_id,
            "title": title,
            "status": "proposed",
        }
        if file_path is not None:
            response["file_path"] = file_path
        if line_number is not None:
            response["line_number"] = line_number
        if function_name is not None:
            response["function_name"] = function_name

        # Log the hypothesis metadata for tracing purposes
        logger.info(
            "[_create_hypothesis] Created hypothesis %s with metadata: file_path=%s, line_number=%s, function_name=%s",
            hypothesis_id,
            file_path,
            line_number,
            function_name,
        )
        return response
    
    def _assign_task(self, agent_type: str, hypothesis_id: str, task_description: str) -> Dict[str, Any]:
        """
        Assign a task to a specialized agent.
        
        Args:
            agent_type: Type of agent to assign the task to
            hypothesis_id: ID of the hypothesis to investigate
            task_description: Description of the task to perform
            
        Returns:
            Dictionary with task assignment information
        """
        # Check if the hypothesis exists
        hypothesis = self.knowledge_repository.get_hypothesis(hypothesis_id)
        if not hypothesis:
            return {"status": "error", "message": f"Hypothesis {hypothesis_id} not found"}
        
        # Check if the agent type is valid
        if agent_type not in self.specialized_agents:
            return {"status": "error", "message": f"Agent type {agent_type} not found"}
        
        # Get the specialized agent
        agent = self.specialized_agents[agent_type]
        
        # Register the agent with the knowledge repository if not already registered
        self.knowledge_repository.register_agent(agent_type)
        
        # Subscribe the agent to the hypothesis
        self.knowledge_repository.subscribe_to_hypothesis(agent_type, hypothesis_id)
        
        # Update hypothesis status
        self.knowledge_repository.update_hypothesis(hypothesis_id, {"status": "investigating"})
        
        # Create a task in the active investigations
        task_id = f"task_{int(time.time())}_{agent_type}"
        
        if hypothesis_id not in self.active_investigations:
            self.active_investigations[hypothesis_id] = []
            
        self.active_investigations[hypothesis_id].append({
            "task_id": task_id,
            "agent_type": agent_type,
            "task_description": task_description,
            "status": "assigned",
            "assigned_time": time.time(),
            "hypothesis_id": hypothesis_id  # Include for downstream agents
        })
        
        # In a real implementation, this would trigger the agent to start working on the task
        # For now, we'll just log the assignment
        logger.info(f"Task {task_id} assigned to {agent_type} for hypothesis {hypothesis_id}")
        
        return {
            "status": "success",
            "task_id": task_id,
            "agent_type": agent_type,
            "hypothesis_id": hypothesis_id
        }
    
    def _get_investigation_status(self, hypothesis_id: str) -> Dict[str, Any]:
        """
        Get the status of an investigation.
        
        Args:
            hypothesis_id: ID of the hypothesis to check
            
        Returns:
            Dictionary with investigation status information
        """
        # Check if the hypothesis exists
        hypothesis = self.knowledge_repository.get_hypothesis(hypothesis_id)
        if not hypothesis:
            return {"status": "error", "message": f"Hypothesis {hypothesis_id} not found"}
        
        # Get tasks for this hypothesis
        tasks = self.active_investigations.get(hypothesis_id, [])
        
        # Get evidence for this hypothesis
        evidence_count = len(hypothesis.evidence)
        
        return {
            "hypothesis_id": hypothesis_id,
            "title": hypothesis.title,
            "status": hypothesis.status,
            "confidence": hypothesis.confidence,
            "tasks": tasks,
            "evidence_count": evidence_count
        }
    
    def _update_hypothesis_status(self, hypothesis_id: str, status: str) -> Dict[str, Any]:
        """
        Update the status of a hypothesis.
        
        Args:
            hypothesis_id: ID of the hypothesis to update
            status: New status (proposed, investigating, confirmed, rejected)
            
        Returns:
            Dictionary with update status information
        """
        # Check if the hypothesis exists
        hypothesis = self.knowledge_repository.get_hypothesis(hypothesis_id)
        if not hypothesis:
            return {"status": "error", "message": f"Hypothesis {hypothesis_id} not found"}
        
        # Check if the status is valid
        valid_statuses = ["proposed", "investigating", "confirmed", "rejected"]
        if status not in valid_statuses:
            return {"status": "error", "message": f"Invalid status: {status}"}
        
        # Update the hypothesis status
        success = self.knowledge_repository.update_hypothesis(hypothesis_id, {"status": status})
        
        if not success:
            return {"status": "error", "message": f"Failed to update hypothesis {hypothesis_id}"}
        
        return {
            "status": "success",
            "hypothesis_id": hypothesis_id,
            "new_status": status
        }
    
    def _resolve_contradictions(self, hypothesis_id: str) -> Dict[str, Any]:
        """
        Resolve contradictions in evidence for a hypothesis.
        
        Args:
            hypothesis_id: ID of the hypothesis to check for contradictions
            
        Returns:
            Dictionary with contradiction resolution information
        """
        # Check if the hypothesis exists
        hypothesis = self.knowledge_repository.get_hypothesis(hypothesis_id)
        if not hypothesis:
            return {"status": "error", "message": f"Hypothesis {hypothesis_id} not found"}
        
        # Get contradictions
        contradictions = self.knowledge_repository.detect_contradictions(hypothesis_id)
        
        if not contradictions:
            return {
                "status": "success",
                "message": "No contradictions found",
                "hypothesis_id": hypothesis_id
            }
        
        # For each contradiction, use the LLM to resolve it
        resolutions = []
        
        for contradiction in contradictions:
            supporting_evidence_id = contradiction["supporting_evidence_id"]
            contradicting_evidence_id = contradiction["contradicting_evidence_id"]
            
            supporting_evidence = self.knowledge_repository.get_evidence(supporting_evidence_id)
            contradicting_evidence = self.knowledge_repository.get_evidence(contradicting_evidence_id)
            
            if supporting_evidence and contradicting_evidence:
                resolution = self._resolve_contradiction_with_llm(
                    hypothesis, supporting_evidence, contradicting_evidence
                )
                
                resolutions.append({
                    "supporting_evidence_id": supporting_evidence_id,
                    "contradicting_evidence_id": contradicting_evidence_id,
                    "resolution": resolution
                })
        
        return {
            "status": "success",
            "hypothesis_id": hypothesis_id,
            "contradictions_count": len(contradictions),
            "resolutions": resolutions
        }
    
    def _resolve_contradiction_with_llm(self, 
                                       hypothesis: Hypothesis, 
                                       supporting_evidence: Evidence, 
                                       contradicting_evidence: Evidence) -> Dict[str, Any]:
        """
        Resolve a contradiction using the LLM.
        
        Args:
            hypothesis: The hypothesis with contradicting evidence
            supporting_evidence: Evidence supporting the hypothesis
            contradicting_evidence: Evidence contradicting the hypothesis
            
        Returns:
            Resolution information
        """
        prompt = f"""
        You are analyzing contradictory evidence for a potential security vulnerability.
        
        Hypothesis: {hypothesis.title} - {hypothesis.description}
        
        Supporting Evidence (Confidence: {supporting_evidence.confidence}):
        {supporting_evidence.content}
        
        Contradicting Evidence (Confidence: {contradicting_evidence.confidence}):
        {contradicting_evidence.content}
        
        Please resolve this contradiction by determining which evidence is more reliable and whether the hypothesis should be confirmed or rejected.
        
        Return your resolution as a JSON object with the following structure.
        **You MUST use double quotes for all keys and string values, and escape any internal double quotes with a backslash (\\").**
        {{
            "more_reliable_evidence_id": "ID of the more reliable evidence",
            "updated_confidence": 0.X, // A value between 0 and 1 representing your confidence in the hypothesis
            "reasoning": "Your reasoning for this resolution"
        }}
        """
        
        # Call LLM to resolve the contradiction
        response = self.llm_client.generate_text(prompt)
        
        try:
            resolution = json.loads(response)
        except json.JSONDecodeError:
            # If we can't parse the response, default to the evidence with higher confidence
            if supporting_evidence.confidence >= contradicting_evidence.confidence:
                resolution = {
                    "more_reliable_evidence_id": supporting_evidence.id,
                    "updated_confidence": supporting_evidence.confidence,
                    "reasoning": "Default resolution based on confidence scores."
                }
            else:
                resolution = {
                    "more_reliable_evidence_id": contradicting_evidence.id,
                    "updated_confidence": contradicting_evidence.confidence * 0.5,  # Lower confidence for contradicting evidence
                    "reasoning": "Default resolution based on confidence scores."
                }
        
        # Update the hypothesis confidence based on the resolution
        self.knowledge_repository.update_hypothesis(
            hypothesis.id,
            {"confidence": resolution["updated_confidence"]}
        )
        
        return resolution
    
    def _generate_final_report(self, hypothesis_id: str) -> Dict[str, Any]:
        """
        Generate a final report for a confirmed vulnerability.
        
        Args:
            hypothesis_id: ID of the confirmed hypothesis
            
        Returns:
            Dictionary with final report structured for code patch generation
        """
        # Check if the hypothesis exists
        hypothesis = self.knowledge_repository.get_hypothesis(hypothesis_id)
        if not hypothesis:
            return {"status": "error", "message": f"Hypothesis {hypothesis_id} not found"}
        
        # Check if the hypothesis is confirmed
        if hypothesis.status != "confirmed":
            return {"status": "error", "message": f"Hypothesis {hypothesis_id} is not confirmed"}
        
        # Extract vulnerable functions and paths from evidence
        vulnerable_functions = set()
        vulnerable_paths = set()
        
        for evidence in hypothesis.evidence:
            if "vulnerable_functions" in evidence.metadata:
                vulnerable_functions.update(evidence.metadata["vulnerable_functions"])
            if "vulnerable_paths" in evidence.metadata:
                vulnerable_paths.update(evidence.metadata["vulnerable_paths"])
        
        # Generate a comprehensive report using LLM
        prompt = f"""
        Generate a comprehensive security vulnerability report for the following confirmed vulnerability:
        
        Title: {hypothesis.title}
        Description: {hypothesis.description}
        Vulnerability Type: {hypothesis.vulnerability_type}
        Confidence: {hypothesis.confidence}
        
        Vulnerable Functions: {", ".join(vulnerable_functions) if vulnerable_functions else "Unknown"}
        Vulnerable Paths: {", ".join(vulnerable_paths) if vulnerable_paths else "Unknown"}
        
        Evidence:
        {self._format_evidence_for_prompt(hypothesis.evidence)}
        
        Please include the following sections in your report:
        1. Executive Summary
        2. Vulnerability Details
           - Include specific vulnerable functions and paths
           - Include relevant code snippets
        3. Impact Assessment
        4. Reproduction Steps
        5. Remediation Recommendations
           - Include specific code changes needed
           - Provide concrete examples of fixes
        6. Patch Recommendations
           - For each vulnerable location, provide a specific code patch
           - Format patches as "old_code" -> "new_code" pairs
        
        Format your response as a structured JSON with the following format:
        {
          "executive_summary": "Brief summary of the vulnerability",
          "vulnerability_details": {
            "description": "Detailed description of the vulnerability",
            "vulnerable_functions": ["function1", "function2"],
            "vulnerable_paths": ["path1", "path2"],
            "code_snippets": ["snippet1", "snippet2"]
          },
          "impact_assessment": "Assessment of the potential impact",
          "reproduction_steps": ["step1", "step2"],
          "remediation": {
            "general_recommendations": "Overall fix approach",
            "specific_fixes": [
              {
                "location": "file.py:line_number",
                "old_code": "vulnerable code",
                "new_code": "fixed code",
                "explanation": "Why this fix works"
              }
            ]
          },
          "patch_recommendations": [
            {
              "file_path": "path/to/file.py",
              "line_number": 42,
              "old_code": "vulnerable code snippet with context",
              "new_code": "fixed code snippet with context",
              "explanation": "Explanation of the fix"
            }
          ]
        }
        
        Make sure to provide concrete, specific patch recommendations that can be directly applied.
        """
        
        # Call LLM to generate the report
        response = self.llm_client.generate_text(prompt)
        
        try:
            report = json.loads(response)
        except json.JSONDecodeError:
            return {
                "status": "error",
                "message": "Failed to generate report in valid JSON format",
                "raw_report": response
            }
        
        return {
            "status": "success",
            "hypothesis_id": hypothesis_id,
            "report": report
        }
    
    def _format_evidence_for_prompt(self, evidence_list: List[Evidence]) -> str:
        """
        Format evidence for inclusion in a prompt.
        
        Args:
            evidence_list: List of evidence objects
            
        Returns:
            Formatted evidence string
        """
        formatted_evidence = []
        
        for evidence in evidence_list:
            formatted_evidence.append(
                f"Evidence from {evidence.creator} (Confidence: {evidence.confidence}):\n{evidence.content}"
            )
        
        return "\n\n".join(formatted_evidence)
    
    def analyze(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze code for vulnerabilities.
        
        Args:
            input_data: Input data containing code and context
            
        Returns:
            Analysis results structured for patch generation
        """
        # Implementation depends on specific system requirements
        pass
    
    def generate_patch_recommendations(self, vulnerability_type: str, code: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Generate preliminary patch recommendations based on vulnerability type.
        
        Args:
            vulnerability_type: Type of vulnerability
            code: Code snippet
            context: Context information
            
        Returns:
            List of patch recommendations
        """
        prompt = f"""
        You are a security expert tasked with generating patch recommendations for a {vulnerability_type} vulnerability.
        
        Code:
        ```
        {code}
        ```
        
        Context:
        {json.dumps(context, indent=2)}
        
        Please generate specific patch recommendations to fix this vulnerability.
        For each recommendation, provide:
        1. The file path (if known)
        2. The line number or range (if known)
        3. The vulnerable code snippet
        4. The fixed code snippet
        5. An explanation of the fix
        
        Format your response as a JSON array of patch recommendations:
        
        ```json
        [
            {{
                "file_path": "path/to/file.py",
                "line_number": 42,
                "old_code": "vulnerable code snippet with context",
                "new_code": "fixed code snippet with context",
                "explanation": "Explanation of why this fix works"
            }}
        ]
        ```
        
        IMPORTANT:
        1. Make sure the patches are specific and directly applicable
        2. Include sufficient context in both old_code and new_code
        3. Ensure your response is valid JSON
        """
        
        # Call LLM to generate patch recommendations
        response = self.llm_client.generate_text(prompt)
        
        try:
            recommendations = json.loads(response)
        except json.JSONDecodeError:
            return []
        
        return recommendations
    
    def generate_initial_hypotheses(self, code: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Generate initial vulnerability hypotheses based on code and context.
        
        Args:
            code: Code to analyze
            context: Context information
            
        Returns:
            List of vulnerability hypotheses
        """
        prompt = f"""
        Analyze the following code for potential security vulnerabilities.
        
        Code:
        ```
        {code}
        ```
        
        Context:
        {context}
        
        For each vulnerability you find, provide the following information:
        - Title: A short, descriptive title for the vulnerability
        - Description: A detailed description of the vulnerability
        - Vulnerability Type: The type of vulnerability (e.g., SQL Injection, XSS, etc.)
        - Severity: The severity of the vulnerability (LOW, MEDIUM, HIGH, CRITICAL)
        - Confidence: Your confidence in this finding (0.0 to 1.0)
        
        Format your response as a valid JSON array of objects:
        
        ```json
        [
            {{
                "title": "Example Vulnerability",
                "description": "User input from get_data() is not sanitized.",
                "vulnerability_type": "INJECTION",
                "severity": "HIGH",
                "confidence": 0.9
            }}
        ]
        ```
        
        IMPORTANT: 
        1. Use double quotes for all JSON strings, not single quotes
        2. If a string contains double quotes, they must be escaped with a backslash (\\")
        3. Do not include any explanations or text outside the JSON array
        4. Ensure your response is valid JSON that can be parsed by json.loads()
        """
        
        # Call LLM to generate initial hypotheses
        response = self.llm_client.generate_text(prompt)
        
        try:
            hypotheses = json.loads(response)
        except json.JSONDecodeError:
            return self._generate_default_hypothesis(context)
        
        return hypotheses
    
    def _generate_default_hypothesis(self, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Generate a default hypothesis based on context when LLM fails.
        
        Args:
            context: Context information
            
        Returns:
            List with a single default hypothesis
        """
        return [
            {
                "title": "Potential Security Vulnerability",
                "description": "A potential security vulnerability was detected but could not be automatically classified.",
                "vulnerability_type": "UNKNOWN",
                "severity": "MEDIUM",
                "confidence": 0.3
            }
        ]
    
    def determine_agents_for_vulnerability(self, vulnerability_type: str) -> Dict[str, str]:
        """
        Determine which agents to involve based on vulnerability type.
        
        Args:
            vulnerability_type: Type of vulnerability
            
        Returns:
            Dictionary mapping agent types to task descriptions
        """
        agent_tasks = {}
        
        # Map vulnerability types to relevant agents
        if vulnerability_type in ["SQL_INJECTION", "XSS", "COMMAND_INJECTION", "SSRF", "PATH_TRAVERSAL"]:
            agent_tasks["TaintAnalyzerAgent"] = f"Analyze data flow paths for {vulnerability_type} vulnerability."
            
        if vulnerability_type in ["AUTHENTICATION_BYPASS", "AUTHORIZATION_BYPASS", "BROKEN_ACCESS_CONTROL"]:
            agent_tasks["AuthAnalyzerAgent"] = f"Analyze authentication and authorization mechanisms for {vulnerability_type} vulnerability."
            
        if vulnerability_type in ["BUSINESS_LOGIC_FLAW", "LOGIC_ERROR"]:
            agent_tasks["BusinessLogicAnalyzerAgent"] = f"Analyze business logic for {vulnerability_type} vulnerability."
            
        if vulnerability_type in ["MISCONFIGURATION", "DEFAULT_CREDENTIALS", "WEAK_CRYPTO"]:
            agent_tasks["ConfigAnalyzerAgent"] = f"Analyze configuration for {vulnerability_type} vulnerability."
            
        # Always include exploit simulation for confirmed vulnerabilities
        agent_tasks["ExploitSimulatorAgent"] = f"Simulate exploitation of {vulnerability_type} vulnerability."
        
        return agent_tasks
    
    def generate_agent_tasks(self, hypothesis_id: str):
        """
        Generate tasks for specialized agents based on the hypothesis.
        
        Args:
            hypothesis_id: ID of the hypothesis to generate tasks for
        """
        hypothesis = self.knowledge_repository.get_hypothesis(hypothesis_id)
        if not hypothesis:
            return
        
        # Determine which agents to involve
        agent_tasks = self.determine_agents_for_vulnerability(hypothesis.vulnerability_type)
        
        # Create tasks for each agent
        for agent_type, task_description in agent_tasks.items():
            if agent_type in self.specialized_agents:
                self._assign_task(agent_type, hypothesis_id, task_description)
    
    def register_agent(self, agent_type: str, agent: BaseAgent):
        """
        Register a specialized agent with the coordinator.
        
        Args:
            agent_type: Type of the agent
            agent: Agent instance
        """
        self.specialized_agents[agent_type] = agent
    
    def get_knowledge_repository(self) -> KnowledgeRepository:
        """
        Get the knowledge repository.
        
        Returns:
            Knowledge repository instance
        """
        return self.knowledge_repository
    
    def _process_llm_response(self, response_text: str) -> Dict[str, Any]:
        """
        Process the LLM response text into a structured format.
        
        Args:
            response_text: Raw response from the LLM
            
        Returns:
            Structured response data
        """
        try:
            return json.loads(response_text)
        except json.JSONDecodeError:
            return {"error": "Failed to parse LLM response as JSON"}
    
    def generate_hypothesis_from_taint_flow(self, taint_flow: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate a vulnerability hypothesis from a taint flow.
        
        Args:
            taint_flow: Taint flow data
            
        Returns:
            Generated hypothesis details (not a created hypothesis object)
        """
        source = taint_flow.get("source", {})
        sink = taint_flow.get("sink", {})
        code = taint_flow.get("code", "")
        context = taint_flow.get("context", {})
        
        prompt = f"""
        Analyze this taint flow for potential security vulnerabilities:
        
        Source: {json.dumps(source, indent=2)}
        Sink: {json.dumps(sink, indent=2)}
        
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
        
        # Call LLM to analyze the taint flow
        response = self.llm_client.generate_text(prompt)
        
        try:
            analysis = json.loads(response)
        except json.JSONDecodeError:
            analysis = self._generate_default_taint_analysis(source, sink, code)
        
        return analysis
    
    def _generate_default_taint_analysis(self, source: Dict, sink: Dict, code: str) -> Dict[str, Any]:
        """
        Generate a default analysis when LLM fails.
        
        Args:
            source: Source of the data flow
            sink: Sink of the data flow
            code: Code being analyzed
            
        Returns:
            Default analysis result
        """
        return {
            "vulnerability_detected": True,
            "vulnerability_type": "POTENTIAL_INJECTION",
            "severity": "MEDIUM",
            "confidence": 0.5,
            "description": f"Potential data flow from untrusted source to sensitive sink detected.",
            "vulnerable_functions": [],
            "vulnerable_paths": [],
            "exploitation": "Unknown - analysis failed",
            "remediation": "Implement proper input validation and sanitization",
            "code_snippet": code[:200] + "..." if len(code) > 200 else code
        } 