import logging
import time
import json
import uuid
import datetime
import os
from typing import Dict, List, Optional, Any

from .base import BaseAgent
from .knowledge_repository import KnowledgeRepository, Hypothesis, Evidence
from backend.llm.utils.json_utils import robust_json_parse, safe_json_parse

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
            llm_client=llm_client,
            system_prompt=system_prompt,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        
        self.agent_name = "CoordinatorAgent"
        
        self.knowledge_repository = knowledge_repository
        self.specialized_agents = specialized_agents or {}
        self.project_root = project_root
        self.active_investigations = {}
        
        # ---------------------------------------------
        # Load callgraph for precise location look-ups
        # ---------------------------------------------
        self.callgraph_index: Dict[str, Dict[str, Any]] = {}
        callgraph_path = None
        if project_root:
            default_path = os.path.join(project_root, "django_callgraph.json")
            if os.path.exists(default_path):
                callgraph_path = default_path
        # Allow override via env var if needed in the future
        if callgraph_path and os.path.exists(callgraph_path):
            try:
                with open(callgraph_path, "r", encoding="utf-8") as cg_file:
                    cg_data = json.load(cg_file)
                # Build index: function_name -> {file_path, line_number}
                for node in cg_data.get("nodes", []):
                    fname = node.get("function_name")
                    if not fname:
                        continue
                    fpath = node.get("file_path")
                    lno = node.get("line_number")
                    # Normalize file path relative to project root if absolute
                    if fpath and project_root and os.path.isabs(fpath):
                        if fpath.startswith(project_root):
                            fpath = os.path.relpath(fpath, project_root)
                    self.callgraph_index[fname] = {
                        "file_path": fpath,
                        "line_number": lno,
                    }
                logger.info(
                    f"Loaded callgraph with {len(self.callgraph_index)} function entries from {callgraph_path}"
                )
            except Exception as cg_err:
                logger.warning(f"Failed to load callgraph from {callgraph_path}: {cg_err}")
        else:
            logger.info("Callgraph file not found; location look-ups will rely solely on taint flow data.")
        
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
    
    def register_specialized_agent(self, agent_type: str, agent: 'BaseAgent') -> None:
        """
        Register a specialized agent with the coordinator.
        
        Args:
            agent_type: Type/name of the agent (e.g., 'taint_analyzer', 'auth_analyzer')
            agent: The agent instance to register
        """
        self.specialized_agents[agent_type] = agent
        logger.info(f"Registered specialized agent: {agent_type}")
    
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
            resolution = robust_json_parse(response)
            if resolution is None:
                logger.warning("Failed to parse contradiction resolution response")
                # Default to evidence with higher confidence
                if supporting_evidence.confidence >= contradicting_evidence.confidence:
                    resolution = {
                        "more_reliable_evidence_id": supporting_evidence.id,
                        "updated_confidence": supporting_evidence.confidence,
                        "reasoning": "Default resolution based on confidence scores (JSON parse failed)."
                    }
                else:
                    resolution = {
                        "more_reliable_evidence_id": contradicting_evidence.id,
                        "updated_confidence": contradicting_evidence.confidence * 0.5,
                        "reasoning": "Default resolution based on confidence scores (JSON parse failed)."
                    }
        except Exception:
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
            report = robust_json_parse(response)
            if report is None:
                logger.warning("Failed to parse final report response")
                return {
                    "status": "error",
                    "message": "Failed to generate report in valid JSON format",
                    "raw_report": response
                }
        except Exception:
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
        # Extract code and context
        code = input_data.get("code", "")
        sink_code = input_data.get("sink_code", "")
        context = input_data.get("context", {})
        
        # Use sink_code if available, otherwise use code
        if sink_code:
            code = sink_code
        
        if not code:
            taint_flow = input_data.get("taint_flow")
            if taint_flow:
                # Generate hypothesis details from taint flow
                raw_hypothesis = self._generate_hypothesis(taint_flow)

                # If the LLM did not find a vulnerability, return an empty list
                if not raw_hypothesis or raw_hypothesis.get("vulnerability_type") == "UNKNOWN":
                    return {
                        "status": "success",
                        "hypotheses": [],
                        "patch_ready": False,
                        "timestamp": datetime.datetime.now().isoformat()
                    }

                # Extract location metadata from the taint flow source
                source = taint_flow.get("source", {}) or {}
                file_path = source.get("file_path")
                line_number = source.get("line_number")
                function_name = source.get("function_name")

                # Log the initial metadata extracted from the taint flow before any resolution
                logger.info(
                    "[Coordinator.analyze] Initial source metadata: file_path=%s, line_number=%s, function_name=%s",
                    file_path,
                    line_number,
                    function_name,
                )

                # Attempt to resolve missing file_path or line_number via the callgraph index
                if (not file_path or str(file_path).strip() == "") and function_name:
                    cg_entry = self.callgraph_index.get(function_name)
                    if cg_entry:
                        resolved_file_path = cg_entry.get("file_path")
                        resolved_line_number = cg_entry.get("line_number")
                        if resolved_file_path:
                            file_path = resolved_file_path
                        if line_number is None and resolved_line_number is not None:
                            line_number = resolved_line_number

                        logger.info(
                            "[Coordinator.analyze] Resolved metadata from callgraph for function '%s': file_path=%s, line_number=%s",
                            function_name,
                            file_path,
                            line_number,
                        )
                    else:
                        logger.warning(
                            "[Coordinator.analyze] Function '%s' not found in callgraph index while resolving file_path.",
                            function_name,
                        )

                # Create the hypothesis in the knowledge repository
                created_hypothesis = self._create_hypothesis(
                    title=raw_hypothesis["title"],
                    description=raw_hypothesis["description"],
                    vulnerability_type=raw_hypothesis["vulnerability_type"],
                    file_path=file_path,
                    line_number=line_number,
                    function_name=function_name
                )
                
                # Generate tasks for specialized agents
                self._generate_tasks_for_hypothesis(created_hypothesis["hypothesis_id"])
                
                return {
                    "status": "success",
                    "hypotheses": [created_hypothesis],
                    "patch_ready": True,
                    "timestamp": datetime.datetime.now().isoformat()
                }

            return {"status": "error", "message": "No code provided"}
        
        # Generate initial hypotheses
        raw_hypotheses = self._generate_initial_hypotheses(code, context)
        
        # Process and create hypotheses in the knowledge repository
        hypotheses = []
        for raw_vuln in raw_hypotheses:
            # Generate hypothesis ID and add metadata
            hypothesis_id = str(uuid.uuid4())
            
            # Create a structured hypothesis
            hypothesis = {
                "hypothesis_id": hypothesis_id,
                "title": raw_vuln.get("title", "Untitled Vulnerability"),
                "description": raw_vuln.get("description", ""),
                "vulnerability_type": raw_vuln.get("vulnerability_type", "UNKNOWN"),
                "severity": raw_vuln.get("severity", "MEDIUM"),
                "confidence": raw_vuln.get("confidence", 0.5),
                "creator": self.agent_name,
                "status": "proposed",
                "timestamp": datetime.datetime.now().isoformat()
            }
            
            # Add code context
            if context.get('file_path'):
                hypothesis["file_path"] = context.get('file_path')
            if context.get('function_name'):
                hypothesis["function_name"] = context.get('function_name')
            if context.get('line_number') is not None:
                hypothesis["line_number"] = context.get('line_number')
            if context.get('node_id') is not None:
                hypothesis["node_id"] = context.get('node_id')
                
            # Add taint flow information if available
            if context.get('taint_flow'):
                hypothesis["taint_flow"] = context.get('taint_flow')
                
            # Add code snippet for reference
            if code:
                hypothesis["code_snippet"] = code[:1000] if len(code) > 1000 else code
                
            # Create the hypothesis in the knowledge repository
            self.knowledge_repository.add_hypothesis(
                hypothesis_id=hypothesis_id,
                title=hypothesis["title"],
                description=hypothesis["description"],
                vulnerability_type=hypothesis["vulnerability_type"],
                confidence=hypothesis["confidence"],
                metadata=hypothesis
            )
            
            # Subscribe to the hypothesis
            self.knowledge_repository.subscribe_to_hypothesis(self.agent_name, hypothesis_id)
            
            # Generate tasks for specialized agents
            self._generate_tasks_for_hypothesis(hypothesis_id)
            
            # For immediate results, generate a preliminary report with patch recommendations
            patch_recommendations = self._generate_preliminary_patch_recommendations(
                hypothesis["vulnerability_type"], 
                code, 
                context
            )
            
            # Add patch recommendations to the hypothesis
            hypothesis["patch_recommendations"] = patch_recommendations
            
            # Update the hypothesis in the knowledge repository
            self.knowledge_repository.update_hypothesis(
                hypothesis_id=hypothesis_id,
                updates={"metadata": {"patch_recommendations": patch_recommendations}}
            )
            
            hypotheses.append(hypothesis)
        
        # Structure the output for downstream patch generation
        result = {
            "status": "success",
            "hypotheses": hypotheses,
            "patch_ready": True,
            "timestamp": datetime.datetime.now().isoformat()
        }
        
        # If we have confirmed hypotheses, include final reports
        confirmed_reports = []
        for hypothesis in hypotheses:
            if hypothesis.get("status") == "confirmed":
                report = self._generate_final_report(hypothesis["hypothesis_id"])
                if report.get("status") == "success":
                    confirmed_reports.append(report)
        
        if confirmed_reports:
            result["confirmed_reports"] = confirmed_reports
            
        return result
    
    def _generate_tasks_for_hypothesis(self, hypothesis_id: str):
        """
        Generate tasks for specialized agents based on the hypothesis.
        
        Args:
            hypothesis_id: ID of the hypothesis to generate tasks for
        """
        hypothesis = self.knowledge_repository.get_hypothesis(hypothesis_id)
        if not hypothesis:
            return
        
        # Determine which agents to involve
        agent_tasks = self._determine_agent_assignments(hypothesis.vulnerability_type)
        
        # Create tasks for each agent
        for agent_type, task_description in agent_tasks.items():
            if agent_type in self.specialized_agents:
                self._assign_task(agent_type, hypothesis_id, task_description)
    
    def _determine_agent_assignments(self, vulnerability_type: str) -> Dict[str, str]:
        """
        Determine which agents to involve based on vulnerability type.
        
        Args:
            vulnerability_type: Type of vulnerability
            
        Returns:
            Dictionary mapping agent types to task descriptions
        """
        # Default assignments
        assignments = {
            "taint_analyzer": "Analyze data flow and taint propagation.",
            "exploit_simulator": "Attempt to generate a proof-of-concept exploit."
        }
        
        # Customize assignments based on vulnerability type
        vulnerability_type = vulnerability_type or ""
        vuln_type_lower = vulnerability_type.lower()
        
        if "sql" in vuln_type_lower or "injection" in vuln_type_lower:
            assignments["taint_analyzer"] = "Focus on the injection point and database interaction."
        elif "xss" in vuln_type_lower:
            assignments["taint_analyzer"] = "Trace the data flow from source to render."
        elif "auth" in vuln_type_lower or "idor" in vuln_type_lower:
            assignments["auth_analyzer"] = "Analyze for missing or improper authorization checks."
            # We might not need a taint analyzer for a pure auth bug
            if "taint_analyzer" in assignments:
                del assignments["taint_analyzer"]
        elif "logic" in vuln_type_lower:
            assignments["business_logic_analyzer"] = "Analyze the feature for potential abuse or state machine flaws."
        elif "config" in vuln_type_lower:
            assignments["config_analyzer"] = "Audit the configuration for this vulnerability."

        # Ensure the Business Logic Analyzer always runs to catch design flaws
        if "business_logic_analyzer" not in assignments:
            assignments["business_logic_analyzer"] = "General business logic review for abuse scenarios."

        return assignments

    def _generate_hypothesis(self, taint_flow: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate a vulnerability hypothesis from a taint flow.
        
        Args:
            taint_flow: Taint flow data
            
        Returns:
            Generated hypothesis details (not a created hypothesis object)
        """
        # Extract relevant information from the taint flow
        source = taint_flow.get("source", {})
        sink = taint_flow.get("sink", {})
        
        # Prepare prompt for the LLM
        prompt = f"""
        Analyze this taint flow for potential security vulnerabilities:
        
        Source: {json.dumps(source, indent=2)}
        Sink: {json.dumps(sink, indent=2)}
        
        Is this a security vulnerability? If so, provide a detailed analysis in the following JSON format:
        {{
            "title": "Brief title of the vulnerability",
            "description": "Detailed description of the vulnerability, including how it could be exploited",
            "vulnerability_type": "Type of vulnerability (e.g., SQL_INJECTION, XSS, CSRF, etc.)",
            "severity": "HIGH/MEDIUM/LOW",
            "confidence": "Confidence level from 0.0 to 1.0"
        }}
        
        If this is not a security vulnerability, respond with an empty JSON object {{}}.
        """
        
        # Call the LLM
        messages = [
            {"role": "system", "content": "You are a security expert analyzing potential vulnerabilities in a codebase."},
            {"role": "user", "content": prompt}
        ]
        
        max_retries = 3
        for attempt in range(max_retries):
            try:
                response = self.llm_client.generate_content(
                    messages=messages,
                    temperature=0.2,
                    max_tokens=4096,
                    response_format={"type": "json_object"}
                )
                
                # Process the response using our robust parser
                parsed_response = self._process_llm_response(response.text)
                
                # Check if the response indicates a vulnerability
                if not parsed_response or not parsed_response.get("title"):
                    if attempt < max_retries - 1:
                        logger.warning(f"Empty response from LLM (attempt {attempt+1}/{max_retries})")
                        continue
                    else:
                        logger.warning(f"Using default hypothesis for {sink.get('type', 'UNKNOWN')}")
                        return {
                            "title": "Potential Security Vulnerability",
                            "description": f"Potential vulnerability detected from {source.get('id', '')} to {sink.get('id', '')}.",
                            "vulnerability_type": sink.get("type", "UNKNOWN"),
                            "confidence": 0.5
                        }
                
                return parsed_response
            except Exception as e:
                logger.error(f"Error generating hypothesis: {e}")
                if attempt < max_retries - 1:
                    continue
                else:
                    return {
                        "title": "Untitled Vulnerability",
                        "description": "Could not generate vulnerability details due to an error.",
                        "vulnerability_type": "UNKNOWN",
                        "confidence": 0.5
                    }

    def _generate_preliminary_patch_recommendations(self, vulnerability_type: str, code: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Generate preliminary patch recommendations based on vulnerability type.
        
        Args:
            vulnerability_type: Type of vulnerability
            code: Code snippet
            context: Context information
            
        Returns:
            List of patch recommendations
        """
        # Create a prompt for the LLM
        prompt = f"""
        You are a security expert tasked with generating patch recommendations for a {vulnerability_type} vulnerability.
        
        Code:
        {code}
        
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
        
        [
            {{
                "file_path": "path/to/file.py",
                "line_number": 42,
                "old_code": "vulnerable code snippet with context",
                "new_code": "fixed code snippet with context",
                "explanation": "Explanation of why this fix works"
            }}
        ]
        
        IMPORTANT:
        1. Make sure the patches are specific and directly applicable
        2. Include sufficient context in both old_code and new_code
        3. Only change what's necessary to fix the vulnerability
        4. Ensure your response is valid JSON
        """
        
        messages = [
            {"role": "system", "content": "You are a security expert specializing in generating precise code patches for vulnerabilities."},
            {"role": "user", "content": prompt}
        ]
        
        response = self._call_llm(messages, response_format={"type": "json_object"})
        
        # Process the LLM response using our robust JSON parser
        from backend.llm.utils import parse_json_safely, extract_json_from_text
        
        if hasattr(response, 'text'):
            response_text = response.text
        else:
            response_text = str(response)
            
        # Log the raw response for debugging
        logger.info(f"Raw LLM response for patch recommendations: {response_text[:500]}...")
            
        # Try to parse the response as JSON
        patch_recommendations = extract_json_from_text(response_text)
        
        # If parsing fails or result is not a list, return an empty list
        if not patch_recommendations:
            logger.warning("Failed to parse patch recommendations: result is None")
            return []
            
        if not isinstance(patch_recommendations, list):
            logger.warning(f"Parsed result is not a list, got {type(patch_recommendations)}: {patch_recommendations}")
            # Try to convert to list if it's a dict with a relevant key
            if isinstance(patch_recommendations, dict) and "recommendations" in patch_recommendations:
                patch_recommendations = patch_recommendations["recommendations"]
            elif isinstance(patch_recommendations, dict) and "patches" in patch_recommendations:
                patch_recommendations = patch_recommendations["patches"]
            else:
                return []
            
        return patch_recommendations

    def _generate_initial_hypotheses(self, code: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Generate initial vulnerability hypotheses based on code and context.
        
        Args:
            code: Code to analyze
            context: Context information
            
        Returns:
            List of vulnerability hypotheses
        """
        # Create a prompt for the LLM
        prompt = """
        Analyze the following code for potential security vulnerabilities.
        
        Code:
        {code}
        
        Context:
        {context}
        
        For each vulnerability you find, provide the following information:
        - Title: A short, descriptive title for the vulnerability
        - Description: A detailed description of the vulnerability
        - Vulnerability Type: The type of vulnerability (e.g., SQL Injection, XSS, etc.)
        - Severity: The severity of the vulnerability (LOW, MEDIUM, HIGH, CRITICAL)
        - Confidence: Your confidence in this finding (0.0 to 1.0)
        
        Format your response as a valid JSON array of objects:
        
        [
            {{
                "title": "Example Vulnerability",
                "description": "User input from get_data() is not sanitized.",
                "vulnerability_type": "INJECTION",
                "severity": "HIGH",
                "confidence": 0.9
            }}
        ]
        
        IMPORTANT: 
        1. Use double quotes for all JSON strings, not single quotes
        2. If a string contains double quotes, they must be escaped with a backslash (\\")
        3. Do not include any explanations or text outside the JSON array
        4. Ensure your response is valid JSON that can be parsed by json.loads()
        """.format(code=code, context=json.dumps(context, indent=2))
        
        # Call the LLM
        messages = [
            {"role": "system", "content": "You are a security expert analyzing code for vulnerabilities."},
            {"role": "user", "content": prompt}
        ]
        
        # Make multiple attempts if needed
        max_attempts = 3
        for attempt in range(max_attempts):
            response_text = ""
            try:
                response = self._call_llm(messages, response_format={"type": "json_object"})
                
                # Check for safety ratings and blocked responses
                if not response or (response.prompt_feedback and response.prompt_feedback.block_reason):
                    reason = response.prompt_feedback.block_reason if response and response.prompt_feedback else "No response"
                    logger.warning(f"LLM prompt was blocked or no response: {reason} (attempt {attempt+1}/{max_attempts})")
                    if attempt < max_attempts - 1:
                        messages[1]["content"] += "\n\nIMPORTANT: You MUST respond with a valid JSON array, even if it's empty []."
                        continue
                    else:
                        return self._generate_default_hypothesis(context)

                if not response.candidates or not response.candidates[0].content.parts:
                    logger.warning(f"LLM response is empty or blocked (attempt {attempt+1}/{max_attempts}).")
                    if attempt < max_attempts - 1:
                        messages[1]["content"] += "\n\nIMPORTANT: You MUST respond with a valid JSON array, even if it's empty []."
                        continue
                    else:
                        return self._generate_default_hypothesis(context)
                
                # Extract the response text
                response_text = response.text
                
                if not response_text or response_text.strip() == "":
                    logger.warning(f"Empty response text from LLM (attempt {attempt+1}/{max_attempts})")
                    if attempt < max_attempts - 1:
                        # Try again with a more explicit prompt
                        messages[1]["content"] += "\n\nIMPORTANT: You MUST respond with a valid JSON array, even if it's empty []."
                        continue
                    else:
                        # If all attempts failed, return a default vulnerability based on context
                        return self._generate_default_hypothesis(context)
                
                # Try multiple approaches to parse the response
                vulnerabilities = None
                
                # Use robust JSON parsing
                try:
                    vulnerabilities = robust_json_parse(response_text)
                    if isinstance(vulnerabilities, list):
                        return vulnerabilities
                    elif vulnerabilities is not None:
                        # If it's not a list but is valid JSON, wrap it in a list
                        return [vulnerabilities]
                except Exception:
                    pass
                
                # If all parsing attempts failed
                logger.error(f"Failed to parse LLM response: {response_text}")
                if attempt < max_attempts - 1:
                    # Try again with a more explicit prompt
                    messages[1]["content"] = prompt + "\n\nIMPORTANT: Your response MUST be valid JSON. Use double quotes for strings, not single quotes. Do not include any explanations or text outside the JSON array."
                else:
                    # If all attempts failed, return a default vulnerability based on context
                    return self._generate_default_hypothesis(context)
                    
            except Exception as e:
                logger.error(f"LLM response error: {e}")
                if attempt < max_attempts - 1:
                    logger.info(f"Retrying... (attempt {attempt+1}/{max_attempts})")
                else:
                    # If all attempts failed, return a default vulnerability based on context
                    return self._generate_default_hypothesis(context)
        
        # If we get here, all attempts failed
        return self._generate_default_hypothesis(context)

    def _generate_default_hypothesis(self, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Generate a default hypothesis based on context when LLM fails.
        
        Args:
            context: Context information
            
        Returns:
            List with a single default hypothesis
        """
        # Extract information from context to create a reasonable default hypothesis
        sink = context.get('sink', '') or ""
        source = context.get('source', '') or ""
        sink_lower = sink.lower()
        source_lower = source.lower()
        
        # Determine vulnerability type based on sink and source characteristics
        vulnerability_type = "GENERAL_INJECTION"  # Default to a more specific type than UNKNOWN
        title = "Potential Data Injection Vulnerability"
        description = f"Potential vulnerability detected where untrusted data from {source} flows to {sink} without proper validation."
        
        # Check sink patterns for specific vulnerability types
        if any(x in sink_lower for x in ['raw', 'sql', 'query', 'database']):
            vulnerability_type = "SQL_INJECTION"
            title = "Potential SQL Injection"
            description = f"Possible SQL injection vulnerability where user input from {source} flows to {sink} without proper sanitization."
        elif any(x in sink_lower for x in ['render', 'template', 'html', 'script', 'dom']):
            vulnerability_type = "XSS"
            title = "Potential Cross-Site Scripting (XSS)"
            description = f"Possible XSS vulnerability where user input from {source} flows to {sink} without proper escaping."
        elif any(x in sink_lower for x in ['file', 'path', 'open', 'read', 'write', 'directory']):
            vulnerability_type = "PATH_TRAVERSAL"
            title = "Potential Path Traversal"
            description = f"Possible path traversal vulnerability where user input from {source} flows to {sink} without proper validation."
        elif any(x in sink_lower for x in ['exec', 'eval', 'system', 'popen', 'spawn', 'shell']):
            vulnerability_type = "COMMAND_INJECTION"
            title = "Potential Command Injection"
            description = f"Possible command injection vulnerability where user input from {source} flows to {sink} without proper validation."
        
        logger.info(f"Generated default hypothesis of type {vulnerability_type}")
        
        return [{
            "title": title,
            "description": description,
            "vulnerability_type": vulnerability_type,
            "severity": "MEDIUM",
            "confidence": 0.5
        }]


def create_coordinator_agent(
    llm_client=None,
    knowledge_repository=None,
    specialized_agents=None,
    temperature: float = 0.2,
    max_tokens: int = 65535,
    project_root: Optional[str] = None
):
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
    return CoordinatorAgent(
        llm_client=llm_client,
        knowledge_repository=knowledge_repository,
        specialized_agents=specialized_agents,
        temperature=temperature,
        max_tokens=max_tokens,
        project_root=project_root
    )