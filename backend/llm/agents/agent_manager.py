"""
Agent Manager for Django Callgraph Analysis

This module provides the AgentManager class that coordinates the analysis of taint flows
in a Django callgraph using various specialized agents.
"""

import logging
import json
import os
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple, Set, Union
import uuid
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from backend.llm.agents.auth_analyzer import create_auth_analyzer
from backend.llm.agents.base import BaseAgent
from backend.llm.agents.business_logic_analyzer import create_business_logic_analyzer
from backend.llm.agents.callgraph_client import CallGraphClient
from backend.llm.agents.config_analyzer import create_config_analyzer
from backend.llm.agents.coordinator import create_coordinator_agent
from backend.llm.agents.exploit_simulator import create_exploit_simulator
from backend.llm.agents.knowledge_repository import KnowledgeRepository, Evidence, Hypothesis
from backend.llm.agents.taint_analyzer import create_taint_analyzer

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class AgentManager:
    """
    Agent Manager for coordinating the analysis of taint flows in a Django callgraph.
    """
    
    def __init__(self, llm_client, callgraph_client: Optional[CallGraphClient] = None, data_dir: str = "./data/agents", project_root: Optional[str] = None):
        """
        Initialize the agent manager.
        
        Args:
            llm_client: LLM client for agent reasoning
            callgraph_client: Callgraph client for accessing callgraph data
            data_dir: Directory to store agent data
            project_root: Project root directory
        """
        logger.info("Using Vertex AI client for AgentManager")
        
        # Store data directory path
        self.data_dir = Path(data_dir)

        # Initialize knowledge repository
        self.knowledge_repository = KnowledgeRepository(data_dir=data_dir)
        logger.info(f"Knowledge repository loaded from {data_dir}/knowledge_repository.json")
        
        # Initialize agents
        logger.info("Initializing agents...")
        
        # Determine project root (explicit argument takes precedence over callgraph inference)
        project_root_path = project_root or (callgraph_client.project_root if callgraph_client else None)

        # Create coordinator agent
        self.coordinator = create_coordinator_agent(
            llm_client=llm_client,
            knowledge_repository=self.knowledge_repository,
            project_root=project_root_path
        )
        
        # Create specialized agents
        self.specialized_agents = {
            "taint_analyzer": create_taint_analyzer(
                llm_client=llm_client,
                knowledge_repository=self.knowledge_repository,
                callgraph_client=callgraph_client
            ),
            "exploit_simulator": create_exploit_simulator(
                llm_client=llm_client,
                knowledge_repository=self.knowledge_repository
            ),
            "auth_analyzer": create_auth_analyzer(
                llm_client=llm_client,
                knowledge_repository=self.knowledge_repository
            ),
            "business_logic_analyzer": create_business_logic_analyzer(
                llm_client=llm_client,
                knowledge_repository=self.knowledge_repository
            ),
            "config_analyzer": create_config_analyzer(
                llm_client=llm_client,
                knowledge_repository=self.knowledge_repository
            )
        }
        
        # Consolidated mapping of all agents (coordinator + specialized)
        self.agents = {"coordinator": self.coordinator, **self.specialized_agents}

        # Register specialized agents with the coordinator
        for agent_type, agent in self.specialized_agents.items():
            self.coordinator.register_specialized_agent(agent_type, agent)
        
        logger.info(f"Initialized {len(self.specialized_agents) + 1} agents")
        
        # Store callgraph client for later use
        self.callgraph_client = callgraph_client
        
        # Store LLM client
        self.llm_client = llm_client

    def analyze_code(self, code: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Analyze a code snippet for vulnerabilities.
        
        Args:
            code: Code snippet to analyze
            context: Additional context information
            
        Returns:
            Analysis results
        """
        if not context:
            context = {}
        
        # Prepare input data for coordinator agent
        input_data = {
            "code": code,
            "context": context
        }
        
        # Start analysis with coordinator agent
        coordinator = self.coordinator
        if not coordinator:
            return {"status": "error", "message": "Coordinator agent not initialized"}
        
        # Run the analysis
        results = coordinator.analyze(input_data)
        
        return results
    
    def analyze_callgraph(self, callgraph_data: Dict[str, Any], 
                         context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Analyze a callgraph for vulnerabilities.
        
        Args:
            callgraph_data: Callgraph data
            context: Additional context information
            
        Returns:
            Analysis results
        """
        if not context:
            context = {}
        
        # Set callgraph data in context
        context["callgraph"] = callgraph_data
        
        # If callgraph client is not already set, create one from the callgraph data
        if not self.callgraph_client:
            # Instantiate a callgraph client directly from the provided data
            self.callgraph_client = CallGraphClient(callgraph_data=callgraph_data)

            # Update callgraph client reference for all agents (specialized + coordinator)
            for agent_name, agent in self.agents.items():
                if hasattr(agent, "callgraph_client"):
                    agent.callgraph_client = self.callgraph_client
        
        # Extract code snippets from callgraph if available
        code_snippets = self._extract_code_snippets_from_callgraph(callgraph_data)
        
        # Analyze each code snippet
        results = []
        for snippet in code_snippets:
            snippet_result = self.analyze_code(snippet["code"], {
                **context,
                "file_path": snippet.get("file_path", ""),
                "function_name": snippet.get("function_name", ""),
                "callgraph_node_id": snippet.get("node_id", "")
            })
            results.append(snippet_result)
        
        # Aggregate results
        aggregated_results = self._aggregate_results(results)
        
        # Triage hypotheses to focus on the most promising ones
        triaged_hypotheses = self._triage_hypotheses(aggregated_results.get("hypotheses", []))
        
        logger.info(f"Triaged {len(aggregated_results.get('hypotheses', []))} hypotheses down to {len(triaged_hypotheses)}")

        # Run the analysis tasks for the generated hypotheses
        if triaged_hypotheses:
            self._run_analysis_tasks(triaged_hypotheses)

        # Validate all hypotheses that have been investigated
        self._validate_vulnerabilities(triaged_hypotheses)
        
        return {
            "status": "success",
            "message": f"Analyzed {len(code_snippets)} code snippets from callgraph",
            "results": aggregated_results
        }
    
    def _refine_hypothesis_with_llm(self, taint_flow: Dict[str, Any], sink_code: str) -> Optional[Dict[str, Any]]:
        """
        Refine a vulnerability hypothesis using the LLM.
        
        Args:
            taint_flow: Taint flow data
            sink_code: Code at the sink of the taint flow
            
        Returns:
            Refined hypothesis or None if refinement failed
        """
        prompt = f"""
        You are a senior security analyst. You have been given a taint flow analysis result and the code for the sink of the flow.
        Your task is to analyze this information and provide a refined, high-quality vulnerability hypothesis.

        **Taint Flow Details:**
        - **Initial Vulnerability Type:** {taint_flow.get('vulnerability_type', 'unknown')}
        - **Source of Taint:** {json.dumps(taint_flow.get('source', {}), indent=2)}
        - **Sink of Taint:** {json.dumps(taint_flow.get('sink', {}), indent=2)}
        - **Initial Confidence:** {taint_flow.get('confidence', 'N/A')}

        **Vulnerable Code Snippet (at the sink):**
        ```python
        {sink_code if sink_code else "No code snippet available."}
        ```

        **Instructions:**
        1.  **Analyze:** Carefully analyze the taint flow and the provided code.
        2.  **Hypothesize:** Formulate a specific, actionable hypothesis about the potential vulnerability.
        3.  **Refine:** Refine the vulnerability type if possible (e.g., from a generic 'sql_injection' to 'time-based blind sql_injection').
        4.  **Assess Confidence:** Provide a confidence score between 0.0 (unlikely) and 1.0 (certain).
        5.  **Format Output:** Return a single JSON object with your analysis.

        **JSON Output Format:**
        Please provide your response as a JSON object with the following keys. Do not include any text outside of the JSON block.
        {{
            "title": "<A concise, descriptive title for the vulnerability>",
            "description": "<A detailed description of the potential vulnerability, explaining how the source and sink are connected and why it's a problem>",
            "confidence": <a float between 0.0 and 1.0>,
            "vulnerability_type": "<The refined vulnerability type (e.g., 'reflected_xss')>"
        }}
        """
        
        # Add additional guidance if vulnerability type is unknown
        if taint_flow.get('vulnerability_type', '').lower() == 'unknown':
            prompt += """
            **Additional Guidance (Unknown Vulnerability Type):**
            The vulnerability type is currently unknown. Based on the taint-flow description and code context, classify the issue into a common category such as:
            sql_injection, command_injection, reflected_xss, stored_xss, csrf, insecure_direct_object_reference, privilege_escalation,
            insecure_deserialization, business_logic, misconfiguration, or propose a new descriptive category if none apply.
            """
            
        try:
            # Generate refined hypothesis using LLM
            response = self.llm_client.generate_text(prompt)
            
            # Parse JSON response
            refined_hypothesis = json.loads(response)
            
            # Add source and sink information
            refined_hypothesis["source"] = taint_flow.get("source", {})
            refined_hypothesis["sink"] = taint_flow.get("sink", {})
            refined_hypothesis["taint_flow_id"] = taint_flow.get("id", "")
            
            return refined_hypothesis
            
        except Exception as e:
            logger.error(f"Error refining hypothesis: {e}")
            return None
    
    def analyze_taint_flow(self, taint_flow: Dict[str, Any], context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Analyze a single taint flow.
        
        Args:
            taint_flow: Taint flow data
            context: Additional context information
            
        Returns:
            Analysis results
        """
        if not context:
            context = {}
            
        # Extract source and sink information
        source = taint_flow.get("source", {})
        sink = taint_flow.get("sink", {})
        
        # Get source and sink code if available
        source_code = context.get(source.get("id", ""), "")
        sink_code = context.get(sink.get("id", ""), "")
        
        # Use LLM to analyze the taint flow
        analysis_result = self.llm_client.analyze_taint_flow(taint_flow, {
            source.get("id", ""): source_code,
            sink.get("id", ""): sink_code
        })
        
        return analysis_result
    
    def analyze_taint_flows(self, taint_flows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Analyze multiple taint flows by generating hypotheses, running specialized agents,
        and validating the results. This implementation filters out taint flows with
        an unknown vulnerability type and parallelizes processing for better performance.
        """
        logger.info(f"Analyzing {len(taint_flows)} taint flows")
        
        # Skip empty input
        if not taint_flows:
            logger.warning("No taint flows to analyze")
            return []
        
        # Prepare code context for taint flows
        code_context = self._prepare_code_context(taint_flows)
        
        # Process each taint flow
        hypotheses = []
        
        # Use ThreadPoolExecutor for parallel processing
        with ThreadPoolExecutor(max_workers=min(8, len(taint_flows))) as executor:
            # Submit all tasks
            future_to_flow = {
                executor.submit(self._analyze_single_taint_flow, flow, code_context): flow
                for flow in taint_flows
            }
            
            # Process results as they complete
            for future in as_completed(future_to_flow):
                flow = future_to_flow[future]
                try:
                    result = future.result()
                    if result:
                        # Add to knowledge repository
                        hypothesis_id = self.knowledge_repository.add_hypothesis(result)
                        result["id"] = hypothesis_id
                        hypotheses.append(result)
                except Exception as e:
                    logger.error(f"Error analyzing taint flow: {e}")
        
        logger.info(f"Completed analysis of {len(taint_flows)} taint flows, found {len(hypotheses)} potential vulnerabilities")
        
        return hypotheses
    
    def _extract_code_snippets_from_callgraph(self, callgraph_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Extract code snippets from callgraph data.
        
        Args:
            callgraph_data: Callgraph data
            
        Returns:
            List of code snippets with metadata
        """
        snippets = []
        
        # Extract nodes from callgraph
        nodes = callgraph_data.get("nodes", [])
        
        for node in nodes:
            # Skip nodes without code
            if not node.get("code"):
                continue
                
            # Create a snippet
            snippet = {
                "node_id": node.get("id", ""),
                "code": node.get("code", ""),
                "file_path": node.get("file_path", ""),
                "function_name": node.get("function_name", "")
            }
            
            snippets.append(snippet)
        
        return snippets
    
    def _aggregate_results(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Aggregate results from multiple analyses.
        
        Args:
            results: List of analysis results
            
        Returns:
            Aggregated results
        """
        # Combine hypotheses from all results
        all_hypotheses = []
        for result in results:
            hypotheses = result.get("hypotheses", [])
            all_hypotheses.extend(hypotheses)
        
        # Deduplicate hypotheses based on title and vulnerability type
        unique_hypotheses = {}
        for hypothesis in all_hypotheses:
            key = f"{hypothesis.get('title')}|{hypothesis.get('vulnerability_type')}"
            if key not in unique_hypotheses or hypothesis.get('confidence', 0) > unique_hypotheses[key].get('confidence', 0):
                unique_hypotheses[key] = hypothesis
        
        # Return aggregated results
        return {
            "hypotheses": list(unique_hypotheses.values())
        }
    
    def _triage_hypotheses(self, hypotheses: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Confidence-based triage has been disabled per user request. All hypotheses are returned for
        further analysis regardless of their initial confidence score.
        """
        return hypotheses
    
    def _run_analysis_tasks(self, hypotheses: List[Dict[str, Any]]):
        """
        Run analysis tasks for the generated hypotheses.
        
        Args:
            hypotheses: List of hypotheses to analyze
        """
        # ------------------------------------------------------------------
        # 1. Aggregate tasks from all hypotheses
        # ------------------------------------------------------------------
        aggregated_tasks: List[Tuple[str, Dict[str, Any]]] = []  # (hypothesis_id, task_dict)

        for vuln in hypotheses:
            vuln_type = str(vuln.get("vulnerability_type", "")).lower()
            # Do not skip unknown vulnerability types; process them to improve coverage

            hypothesis_id = vuln.get("hypothesis_id") or vuln.get("id")
            if not hypothesis_id:
                continue

            tasks = self.coordinator.active_investigations.get(hypothesis_id, [])
            for task in tasks:
                aggregated_tasks.append((hypothesis_id, task))

        if not aggregated_tasks:
            logger.info("No specialized-agent tasks to execute.")
            return

        logger.info(
            "Executing %d specialized-agent tasks across %d hypotheses using parallel workers…",
            len(aggregated_tasks),
            len({hid for hid, _ in aggregated_tasks}),
        )

        # ------------------------------------------------------------------
        # 2. Define worker function
        # ------------------------------------------------------------------
        def _execute(entry: Tuple[str, Dict[str, Any]]):
            hypothesis_id, task_dict = entry
            agent_type = task_dict.get("agent_type")
            agent = self.specialized_agents.get(agent_type)
            if not agent:
                logger.warning("Agent '%s' not found for task on hypothesis %s", agent_type, hypothesis_id)
                task_dict["status"] = "agent_missing"
                return False

            try:
                result = agent.analyze(task_dict)
                if result and isinstance(result, dict):
                    evidence_obj = Evidence(
                        content=json.dumps(result.get("findings", {})),
                        source=agent_type,
                        confidence=result.get("confidence", 0.7),
                        code_references=result.get("code_references", [])
                    )
                    self.knowledge_repository.add_evidence(hypothesis_id=hypothesis_id, evidence=evidence_obj)
                    task_dict["status"] = "completed"
                    return True
                else:
                    task_dict["status"] = "completed_no_result"
                    return False
            except Exception as exc:
                logger.error(
                    "Agent '%s' raised an error while analysing hypothesis %s: %s", agent_type, hypothesis_id, exc, exc_info=True
                )
                task_dict["status"] = "failed"
                return False

        # ------------------------------------------------------------------
        # 3. Execute with a shared thread pool sized to available CPU cores
        # ------------------------------------------------------------------
        cpu_cores = os.cpu_count() or 4
        max_workers = min(len(aggregated_tasks), cpu_cores * 2)  # I/O bound tasks benefit from more threads

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            list(executor.map(_execute, aggregated_tasks))

    
    def _validate_vulnerabilities(
        self,
        vulnerabilities: List[Dict[str, Any]],
        mcts_time_limit: int = None,
        max_workers: int | None = None,
    ):
        """
        Validate vulnerabilities using the exploit simulator agent.
        
        Args:
            vulnerabilities: List of vulnerabilities to validate
            mcts_time_limit: Time limit for MCTS validation in seconds
            max_workers: Maximum number of worker threads
        """
        if not vulnerabilities:
            logger.info("No vulnerabilities to validate")
            return

        exploit_agent = self.specialized_agents.get("exploit_simulator")
        if not exploit_agent:
            logger.warning("Exploit simulator agent not available for validation")
            return

        # ------------------------------------------------------------------
        # 1. Build list of hypothesis IDs to validate (skip unknown types)
        # ------------------------------------------------------------------
        to_validate: List[str] = []
        for vuln in vulnerabilities:
            # Support both dictionaries and dataclass/objects (e.g., KnowledgeRepository.Hypothesis)
            if isinstance(vuln, dict):
                vuln_type_val = str(vuln.get("vulnerability_type", "")).lower()
                hyp_id = vuln.get("hypothesis_id") or vuln.get("id")
            else:
                vuln_type_val = str(getattr(vuln, "vulnerability_type", "")).lower()
                # The Hypothesis dataclass uses the field name `id`
                hyp_id = getattr(vuln, "hypothesis_id", None) or getattr(vuln, "id", None)

            # We no longer skip validation for unknown vulnerability types

            if hyp_id:
                to_validate.append(hyp_id)

        if not to_validate:
            logger.info("No valid vulnerabilities found for validation")
            return

        # Auto-tune worker count if not provided
        if max_workers is None:
            max_workers = min(len(to_validate), (os.cpu_count() or 4) * 2)

        logger.info(
            f"Validating {len(to_validate)} vulnerabilities in parallel with up to {max_workers} workers…"
        )

        # ------------------------------------------------------------------
        # 2. Helper function executed in each thread
        # ------------------------------------------------------------------
        def _run_validation(hypothesis_id: str):
            try:
                result = exploit_agent.validate_vulnerability(
                    hypothesis_id=hypothesis_id,
                    time_limit=mcts_time_limit or 60,
                )
                status_val = (
                    result.get("status", result.get("confirmed", "unknown")) if result else "unknown"
                )
                return hypothesis_id, status_val, result
            except Exception as exc:
                logger.error(
                    f"Validation failed for {hypothesis_id}: {exc}", exc_info=True
                )
                return hypothesis_id, "error", None

        # ------------------------------------------------------------------
        # 3. Execute validations concurrently and log results
        # ------------------------------------------------------------------
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_hid = {executor.submit(_run_validation, hid): hid for hid in to_validate}
            for future in as_completed(future_to_hid):
                hid = future_to_hid[future]
                try:
                    _hid, status_val, _ = future.result()
                except Exception as exc:
                    logger.error(
                        f"Unexpected error during validation of {hid}: {exc}", exc_info=True
                    )
                    status_val = "error"
                logger.info(f"Validation result for {hid}: {status_val}")
    
    def _generate_summary(self, hypotheses: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Generate a summary of the analysis results.
        
        Args:
            hypotheses: List of hypotheses
            
        Returns:
            Summary data
        """
        # Count vulnerabilities by type
        vulnerability_types = {}
        for hypothesis in hypotheses:
            vuln_type = hypothesis["vulnerability_type"]
            if vuln_type not in vulnerability_types:
                vulnerability_types[vuln_type] = 0
            vulnerability_types[vuln_type] += 1
        
        # Calculate average confidence
        total_confidence = sum(h["confidence"] for h in hypotheses)
        avg_confidence = total_confidence / len(hypotheses) if hypotheses else 0
        
        # Count by status
        status_counts = {
            "confirmed": len([h for h in hypotheses if h["status"] == "confirmed"]),
            "investigating": len([h for h in hypotheses if h["status"] == "investigating"]),
            "proposed": len([h for h in hypotheses if h["status"] == "proposed"]),
            "rejected": len([h for h in hypotheses if h["status"] == "rejected"])
        }
        
        return {
            "vulnerability_types": vulnerability_types,
            "average_confidence": avg_confidence,
            "status_counts": status_counts,
            "total_vulnerabilities": len(hypotheses)
        }
    
    def _summarize_evidence(self, evidence_list: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Summarize evidence for a hypothesis.
        
        Args:
            evidence_list: List of evidence
            
        Returns:
            Evidence summary
        """
        sources = {}
        avg_confidence = 0.0
        
        for evidence in evidence_list:
            source = evidence.get("source", "unknown")
            if source not in sources:
                sources[source] = 0
            sources[source] += 1
            avg_confidence += evidence.get("confidence", 0.0)
        
        if evidence_list:
            avg_confidence /= len(evidence_list)
        
        return {
            "sources": sources,
            "count": len(evidence_list),
            "avg_confidence": avg_confidence
        }
    
    def get_hypothesis_details(self, hypothesis_id: str) -> Dict[str, Any]:
        """
        Get details for a specific hypothesis.
        
        Args:
            hypothesis_id: ID of the hypothesis
            
        Returns:
            Hypothesis details
        """
        hypothesis = self.knowledge_repository.get_hypothesis(hypothesis_id)
        if not hypothesis:
            return {"status": "error", "message": f"Hypothesis {hypothesis_id} not found"}
        
        # Convert evidence to dictionaries
        evidence_list = []
        for evidence in hypothesis.evidence:
            evidence_list.append({
                "id": evidence.id,
                "content": evidence.content,
                "source": evidence.source,
                "confidence": evidence.confidence,
                "code_references": evidence.code_references,
                "timestamp": evidence.timestamp
            })
        
        return {
            "status": "success",
            "hypothesis": {
                "id": hypothesis.id,
                "title": hypothesis.title,
                "description": hypothesis.description,
                "vulnerability_type": hypothesis.vulnerability_type,
                "creator": hypothesis.creator,
                "confidence": hypothesis.confidence,
                "status": hypothesis.status,
                "evidence": evidence_list,
                "related_hypotheses": hypothesis.related_hypotheses,
                "timestamp": hypothesis.timestamp,
                "metadata": hypothesis.metadata
            }
        }
    
    def generate_final_report(self, hypothesis_id: str) -> Dict[str, Any]:
        """
        Generate a final report for a specific hypothesis.
        
        Args:
            hypothesis_id: ID of the hypothesis
            
        Returns:
            Final report
        """
        coordinator = self.coordinator
        if not coordinator:
            return {"status": "error", "message": "Coordinator agent not initialized"}
        
        # Generate final report
        report = coordinator._generate_final_report(hypothesis_id)
        
        return report
    
    def save_state(self):
        """Save the state of the knowledge repository."""
        self.knowledge_repository.save()
    
    def _analyze_single_taint_flow(self, taint_flow: Dict[str, Any], code_context: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """
        Analyze a single taint flow to identify vulnerabilities.
        
        Args:
            taint_flow: Taint flow to analyze
            code_context: Code context for the taint flow
            
        Returns:
            Vulnerability hypothesis or None if no vulnerability found
        """
        logger.info(f"Analyzing taint flow: {taint_flow.get('id', 'unknown')}")
        
        try:
            # Extract source and sink information
            source = taint_flow.get("source", {})
            sink = taint_flow.get("sink", {})
            
            source_id = source.get("id")
            sink_id = sink.get("id")
            
            if not source_id or not sink_id:
                logger.warning("Taint flow missing source or sink ID")
                return None
            
            # Get source and sink code
            source_code = code_context.get(source_id, "")
            sink_code = code_context.get(sink_id, "")
            
            if not source_code or not sink_code:
                logger.warning("Missing source or sink code for taint flow")
                return None
            
            # Use LLM to analyze the taint flow
            analysis_result = self.llm_client.analyze_taint_flow(taint_flow, {
                source_id: source_code,
                sink_id: sink_code
            })
            
            # Check if a vulnerability was found
            if not analysis_result.get("is_vulnerable", False):
                logger.info(f"No vulnerability found in taint flow {taint_flow.get('id', 'unknown')}")
                return None
            
            # Create a vulnerability hypothesis
            vulnerability_type = analysis_result.get("vulnerability_type", "unknown")
            severity = analysis_result.get("severity", "MEDIUM")
            description = analysis_result.get("description", "")
            confidence = analysis_result.get("confidence", 0.5)
            
            hypothesis = {
                "title": f"{vulnerability_type.upper()} vulnerability in {sink.get('function_name', 'unknown')}",
                "description": description,
                "vulnerability_type": vulnerability_type,
                "severity": severity,
                "confidence": confidence,
                "source": source,
                "sink": sink,
                "taint_flow_id": taint_flow.get("id"),
                "evidence": [{
                    "type": "taint_flow_analysis",
                    "content": analysis_result.get("reasoning", ""),
                    "confidence": confidence
                }]
            }
            
            logger.info(f"Found potential {vulnerability_type} vulnerability with confidence {confidence}")
            
            return hypothesis
            
        except Exception as e:
            logger.error(f"Error analyzing taint flow: {e}")
            return None
    
    def _prepare_code_context(self, taint_flows: List[Dict[str, Any]]) -> Dict[str, str]:
        """
        Prepare code context for taint flows.
        
        Args:
            taint_flows: List of taint flows
            
        Returns:
            Dictionary mapping node IDs to code snippets
        """
        # Extract all node IDs from taint flows
        node_ids = set()
        for flow in taint_flows:
            source = flow.get("source", {})
            sink = flow.get("sink", {})
            
            source_id = source.get("id")
            sink_id = sink.get("id")
            
            if source_id:
                node_ids.add(source_id)
            if sink_id:
                node_ids.add(sink_id)
        
        # Get code for each node
        code_context = {}
        if self.callgraph_client:
            for node_id in node_ids:
                code = self.callgraph_client.get_node_code(node_id)
                if code:
                    code_context[node_id] = code
        
        return code_context 