"""
Agent Manager for Django Callgraph Analysis

This module provides the AgentManager class that coordinates the analysis of taint flows
in a Django callgraph using various specialized agents.
"""

import asyncio
import logging
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from collections import defaultdict

from backend.llm.agents.auth_analyzer import create_auth_analyzer
from backend.llm.agents.base import BaseAgent
from backend.llm.agents.business_logic_analyzer import create_business_logic_analyzer
from backend.llm.agents.callgraph_client import CallGraphClient
from backend.llm.agents.config_analyzer import create_config_analyzer
from backend.llm.agents.coordinator import CoordinatorAgent, create_coordinator_agent
from backend.llm.agents.exploit_simulator import create_exploit_simulator
from backend.llm.agents.knowledge_repository import KnowledgeRepository, Evidence
from backend.llm.agents.taint_analyzer import TaintAnalyzerAgent, create_taint_analyzer
from backend.llm.utils.json_utils import robust_json_parse, safe_json_parse
from backend.llm.utils.error_handling import safe_get_response_text, handle_llm_response_error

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

        # Get all hypotheses from the knowledge repository (these are the actual Hypothesis objects)
        all_hypotheses_from_repo = self.knowledge_repository.get_all_hypotheses()
        
        logger.info(f"Found {len(all_hypotheses_from_repo)} hypotheses in knowledge repository")

        # Convert to the format expected by _run_analysis_tasks and _validate_vulnerabilities
        hypotheses_for_analysis = []
        for hypothesis in all_hypotheses_from_repo:
            hypotheses_for_analysis.append({
                "hypothesis_id": hypothesis.id,
                "id": hypothesis.id,
                "vulnerability_type": hypothesis.vulnerability_type,
                "status": hypothesis.status,
                "confidence": hypothesis.confidence,
                "title": hypothesis.title,
                "description": hypothesis.description
            })

        # Run the analysis tasks for the generated hypotheses
        if hypotheses_for_analysis:
            logger.info("Running specialized agent analysis...")
            # Use asyncio.run to execute the async method in sync context
            asyncio.run(self._run_analysis_tasks(hypotheses_for_analysis))
            logger.info("Specialized agent analysis completed.")

        # Validate all hypotheses that have been investigated
        logger.info("Validating vulnerabilities...")
        self._validate_vulnerabilities(hypotheses_for_analysis)
        logger.info("Vulnerability validation completed.")
        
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
            
            # Parse JSON response using robust parser
            refined_hypothesis = robust_json_parse(response)
            if refined_hypothesis is None:
                logger.warning("Failed to parse refined hypothesis JSON response")
                # Fallback to basic structure
                refined_hypothesis = {
                    "title": f"Potential vulnerability in {taint_flow.get('source', {}).get('function_name', 'unknown')}",
                    "description": "Could not parse LLM response for detailed analysis",
                    "vulnerability_type": taint_flow.get('vulnerability_type', 'unknown'),
                    "severity": "medium",
                    "confidence": 0.3
                }
            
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
        Uses aggressive threading for ultra-fast LLM processing.
        """
        logger.info(f"Analyzing {len(taint_flows)} taint flows with enhanced parallel processing")
        
        # Skip empty input
        if not taint_flows:
            logger.warning("No taint flows to analyze")
            return []
        
        # Prepare code context for taint flows
        code_context = self._prepare_code_context(taint_flows)
        
        # Process each taint flow with enhanced threading
        hypotheses = []
        
        # Aggressive parallel processing - use more workers for LLM I/O
        cpu_cores = os.cpu_count() or 4
        max_workers = min(len(taint_flows), cpu_cores * 4)  # 4x CPU cores for LLM I/O
        
        logger.info(f"Using {max_workers} parallel workers for taint flow analysis")
        
        # Collect all analysis results first
        analysis_results = []
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all tasks
            future_to_flow = {
                executor.submit(self._analyze_single_taint_flow_enhanced, flow, code_context): flow
                for flow in taint_flows
            }
            
            # Process results as they complete
            for future in as_completed(future_to_flow):
                flow = future_to_flow[future]
                try:
                    result = future.result()
                    if result:
                        analysis_results.append(result)
                except Exception as e:
                    logger.error(f"Error analyzing taint flow: {e}")
        
        # Batch process knowledge repository operations
        if analysis_results:
            logger.info(f"Processing {len(analysis_results)} analysis results in batch")
            
            # Prepare hypothesis data for batch insertion
            hypotheses_data = []
            for result in analysis_results:
                hypotheses_data.append({
                    'title': result.get("title", ""),
                    'description': result.get("description", ""),
                    'vulnerability_type': result.get("vulnerability_type", ""),
                    'confidence': result.get("confidence", 0.5),
                    'creator': "taint_analyzer",
                    'metadata': {
                        "severity": result.get("severity", "MEDIUM"),
                        "source": result.get("source", {}),
                        "sink": result.get("sink", {}),
                        "taint_flow_id": result.get("taint_flow_id", ""),
                        "evidence": result.get("evidence", []),
                        "original_confidence": result.get("confidence", 0.5)
                    }
                })
            
            # Batch add hypotheses
            hypothesis_ids = self.knowledge_repository.add_hypotheses_batch(hypotheses_data)
            
            # Update results with hypothesis IDs and prepare for task assignment
            for i, result in enumerate(analysis_results):
                result["id"] = hypothesis_ids[i]
                hypotheses.append(result)
            
            # Batch assign tasks to specialized agents
            self._assign_tasks_for_hypotheses_batch(analysis_results)
        
        logger.info(f"Completed enhanced analysis of {len(taint_flows)} taint flows, found {len(hypotheses)} potential vulnerabilities")
        
        # *** CRITICAL FIX: Run specialized agent analysis and validation ***
        # Convert hypotheses to the format expected by _run_analysis_tasks and _validate_vulnerabilities
        hypotheses_for_orchestration = []
        for hypothesis in hypotheses:
            hypotheses_for_orchestration.append({
                "hypothesis_id": hypothesis.get("id"),
                "id": hypothesis.get("id"),
                "vulnerability_type": hypothesis.get("vulnerability_type"),
                "status": "investigating",  # Set to investigating since tasks were assigned
                "confidence": hypothesis.get("confidence", 0.5),
                "title": hypothesis.get("title"),
                "description": hypothesis.get("description")
            })

        # Run the analysis tasks for the generated hypotheses
        if hypotheses_for_orchestration:
            logger.info("Running specialized agent analysis...")
            # Use asyncio.run to execute the async method in sync context  
            asyncio.run(self._run_analysis_tasks(hypotheses_for_orchestration))
            logger.info("Specialized agent analysis completed.")

        # Validate all hypotheses that have been investigated
        logger.info("Validating vulnerabilities...")
        self._validate_vulnerabilities(hypotheses_for_orchestration)
        logger.info("Vulnerability validation completed.")
        
        return hypotheses
    
    async def analyze_taint_flows_async(self, taint_flows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Fully asynchronous analysis of multiple taint flows using asyncio for true concurrency.
        This provides maximum speed for LLM I/O operations.
        
        Args:
            taint_flows: List of taint flow dictionaries to analyze
            
        Returns:
            List of analysis results
        """
        logger.info(f"Starting async analysis of {len(taint_flows)} taint flows")
        
        if not taint_flows:
            logger.warning("No taint flows to analyze")
            return []
        
        # Prepare code context for taint flows
        code_context = self._prepare_code_context(taint_flows)
        
        # Create tasks for all taint flows
        tasks = []
        for flow in taint_flows:
            task = self._analyze_single_taint_flow_async_wrapper(flow, code_context)
            tasks.append(task)
        
        # Execute all tasks concurrently
        logger.info(f"Executing {len(tasks)} concurrent async analysis tasks")
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Filter out exceptions and None results
        valid_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"Async analysis task {i} failed: {result}")
            elif result is not None:
                valid_results.append(result)
        
        logger.info(f"Completed async analysis: {len(valid_results)} valid results from {len(taint_flows)} flows")
        
        # Batch process knowledge repository operations
        if valid_results:
            hypotheses = await self._process_analysis_results_async(valid_results)
            return hypotheses
        
        return []
    
    async def _analyze_single_taint_flow_async_wrapper(self, taint_flow: Dict[str, Any], code_context: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """
        Wrapper for async taint flow analysis that handles the taint analyzer instance.
        
        Args:
            taint_flow: Taint flow to analyze
            code_context: Code context for the analysis
            
        Returns:
            Analysis result or None
        """
        # Get taint analyzer instance
        taint_analyzer = self.specialized_agents.get('taint_analyzer')
        if not taint_analyzer:
            logger.error("Taint analyzer not available")
            return None
        
        # Ensure the taint analyzer has async capabilities
        if not hasattr(taint_analyzer, 'analyze_taint_flow_async'):
            logger.warning("Taint analyzer doesn't support async analysis, falling back to sync")
            return self._analyze_single_taint_flow_enhanced(taint_flow, code_context)
        
        # Call async analysis
        try:
            result = await taint_analyzer.analyze_taint_flow_async(taint_flow, code_context)
            return result
        except Exception as e:
            logger.error(f"Async taint flow analysis failed: {e}")
            # Fallback to sync analysis
            return self._analyze_single_taint_flow_enhanced(taint_flow, code_context)
    
    async def _process_analysis_results_async(self, analysis_results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Process analysis results asynchronously with batch operations.
        
        Args:
            analysis_results: List of analysis results
            
        Returns:
            List of processed hypotheses
        """
        logger.info(f"Processing {len(analysis_results)} analysis results in async batch")
        
        # Prepare hypothesis data for batch insertion
        hypotheses_data = []
        for result in analysis_results:
            hypotheses_data.append({
                'title': result.get("title", ""),
                'description': result.get("description", ""),
                'vulnerability_type': result.get("vulnerability_type", ""),
                'confidence': result.get("confidence", 0.5),
                'creator': "taint_analyzer",
                'metadata': {
                    "severity": result.get("severity", "MEDIUM"),
                    "source": result.get("source", {}),
                    "sink": result.get("sink", {}),
                    "taint_flow_id": result.get("taint_flow_id", ""),
                    "evidence": result.get("evidence", []),
                    "original_confidence": result.get("confidence", 0.5)
                }
            })
        
        # Batch add hypotheses (run in thread to avoid blocking)
        hypothesis_ids = await asyncio.get_event_loop().run_in_executor(
            None, 
            self.knowledge_repository.add_hypotheses_batch,
            hypotheses_data
        )
        
        # Update results with hypothesis IDs
        hypotheses = []
        for i, result in enumerate(analysis_results):
            result["id"] = hypothesis_ids[i]
            hypotheses.append(result)
        
        # Batch assign tasks to specialized agents (run in thread to avoid blocking)
        await asyncio.get_event_loop().run_in_executor(
            None,
            self._assign_tasks_for_hypotheses_batch,
            analysis_results
        )
        
        return hypotheses

    def analyze_taint_flows(self, taint_flows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Analyze multiple taint flows by generating hypotheses, running specialized agents,
        and validating the results. This implementation filters out taint flows with
        an unknown vulnerability type and parallelizes processing for better performance.
        Uses aggressive threading for ultra-fast LLM processing.
        """
        logger.info(f"Analyzing {len(taint_flows)} taint flows with enhanced parallel processing")
        
        # Skip empty input
        if not taint_flows:
            logger.warning("No taint flows to analyze")
            return []
        
        # Prepare code context for taint flows
        code_context = self._prepare_code_context(taint_flows)
        
        # Process each taint flow with enhanced threading
        hypotheses = []
        
        # Aggressive parallel processing - use more workers for LLM I/O
        cpu_cores = os.cpu_count() or 4
        max_workers = min(len(taint_flows), cpu_cores * 4)  # 4x CPU cores for LLM I/O
        
        logger.info(f"Using {max_workers} parallel workers for taint flow analysis")
        
        # Collect all analysis results first
        analysis_results = []
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all tasks
            future_to_flow = {
                executor.submit(self._analyze_single_taint_flow_enhanced, flow, code_context): flow
                for flow in taint_flows
            }
            
            # Process results as they complete
            for future in as_completed(future_to_flow):
                flow = future_to_flow[future]
                try:
                    result = future.result()
                    if result:
                        analysis_results.append(result)
                except Exception as e:
                    logger.error(f"Error analyzing taint flow: {e}")
        
        # Batch process knowledge repository operations
        if analysis_results:
            logger.info(f"Processing {len(analysis_results)} analysis results in batch")
            
            # Prepare hypothesis data for batch insertion
            hypotheses_data = []
            for result in analysis_results:
                hypotheses_data.append({
                    'title': result.get("title", ""),
                    'description': result.get("description", ""),
                    'vulnerability_type': result.get("vulnerability_type", ""),
                    'confidence': result.get("confidence", 0.5),
                    'creator': "taint_analyzer",
                    'metadata': {
                        "severity": result.get("severity", "MEDIUM"),
                        "source": result.get("source", {}),
                        "sink": result.get("sink", {}),
                        "taint_flow_id": result.get("taint_flow_id", ""),
                        "evidence": result.get("evidence", []),
                        "original_confidence": result.get("confidence", 0.5)
                    }
                })
            
            # Batch add hypotheses
            hypothesis_ids = self.knowledge_repository.add_hypotheses_batch(hypotheses_data)
            
            # Update results with hypothesis IDs and prepare for task assignment
            for i, result in enumerate(analysis_results):
                result["id"] = hypothesis_ids[i]
                hypotheses.append(result)
            
            # Batch assign tasks to specialized agents
            self._assign_tasks_for_hypotheses_batch(analysis_results)
        
        logger.info(f"Completed enhanced analysis of {len(taint_flows)} taint flows, found {len(hypotheses)} potential vulnerabilities")
        
        # *** CRITICAL FIX: Run specialized agent analysis and validation ***
        # Convert hypotheses to the format expected by _run_analysis_tasks and _validate_vulnerabilities
        hypotheses_for_orchestration = []
        for hypothesis in hypotheses:
            hypotheses_for_orchestration.append({
                "hypothesis_id": hypothesis.get("id"),
                "id": hypothesis.get("id"),
                "vulnerability_type": hypothesis.get("vulnerability_type"),
                "status": "investigating",  # Set to investigating since tasks were assigned
                "confidence": hypothesis.get("confidence", 0.5),
                "title": hypothesis.get("title"),
                "description": hypothesis.get("description")
            })

        # Run the analysis tasks for the generated hypotheses
        if hypotheses_for_orchestration:
            logger.info("Running specialized agent analysis...")
            # Use asyncio.run to execute the async method in sync context  
            asyncio.run(self._run_analysis_tasks(hypotheses_for_orchestration))
            logger.info("Specialized agent analysis completed.")

        # Validate all hypotheses that have been investigated
        logger.info("Validating vulnerabilities...")
        self._validate_vulnerabilities(hypotheses_for_orchestration)
        logger.info("Vulnerability validation completed.")
        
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
    
    def _create_agent_prompt(self, agent_type: str, hypothesis, task_dict: Dict[str, Any]) -> str:
        """
        Create a detailed prompt for the specified agent type.
        This provides comprehensive context for better LLM analysis.
        """
        hypothesis_dict = hypothesis.to_dict() if hasattr(hypothesis, 'to_dict') else hypothesis
        
        base_context = f"""
        SECURITY ANALYSIS TASK for {agent_type.upper()}
        
        Vulnerability Hypothesis:
        - Type: {hypothesis_dict.get('vulnerability_type', 'Unknown')}
        - Title: {hypothesis_dict.get('title', 'N/A')}
        - Description: {hypothesis_dict.get('description', 'N/A')}
        - Confidence: {hypothesis_dict.get('confidence', 0)}
        
        Task Description: {task_dict.get('task_description', 'Analyze vulnerability')}
        """
        
        # Add source code context if available
        metadata = hypothesis_dict.get('metadata', {})
        source_info = metadata.get('source', {})
        sink_info = metadata.get('sink', {})
        
        if source_info or sink_info:
            base_context += "\n\nCODE CONTEXT:\n"
            
            if source_info:
                base_context += f"Source: {source_info.get('file', 'Unknown')}\n"
                if 'code_snippet' in source_info:
                    snippet = source_info['code_snippet']
                    if isinstance(snippet, dict):
                        base_context += f"Code: {snippet.get('code', 'N/A')}\n"
                        base_context += f"Line: {snippet.get('line_number', 'Unknown')}\n"
            
            if sink_info and sink_info != source_info:
                base_context += f"Sink: {sink_info.get('file', 'Unknown')}\n"
                if 'code_snippet' in sink_info:
                    snippet = sink_info['code_snippet']
                    if isinstance(snippet, dict):
                        base_context += f"Code: {snippet.get('code', 'N/A')}\n"
                        base_context += f"Line: {snippet.get('line_number', 'Unknown')}\n"
        
        # Agent-specific prompts
        if agent_type == "taint_analyzer":
            base_context += """
            
            Your task is to analyze the taint flow and data propagation for this vulnerability.
            Focus on:
            1. How user input reaches the vulnerable sink
            2. Any sanitization or validation along the path
            3. Potential bypass techniques
            
            Respond with JSON containing:
            - "findings": Your detailed taint analysis
            - "confidence": Float 0-1 indicating confidence in findings
            - "code_references": List of relevant code locations
            """
        
        elif agent_type == "exploit_simulator":
            base_context += """
            
            Your task is to analyze the exploitability of this vulnerability.
            Focus on:
            1. Practical exploitation scenarios
            2. Required attacker capabilities
            3. Potential impact and payload examples
            
            Respond with JSON containing:
            - "findings": Your exploitation analysis
            - "confidence": Float 0-1 indicating confidence in exploitability
            - "exploit_examples": List of potential exploit payloads
            """
        
        elif agent_type == "config_analyzer":
            base_context += """
            
            Your task is to analyze configuration and environmental factors.
            Focus on:
            1. Security configurations that might mitigate or worsen the vulnerability
            2. Framework-specific protections
            3. Deployment considerations
            
            Respond with JSON containing:
            - "findings": Your configuration analysis
            - "confidence": Float 0-1 indicating confidence in findings
            - "mitigations": List of configuration-based mitigations
            """
        
        elif agent_type == "auth_analyzer":
            base_context += """
            
            Your task is to analyze authentication and authorization aspects.
            Focus on:
            1. Access control requirements for exploitation
            2. Authentication bypass possibilities
            3. Privilege escalation potential
            
            Respond with JSON containing:
            - "findings": Your auth/authz analysis
            - "confidence": Float 0-1 indicating confidence in findings
            - "access_requirements": Required access level for exploitation
            """
        
        else:
            # Generic prompt for other agents
            base_context += f"""
            
            Your task is to provide {agent_type} analysis for this vulnerability.
            Provide detailed findings relevant to your expertise area.
            
            Respond with JSON containing:
            - "findings": Your detailed analysis
            - "confidence": Float 0-1 indicating confidence in findings
            - "recommendations": List of recommendations
            """
        
        return base_context

    async def _run_analysis_tasks(self, hypotheses: List[Dict[str, Any]]):
        """
        Run analysis tasks for the generated hypotheses using enhanced async processing.
        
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
        # 2. Define enhanced worker function with true async batch LLM support
        # ------------------------------------------------------------------
        async def _execute_enhanced_async(entries: List[Tuple[str, Dict[str, Any]]]):
            """Process multiple tasks using batch LLM calls for maximum performance."""
            if not entries:
                return []
            
            # Prepare batch of LLM requests
            batch_messages = []
            task_metadata = []
            
            for hypothesis_id, task_dict in entries:
                agent_type = task_dict.get("agent_type")
                agent = self.specialized_agents.get(agent_type)
                if not agent:
                    logger.warning("Agent '%s' not found for task on hypothesis %s", agent_type, hypothesis_id)
                    task_dict["status"] = "agent_missing"
                    continue
                
                # Prepare LLM prompt for this task
                try:
                    # Get hypothesis context
                    hypothesis = self.knowledge_repository.get_hypothesis(hypothesis_id)
                    if hypothesis:
                        # Create a proper prompt for the agent task
                        prompt = self._create_agent_prompt(agent_type, hypothesis, task_dict)
                        messages = [
                            {"role": "system", "content": f"You are a {agent_type} security analysis expert."},
                            {"role": "user", "content": prompt}
                        ]
                        batch_messages.append(messages)
                        task_metadata.append((hypothesis_id, task_dict, agent_type, agent))
                except Exception as e:
                    logger.error(f"Error preparing task for {agent_type}: {e}")
                    task_dict["status"] = "preparation_failed"
                    continue
            
            if not batch_messages:
                return []
            
            # Execute batch of LLM calls
            try:
                if hasattr(self.llm_client, 'async_generate_content_batch'):
                    logger.info(f"Using batch LLM processing for {len(batch_messages)} agent tasks")
                    batch_responses = await self.llm_client.async_generate_content_batch(
                        batch_messages=batch_messages,
                        temperature=0.2,
                        max_tokens=8192,
                        response_format={"type": "json_object"},
                        max_concurrent=min(16, len(batch_messages))
                    )
                else:
                    # Fallback to individual async calls
                    logger.info(f"Using individual async LLM calls for {len(batch_messages)} agent tasks")
                    tasks = []
                    for messages in batch_messages:
                        task = asyncio.create_task(
                            self.llm_client.async_generate_content(
                                messages=messages,
                                temperature=0.2,
                                max_tokens=8192,
                                response_format={"type": "json_object"}
                            )
                        )
                        tasks.append(task)
                    
                    batch_responses = await asyncio.gather(*tasks, return_exceptions=True)
                
                # Process responses
                results = []
                for i, (response, (hypothesis_id, task_dict, agent_type, agent)) in enumerate(zip(batch_responses, task_metadata)):
                    try:
                        if isinstance(response, Exception):
                            logger.error(f"Batch LLM call failed for {agent_type}: {response}")
                            task_dict["status"] = "llm_failed"
                            results.append(False)
                            continue
                        
                        # Extract and parse response
                        response_text = safe_get_response_text(response)
                        if response_text is None:
                            logger.warning(f"Could not extract text from {agent_type} response (likely blocked by safety filters)")
                            result_data = handle_llm_response_error(response, Exception("Cannot get response text"))
                        else:
                            logger.warning(f"DEBUG: {agent_type} response text preview: {response_text[:300]}...")
                            # Use robust JSON parsing
                            result_data = robust_json_parse(response_text)
                            if result_data is None:
                                logger.warning(f"Failed to parse JSON from {agent_type} response")
                                logger.warning(f"DEBUG: Full {agent_type} response text: {response_text}")
                                result_data = {"findings": response_text, "confidence": 0.5}
                            else:
                                logger.warning(f"DEBUG: Successfully parsed JSON from {agent_type}")
                        
                        # Create Evidence object and add it to knowledge repository
                        content = result_data.get("findings", result_data)  # Use full result if no findings key
                        evidence_obj = Evidence(
                            content=json.dumps(content),
                            source=agent_type,
                            confidence=result_data.get("confidence", 0.7),
                            code_references=result_data.get("code_references", [])
                        )
                        self.knowledge_repository.add_evidence(hypothesis_id=hypothesis_id, evidence=evidence_obj)
                        task_dict["status"] = "completed"
                        results.append(True)
                        
                    except Exception as exc:
                        logger.error(f"Error processing {agent_type} response: {exc}", exc_info=True)
                        task_dict["status"] = "processing_failed"
                        results.append(False)
                
                return results
                
            except Exception as e:
                logger.error(f"Batch processing failed: {e}")
                # Mark all tasks as failed
                for _, task_dict, _, _ in task_metadata:
                    task_dict["status"] = "batch_failed"
                return [False] * len(task_metadata)
        
        def _execute_enhanced_sync(entry: Tuple[str, Dict[str, Any]]):
            """Synchronous fallback for single task processing."""
            hypothesis_id, task_dict = entry
            agent_type = task_dict.get("agent_type")
            agent = self.specialized_agents.get(agent_type)
            if not agent:
                logger.warning("Agent '%s' not found for task on hypothesis %s", agent_type, hypothesis_id)
                task_dict["status"] = "agent_missing"
                return False

            try:
                # Try async analysis first for speed
                result = None
                if hasattr(agent, 'analyze_async'):
                    try:
                        # Run async in thread-safe way
                        loop = None
                        try:
                            loop = asyncio.get_running_loop()
                        except RuntimeError:
                            # Create new event loop for this thread
                            loop = asyncio.new_event_loop()
                            asyncio.set_event_loop(loop)
                        
                        if loop:
                            result = loop.run_until_complete(agent.analyze_async(task_dict))
                    except Exception as e:
                        logger.debug(f"Async analysis failed for {agent_type}, falling back to sync: {e}")
                
                # Fallback to sync method
                if not result:
                    result = agent.analyze(task_dict)
                
                if result and isinstance(result, dict):
                    # Create Evidence object and add it to knowledge repository
                    # Extract meaningful content from the result
                    content = result.get("findings", result)  # Use full result if no findings key
                    evidence_obj = Evidence(
                        content=json.dumps(content),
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
        # 3. Execute with enhanced async batch processing for maximum performance
        # ------------------------------------------------------------------
        cpu_cores = os.cpu_count() or 4
        batch_size = min(16, len(aggregated_tasks))  # Process in batches of 16
        
        logger.info(f"Using async batch processing with batch size {batch_size} for specialized agent tasks")

        # Try async batch processing first for best performance
        try:
            # Process in batches to avoid overwhelming the LLM service
            all_results = []
            for i in range(0, len(aggregated_tasks), batch_size):
                batch = aggregated_tasks[i:i + batch_size]
                logger.info(f"Processing batch {i//batch_size + 1}/{(len(aggregated_tasks) + batch_size - 1)//batch_size}")
                
                # Use async batch processing
                batch_results = await _execute_enhanced_async(batch)
                all_results.extend(batch_results)
            
            results = all_results
            
        except Exception as e:
            logger.warning(f"Async batch processing failed, falling back to thread pool: {e}")
            
            # Fallback to thread pool execution
            max_workers = min(len(aggregated_tasks), cpu_cores * 6)  # 6x CPU cores for heavy LLM I/O workload
            logger.info(f"Using {max_workers} enhanced parallel workers for specialized agent tasks")

            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                # Execute all tasks and wait for completion
                results = list(executor.map(_execute_enhanced_sync, aggregated_tasks))
            
        # Log completion stats
        completed_tasks = sum(1 for result in results if result is True)
        failed_tasks = sum(1 for result in results if result is False)
        logger.info(f"Enhanced specialized agent tasks completed: {completed_tasks} successful, {failed_tasks} failed")
        
        # Ensure executor has fully completed before proceeding
        logger.info("All enhanced specialized agent tasks have completed execution")

    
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
        
        # Adaptive time limits based on number of vulnerabilities
        num_vulns = len(vulnerabilities)
        if mcts_time_limit is None:
            if num_vulns == 1:
                mcts_time_limit = 30  # 30 seconds for single vulnerability
            elif num_vulns <= 5:
                mcts_time_limit = 20  # 20 seconds each for small batches
            elif num_vulns <= 10:
                mcts_time_limit = 15  # 15 seconds each for medium batches
            else:
                mcts_time_limit = 10  # 10 seconds each for large batches
        
        logger.info(f"Validating {num_vulns} vulnerabilities with {mcts_time_limit}s time limit each")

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

        # Auto-tune worker count if not provided - use aggressive threading for MCTSR
        if max_workers is None:
            cpu_cores = os.cpu_count() or 4
            max_workers = min(len(to_validate), cpu_cores * 8)  # 8x CPU cores for MCTSR intensive workload

        logger.info(
            f"Validating {len(to_validate)} vulnerabilities in parallel with up to {max_workers} enhanced workers for MCTSR…"
        )

        # ------------------------------------------------------------------
        # 2. Enhanced helper function executed in each thread with async support
        # ------------------------------------------------------------------
        def _run_validation_enhanced(hypothesis_id: str):
            try:
                # Check if exploit agent supports async validation
                if hasattr(exploit_agent, 'validate_vulnerability_async'):
                    try:
                        # Run async validation in thread-safe way
                        loop = None
                        try:
                            loop = asyncio.get_running_loop()
                        except RuntimeError:
                            # Create new event loop for this thread
                            loop = asyncio.new_event_loop()
                            asyncio.set_event_loop(loop)
                        
                        if loop:
                            result = loop.run_until_complete(exploit_agent.validate_vulnerability_async(
                                hypothesis_id=hypothesis_id,
                                time_limit=mcts_time_limit,
                            ))
                        else:
                            # Fallback to sync
                            result = exploit_agent.validate_vulnerability(
                                hypothesis_id=hypothesis_id,
                                time_limit=mcts_time_limit,
                            )
                    except Exception as e:
                        logger.debug(f"Async validation failed for {hypothesis_id}, falling back to sync: {e}")
                        # Fallback to sync validation
                        result = exploit_agent.validate_vulnerability(
                            hypothesis_id=hypothesis_id,
                            time_limit=mcts_time_limit,
                        )
                else:
                    # Use sync validation
                    result = exploit_agent.validate_vulnerability(
                        hypothesis_id=hypothesis_id,
                        time_limit=mcts_time_limit,
                    )
                
                status_val = (
                    result.get("status", result.get("confirmed", "unknown")) if result else "unknown"
                )
                return hypothesis_id, status_val, result
            except Exception as exc:
                logger.error(
                    f"Enhanced validation failed for {hypothesis_id}: {exc}", exc_info=True
                )
                return hypothesis_id, "error", None

        # ------------------------------------------------------------------
        # 3. Execute enhanced validations concurrently and log results
        # ------------------------------------------------------------------
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_hid = {executor.submit(_run_validation_enhanced, hid): hid for hid in to_validate}
            for future in as_completed(future_to_hid):
                hid = future_to_hid[future]
                try:
                    _hid, status_val, _ = future.result()
                except Exception as exc:
                    logger.error(
                        f"Unexpected error during enhanced validation of {hid}: {exc}", exc_info=True
                    )
                    status_val = "error"
                logger.info(f"Enhanced validation result for {hid}: {status_val}")
    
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
        code_context = {}
        
        for flow in taint_flows:
            source = flow.get("source", {})
            sink = flow.get("sink", {})
            
            source_id = source.get("id")
            sink_id = sink.get("id")
            
            # Extract code from source
            if source_id:
                source_code_snippet = source.get("code_snippet", {})
                if source_code_snippet:
                    code = source_code_snippet.get("code", "")
                    context_before = source_code_snippet.get("context_before", "")
                    context_after = source_code_snippet.get("context_after", "")
                    
                    # Combine code with context for better analysis
                    full_code = f"{context_before}{code}{context_after}".strip()
                    if full_code:
                        code_context[source_id] = full_code
            
            # Extract code from sink
            if sink_id:
                sink_code_snippet = sink.get("code_snippet", {})
                if sink_code_snippet:
                    code = sink_code_snippet.get("code", "")
                    context_before = sink_code_snippet.get("context_before", "")
                    context_after = sink_code_snippet.get("context_after", "")
                    
                    # Combine code with context for better analysis
                    full_code = f"{context_before}{code}{context_after}".strip()
                    if full_code:
                        code_context[sink_id] = full_code
        
        logger.info(f"Prepared code context for {len(code_context)} nodes")
        return code_context
    
    def _get_relevant_agents_for_vulnerability(self, vulnerability_type: str) -> List[str]:
        """
        Get list of relevant agent types for a vulnerability type.
        
        Args:
            vulnerability_type: Type of vulnerability (e.g., 'sql_injection', 'xss')
            
        Returns:
            List of agent type names that should analyze this vulnerability
        """
        # Handle None or empty vulnerability_type
        if not vulnerability_type:
            vulnerability_type = ""
        vulnerability_type = str(vulnerability_type).lower()
        
        # All vulnerabilities get analyzed by taint_analyzer
        relevant_agents = ["taint_analyzer"]
        
        # Add specific agents based on vulnerability type
        if "injection" in vulnerability_type or "sql" in vulnerability_type:
            relevant_agents.extend(["exploit_simulator", "config_analyzer"])
        
        if "xss" in vulnerability_type or "script" in vulnerability_type:
            relevant_agents.extend(["exploit_simulator", "config_analyzer"])
        
        if "auth" in vulnerability_type or "session" in vulnerability_type:
            relevant_agents.extend(["auth_analyzer", "exploit_simulator"])
        
        if "command" in vulnerability_type or "exec" in vulnerability_type:
            relevant_agents.extend(["exploit_simulator", "config_analyzer"])
        
        if "csrf" in vulnerability_type:
            relevant_agents.extend(["auth_analyzer", "exploit_simulator"])
        
        # Business logic analyzer for complex vulnerabilities
        if any(term in vulnerability_type for term in ["logic", "workflow", "process"]):
            relevant_agents.append("business_logic_analyzer")
        
        # Remove duplicates while preserving order
        return list(dict.fromkeys(relevant_agents))

    def _assign_tasks_for_hypothesis(self, hypothesis: Dict[str, Any]) -> None:
        """
        Assign relevant tasks to specialized agents for a hypothesis.
        
        Args:
            hypothesis: Hypothesis dictionary containing vulnerability information
        """
        hypothesis_id = hypothesis.get("id")
        vulnerability_type = hypothesis.get("vulnerability_type") or ""
        
        if not hypothesis_id:
            logger.warning("Cannot assign tasks for hypothesis without ID")
            return
        
        # Get relevant agents for this vulnerability type
        relevant_agents = self._get_relevant_agents_for_vulnerability(vulnerability_type)
        
        logger.info(f"Assigning tasks for hypothesis {hypothesis_id} to agents: {relevant_agents}")
        
        # Assign tasks to each relevant agent
        for agent_type in relevant_agents:
            if agent_type in self.specialized_agents:
                task_description = f"Analyze {vulnerability_type} vulnerability in hypothesis {hypothesis_id}"
                
                try:
                    # Use the coordinator's assign_task method
                    self.coordinator._assign_task(
                        agent_type=agent_type,
                        hypothesis_id=hypothesis_id,
                        task_description=task_description
                    )
                    logger.info(f"Assigned {agent_type} task for hypothesis {hypothesis_id}")
                except Exception as e:
                    logger.error(f"Failed to assign {agent_type} task for hypothesis {hypothesis_id}: {e}")
            else:
                logger.warning(f"Agent type {agent_type} not found in specialized agents")
    
    def _assign_tasks_for_hypotheses_batch(self, hypotheses: List[Dict[str, Any]]) -> None:
        """
        Assign tasks to specialized agents for multiple hypotheses in parallel.
        
        Args:
            hypotheses: List of hypothesis dictionaries containing vulnerability information
        """
        if not hypotheses:
            return
            
        logger.info(f"Batch assigning tasks for {len(hypotheses)} hypotheses")
        
        # Collect all agent subscriptions for batch processing
        agent_subscriptions = []
        task_assignments = []
        
        for hypothesis in hypotheses:
            hypothesis_id = hypothesis.get("id")
            vulnerability_type = hypothesis.get("vulnerability_type") or ""
            
            if not hypothesis_id:
                logger.warning("Cannot assign tasks for hypothesis without ID")
                continue
            
            # Get relevant agents for this vulnerability type
            relevant_agents = self._get_relevant_agents_for_vulnerability(vulnerability_type)
            
            for agent_type in relevant_agents:
                if agent_type in self.specialized_agents:
                    # Collect for batch subscription
                    agent_subscriptions.append({
                        'agent_name': agent_type,
                        'hypothesis_id': hypothesis_id
                    })
                    
                    # Collect for batch task assignment
                    task_assignments.append({
                        'agent_type': agent_type,
                        'hypothesis_id': hypothesis_id,
                        'task_description': f"Analyze {vulnerability_type} vulnerability in hypothesis {hypothesis_id}"
                    })
                else:
                    logger.warning(f"Agent type {agent_type} not found in specialized agents")
        
        # Batch process agent subscriptions
        if agent_subscriptions:
            self.knowledge_repository.subscribe_agents_batch(agent_subscriptions)
        
        # Parallel task assignment using ThreadPoolExecutor
        if task_assignments:
            with ThreadPoolExecutor(max_workers=min(len(task_assignments), 10)) as executor:
                assignment_futures = []
                for assignment in task_assignments:
                    future = executor.submit(
                        self._assign_single_task,
                        assignment['agent_type'],
                        assignment['hypothesis_id'],
                        assignment['task_description']
                    )
                    assignment_futures.append(future)
                
                # Wait for all assignments to complete
                for future in as_completed(assignment_futures):
                    try:
                        future.result()  # This will raise any exceptions that occurred
                    except Exception as e:
                        logger.error(f"Failed to assign task: {e}")
        
        logger.info(f"Completed batch task assignment for {len(hypotheses)} hypotheses")
    
    def _assign_single_task(self, agent_type: str, hypothesis_id: str, task_description: str) -> None:
        """
        Assign a single task to an agent (used for parallel execution).
        
        Args:
            agent_type: Type of agent to assign task to
            hypothesis_id: ID of the hypothesis
            task_description: Description of the task
        """
        try:
            # Use the coordinator's assign_task method
            self.coordinator._assign_task(
                agent_type=agent_type,
                hypothesis_id=hypothesis_id,
                task_description=task_description
            )
            logger.info(f"Assigned {agent_type} task for hypothesis {hypothesis_id}")
        except Exception as e:
            logger.error(f"Failed to assign {agent_type} task for hypothesis {hypothesis_id}: {e}")
            raise

    def _analyze_single_taint_flow_enhanced(self, taint_flow: Dict[str, Any], code_context: Dict[str, str]) -> Optional[Dict[str, Any]]:
        """
        Enhanced single taint flow analysis - alias for the original method.
        """
        return self._analyze_single_taint_flow(taint_flow, code_context)