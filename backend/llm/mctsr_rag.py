"""
Module for enhancing Monte Carlo Tree Self-refine (MCTSr) with Retrieval Augmented Generation (RAG)
for more accurate business logic flaw detection.
"""

import logging
import os
import sys
from typing import Dict, Any, List, Tuple, Optional
import time
import json

# Add parent directory to path for imports from other modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from .mctsr import MCTSr
from db.query_business_logic_rag import query_rag

logger = logging.getLogger(__name__)


class MCTSrRAG(MCTSr):
    """
    Enhanced version of MCTSr that uses RAG to improve business logic flaw detection
    by retrieving relevant known vulnerabilities during validation.
    """

    def __init__(self, model, rag_enabled=True, rag_results=3):
        """
        Initialize the MCTSr-RAG validator.

        Args:
            model: The LLM model instance used for simulations
            rag_enabled: Whether to use RAG enhancement
            rag_results: Number of RAG results to retrieve per query
        """
        super().__init__(model)
        self.rag_enabled = rag_enabled
        self.rag_results = rag_results
        logger.info(
            f"Initialized MCTSrRAG with RAG {'enabled' if rag_enabled else 'disabled'}"
        )

    def _validate_business_logic_flaw(
        self, vulnerability: Dict[str, Any], simulation_count: int = 10
    ) -> Tuple[bool, float, Dict[str, Any]]:
        """
        Enhanced validation of business logic flaws using RAG

        Args:
            vulnerability: The vulnerability details to validate
            simulation_count: Number of simulations to run

        Returns:
            Tuple of (is_exploitable, confidence, details)
        """
        logger.info(
            f"Validating business logic flaw using RAG: {vulnerability.get('type', 'unknown')}"
        )

        # Extract vulnerability details
        vuln_type = vulnerability.get("type", "Unknown")
        file_path = vulnerability.get("file", "")
        attack_scenario = vulnerability.get("attack_scenario", "")

        # Retrieve relevant business logic flaws from RAG if enabled
        rag_results = []
        if self.rag_enabled:
            # Construct query from vulnerability details
            query = f"{vuln_type} {attack_scenario[:100]}"
            logger.debug(f"Querying RAG with: {query}")

            try:
                rag_results = query_rag(query, self.rag_results)
                logger.info(
                    f"Retrieved {len(rag_results)} relevant vulnerabilities from RAG"
                )
            except Exception as e:
                logger.error(f"Error querying RAG database: {e}")

        # Prepare RAG-enhanced context
        enhanced_flaw_details = self._get_flaw_details(vulnerability)

        # Enhance with RAG results if available
        if rag_results:
            # Enhance flaw details with RAG results
            enhanced_flaw_details = self._enhance_with_rag(
                enhanced_flaw_details, rag_results
            )

        # Initialize simulation results
        results = []
        exploitable_count = 0
        total_confidence = 0.0

        # Run multiple simulations with different parameters
        for i in range(simulation_count):
            logger.debug(
                f"Running RAG-enhanced business logic simulation {i+1}/{simulation_count}"
            )

            # Generate business logic attack scenario variation with RAG knowledge
            attack_variation = self._generate_rag_enhanced_scenario(
                vuln_type, attack_scenario, enhanced_flaw_details, i, rag_results
            )

            entry_point = self._identify_entry_point(vulnerability, i)

            # For business logic flaws, evaluate the scenario with RAG enhancement
            is_exploitable, confidence, eval_details = (
                self._evaluate_rag_enhanced_scenario(
                    vuln_type,
                    attack_variation,
                    entry_point,
                    file_path,
                    vulnerability,
                    enhanced_flaw_details,
                    rag_results,
                )
            )

            if is_exploitable:
                exploitable_count += 1
                total_confidence += confidence

            results.append(
                {
                    "simulation": i + 1,
                    "attack_scenario": attack_variation,
                    "entry_point": entry_point,
                    "exploitable": is_exploitable,
                    "confidence": confidence,
                    "details": eval_details,
                }
            )

        # Determine overall exploitability
        is_exploitable = exploitable_count > 0

        # Calculate confidence as average of successful simulations
        confidence = (
            total_confidence / exploitable_count if exploitable_count > 0 else 0.0
        )

        # Aggregate validation details
        validation_details = {
            "simulations": results,
            "exploitable_count": exploitable_count,
            "total_simulations": simulation_count,
            "rag_enhanced": self.rag_enabled,
            "rag_results_count": len(rag_results),
        }

        logger.info(
            f"RAG-enhanced business logic flaw validation complete: exploitable={is_exploitable}, confidence={confidence:.2f}"
        )
        return is_exploitable, confidence, validation_details

    def _get_flaw_details(self, vulnerability: Dict[str, Any]) -> Dict[str, Any]:
        """
        Get business logic flaw details from the database or vulnerability

        Args:
            vulnerability: The vulnerability details

        Returns:
            Dictionary of flaw details
        """
        vuln_type = vulnerability.get("type", "Unknown")
        attack_scenario = vulnerability.get("attack_scenario", "")

        # Identify the specific business logic flaw pattern if possible
        flaw_id = None
        for fid in self.business_logic_flaws.keys():
            if fid in attack_scenario:
                flaw_id = fid
                break

        # If no specific flaw ID found, try to match by title
        if not flaw_id:
            for fid, flaw in self.business_logic_flaws.items():
                if flaw.get("title", "").lower() in vuln_type.lower():
                    flaw_id = fid
                    break

        # Get the flaw details if we found a match
        return self.business_logic_flaws.get(flaw_id, {}) if flaw_id else {}

    def _enhance_with_rag(
        self, flaw_details: Dict[str, Any], rag_results: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Enhance flaw details with RAG results

        Args:
            flaw_details: Original flaw details from database
            rag_results: List of RAG results

        Returns:
            Enhanced flaw details
        """
        enhanced_details = (
            flaw_details.copy()
            if flaw_details
            else {"title": "Unknown Business Logic Flaw"}
        )

        # Add RAG insights
        rag_insights = []
        for result in rag_results:
            rag_insights.append(
                {
                    "title": result.get("title", ""),
                    "description": result.get("content", "")[
                        :500
                    ],  # Truncate long content
                    "relevance_score": result.get("relevance_score", 0.0),
                }
            )

        enhanced_details["rag_insights"] = rag_insights

        # Extract any attack patterns from RAG results
        attack_patterns = enhanced_details.get("attack_patterns", [])

        for result in rag_results:
            if "attack pattern" in result.get("content", "").lower():
                # Try to extract specific attack patterns
                content = result.get("content", "")

                # Simple extraction - can be improved with more sophisticated parsing
                pattern_sections = content.split("Attack Pattern:")
                if len(pattern_sections) > 1:
                    for pattern_section in pattern_sections[1:]:
                        end_idx = pattern_section.find("\n\n")
                        if end_idx == -1:
                            end_idx = min(300, len(pattern_section))

                        pattern_description = pattern_section[:end_idx].strip()
                        if pattern_description:
                            attack_patterns.append(
                                {
                                    "description": pattern_description,
                                    "source": "RAG",
                                    "technique": result.get(
                                        "title", "Unknown technique"
                                    ),
                                }
                            )

        if attack_patterns:
            enhanced_details["attack_patterns"] = attack_patterns

        return enhanced_details

    def _generate_rag_enhanced_scenario(
        self,
        vuln_type: str,
        attack_scenario: str,
        flaw_details: Dict[str, Any],
        seed: int,
        rag_results: List[Dict[str, Any]],
    ) -> str:
        """
        Generate a business logic attack scenario variation enhanced with RAG

        Args:
            vuln_type: Type of vulnerability
            attack_scenario: Original attack scenario
            flaw_details: Business logic flaw details from database
            seed: Seed for variation
            rag_results: RAG results to enhance scenario generation

        Returns:
            Attack scenario string
        """
        # If not using RAG or no results, fall back to original method
        if not self.rag_enabled or not rag_results:
            return super()._generate_business_logic_scenario(
                vuln_type, attack_scenario, flaw_details, seed
            )

        # Extract attack patterns from RAG results
        rag_attack_patterns = []
        for result in rag_results:
            if "relevance_score" in result and result["relevance_score"] > 0.7:
                rag_attack_patterns.append(
                    {
                        "description": result.get("content", "")[:300],
                        "technique": result.get("title", ""),
                    }
                )

        # Use the LLM to generate a RAG-enhanced scenario
        prompt = f"""
        Generate a detailed attack scenario for a {vuln_type} vulnerability.
        
        Original scenario summary: {attack_scenario[:200]}
        
        Consider these relevant business logic vulnerability patterns from our knowledge base:
        
        {json.dumps(rag_attack_patterns, indent=2)}
        
        Create a specific step-by-step attack sequence that would exploit this business logic flaw.
        Include:
        1. Preconditions needed
        2. Specific API calls or user actions
        3. Parameters that would be manipulated
        4. Expected outcome if successful
        
        Be specific and technical. Respond with ONLY the attack scenario, nothing else.
        """

        try:
            logger.debug(
                f"Generating RAG-enhanced scenario: Waiting before LLM call..."
            )
            time.sleep(2)  # Reduced delay for RAG-enhanced generations
            model_scenario = self.model.generate(prompt).strip()
            if model_scenario:
                logger.debug("Successfully generated RAG-enhanced scenario")
                return model_scenario
        except Exception as e:
            logger.warning(f"Error generating RAG-enhanced scenario: {e}")

        # Fallback to original scenario
        return attack_scenario

    def _evaluate_rag_enhanced_scenario(
        self,
        vuln_type: str,
        attack_scenario: str,
        entry_point: str,
        file_path: str,
        vulnerability: Dict[str, Any],
        flaw_details: Dict[str, Any],
        rag_results: List[Dict[str, Any]],
    ) -> Tuple[bool, float, Dict[str, Any]]:
        """
        Evaluate whether a business logic vulnerability is exploitable with RAG enhancement

        Args:
            vuln_type: Type of vulnerability
            attack_scenario: Attack scenario to evaluate
            entry_point: Entry point for the attack
            file_path: File containing the vulnerability
            vulnerability: Original vulnerability details
            flaw_details: Business logic flaw details from database
            rag_results: RAG results to enhance evaluation

        Returns:
            Tuple of (is_exploitable, confidence, details)
        """
        # If not using RAG or no results, fall back to original method
        if not self.rag_enabled or not rag_results:
            return super()._evaluate_business_logic_scenario(
                vuln_type,
                attack_scenario,
                entry_point,
                file_path,
                vulnerability,
                flaw_details,
            )

        # Prepare context from flaw details
        flaw_context = ""
        if flaw_details:
            flaw_context = f"Business Logic Flaw: {flaw_details.get('title', '')}\n"
            flaw_context += f"Category: {flaw_details.get('category', '')}\n"
            flaw_context += f"Description: {flaw_details.get('description', '')}\n\n"

            # Add vulnerable code patterns if available
            code_patterns = flaw_details.get("vulnerable_code_patterns", [])
            if code_patterns:
                pattern = code_patterns[
                    0
                ]  # Take the first one instead of random for consistency
                flaw_context += f"Vulnerable Pattern Example ({pattern.get('language', '')}): \n{pattern.get('pattern', '')}\n\n"
                flaw_context += f"Explanation: {pattern.get('explanation', '')}\n"

        # Add RAG insights
        rag_context = ""
        for i, result in enumerate(rag_results[:2]):  # Use top 2 results
            rag_context += f"\nRelevant Knowledge #{i+1} ({result.get('title', 'Unknown')} - Relevance: {result.get('relevance_score', 0):.2f}):\n"
            rag_context += f"{result.get('content', '')[:300]}...\n"

        # Prepare the prompt for evaluation with RAG enhancement
        prompt = f"""
        You are a security expert evaluating a potential business logic vulnerability.
        Your task is to determine if the attack scenario would successfully exploit the vulnerability.
        
        **Vulnerability Type:** {vuln_type}
        
        **Context from Database:**
        {flaw_context}
        
        **Additional Context from Knowledge Base:**
        {rag_context}
        
        **Entry Point:** {entry_point}
        **File Path:** {file_path}
        
        **Attack Scenario to Evaluate:**
        {attack_scenario}
        
        **Analysis Task:**
        1. Analyze if the attack scenario would successfully exploit a business logic flaw.
        2. Consider if the application's business rules could be bypassed or manipulated as described.
        3. Evaluate the plausibility and technical feasibility of the attack.
        4. Use the additional knowledge from the knowledge base to inform your analysis.
        
        **Output Format:**
        SUCCESS: [YES or NO]
        CONFIDENCE: [Provide a confidence score for your assessment, e.g., 0.0 to 1.0]
        REASONING: [Explain your reasoning step-by-step, detailing how the business logic flaw could be (or could not be) exploited. Be specific about which aspects of the scenario are realistic or unrealistic.]
        """

        # Make LLM call to evaluate this scenario
        logger.debug(f"Evaluating RAG-enhanced scenario: Waiting before LLM call...")
        time.sleep(2)  # Reduced delay for RAG-enhanced evaluation
        eval_response = self.model.generate(prompt)

        # Parse LLM response for exploitability and confidence
        success = "SUCCESS: YES" in eval_response.upper()

        # Extract confidence with improved regex
        confidence = 0.5  # Default medium confidence
        import re

        conf_match = re.search(r"CONFIDENCE:\s*(0\.\d+|1\.0)", eval_response)
        if conf_match:
            try:
                confidence = float(conf_match.group(1))

                # If we have high relevance RAG results, boost confidence slightly
                high_relevance_count = sum(
                    1 for r in rag_results if r.get("relevance_score", 0) > 0.8
                )
                if high_relevance_count > 0:
                    confidence = min(1.0, confidence + (0.05 * high_relevance_count))

            except ValueError:
                pass

        # Extract reasoning
        reasoning = "No detailed reasoning provided"
        reason_match = re.search(
            r"REASONING:(.*?)(?:$|SUCCESS:)", eval_response, re.DOTALL
        )
        if reason_match:
            reasoning = reason_match.group(1).strip()

        # Create evaluation details
        details = {
            "success": success,
            "confidence": confidence,
            "reasoning": reasoning,
            "full_evaluation": eval_response,
            "rag_enhanced": True,
            "rag_results_used": len(rag_results),
        }

        return success, confidence, details
