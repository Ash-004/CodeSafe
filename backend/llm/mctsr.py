"""
Implementation of Monte Carlo Tree Self-refine (MCTSr) for validating vulnerability exploitability.
MCTSr employs self-refinement through Monte Carlo simulation to verify the likelihood
that a vulnerability is actually exploitable in practice.
"""

import logging
import random
import math
from typing import List, Dict, Any, Optional, Tuple
import networkx as nx
import time  # Import time for sleep
import json
import os

from .prompts.vulnerability_prompts import SIMULATION_EVALUATION_PROMPT

logger = logging.getLogger(__name__)

MCTSR_LLM_CALL_DELAY_SECONDS = 10  # Configurable delay


class MCTSr:
    """
    Monte Carlo Tree Self-refine (MCTSr) for vulnerability validation.

    Uses Monte Carlo simulations to validate whether a potential vulnerability
    is actually exploitable in practice by simulating attack paths.
    """

    def __init__(self, model):
        """
        Initialize the MCTSr validator.

        Args:
            model: The LLM model instance used for simulations
        """
        self.model = model
        self.call_graph = None  # Will be set from outside
        self.exploration_constant = 1.0  # UCB exploration parameter
        self.business_logic_flaws = self._load_business_logic_flaws()

    def _load_business_logic_flaws(self) -> Dict[str, Any]:
        """
        Load business logic flaws from the database file

        Returns:
            Dictionary of business logic flaws by ID
        """
        flaws_by_id = {}
        try:
            # Try multiple possible paths to locate the businesslogicflaws file
            possible_paths = [
                os.path.join(
                    "backend", "db", "businesslogicflaws"
                ),  # From project root
                os.path.join("..", "db", "businesslogicflaws"),  # From backend/llm
                os.path.join(
                    os.path.dirname(os.path.dirname(__file__)),
                    "db",
                    "businesslogicflaws",
                ),  # Absolute path
                "businesslogicflaws",  # Direct filename in current dir
                os.path.join(
                    os.getcwd(), "backend", "db", "businesslogicflaws"
                ),  # From current working directory
            ]

            flaws_path = None
            for path in possible_paths:
                if os.path.exists(path):
                    flaws_path = path
                    logger.info(f"Found business logic flaws database at {flaws_path}")
                    break

            if flaws_path and os.path.exists(flaws_path):
                with open(flaws_path, "r", encoding="utf-8") as f:
                    flaws = json.load(f)
                    for flaw in flaws:
                        flaws_by_id[flaw.get("flaw_id", "")] = flaw
                logger.info(
                    f"Loaded {len(flaws_by_id)} business logic flaws from database"
                )
            else:
                logger.warning(
                    f"Business logic flaws database not found. Tried paths: {possible_paths}"
                )
        except Exception as e:
            logger.error(f"Error loading business logic flaws: {e}")

        return flaws_by_id

    def validate(
        self, vulnerability: Dict[str, Any], simulation_count: int = 10
    ) -> Tuple[bool, float, Dict[str, Any]]:
        """
        Validate whether a potential vulnerability is exploitable.

        Args:
            vulnerability: The vulnerability details to validate
            simulation_count: Number of simulations to run

        Returns:
            Tuple of (is_exploitable, confidence, details)
        """
        logger.info(
            f"Validating vulnerability: {vulnerability.get('type', 'unknown')} using MCTSr"
        )

        # Extract vulnerability details
        vuln_type = vulnerability.get("type", "Unknown")
        file_path = vulnerability.get("file", "")
        line_number = vulnerability.get("line", 0)
        attack_scenario = vulnerability.get("attack_scenario", "")

        # Check if this is a business logic flaw
        is_business_logic = "Business Logic" in vuln_type or any(
            flaw_id in attack_scenario for flaw_id in self.business_logic_flaws.keys()
        )

        if is_business_logic:
            return self._validate_business_logic_flaw(vulnerability, simulation_count)

        # Initialize simulation results
        results = []
        exploitable_count = 0
        total_confidence = 0.0

        # Run multiple simulations with different parameters
        for i in range(simulation_count):
            logger.debug(f"Running simulation {i+1}/{simulation_count}")

            # Generate variations for this simulation
            payload = self._generate_payload_variation(vuln_type, attack_scenario, i)
            entry_point = self._identify_entry_point(vulnerability, i)

            # If we have a call graph, use it to find execution paths
            if self.call_graph:
                paths = self._find_execution_paths(entry_point, line_number, file_path)
                # If no paths found in call graph, create a simple direct path
                if not paths:
                    paths = [[(entry_point, file_path), (line_number, file_path)]]
            else:
                # Without call graph, assume a direct path
                paths = [[(entry_point, file_path), (line_number, file_path)]]

            # For each potential path, evaluate exploitability
            path_results = []
            for path in paths[: min(3, len(paths))]:  # Limit to at most 3 paths
                is_exploitable, confidence, eval_details = self._evaluate_path(
                    vuln_type, payload, entry_point, path, vulnerability
                )

                path_results.append(
                    {
                        "path": path,
                        "exploitable": is_exploitable,
                        "confidence": confidence,
                        "details": eval_details,
                    }
                )

                if is_exploitable:
                    exploitable_count += 1
                    total_confidence += confidence

            results.append(
                {
                    "simulation": i + 1,
                    "payload": payload,
                    "entry_point": entry_point,
                    "path_results": path_results,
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
            "paths_evaluated": sum(len(r["path_results"]) for r in results),
        }

        logger.info(
            f"Vulnerability validation complete: exploitable={is_exploitable}, confidence={confidence:.2f}"
        )
        return is_exploitable, confidence, validation_details

    def _validate_business_logic_flaw(
        self, vulnerability: Dict[str, Any], simulation_count: int = 10
    ) -> Tuple[bool, float, Dict[str, Any]]:
        """
        Validate a business logic flaw vulnerability

        Args:
            vulnerability: The vulnerability details to validate
            simulation_count: Number of simulations to run

        Returns:
            Tuple of (is_exploitable, confidence, details)
        """
        logger.info(
            f"Validating business logic flaw: {vulnerability.get('type', 'unknown')}"
        )

        # Extract vulnerability details
        vuln_type = vulnerability.get("type", "Unknown")
        file_path = vulnerability.get("file", "")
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
        flaw_details = self.business_logic_flaws.get(flaw_id, {}) if flaw_id else {}

        # Initialize simulation results
        results = []
        exploitable_count = 0
        total_confidence = 0.0

        # Run multiple simulations with different parameters
        for i in range(simulation_count):
            logger.debug(f"Running business logic simulation {i+1}/{simulation_count}")

            # Generate business logic attack scenario variation
            attack_variation = self._generate_business_logic_scenario(
                vuln_type, attack_scenario, flaw_details, i
            )
            entry_point = self._identify_entry_point(vulnerability, i)

            # For business logic flaws, we evaluate the scenario directly
            is_exploitable, confidence, eval_details = (
                self._evaluate_business_logic_scenario(
                    vuln_type,
                    attack_variation,
                    entry_point,
                    file_path,
                    vulnerability,
                    flaw_details,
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
            "flaw_id": flaw_id,
            "flaw_title": flaw_details.get("title", "Unknown Business Logic Flaw"),
        }

        logger.info(
            f"Business logic flaw validation complete: exploitable={is_exploitable}, confidence={confidence:.2f}"
        )
        return is_exploitable, confidence, validation_details

    def _generate_payload_variation(
        self, vuln_type: str, attack_scenario: str, seed: int
    ) -> str:
        """
        Generate a payload variation for the vulnerability.

        Args:
            vuln_type: Type of vulnerability
            attack_scenario: Original attack scenario
            seed: Seed for variation

        Returns:
            Payload string
        """
        # Extract payload from attack scenario or generate a new one
        random.seed(seed)  # Set seed for reproducibility

        # Check for business logic flaws
        if "Business Logic" in vuln_type:
            return self._generate_business_logic_scenario(
                vuln_type, attack_scenario, {}, seed
            )

        # Define payload templates based on vulnerability type
        if "SQL Injection" in vuln_type:
            payloads = [
                "' OR 1=1--",
                "'; DROP TABLE users--",
                "' UNION SELECT username, password FROM users--",
                "1' OR '1'='1",
                "admin'--",
            ]
        elif "XSS" in vuln_type:
            payloads = [
                "<script>alert('XSS')</script>",
                "<img src=x onerror=alert('XSS')>",
                "javascript:alert('XSS')",
                "\"><script>alert('XSS')</script>",
                "<svg onload=alert('XSS')>",
            ]
        elif "Command Injection" in vuln_type:
            payloads = [
                "& whoami",
                "| cat /etc/passwd",
                "; ls -la",
                "`whoami`",
                "$(cat /etc/shadow)",
            ]
        elif "Path Traversal" in vuln_type:
            payloads = [
                "../../../etc/passwd",
                "..\\..\\..\\windows\\system32\\config\\SAM",
                "/var/www/../../etc/passwd",
                "..%2f..%2f..%2fetc%2fpasswd",
                "../../../../../../etc/passwd%00",
            ]
        else:
            # Default payloads
            payloads = [
                "test'",
                "<script>alert(1)</script>",
                "../etc/passwd",
                "& whoami",
                "MALICIOUS_INPUT",
            ]

        # Use model to suggest a payload if existing doesn't look realistic
        if not any(p in attack_scenario for p in payloads):
            prompt = f"""
            Generate a realistic payload for a {vuln_type} attack.
            Be specific and use actual syntax that would work in a real attack.
            Respond with ONLY the payload text, nothing else.
            """
            try:
                logger.debug(
                    f"MCTSr _generate_payload_variation: Waiting {MCTSR_LLM_CALL_DELAY_SECONDS}s before LLM call..."
                )
                time.sleep(MCTSR_LLM_CALL_DELAY_SECONDS)
                model_payload = self.model.generate(prompt).strip()
                if model_payload and len(model_payload) < 200:
                    return model_payload
            except Exception as e:
                logger.warning(f"Error generating payload with model: {e}")

        # Select a random payload from the templates
        return random.choice(payloads)

    def _generate_business_logic_scenario(
        self,
        vuln_type: str,
        attack_scenario: str,
        flaw_details: Dict[str, Any],
        seed: int,
    ) -> str:
        """
        Generate a business logic attack scenario variation

        Args:
            vuln_type: Type of vulnerability
            attack_scenario: Original attack scenario
            flaw_details: Business logic flaw details from database
            seed: Seed for variation

        Returns:
            Attack scenario string
        """
        random.seed(seed)  # Set seed for reproducibility

        # Extract attack patterns from flaw details if available
        attack_patterns = flaw_details.get("attack_patterns", [])

        if attack_patterns:
            # Use a random attack pattern from the database
            pattern = random.choice(attack_patterns)
            return f"Attack Pattern: {pattern.get('description', '')}\n\nTechnique: {pattern.get('technique', '')}"

        # If no attack patterns available, use the LLM to generate a scenario
        prompt = f"""
        Generate a detailed attack scenario for a {vuln_type} vulnerability.
        
        Original scenario summary: {attack_scenario[:200]}
        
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
                f"MCTSr _generate_business_logic_scenario: Waiting {MCTSR_LLM_CALL_DELAY_SECONDS}s before LLM call..."
            )
            time.sleep(MCTSR_LLM_CALL_DELAY_SECONDS)
            model_scenario = self.model.generate(prompt).strip()
            if model_scenario:
                return model_scenario
        except Exception as e:
            logger.warning(f"Error generating business logic scenario with model: {e}")

        # Fallback to original scenario
        return attack_scenario

    def _evaluate_business_logic_scenario(
        self,
        vuln_type: str,
        attack_scenario: str,
        entry_point: str,
        file_path: str,
        vulnerability: Dict[str, Any],
        flaw_details: Dict[str, Any],
    ) -> Tuple[bool, float, Dict[str, Any]]:
        """
        Evaluate whether a business logic vulnerability is exploitable

        Args:
            vuln_type: Type of vulnerability
            attack_scenario: Attack scenario to evaluate
            entry_point: Entry point for the attack
            file_path: File containing the vulnerability
            vulnerability: Original vulnerability details
            flaw_details: Business logic flaw details from database

        Returns:
            Tuple of (is_exploitable, confidence, details)
        """
        # Prepare context from flaw details
        flaw_context = ""
        if flaw_details:
            flaw_context = f"Business Logic Flaw: {flaw_details.get('title', '')}\n"
            flaw_context += f"Category: {flaw_details.get('category', '')}\n"
            flaw_context += f"Description: {flaw_details.get('description', '')}\n\n"

            # Add vulnerable code patterns if available
            code_patterns = flaw_details.get("vulnerable_code_patterns", [])
            if code_patterns:
                pattern = random.choice(code_patterns)
                flaw_context += f"Vulnerable Pattern Example ({pattern.get('language', '')}): \n{pattern.get('pattern', '')}\n\n"
                flaw_context += f"Explanation: {pattern.get('explanation', '')}\n"

        # Get code context for the file
        code_context = ""
        code_lines = []
        try:
            if os.path.exists(file_path):
                with open(file_path, "r", encoding="utf-8") as f:
                    lines = f.read().split("\n")
                    start_line = max(0, vulnerability.get("line", 0) - 10)
                    end_line = min(len(lines), vulnerability.get("line", 0) + 10)
                    code_context = "\n".join(lines[start_line:end_line])

                    # Store significant code lines for validation
                    for line in lines:
                        line = line.strip()
                        if line and len(line) > 10:  # Only consider non-trivial lines
                            code_lines.append(line)
        except Exception as e:
            logger.warning(f"Error reading file context: {e}")

        # Extract call graph data if available
        call_graph_data = ""
        if self.call_graph:
            target_node = f"{file_path}:{vulnerability.get('line', 0)}"

            # Find path from entry point to target
            if ":" in entry_point and entry_point.split(":")[1].isdigit():
                entry_file, entry_line = entry_point.split(":")
                entry_line = int(entry_line)
                entry_node = f"{entry_file}:{entry_line}"
            else:
                entry_node = f"{entry_point}:1"

            # Extract graph information
            try:
                # Get incoming edges (callers)
                if target_node in self.call_graph:
                    predecessors = list(self.call_graph.predecessors(target_node))
                    if predecessors:
                        pred_str = ", ".join(predecessors[:5])
                        if len(predecessors) > 5:
                            pred_str += f" and {len(predecessors) - 5} more"
                        call_graph_data += f"- {target_node} is called by: {pred_str}\n"

                    # Get outgoing edges (callees)
                    successors = list(self.call_graph.successors(target_node))
                    if successors:
                        succ_str = ", ".join(successors[:5])
                        if len(successors) > 5:
                            succ_str += f" and {len(successors) - 5} more"
                        call_graph_data += f"- {target_node} calls: {succ_str}\n"

                    # Get node attributes
                    attrs = self.call_graph.nodes[target_node]
                    if attrs:
                        for key, value in attrs.items():
                            if key not in ["id", "label"] and value:
                                call_graph_data += (
                                    f"- {target_node} attribute '{key}': {value}\n"
                                )
            except Exception as e:
                logger.warning(f"Error extracting call graph data: {e}")

        # Add prompt modification to discourage false positives
        anti_hallucination_instruction = """
IMPORTANT: You must be extremely skeptical about the existence of vulnerabilities. By default, assume code is secure until there is DEFINITIVE evidence otherwise.

Your primary responsibility is to verify claims with actual evidence from the code, not to speculate about what might be vulnerable.

DO NOT conclude a vulnerability exists based on:
1. Missing context (what you don't see)
2. Generic patterns that seem similar to vulnerability patterns
3. Function or variable names that suggest vulnerability
4. The mere presence of sensitive operations without evidence of flaws

ONLY report a vulnerability when you can specifically cite the EXACT line(s) of code that demonstrate the flaw.
        """

        # Prepare the prompt for evaluation
        prompt = f"""
        You are a security expert evaluating a potential business logic vulnerability.
        Your task is to determine if the attack scenario would successfully exploit the vulnerability.
        
        {anti_hallucination_instruction}
        
        **Vulnerability Type:** {vuln_type}
        
        **Flaw Information:**
        {flaw_context}
        
        **Entry Point:** {entry_point}
        **File Path:** {file_path}
        **Line Number:** {vulnerability.get('line', 0)}
        
        **Code Context:**
        ```
        {code_context}
        ```
        
        **Call Graph Data:**
        {call_graph_data}
        
        **Attack Scenario to Evaluate:**
        {attack_scenario}
        
        **Analysis Task:**
        1. IMPORTANT: You must find SPECIFIC EVIDENCE in the provided code context to support your conclusion. Do not rely on general patterns or assumptions.
        2. Identify any security controls or validation that might prevent the attack.
        3. Analyze if the attack scenario would successfully exploit a business logic flaw in the code shown.
        4. Consider what's NOT shown in the code snippets - there may be additional security controls elsewhere.
        
        **Output Format:**
        SUCCESS: [YES or NO - default to NO unless you have clear evidence]
        CONFIDENCE: [Scale from 0.0 to 1.0, where:
          - 0.0-0.3: Insufficient evidence to determine exploitability
          - 0.4-0.6: Some evidence but uncertainty remains
          - 0.7-0.8: Strong evidence of exploitability with minor uncertainties
          - 0.9-1.0: Definitive evidence of exploitability with no reasonable doubt]
        SPECIFIC_EVIDENCE: [Quote the EXACT lines from the code context that demonstrate the vulnerability]
        MISSING_CONTROLS: [List specific security controls that should be present but are missing]
        REASONING: [Explain your reasoning step-by-step, specifically addressing how the business logic flaw could be (or could not be) exploited]
        
        If you cannot find SPECIFIC EVIDENCE in the provided code context, you MUST:
        1. Set SUCCESS to NO
        2. Set CONFIDENCE to a value below 0.4
        3. State clearly in your reasoning that you lack sufficient evidence
        """

        # Make LLM call to evaluate this scenario
        logger.debug(
            f"MCTSr _evaluate_business_logic_scenario: Waiting {MCTSR_LLM_CALL_DELAY_SECONDS}s before LLM call..."
        )
        time.sleep(MCTSR_LLM_CALL_DELAY_SECONDS)
        eval_response = self.model.generate(prompt)

        # Parse LLM response for exploitability and confidence
        success = "SUCCESS: YES" in eval_response.upper()

        # Extract confidence
        confidence = 0.5  # Default medium confidence
        import re

        conf_match = re.search(r"CONFIDENCE:\s*(0\.\d+|1\.0)", eval_response)
        if conf_match:
            try:
                confidence = float(conf_match.group(1))
            except ValueError:
                pass

        # Extract reasoning
        reasoning = "No detailed reasoning provided"
        reason_match = re.search(
            r"REASONING:(.*?)($|SUCCESS:|SPECIFIC_EVIDENCE:)", eval_response, re.DOTALL
        )
        if reason_match:
            reasoning = reason_match.group(1).strip()

        # Extract specific evidence
        evidence = "No specific evidence provided"
        evidence_match = re.search(
            r"SPECIFIC_EVIDENCE:(.*?)($|MISSING_CONTROLS:|REASONING:)",
            eval_response,
            re.DOTALL,
        )
        if evidence_match:
            evidence = evidence_match.group(1).strip()

        # Extract missing controls
        missing_controls = []
        controls_match = re.search(
            r"MISSING_CONTROLS:(.*?)($|REASONING:|SPECIFIC_EVIDENCE:)",
            eval_response,
            re.DOTALL,
        )
        if controls_match:
            controls_text = controls_match.group(1).strip()
            if controls_text:
                # Extract each control point, assuming they're listed with numbers, bullets, or line breaks
                for line in re.split(r"[\n\r]+|(?:\d+\.)|(?:- )", controls_text):
                    line = line.strip()
                    if line and not line.isspace():
                        missing_controls.append(line)

        # Strict evidence validation - verify that evidence actually comes from the code
        has_valid_evidence = False
        if evidence and "no specific evidence" not in evidence.lower():
            # Check if evidence contains actual code snippets from the context
            if code_lines:
                for code_line in code_lines:
                    # Check for a significant substring match (at least 10 chars)
                    for i in range(len(code_line) - 10):
                        substring = code_line[i : i + 10]
                        if substring in evidence:
                            has_valid_evidence = True
                            break
                    if has_valid_evidence:
                        break

        # If no valid evidence found or evidence is weak, downgrade confidence significantly
        if not has_valid_evidence:
            success = False
            # Very low confidence when no valid evidence is found
            confidence = min(confidence, 0.2)

            # Add a note to reasoning about lack of valid evidence
            reasoning = (
                "VALIDATION FAILED: No valid evidence matching actual code was found. "
                + reasoning
            )

        # If original confidence was very high but we still don't have specific evidence, be extra suspicious
        elif confidence > 0.8 and evidence.count("\n") < 3:
            # High confidence should require substantial evidence
            confidence = min(confidence, 0.7)
            reasoning = (
                "WARNING: High confidence rating not supported by substantial specific evidence. "
                + reasoning
            )

        # Create evaluation details
        details = {
            "success": success,
            "confidence": confidence,
            "reasoning": reasoning,
            "evidence": evidence,
            "missing_controls": missing_controls,
            "evidence_validated": has_valid_evidence,
            "full_evaluation": eval_response,
        }

        return success, confidence, details

    def _identify_entry_point(self, vulnerability: Dict[str, Any], seed: int) -> str:
        """
        Identify a potential entry point for the vulnerability.

        Args:
            vulnerability: Vulnerability details
            seed: Seed for variation

        Returns:
            Entry point identifier
        """
        # Look for entry point in the attack scenario
        attack_scenario = vulnerability.get("attack_scenario", "")

        # Try to extract entry points from the attack scenario
        import re

        # Common entry point patterns
        patterns = [
            r"entry point[:\s]+([\w\d_/\.]+)",
            r"through[:\s]+([\w\d_/\.]+)",
            r"via[:\s]+([\w\d_/\.]+)",
            r"(GET|POST|PUT|DELETE)[:\s]+([\w\d_/\.]+)",
            r"(API|endpoint)[:\s]+([\w\d_/\.]+)",
            r"input[:\s]+([\w\d_/\.]+)",
        ]

        for pattern in patterns:
            matches = re.findall(pattern, attack_scenario, re.IGNORECASE)
            if matches:
                if isinstance(matches[0], tuple):
                    # If the match is a tuple, use the second element (the actual endpoint)
                    return matches[0][1]
                else:
                    return matches[0]

        # If no entry point found in the attack scenario, use the file and line as entry point
        file_path = vulnerability.get("file", "")
        line_number = vulnerability.get("line", 0)

        return f"{file_path}:{line_number}"

    def _find_execution_paths(
        self, entry_point: str, target_line: int, target_file: str
    ) -> List[List[Tuple[int, str]]]:
        """
        Find potential execution paths from entry point to vulnerable code.

        Args:
            entry_point: The identified entry point
            target_line: The line number of the vulnerability
            target_file: The file containing the vulnerability

        Returns:
            List of execution paths, where each path is a list of (line, file) tuples
        """
        if not self.call_graph:
            # Without a call graph, assume a direct path
            return [[(entry_point, target_file), (target_line, target_file)]]

        # If entry_point has file:line format, extract them
        if ":" in entry_point and entry_point.split(":")[1].isdigit():
            entry_file, entry_line = entry_point.split(":")
            entry_line = int(entry_line)
        else:
            entry_file = entry_point
            entry_line = 1

        # Create a target node label
        target_node = f"{target_file}:{target_line}"
        entry_node = f"{entry_file}:{entry_line}"

        # Check if both nodes exist in the graph
        if target_node not in self.call_graph or entry_node not in self.call_graph:
            # Create synthetic nodes if they don't exist
            if entry_node not in self.call_graph:
                self.call_graph.add_node(entry_node)
            if target_node not in self.call_graph:
                self.call_graph.add_node(target_node)

            # Try to find intermediary nodes that might connect them
            self._add_potential_edges(entry_node, target_node)

        # Find all simple paths from entry to target
        try:
            # Limit to prevent excessive search in large graphs
            paths = list(
                nx.all_simple_paths(self.call_graph, entry_node, target_node, cutoff=10)
            )
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            # If no path exists or nodes aren't in the graph, return empty list
            paths = []

        # If no paths found through the graph, create a synthetic path
        if not paths:
            paths = [[entry_node, target_node]]

        # Convert path nodes to (line, file) tuples
        result_paths = []
        for path in paths:
            tuples = []
            for node in path:
                if ":" in node and node.split(":")[1].isdigit():
                    file, line = node.split(":")
                    tuples.append((int(line), file))
                else:
                    tuples.append((1, node))
            result_paths.append(tuples)

        return result_paths

    def _add_potential_edges(self, entry_node: str, target_node: str):
        """
        Add potential edges to connect entry and target nodes.
        This is a heuristic approach when the call graph doesn't have explicit connections.

        Args:
            entry_node: The entry point node
            target_node: The target vulnerability node
        """
        if not self.call_graph:
            return

        # Extract file paths
        entry_file = entry_node.split(":")[0] if ":" in entry_node else entry_node
        target_file = target_node.split(":")[0] if ":" in target_node else target_node

        # If same file, add direct edge
        if entry_file == target_file:
            self.call_graph.add_edge(entry_node, target_node)
            return

        # Find nodes in the same files that might connect
        entry_file_nodes = [
            n for n in self.call_graph.nodes if n.startswith(entry_file + ":")
        ]
        target_file_nodes = [
            n for n in self.call_graph.nodes if n.startswith(target_file + ":")
        ]

        # If found nodes in the same files, connect them as potential paths
        for e_node in entry_file_nodes or [entry_node]:
            for t_node in target_file_nodes or [target_node]:
                # Look for common connecting nodes
                e_neighbors = (
                    set(self.call_graph.neighbors(e_node))
                    if e_node in self.call_graph
                    else set()
                )
                t_predecessors = (
                    set(self.call_graph.predecessors(t_node))
                    if t_node in self.call_graph
                    else set()
                )

                # Find common connections
                common = e_neighbors.intersection(t_predecessors)

                if common:
                    # Use existing connections
                    pass
                elif e_node != entry_node and t_node != target_node:
                    # Connect across files if both nodes are real
                    self.call_graph.add_edge(e_node, t_node)

        # If still no connection, add direct edge as fallback
        if not nx.has_path(self.call_graph, entry_node, target_node):
            self.call_graph.add_edge(entry_node, target_node)

    def _evaluate_path(
        self,
        vuln_type: str,
        payload: str,
        entry_point: str,
        path: List[Tuple[int, str]],
        vulnerability: Dict[str, Any],
    ) -> Tuple[bool, float, Dict[str, Any]]:
        """
        Evaluate whether a vulnerability is exploitable via a specific path.

        Args:
            vuln_type: Type of vulnerability
            payload: Attack payload
            entry_point: Entry point for the attack
            path: Execution path as list of (line, file) tuples
            vulnerability: Original vulnerability details

        Returns:
            Tuple of (is_exploitable, confidence, details)
        """
        # Convert path to string representation for prompt
        path_str = " -> ".join([f"{file}:{line}" for line, file in path])

        # Get code snippets for context
        context = self._gather_path_context(path)

        # Extract call graph data for the path
        call_graph_data = self._extract_call_graph_data(path)

        # Prepare the prompt
        prompt = SIMULATION_EVALUATION_PROMPT.format(
            attack_type=vuln_type,
            payload=payload,
            entry_point=entry_point,
            path=path_str,
            target=f"{path[-1][1]}:{path[-1][0]}",
            context=context,
            call_graph_data=call_graph_data,
        )

        # Make LLM call to evaluate this path
        logger.debug(
            f"MCTSr _evaluate_path: Waiting {MCTSR_LLM_CALL_DELAY_SECONDS}s before LLM call..."
        )
        time.sleep(MCTSR_LLM_CALL_DELAY_SECONDS)
        eval_response = self.model.generate(prompt)

        # Parse LLM response for exploitability and confidence
        success = "SUCCESS: YES" in eval_response.upper()

        # Extract confidence
        confidence = 0.5  # Default medium confidence
        import re

        conf_match = re.search(r"CONFIDENCE:\s*(0\.\d+|1\.0)", eval_response)
        if conf_match:
            try:
                confidence = float(conf_match.group(1))
            except ValueError:
                pass

        # Extract reasoning and evidence
        reasoning = "No detailed reasoning provided"
        reason_match = re.search(
            r"REASONING:(.*?)($|SUCCESS:|SPECIFIC_EVIDENCE:)", eval_response, re.DOTALL
        )
        if reason_match:
            reasoning = reason_match.group(1).strip()

        # Extract specific evidence
        evidence = "No specific evidence provided"
        evidence_match = re.search(
            r"SPECIFIC_EVIDENCE:(.*?)($|MISSING_CONTROLS:|REASONING:)",
            eval_response,
            re.DOTALL,
        )
        if evidence_match:
            evidence = evidence_match.group(1).strip()

        # Extract missing controls
        missing_controls = []
        controls_match = re.search(
            r"MISSING_CONTROLS:(.*?)($|REASONING:|SPECIFIC_EVIDENCE:)",
            eval_response,
            re.DOTALL,
        )
        if controls_match:
            controls_text = controls_match.group(1).strip()
            if controls_text:
                # Extract each control point, assuming they're listed with numbers, bullets, or line breaks
                for line in re.split(r"[\n\r]+|(?:\d+\.)|(?:- )", controls_text):
                    line = line.strip()
                    if line and not line.isspace():
                        missing_controls.append(line)

        # Strict evidence validation
        has_valid_evidence = False
        if evidence and "no specific evidence" not in evidence.lower():
            # Check if evidence contains actual code snippets from the context
            # This helps validate that the model isn't just making up evidence
            code_lines = []
            for line, file in path:
                try:
                    with open(file, "r", encoding="utf-8") as f:
                        code = f.read()
                        for line_content in code.split("\n"):
                            line_content = line_content.strip()
                            if (
                                line_content and len(line_content) > 10
                            ):  # Only consider non-trivial lines
                                code_lines.append(line_content)
                except Exception:
                    pass

            # Check if evidence contains actual code from the file
            if code_lines:
                for code_line in code_lines:
                    # Check for a significant substring match (at least 10 chars)
                    for i in range(len(code_line) - 10):
                        substring = code_line[i : i + 10]
                        if substring in evidence:
                            has_valid_evidence = True
                            break
                    if has_valid_evidence:
                        break

        # If no valid evidence found or evidence doesn't match actual code, downgrade confidence significantly
        if not has_valid_evidence:
            success = False
            # Very low confidence when no valid evidence is found
            confidence = min(confidence, 0.2)

            # Add a note to reasoning about lack of valid evidence
            reasoning = (
                "VALIDATION FAILED: No valid evidence matching actual code was found. "
                + reasoning
            )

        # Create evaluation details
        details = {
            "path": path_str,
            "success": success,
            "confidence": confidence,
            "reasoning": reasoning,
            "evidence": evidence,
            "missing_controls": missing_controls,
            "evidence_validated": has_valid_evidence,
            "full_evaluation": eval_response,
        }

        return success, confidence, details

    def _extract_call_graph_data(self, path: List[Tuple[int, str]]) -> str:
        """
        Extract relevant call graph data for the execution path.

        Args:
            path: Execution path as list of (line, file) tuples

        Returns:
            String representation of call graph data
        """
        if not self.call_graph:
            return "No call graph data available"

        call_graph_info = []

        try:
            # Convert path to node IDs
            node_ids = [f"{file}:{line}" for line, file in path]

            # Extract incoming edges for each node in the path
            for node in node_ids:
                if node in self.call_graph:
                    # Get predecessors (callers)
                    predecessors = list(self.call_graph.predecessors(node))
                    if predecessors:
                        pred_str = ", ".join(
                            predecessors[:5]
                        )  # Limit to 5 predecessors
                        if len(predecessors) > 5:
                            pred_str += f" and {len(predecessors) - 5} more"
                        call_graph_info.append(f"- {node} is called by: {pred_str}")

                    # Get successors (callees)
                    successors = list(self.call_graph.successors(node))
                    if successors:
                        succ_str = ", ".join(successors[:5])  # Limit to 5 successors
                        if len(successors) > 5:
                            succ_str += f" and {len(successors) - 5} more"
                        call_graph_info.append(f"- {node} calls: {succ_str}")

                    # Get any node attributes that might provide additional context
                    attrs = self.call_graph.nodes[node]
                    if attrs:
                        for key, value in attrs.items():
                            if (
                                key not in ["id", "label"] and value
                            ):  # Skip standard attributes
                                call_graph_info.append(
                                    f"- {node} attribute '{key}': {value}"
                                )

            # Add path connectivity information
            for i in range(len(node_ids) - 1):
                start, end = node_ids[i], node_ids[i + 1]
                if self.call_graph.has_edge(start, end):
                    edge_data = self.call_graph.get_edge_data(start, end)
                    if edge_data:
                        edge_info = ", ".join(f"{k}: {v}" for k, v in edge_data.items())
                        call_graph_info.append(
                            f"- Connection from {start} to {end}: {edge_info}"
                        )
                    else:
                        call_graph_info.append(
                            f"- Direct connection exists from {start} to {end}"
                        )
                else:
                    call_graph_info.append(
                        f"- No direct edge between {start} and {end} in call graph"
                    )

        except Exception as e:
            return f"Error extracting call graph data: {str(e)}"

        if call_graph_info:
            return "\n".join(call_graph_info)
        else:
            return "No relevant call graph data found for this path"

    def _gather_path_context(self, path: List[Tuple[int, str]]) -> str:
        """
        Gather code snippets for context along the execution path.

        Args:
            path: Execution path as list of (line, file) tuples

        Returns:
            String of code snippets with context
        """
        context = ""

        # Track files we've already included to avoid duplication
        included_files = set()

        for line, file in path:
            if file in included_files:
                continue

            included_files.add(file)

            try:
                with open(file, "r", encoding="utf-8") as f:
                    code = f.read()

                # Split into lines and get context around the target line
                lines = code.split("\n")
                start_line = max(0, line - 5)
                end_line = min(len(lines), line + 5)

                snippet = "\n".join(lines[start_line:end_line])
                context += f"\n--- {file}:{line} ---\n{snippet}\n"
            except (FileNotFoundError, PermissionError, UnicodeDecodeError) as e:
                context += f"\n--- {file}:{line} --- [Error reading file: {str(e)}]\n"

        return context
