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
import time # Import time for sleep

from .prompts.vulnerability_prompts import SIMULATION_EVALUATION_PROMPT

logger = logging.getLogger(__name__)

MCTSR_LLM_CALL_DELAY_SECONDS = 10 # Configurable delay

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
        
    def validate(self, vulnerability: Dict[str, Any], simulation_count: int = 10) -> Tuple[bool, float, Dict[str, Any]]:
        """
        Validate whether a potential vulnerability is exploitable.
        
        Args:
            vulnerability: The vulnerability details to validate
            simulation_count: Number of simulations to run
            
        Returns:
            Tuple of (is_exploitable, confidence, details)
        """
        logger.info(f"Validating vulnerability: {vulnerability.get('type', 'unknown')} using MCTSr")
        
        # Extract vulnerability details
        vuln_type = vulnerability.get('type', 'Unknown')
        file_path = vulnerability.get('file', '')
        line_number = vulnerability.get('line', 0)
        attack_scenario = vulnerability.get('attack_scenario', '')
        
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
            for path in paths[:min(3, len(paths))]:  # Limit to at most 3 paths
                is_exploitable, confidence, eval_details = self._evaluate_path(
                    vuln_type, payload, entry_point, path, vulnerability
                )
                
                path_results.append({
                    'path': path,
                    'exploitable': is_exploitable,
                    'confidence': confidence,
                    'details': eval_details
                })
                
                if is_exploitable:
                    exploitable_count += 1
                    total_confidence += confidence
            
            results.append({
                'simulation': i + 1,
                'payload': payload,
                'entry_point': entry_point,
                'path_results': path_results
            })
        
        # Determine overall exploitability
        is_exploitable = exploitable_count > 0
        
        # Calculate confidence as average of successful simulations
        confidence = total_confidence / exploitable_count if exploitable_count > 0 else 0.0
        
        # Aggregate validation details
        validation_details = {
            'simulations': results,
            'exploitable_count': exploitable_count,
            'total_simulations': simulation_count,
            'paths_evaluated': sum(len(r['path_results']) for r in results)
        }
        
        logger.info(f"Vulnerability validation complete: exploitable={is_exploitable}, confidence={confidence:.2f}")
        return is_exploitable, confidence, validation_details
        
    def _generate_payload_variation(self, vuln_type: str, attack_scenario: str, seed: int) -> str:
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
        
        # Define payload templates based on vulnerability type
        if "SQL Injection" in vuln_type:
            payloads = [
                "' OR 1=1--",
                "'; DROP TABLE users--",
                "' UNION SELECT username, password FROM users--",
                "1' OR '1'='1",
                "admin'--"
            ]
        elif "XSS" in vuln_type:
            payloads = [
                "<script>alert('XSS')</script>",
                "<img src=x onerror=alert('XSS')>",
                "javascript:alert('XSS')",
                "\"><script>alert('XSS')</script>",
                "<svg onload=alert('XSS')>"
            ]
        elif "Command Injection" in vuln_type:
            payloads = [
                "& whoami",
                "| cat /etc/passwd",
                "; ls -la",
                "`whoami`",
                "$(cat /etc/shadow)"
            ]
        elif "Path Traversal" in vuln_type:
            payloads = [
                "../../../etc/passwd",
                "..\\..\\..\\windows\\system32\\config\\SAM",
                "/var/www/../../etc/passwd",
                "..%2f..%2f..%2fetc%2fpasswd",
                "../../../../../../etc/passwd%00"
            ]
        else:
            # Default payloads
            payloads = [
                "test'",
                "<script>alert(1)</script>",
                "../etc/passwd",
                "& whoami",
                "MALICIOUS_INPUT"
            ]
        
        # Use model to suggest a payload if existing doesn't look realistic
        if not any(p in attack_scenario for p in payloads):
            prompt = f"""
            Generate a realistic payload for a {vuln_type} attack.
            Be specific and use actual syntax that would work in a real attack.
            Respond with ONLY the payload text, nothing else.
            """
            try:
                logger.debug(f"MCTSr _generate_payload_variation: Waiting {MCTSR_LLM_CALL_DELAY_SECONDS}s before LLM call...")
                time.sleep(MCTSR_LLM_CALL_DELAY_SECONDS)
                model_payload = self.model.generate(prompt).strip()
                if model_payload and len(model_payload) < 200:
                    return model_payload
            except Exception as e:
                logger.warning(f"Error generating payload with model: {e}")
        
        # Select a random payload from the templates
        return random.choice(payloads)
        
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
        attack_scenario = vulnerability.get('attack_scenario', '')
        
        # Try to extract entry points from the attack scenario
        import re
        
        # Common entry point patterns
        patterns = [
            r"entry point[:\s]+([\w\d_/\.]+)",
            r"through[:\s]+([\w\d_/\.]+)",
            r"via[:\s]+([\w\d_/\.]+)",
            r"(GET|POST|PUT|DELETE)[:\s]+([\w\d_/\.]+)",
            r"(API|endpoint)[:\s]+([\w\d_/\.]+)",
            r"input[:\s]+([\w\d_/\.]+)"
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
        file_path = vulnerability.get('file', '')
        line_number = vulnerability.get('line', 0)
        
        return f"{file_path}:{line_number}"
        
    def _find_execution_paths(self, entry_point: str, target_line: int, target_file: str) -> List[List[Tuple[int, str]]]:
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
        if ':' in entry_point and entry_point.split(':')[1].isdigit():
            entry_file, entry_line = entry_point.split(':')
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
            paths = list(nx.all_simple_paths(
                self.call_graph, entry_node, target_node, cutoff=10
            ))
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
                if ':' in node and node.split(':')[1].isdigit():
                    file, line = node.split(':')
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
        entry_file = entry_node.split(':')[0] if ':' in entry_node else entry_node
        target_file = target_node.split(':')[0] if ':' in target_node else target_node
        
        # If same file, add direct edge
        if entry_file == target_file:
            self.call_graph.add_edge(entry_node, target_node)
            return
            
        # Find nodes in the same files that might connect
        entry_file_nodes = [n for n in self.call_graph.nodes if n.startswith(entry_file+':')]
        target_file_nodes = [n for n in self.call_graph.nodes if n.startswith(target_file+':')]
        
        # If found nodes in the same files, connect them as potential paths
        for e_node in entry_file_nodes or [entry_node]:
            for t_node in target_file_nodes or [target_node]:
                # Look for common connecting nodes
                e_neighbors = set(self.call_graph.neighbors(e_node)) if e_node in self.call_graph else set()
                t_predecessors = set(self.call_graph.predecessors(t_node)) if t_node in self.call_graph else set()
                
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
        
    def _evaluate_path(self, vuln_type: str, payload: str, entry_point: str, 
                      path: List[Tuple[int, str]], vulnerability: Dict[str, Any]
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
        
        # Prepare the prompt
        prompt = SIMULATION_EVALUATION_PROMPT.format(
            attack_type=vuln_type,
            payload=payload,
            entry_point=entry_point,
            path=path_str,
            target=f"{path[-1][1]}:{path[-1][0]}",
            context=context
        )
        
        # Make LLM call to evaluate this path
        logger.debug(f"MCTSr _evaluate_path: Waiting {MCTSR_LLM_CALL_DELAY_SECONDS}s before LLM call...")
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
        reason_match = re.search(r"REASONING:(.*?)($|SUCCESS:)", eval_response, re.DOTALL)
        if reason_match:
            reasoning = reason_match.group(1).strip()
        
        # Create evaluation details
        details = {
            'path': path_str,
            'success': success,
            'confidence': confidence,
            'reasoning': reasoning,
            'full_evaluation': eval_response
        }
        
        return success, confidence, details
    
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
                with open(file, 'r', encoding='utf-8') as f:
                    code = f.read()
                    
                # Split into lines and get context around the target line
                lines = code.split('\n')
                start_line = max(0, line - 5)
                end_line = min(len(lines), line + 5)
                
                snippet = "\n".join(lines[start_line:end_line])
                context += f"\n--- {file}:{line} ---\n{snippet}\n"
            except (FileNotFoundError, PermissionError, UnicodeDecodeError) as e:
                context += f"\n--- {file}:{line} --- [Error reading file: {str(e)}]\n"
        
        return context if context else "No code context available" 