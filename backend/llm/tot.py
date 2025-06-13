"""
Implementation of Tree of Thoughts (ToT) reasoning for vulnerability discovery.
Tree of Thoughts enables structured exploration of attack scenarios by expanding and evaluating multiple reasoning paths.
"""

import logging
from typing import List, Dict, Any, Optional, Tuple
import heapq
import uuid
import re
import json
import time  # Import time for sleep

from .prompts.vulnerability_prompts import (
    TOT_INITIAL_THOUGHTS_PROMPT,
    TOT_EXPLORATION_PROMPT,
    ATTACK_SCENARIO_PROMPT,
    TOT_BUSINESS_LOGIC_CONTEXT_PROMPT,
    TOT_RATE_THOUGHT_PROMPT,
)

logger = logging.getLogger(__name__)

# Configuration for LLM call delays
TOT_LLM_CALL_DELAY_SECONDS = 10


class Node:
    """
    Represents a node in the Tree of Thoughts (ToT) search.
    Each node contains a thought and tracks its exploration state.
    """

    def __init__(
        self,
        thought: str,
        parent_id: Optional[str] = None,
        depth: int = 0,
        score: float = 0.0,
    ):
        self.id = str(uuid.uuid4())
        self.thought = thought
        self.parent_id = parent_id
        self.children = []
        self.depth = depth
        self.score = score
        self.explored = False
        self.scenario = None  # Final attack scenario if node is expanded to leaf

    def __lt__(self, other):
        # For priority queue based on score
        return self.score > other.score  # Higher score has higher priority


class TreeOfThoughts:
    """
    Implements the Tree of Thoughts (ToT) algorithm for vulnerability exploration.
    Uses beam search to explore the most promising attack scenarios.
    """

    def __init__(self, model):
        """
        Initialize the Tree of Thoughts implementation.

        Args:
            model: The LLM model instance used for generating thoughts
        """
        self.model = model
        self.nodes = {}  # Map node_id to Node objects
        self.root_nodes = []  # List of root node IDs

    def explore(
        self,
        code_context_summary: str,
        entry_point_description: str,
        max_depth: int = 3,
        beam_width: int = 5,
    ) -> List[Dict[str, Any]]:
        """
        Explore potential security vulnerabilities using Tree of Thoughts.

        Args:
            code_context_summary: A summary of the application code/context.
            entry_point_description: Description of the entry point being analyzed.
            max_depth: Maximum depth of the tree to explore.
            beam_width: Number of promising nodes to keep at each level.

        Returns:
            List of vulnerability scenarios (dictionaries).
        """
        self.nodes = {}
        self.root_nodes = []

        initial_thoughts = self._generate_initial_thoughts(
            code_context_summary, entry_point_description
        )
        logger.info(
            f"Generated {len(initial_thoughts)} initial thoughts for {entry_point_description}"
        )

        for thought, score in initial_thoughts:
            node = Node(thought=thought, score=score)
            self.nodes[node.id] = node
            self.root_nodes.append(node.id)

        frontier = [self.nodes[node_id] for node_id in self.root_nodes]
        heapq.heapify(frontier)

        scenarios = []

        for depth in range(1, max_depth + 1):
            logger.info(f"Exploring ToT depth {depth} for {entry_point_description}")
            if not frontier:
                break

            level_nodes = []
            for _ in range(min(beam_width, len(frontier))):
                if not frontier:
                    break
                node = heapq.heappop(frontier)
                level_nodes.append(node)

            next_frontier = []
            for node in level_nodes:
                if node.explored:
                    continue
                node.explored = True

                if depth == max_depth:
                    # Pass necessary context to generate attack scenario
                    scenario = self._generate_attack_scenario(
                        node.thought, code_context_summary, entry_point_description
                    )
                    if scenario:
                        node.scenario = scenario
                        scenarios.append(scenario)
                else:
                    child_thoughts = self._explore_thought(
                        node.thought, code_context_summary, entry_point_description
                    )
                    for child_thought, child_score in child_thoughts:
                        child_node = Node(
                            thought=child_thought,
                            parent_id=node.id,
                            depth=depth,
                            score=node.score * 0.8 + child_score,
                        )
                        self.nodes[child_node.id] = child_node
                        node.children.append(child_node.id)
                        next_frontier.append(child_node)

            for node in next_frontier:
                heapq.heappush(frontier, node)

        while frontier and len(scenarios) < beam_width:
            node = heapq.heappop(frontier)
            if not node.scenario:
                scenario = self._generate_attack_scenario(
                    node.thought, code_context_summary, entry_point_description
                )
                if scenario:
                    node.scenario = scenario
                    scenarios.append(scenario)

        logger.info(
            f"ToT exploration for {entry_point_description} complete. Generated {len(scenarios)} attack scenarios"
        )
        return scenarios

    def _generate_initial_thoughts(
        self, code_context_summary: str, entry_point_description: str
    ) -> List[Tuple[str, float]]:
        """
        Generate initial thoughts based on the code context and entry point.
        """
        prompt = TOT_INITIAL_THOUGHTS_PROMPT.format(
            business_logic_context=TOT_BUSINESS_LOGIC_CONTEXT_PROMPT,
            code_context_summary=code_context_summary,
            entry_point_description=entry_point_description,
        )
        logger.debug(
            f"ToT Initial Thoughts: Waiting {TOT_LLM_CALL_DELAY_SECONDS}s before LLM call..."
        )
        time.sleep(TOT_LLM_CALL_DELAY_SECONDS)
        response = self.model.generate(prompt)
        thoughts = []
        # Assuming thoughts are separated by a consistent delimiter, e.g., "Thought X:"
        # This parsing might need to be more robust based on actual LLM output structure.
        raw_thought_blocks = re.split(
            r"\nThought \d+:|\n\n[*]\*Hypothesized Flaw[*]\*:",
            response,
            flags=re.IGNORECASE,
        )
        for block in raw_thought_blocks:
            if not block.strip():
                continue
            thought_text = block.strip()
            # Add back a marker if it was split out, for context, or refine structure
            if not thought_text.lower().startswith(
                "hypothesized flaw"
            ) and not response.startswith(
                thought_text
            ):  # Avoid adding to the first preamble if any
                thought_text = "Hypothesized Flaw: " + thought_text

            score = self._rate_thought(
                thought_text, code_context_summary, entry_point_description
            )
            thoughts.append((thought_text, score))
        return sorted(thoughts, key=lambda x: x[1], reverse=True)

    def _explore_thought(
        self, thought: str, code_context_summary: str, entry_point_description: str
    ) -> List[Tuple[str, float]]:
        """
        Explore a thought by generating subthoughts.
        """
        prompt = TOT_EXPLORATION_PROMPT.format(
            business_logic_context=TOT_BUSINESS_LOGIC_CONTEXT_PROMPT,
            code_context_summary=code_context_summary,
            entry_point_description=entry_point_description,
            thought=thought,
        )
        logger.debug(
            f"ToT Explore Thought: Waiting {TOT_LLM_CALL_DELAY_SECONDS}s before LLM call..."
        )
        time.sleep(TOT_LLM_CALL_DELAY_SECONDS)
        response = self.model.generate(prompt)
        subthoughts = []
        # This parsing is highly dependent on the LLM's output format for child thoughts.
        # Assuming child thoughts might be introduced by markers like "Child Thought 1:" or similar.
        raw_child_blocks = re.split(
            r"\nChild Thought \d+:|\n\n[*]\*Specific Attack Steps[*]\*:",
            response,
            flags=re.IGNORECASE,
        )
        for block in raw_child_blocks:
            if not block.strip():
                continue
            child_thought_text = block.strip()
            if not child_thought_text.lower().startswith(
                "specific attack steps"
            ) and not response.startswith(child_thought_text):
                child_thought_text = "Specific Attack Steps: " + child_thought_text

            score = self._rate_thought(
                child_thought_text, code_context_summary, entry_point_description
            )
            subthoughts.append((child_thought_text, score))
        return sorted(subthoughts, key=lambda x: x[1], reverse=True)

    def _rate_thought(
        self, thought: str, code_context_summary: str, entry_point_description: str
    ) -> float:
        """
        Rate a thought's promise for finding business logic vulnerabilities using an LLM.

        Args:
            thought: The thought to rate.
            code_context_summary: A summary of the application code/context.
            entry_point_description: Description of the entry point being analyzed.

        Returns:
            Score between 0.0 and 1.0 indicating the promise of the thought.
        """
        # Prepare the prompt for the LLM
        # We use the business logic context to guide the rating.
        prompt = TOT_RATE_THOUGHT_PROMPT.format(
            business_logic_context=TOT_BUSINESS_LOGIC_CONTEXT_PROMPT,
            code_context_summary=code_context_summary,
            entry_point_description=entry_point_description,
            thought_to_evaluate=thought,
        )

        try:
            logger.debug(
                f"ToT Rating: Waiting {TOT_LLM_CALL_DELAY_SECONDS}s before LLM call..."
            )
            time.sleep(TOT_LLM_CALL_DELAY_SECONDS)
            response = self.model.generate(prompt)
            # Attempt to parse a float score from the response.
            # Expecting the LLM to return a single number (e.g., "0.75").
            score_match = re.search(r"[-+]?\d*\.?\d+", response)
            if score_match:
                score = float(score_match.group(0))
                # Clamp score between 0.0 and 1.0
                return max(0.0, min(score, 1.0))
            else:
                logger.warning(
                    f"Could not parse score from LLM rating response: {response}"
                )
                return 0.1  # Default low score if parsing fails
        except Exception as e:
            logger.error(f"Error during LLM thought rating: {e}")
            return 0.1  # Default low score on error

    def _generate_attack_scenario(
        self, thought: str, code_context_summary: str, entry_point_description: str
    ) -> Optional[Dict[str, Any]]:
        """
        Convert a thought into a concrete attack scenario using an LLM.
        This now takes additional context for more informed scenario generation.
        """
        # Extract essential details from the thought for the prompt
        # This might require more sophisticated parsing of the 'thought' string structure
        # For now, we assume 'thought' contains enough detail or we pass it wholesale.

        # Placeholder for extracting specific details if thought structure is well-defined
        # vuln_type_guess = self._extract_vulnerability_type(thought) or "Business Logic Flaw"
        # code_snippet_ref = thought[:100] # Example

        prompt = ATTACK_SCENARIO_PROMPT.format(
            # These fields might need to be derived more intelligently from the thought
            # or the broader context passed into this function.
            file_path=entry_point_description,  # Simplification: use entry point as file_path
            line_number="N/A",  # Line number might not be directly in thought
            vulnerability_type=self._extract_vulnerability_type(thought)
            or "Business Logic Flaw",
            code_snippet=code_context_summary,  # Provide broader context here
            thought_detail=thought,  # Pass the detailed thought
        )

        logger.debug(
            f"ToT Generate Attack Scenario: Waiting {TOT_LLM_CALL_DELAY_SECONDS}s before LLM call..."
        )
        time.sleep(TOT_LLM_CALL_DELAY_SECONDS)
        response = self.model.generate(prompt)

        # Parse the LLM response to structure the attack scenario
        # This parsing will depend heavily on how ATTACK_SCENARIO_PROMPT is structured
        # and the LLM's output format.
        # Example: simple parsing for key-value pairs or a JSON object if LLM provides it.
        try:
            # Attempt to parse as JSON if LLM is instructed to output JSON for scenarios
            scenario_data = json.loads(response)
        except json.JSONDecodeError:
            # Fallback: create a basic scenario dictionary
            logger.warning(
                f"Could not parse attack scenario as JSON. Using raw response. Response: {response[:200]}..."
            )
            scenario_data = {
                "description": response,  # Raw response from LLM
                "type": self._extract_vulnerability_type(thought)
                or "Business Logic Flaw",
                "entry_point": entry_point_description,
                "thought_source": thought,
                "severity": "MEDIUM",  # Default, could be refined by LLM later or by MCTSr
            }

        # Ensure essential fields are present
        scenario_data.setdefault(
            "type", self._extract_vulnerability_type(thought) or "Business Logic Flaw"
        )
        scenario_data.setdefault("entry_point", entry_point_description)
        scenario_data.setdefault("severity", "MEDIUM")

        return scenario_data

    def _extract_vulnerability_type(self, thought: str) -> Optional[str]:
        # Simple heuristic, can be improved with LLM or better regex
        thought_lower = thought.lower()
        if "price manipulation" in thought_lower:
            return "Price Manipulation"
        if "workflow bypass" in thought_lower:
            return "Workflow Bypass"
        if "privilege escalation" in thought_lower:
            return "Privilege Escalation"
        if (
            "unauthorized access" in thought_lower
            or "idor" in thought_lower
            or "bola" in thought_lower
        ):
            return "Unauthorized Data Access"
        # Add more mappings based on your business logic flaw categories
        return "Business Logic Flaw"  # Default

    def _extract_code_context(
        self, thought: str, code_context: Dict[str, Any]
    ) -> Tuple[int, str]:
        """
        Extract relevant code snippet and line number from thought.
        This is a placeholder and would need more sophisticated logic.
        """
        # Try to find line numbers or code references in the thought
        # Placeholder logic:
        match = re.search(r"line (\d+)", thought.lower())
        line_number = int(match.group(1)) if match else 0

        # For snippet, just return a portion of the main code for now
        snippet = code_context.get("content", "")[:500]
        return line_number, snippet

    def _estimate_severity(self, vuln_type: str, attack_scenario: str) -> str:
        """
        Estimate severity based on vulnerability type and attack scenario.
        Placeholder - could use LLM for better estimation.
        """
        vuln_type_lower = vuln_type.lower()
        if (
            "critical" in vuln_type_lower
            or "rce" in vuln_type_lower
            or "financial fraud" in vuln_type_lower
        ):
            return "CRITICAL"
        if (
            "high" in vuln_type_lower
            or "privilege escalation" in vuln_type_lower
            or "unauthorized data access" in vuln_type_lower
        ):
            return "HIGH"
        if "medium" in vuln_type_lower or "workflow bypass" in vuln_type_lower:
            return "MEDIUM"
        return "LOW"
