"""
Module for analyzing code using Large Language Models (LLMs) to detect complex security vulnerabilities.
"""

import logging
import os
import re
import json
import time
from typing import List, Dict, Any, Optional, Tuple
import networkx as nx

from .models import LLMModel
from .tot import TreeOfThoughts
from .mctsr import MCTSr
from .prompts import vulnerability_prompts as vp_prompts

logger = logging.getLogger(__name__)

REACT_VULN_ANALYSIS_PROMPT_TEMPLATE = """
Analyze the code for the function/method '{node_id}' in file '{node_file}' for security vulnerabilities. Your goal is to determine if a significant vulnerability exists based on the code and its context within the application graph.

Focus on potential issues like SQL injection, command injection, insecure direct object references (IDOR), missing authentication/authorization, unsafe rendering, or significant business logic flaws.

You have access to the following tools:
- get_code(node_id: str): Retrieves the source code for the specified function/method node ID.
- get_callers(node_id: str): Retrieves a list of node IDs that call the specified node ID according to the call graph.
- get_callees(node_id: str): Retrieves a list of node IDs called by the specified node ID according to the call graph.
- lookup_graph_node(node_id: str): Retrieves the stored attributes (type, scope, etc.) for the specified node ID from the call graph.
- finish(vulnerability_type: str, description: str, severity: str): Conclude the analysis, reporting a found vulnerability with its type, description, and estimated severity (LOW, MEDIUM, HIGH, CRITICAL).
- finish_no_finding(): Conclude the analysis, reporting that no significant vulnerability was found in this node.

Follow this process:
1. **Thought:** Briefly reason about the current state, the goal, and what information is needed next.
2. **Action:** Choose ONE tool to use based on your thought process.

For improved reliability, provide your actions in JSON format like this:

Action:
{{
  "action": "tool_name",
  "arguments": {{
    "param1": "value1",
    "param2": "value2"
  }}
}}

For example:

Action:
{{
  "action": "get_code",
  "arguments": {{
    "node_id": "some.package.function"
  }}
}}

Or for finish:

Action:
{{
  "action": "finish",
  "arguments": {{
    "vulnerability_type": "SQL Injection",
    "description": "User input is directly used in SQL query without parameterization",
    "severity": "HIGH"
  }}
}}

**Analysis History:**
{history}

**Current Task:** Analyze node '{node_id}'. Start by getting its code.

**Thought:**
"""


class LLMAnalyzer:
    """
    Analyzes code for business logic and complex security vulnerabilities using LLMs.
    Uses Tree of Thoughts and Monte Carlo Tree Self-refine for advanced reasoning (Potentially orchestrated via ReAct).
    Uses a ReAct loop for node analysis.
    """

    def __init__(self, api_key: str, config: Optional[Dict[str, Any]] = None):
        """
        Initializes the LLMAnalyzer.

        Args:
            api_key (str): The API key for the LLM service.
            config (dict, optional): Configuration dictionary. Expects llm_model, react_max_iterations.
        """
        self.config = config or {}
        self.react_max_iterations = self.config.get("react_max_iterations", 5)

        model_name = self.config.get("llm_model", "gemini-pro")

        try:
            self.model = LLMModel(model_name=model_name, api_key=api_key)
        except ImportError as e:
            logger.error(f"Failed to import LLM dependencies: {e}")
            raise RuntimeError(f"Failed to import LLM dependencies: {e}") from e
        except Exception as e:
            logger.error(f"Error initializing LLMModel: {e}", exc_info=True)
            raise

        logger.info(f"LLMAnalyzer initialized with model: {model_name}")

    def _tool_get_code(self, node_id: str, call_graph_generator: Any) -> str:
        """
        ReAct Tool: Retrieves the source code for the specified function/method node ID.

        Args:
            node_id (str): The ID of the node (function/method) to get code for.
            call_graph_generator (Any): The call graph generator object that can provide AST nodes.

        Returns:
            str: The source code of the node or an error message if not found.
        """
        logger.debug(f"ReAct Tool: get_code called for {node_id}")
        code = self.get_function_code(node_id, call_graph_generator)
        return code or f"Error: Could not retrieve code for node '{node_id}'."

    def _tool_get_callers(self, node_id: str, graph: nx.DiGraph) -> str:
        """
        ReAct Tool: Retrieves a list of node IDs that call the specified node ID.

        Args:
            node_id (str): The ID of the node.
            graph (nx.DiGraph): The call graph.

        Returns:
            str: A string listing the callers or an error/info message.
        """
        logger.debug(f"ReAct Tool: get_callers called for {node_id}")
        if node_id not in graph:
            return f"Error: Node '{node_id}' not found in the graph."
        callers = list(graph.predecessors(node_id))
        if not callers:
            return f"Node '{node_id}' has no callers in the graph."
        return f"Callers of '{node_id}': {', '.join(callers)}"

    def _tool_get_callees(self, node_id: str, graph: nx.DiGraph) -> str:
        """
        ReAct Tool: Retrieves a list of node IDs called by the specified node ID.

        Args:
            node_id (str): The ID of the node.
            graph (nx.DiGraph): The call graph.

        Returns:
            str: A string listing the callees or an error/info message.
        """
        logger.debug(f"ReAct Tool: get_callees called for {node_id}")
        if node_id not in graph:
            return f"Error: Node '{node_id}' not found in the graph."
        callees = list(graph.successors(node_id))
        if not callees:
            return f"Node '{node_id}' calls no other nodes in the graph."
        return f"Node '{node_id}' calls: {', '.join(callees)}"

    def _tool_lookup_graph_node(self, node_id: str, graph: nx.DiGraph) -> str:
        """
        ReAct Tool: Retrieves the stored attributes for the specified node ID from the call graph.

        Args:
            node_id (str): The ID of the node.
            graph (nx.DiGraph): The call graph.

        Returns:
            str: A JSON string of the node attributes or an error message.
        """
        logger.debug(f"ReAct Tool: lookup_graph_node called for {node_id}")
        if node_id not in graph:
            return f"Error: Node '{node_id}' not found in the graph."
        data_str = {k: v for k, v in graph.nodes[node_id].items() if k not in ["ast"]}
        return f"Attributes for node '{node_id}': {json.dumps(data_str, indent=2, default=str)}"

    def _parse_arguments_from_string(
        self, tool_name: str, args_str: str
    ) -> Optional[Dict[str, Any]]:
        """
        Parses the arguments string from the LLM's raw output for a given tool action.
        Prioritizes key="value" or key='value' pairs, with fallbacks for common patterns.

        Args:
            tool_name (str): The name of the tool.
            args_str (str): The raw string containing the arguments.

        Returns:
            Optional[Dict[str, Any]]: A dictionary of parsed arguments, or None if parsing critically fails.
        """
        args: Dict[str, Any] = {}
        if not args_str:
            return args

        try:
            arg_parts = re.findall(
                r'(\w+)\s*=\s*("[^"\\]*(?:\\.[^"\\]*)*"|\'[^\'\\]*(?:\\.[^\'\\]*)*\')',
                args_str,
            )
            if arg_parts:
                for key, quoted_value in arg_parts:
                    if quoted_value.startswith('"') and quoted_value.endswith('"'):
                        value = quoted_value[1:-1]
                    elif quoted_value.startswith("'") and quoted_value.endswith("'"):
                        value = quoted_value[1:-1]
                    else:
                        value = quoted_value

                    value = (
                        value.replace('\\"', '"')
                        .replace("\\'", "'")
                        .replace("\\n", "\n")
                        .replace("\\\\", "\\")
                    )
                    args[key.strip()] = value
                logger.debug(
                    f"Parsed arguments for {tool_name} using primary regex: {args}"
                )
                return args

            if not args and args_str:
                logger.warning(
                    f"Primary argument regex found no key=\"value\" pairs in '{args_str}' for tool '{tool_name}'. Relying on fallbacks or returning empty args."
                )

        except Exception as e:
            logger.error(
                f"Error during primary argument parsing for '{tool_name}' with args '{args_str}': {e}"
            )

        if tool_name == "finish" and (
            "description=" in args_str
            or "severity=" in args_str
            or "vulnerability_type=" in args_str
        ):
            logger.debug(
                f"Attempting fallback parsing for '{tool_name}' action with args: {args_str}"
            )
            try:
                desc_match = re.search(
                    r'description\s*=\s*"(.*?)(?:"|(?=,\s*\w+=)|$)',
                    args_str,
                    re.DOTALL | re.IGNORECASE,
                )
                sev_match = re.search(
                    r'severity\s*=\s*"(.*?)(?:"|(?=,\s*\w+=)|$)',
                    args_str,
                    re.DOTALL | re.IGNORECASE,
                )
                type_match = re.search(
                    r'vulnerability_type\s*=\s*"(.*?)(?:"|(?=,\s*\w+=)|$)',
                    args_str,
                    re.DOTALL | re.IGNORECASE,
                )

                parsed_successfully = False
                current_args = {}
                if desc_match and desc_match.group(1) is not None:
                    current_args["description"] = (
                        desc_match.group(1)
                        .strip()
                        .replace('\\"', '"')
                        .replace("\\'", "'")
                        .replace("\\n", "\n")
                    )
                    parsed_successfully = True
                if sev_match and sev_match.group(1) is not None:
                    current_args["severity"] = sev_match.group(1).strip().upper()
                    parsed_successfully = True
                if type_match and type_match.group(1) is not None:
                    current_args["vulnerability_type"] = (
                        type_match.group(1)
                        .strip()
                        .replace('\\"', '"')
                        .replace("\\'", "'")
                        .replace("\\n", "\n")
                    )
                    parsed_successfully = True

                if parsed_successfully:
                    logger.warning(
                        f"Used fallback parsing for '{tool_name}' action. Parsed: {current_args}"
                    )
                    return current_args
                else:
                    logger.error(
                        f"Fallback parsing failed to extract any arguments for '{tool_name}' from '{args_str}'"
                    )
                    return None
            except Exception as fallback_e:
                logger.error(
                    f"Fallback parsing for '{tool_name}' itself raised an exception: {fallback_e}"
                )
                return None

        if not args and args_str:
            logger.error(
                f"Could not parse arguments for tool '{tool_name}' from string: '{args_str}'. Returning None."
            )
            return None

        return args

    def _extract_action_and_thought_from_response(
        self, response: str
    ) -> Tuple[Optional[str], Optional[str], Optional[Dict[str, Any]], str]:
        """
        Parses the LLM response to extract the thought, Action tool name, raw arguments string, and parsed arguments.
        First tries JSON parsing for the action object, then falls back to regex-based parsing.

        Args:
            response (str): The raw text response from the LLM.

        Returns:
            Tuple[Optional[str], Optional[str], Optional[Dict[str, Any]], str]:
            - tool_name (Optional[str]): The name of the tool called.
            - raw_args_str (Optional[str]): The raw string of arguments.
            - parsed_args (Optional[Dict[str, Any]]): A dictionary of parsed arguments, or None if parsing failed.
            - thought (str): The extracted thought process from the LLM.
        """
        action_keyword_pattern = r"\**Action\**:"
        code_block_pattern = r"```(?:json)?\s*([\s\S]*?)```"
        json_pattern = r"\s*({[\s\S]*})"

        last_action_match = None
        for match in re.finditer(action_keyword_pattern, response, re.IGNORECASE):
            last_action_match = match

        if not last_action_match:
            thought = response.strip()
            return None, None, None, thought

        thought = response[: last_action_match.start()].strip()
        action_section = response[last_action_match.end() :].strip()

        code_block_match = re.search(code_block_pattern, action_section)
        if code_block_match:
            json_str = code_block_match.group(1).strip()
            try:
                action_obj = json.loads(json_str)
                if isinstance(action_obj, dict) and "action" in action_obj:
                    tool_name = action_obj.get("action")
                    parsed_args = action_obj.get("arguments", {})
                    raw_args_str = json.dumps(parsed_args)
                    logger.debug(
                        f"Successfully parsed JSON action from code block: {tool_name}, args: {parsed_args}"
                    )
                    return tool_name, raw_args_str, parsed_args, thought
            except json.JSONDecodeError as e:
                logger.warning(
                    f"Found JSON-like code block but failed to parse it: {e}. Block: {json_str[:100]}..."
                )

        json_match = re.match(json_pattern, action_section)
        if json_match:
            json_str = json_match.group(1).strip()
            try:
                action_obj = json.loads(json_str)
                if isinstance(action_obj, dict) and "action" in action_obj:
                    tool_name = action_obj.get("action")
                    parsed_args = action_obj.get("arguments", {})
                    raw_args_str = json.dumps(parsed_args)
                    logger.debug(
                        f"Successfully parsed JSON action: {tool_name}, args: {parsed_args}"
                    )
                    return tool_name, raw_args_str, parsed_args, thought
            except json.JSONDecodeError as e:
                logger.warning(
                    f"Found JSON-like block but failed to parse it: {e}. Block: {json_str[:100]}..."
                )

        tool_pattern_match = re.match(
            r"\s*([a-zA-Z_][\w_]*)\s*\((.*)\)\s*", action_section, re.DOTALL
        )

        tool_name = None
        raw_args_str = ""

        if tool_pattern_match:
            tool_name = tool_pattern_match.group(1).strip()
            raw_args_str = tool_pattern_match.group(2).strip()
        else:
            tool_pattern_no_args_match = re.match(
                r"\s*([a-zA-Z_][\w_]*)\s*\(\s*\)\s*", action_section
            )
            if tool_pattern_no_args_match:
                tool_name = tool_pattern_no_args_match.group(1).strip()
                raw_args_str = ""
            else:
                logger.warning(
                    f"Could not parse tool name or arguments from action section: '{action_section[:100]}...'. Falling back to old format."
                )
                tool_match = re.search(
                    r'["\']?action["\']?\s*:\s*["\']?([a-zA-Z_][\w_]*)["\']?',
                    action_section,
                )
                if tool_match:
                    tool_name = tool_match.group(1).strip()
                    args_match = re.search(
                        r'["\']?arguments["\']?\s*:\s*{(.*)}', action_section, re.DOTALL
                    )
                    raw_args_str = args_match.group(1).strip() if args_match else ""

                    arg_dict = {}
                    if raw_args_str:
                        arg_pairs = re.findall(
                            r'["\']?([a-zA-Z_][\w_]*)["\']?\s*:\s*["\']?(.*?)["\']?\s*(?:,|$)',
                            raw_args_str,
                        )
                        for key, value in arg_pairs:
                            arg_dict[key.strip()] = value.strip().strip("'\"")

                    if tool_name:
                        return tool_name, json.dumps(arg_dict), arg_dict, thought

                logger.warning(
                    f"All parsing attempts failed for action section: '{action_section[:100]}...'"
                )
                return None, None, None, thought

        if not tool_name:
            logger.warning(
                f"Tool name could not be extracted from action section: '{action_section[:100]}...'"
            )
            return None, None, None, thought

        logger.debug(f"Extracted Tool: '{tool_name}', Raw Args: '{raw_args_str}'")

        parsed_args = self._parse_arguments_from_string(tool_name, raw_args_str)

        if parsed_args is None:
            logger.error(
                f"Critical failure parsing arguments for tool '{tool_name}' from '{raw_args_str}'. Thought: '{thought}'"
            )
            return tool_name, raw_args_str, None, thought

        return tool_name, raw_args_str, parsed_args, thought

    def analyze_node(
        self,
        node_id: str,
        node_data: Dict[str, Any],
        graph: nx.DiGraph,
        call_graph_generator: Any,
    ) -> List[Dict[str, Any]]:
        """
        Analyzes a single node (function/method) using a ReAct loop.

        Args:
            node_id (str): The ID of the node to analyze.
            node_data (Dict[str, Any]): Attributes of the node from the graph.
            graph (nx.DiGraph): The entire call graph.
            call_graph_generator (Any): The call graph generator object, used to retrieve code.

        Returns:
            List[Dict[str, Any]]: A list of vulnerability findings found during the analysis.
        """
        logger.info(f"Starting ReAct analysis for node: {node_id}")
        node_file = node_data.get("file", "unknown")
        code_range = node_data.get("code_range", {})
        start_info = code_range.get("start", {})
        start_line = start_info.get("line")

        original_code = self.get_function_code(node_id, call_graph_generator)

        history = []
        findings = []
        final_i = -1

        for i in range(self.react_max_iterations):
            final_i = i
            logger.debug(
                f"ReAct Iteration {i+1}/{self.react_max_iterations} for {node_id}"
            )

            history_str = "\n".join(history)
            prompt = REACT_VULN_ANALYSIS_PROMPT_TEMPLATE.format(
                node_id=node_id,
                node_file=node_file,
                history=history_str if history else "No history yet.",
            )

            try:
                if self.model.model_name != "dummy-model":
                    logger.debug(
                        f"Waiting 4s before LLM call (model: {self.model.model_name}) to respect rate limits..."
                    )
                    time.sleep(4)
                response = self.model.generate(prompt)
                if not response:
                    logger.error(
                        f"LLM returned empty response for {node_id}. Aborting ReAct loop."
                    )
                    history.append(
                        "Observation: LLM returned empty response. Aborting."
                    )
                    break
            except Exception as e:
                logger.error(
                    f"LLM generation failed during ReAct loop for {node_id}: {e}",
                    exc_info=True,
                )
                history.append(f"Observation: LLM generation error: {e}. Aborting.")
                break

            tool_name, raw_args_str, args, thought = (
                self._extract_action_and_thought_from_response(response)
            )

            history.append(f"Thought: {thought}")

            if not tool_name:
                observation = f'Error: Could not parse a valid Action from your previous response. Please provide your action in JSON format within a code block:\n```json\n{{\n  "action": "tool_name",\n  "arguments": {{\n    "param1": "value1"\n  }}\n}}\n```'
                history.append(f"Action: Invalid or missing action in response.")
                history.append(f"Observation: {observation}")
                continue

            action_log_str = (
                f"{tool_name}({raw_args_str if raw_args_str is not None else ''})"
            )
            history.append(f"Action: {action_log_str}")

            if args is None:
                observation = f'Error: Failed to parse arguments for tool \'{tool_name}\'. Please format your action as a JSON object in a code block:\n```json\n{{\n  "action": "{tool_name}",\n  "arguments": {{\n    "param1": "value1",\n    "param2": "value2"\n  }}\n}}\n```'
                history.append(f"Observation: {observation}")
                logger.error(
                    f"ReAct Observation (Critical Arg Parse Error): {observation} for tool {tool_name} with raw_args '{raw_args_str}'"
                )
                continue

            logger.debug(f"ReAct Parsed Action: {tool_name}, Parsed Args: {args}")

            observation = ""
            action_executed = False
            if tool_name == "get_code":
                target_node = args.get("node_id")
                if target_node:
                    observation = self._tool_get_code(target_node, call_graph_generator)
                    action_executed = True
                else:
                    observation = "Error: Missing 'node_id' argument for get_code."
            elif tool_name == "get_callers":
                target_node = args.get("node_id")
                if target_node:
                    observation = self._tool_get_callers(target_node, graph)
                    action_executed = True
                else:
                    observation = "Error: Missing 'node_id' argument for get_callers."
            elif tool_name == "get_callees":
                target_node = args.get("node_id")
                if target_node:
                    observation = self._tool_get_callees(target_node, graph)
                    action_executed = True
                else:
                    observation = "Error: Missing 'node_id' argument for get_callees."
            elif tool_name == "lookup_graph_node":
                target_node = args.get("node_id")
                if target_node:
                    observation = self._tool_lookup_graph_node(target_node, graph)
                    action_executed = True
                else:
                    observation = (
                        "Error: Missing 'node_id' argument for lookup_graph_node."
                    )
            elif tool_name == "finish":
                vuln_type = args.get("vulnerability_type")
                description = args.get("description")
                severity = args.get("severity")
                if vuln_type and description and severity:
                    logger.info(
                        f"ReAct analysis for {node_id} finished: Vulnerability found."
                    )
                    findings.append(
                        {
                            "scanner": "llm-analyzer-react",
                            "file": node_file,
                            "line": start_line,
                            "type": f"llm-{vuln_type.lower().replace(' ', '-')}",
                            "severity": severity.upper(),
                            "confidence": "MEDIUM",
                            "message": description,
                            "code_snippet": (
                                original_code[:200] + "..."
                                if original_code and len(original_code) > 200
                                else original_code
                            )
                            or "",
                            "react_history": "\n".join(history),
                        }
                    )
                    observation = (
                        f"Analysis finished. Vulnerability reported: {vuln_type}"
                    )
                    action_executed = True
                    history.append(f"Observation: {observation}")
                    break
                else:
                    observation = f"Error: Missing required arguments (vulnerability_type, description, severity) for finish action. Got: {args}"
            elif tool_name == "finish_no_finding":
                logger.info(
                    f"ReAct analysis for {node_id} finished: No significant vulnerability found."
                )
                observation = "Analysis finished. No significant vulnerability found."
                action_executed = True
                history.append(f"Observation: {observation}")
                break
            else:
                observation = f"Error: Unknown tool '{tool_name}'. Available tools: get_code, get_callers, get_callees, lookup_graph_node, finish, finish_no_finding."

            if not action_executed and not observation.startswith("Error:"):
                logger.warning(
                    f"Tool '{tool_name}' executed but no observation was set and it wasn't an error case."
                )
                observation = (
                    f"Tool {tool_name} executed. State might have changed. What next?"
                )

            max_obs_len = 1000
            if len(observation) > max_obs_len:
                observation = observation[:max_obs_len] + "... (truncated)"

            history.append(f"Observation: {observation}")
            logger.debug(f" ReAct Observation: {observation}")

        if final_i == self.react_max_iterations - 1 and tool_name not in [
            "finish",
            "finish_no_finding",
        ]:
            logger.warning(
                f"ReAct analysis for {node_id} reached max iterations ({self.react_max_iterations}) without a 'finish' or 'finish_no_finding' action."
            )
            history.append(
                "Observation: Reached max iterations without a final decision."
            )

        for finding in findings:
            if "react_history" in finding and finding["react_history"].endswith(
                "... (truncated)"
            ):
                finding["react_history"] = "\n".join(history)

        return findings

    def get_function_code(
        self, node_qname: str, call_graph_generator: Any
    ) -> Optional[str]:
        """
        Retrieves the source code text for a function/method node using the call graph generator's AST nodes.

        Args:
            node_qname (str): The qualified name of the node (function/method).
            call_graph_generator (Any): The call graph generator object expected to have an 'ast_nodes' attribute.

        Returns:
            Optional[str]: The source code as a string, or None if not found or an error occurs.
        """
        if not hasattr(call_graph_generator, "ast_nodes") or not isinstance(
            call_graph_generator.ast_nodes, dict
        ):
            logger.error(
                f"call_graph_generator does not have a valid 'ast_nodes' dictionary attribute."
            )
            return None

        ast_node = call_graph_generator.ast_nodes.get(node_qname)
        if ast_node:
            try:
                return ast_node.text.decode("utf-8", errors="ignore")
            except AttributeError:
                logger.error(
                    f"AST node for {node_qname} does not have a 'text' attribute."
                )
                return None
            except Exception as e:
                logger.error(f"Error decoding AST node text for {node_qname}: {e}")
                return None
        else:
            logger.warning(
                f"Could not find AST node for {node_qname} in call_graph_generator.ast_nodes"
            )
        return None

    def analyze_file(
        self,
        file_path: str,
        file_content: str,
        call_graph: Optional[nx.DiGraph] = None,
        call_graph_generator: Optional[Any] = None,
        business_logic_flaws: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Analyze a file for security vulnerabilities using LLM, focusing on business logic.
        Uses ToT for scenario generation and MCTSr/MCTSrRAG for validation.

        Args:
            file_path (str): Path to the file being analyzed.
            file_content (str): Content of the file.
            call_graph (Optional[nx.DiGraph]): Optional call graph for MCTSr.
            call_graph_generator (Optional[Any]): Optional call graph generator for accessing AST nodes if needed for MCTSr context.
            business_logic_flaws (Optional[List[Dict[str, Any]]]): Optional list of known/potential business logic flaws to check against.

        Returns:
            List[Dict[str, Any]]: A list of validated vulnerabilities (specifically business logic flaws).
        """
        logger.info(f"Analyzing file for business logic vulnerabilities: {file_path}")

        tot_instance = TreeOfThoughts(self.model)

        try:
            from .mctsr_rag import MCTSrRAG

            mctsr_instance = MCTSrRAG(self.model, rag_enabled=True, rag_results=3)
            logger.info("Using MCTSrRAG for enhanced business logic flaw detection")
        except ImportError:
            from .mctsr import MCTSr

            mctsr_instance = MCTSr(self.model)
            logger.warning("MCTSrRAG not available, falling back to base MCTSr")

        code_context_summary = (
            file_content[:5000] if len(file_content) > 5000 else file_content
        )
        entry_point_description = file_path

        if call_graph_generator and not hasattr(call_graph_generator, "ast_nodes"):
            logger.error(f"Call graph generator does not have ast_nodes attribute")
            return []

        try:
            if call_graph is not None:
                mctsr_instance.call_graph = call_graph

            if business_logic_flaws:
                logger.info(
                    f"Checking {len(business_logic_flaws)} business logic flaws against {file_path}"
                )
                prepared_flaws = []
                for flaw in business_logic_flaws:
                    prepared_flaw = {
                        "type": f"Business Logic Flaw: {flaw.get('title', 'Unknown')}",
                        "file": file_path,
                        "line": 1,
                        "attack_scenario": flaw.get("description", "")
                        + "\n\n"
                        + json.dumps(flaw.get("attack_patterns", []), indent=2),
                        "flaw_id": flaw.get("flaw_id", ""),
                        "category": flaw.get("category", ""),
                    }

                    if (
                        hasattr(mctsr_instance, "rag_enabled")
                        and mctsr_instance.rag_enabled
                    ):
                        try:
                            from db.query_business_logic_rag import query_rag

                            query = f"{flaw.get('title', '')} {flaw.get('category', '')} {file_path}"
                            rag_results = query_rag(query, mctsr_instance.rag_results)
                            if rag_results:
                                prepared_flaw["rag_results"] = rag_results
                                logger.info(
                                    f"Retrieved {len(rag_results)} RAG results for {flaw.get('title', '')}"
                                )
                        except Exception as e:
                            logger.warning(f"Error querying RAG database: {e}")

                    prepared_flaws.append(prepared_flaw)

                validated_vulnerabilities = []
                for flaw in prepared_flaws:
                    logger.debug(
                        f"Validating business logic flaw: {flaw.get('type', 'Unknown')}"
                    )
                    is_exploitable, confidence, validation_details = (
                        mctsr_instance.validate(vulnerability=flaw, simulation_count=3)
                    )

                    if is_exploitable and confidence > 0.3:
                        logger.info(
                            f"MCTSr validated business logic flaw: {flaw.get('type')} with confidence {confidence}"
                        )
                        final_vulnerability_report = flaw.copy()
                        final_vulnerability_report["confidence"] = confidence
                        final_vulnerability_report["validation_details_mctsr"] = (
                            validation_details
                        )
                        final_vulnerability_report["exploitable_by_mctsr"] = True
                        final_vulnerability_report["scanner"] = (
                            "llm-analyzer-business-logic"
                        )

                        if (
                            hasattr(mctsr_instance, "rag_enabled")
                            and mctsr_instance.rag_enabled
                        ):
                            final_vulnerability_report["rag_enhanced"] = True
                            if "rag_results_used" in validation_details:
                                final_vulnerability_report["rag_results_used"] = (
                                    validation_details["rag_results_used"]
                                )

                        validated_vulnerabilities.append(final_vulnerability_report)
                    else:
                        logger.debug(
                            f"MCTSr did not validate business logic flaw (or low confidence): {flaw.get('type')}"
                        )

                if validated_vulnerabilities:
                    logger.info(
                        f"Found {len(validated_vulnerabilities)} exploitable business logic vulnerabilities in {file_path}"
                    )
                    return validated_vulnerabilities

            generated_scenarios = tot_instance.explore(
                code_context_summary=code_context_summary,
                entry_point_description=entry_point_description,
                max_depth=3,
                beam_width=3,
            )

            logger.info(
                f"ToT generated {len(generated_scenarios)} potential business logic scenarios for {file_path}"
            )

            validated_vulnerabilities = []
            if not generated_scenarios:
                logger.info(
                    f"No business logic scenarios generated by ToT for {file_path}. Skipping MCTSr validation."
                )
                return []

            for scenario_from_tot in generated_scenarios:
                logger.debug(
                    f"Validating ToT scenario with MCTSr/MCTSrRAG: {scenario_from_tot.get('type', 'Unknown Scenario')}"
                )

                mctsr_input_vuln = scenario_from_tot.copy()

                if (
                    "description" in mctsr_input_vuln
                    and "attack_scenario" not in mctsr_input_vuln
                ):
                    mctsr_input_vuln["attack_scenario"] = mctsr_input_vuln[
                        "description"
                    ]
                if "file" not in mctsr_input_vuln:
                    mctsr_input_vuln["file"] = file_path
                if "line" not in mctsr_input_vuln:
                    mctsr_input_vuln["line"] = 0

                if (
                    hasattr(mctsr_instance, "rag_enabled")
                    and mctsr_instance.rag_enabled
                ):
                    try:
                        from db.query_business_logic_rag import query_rag

                        query = f"{mctsr_input_vuln.get('type', '')} {mctsr_input_vuln.get('attack_scenario', '')[:100]}"
                        rag_results = query_rag(query, mctsr_instance.rag_results)
                        if rag_results:
                            mctsr_input_vuln["rag_results"] = rag_results
                            logger.info(
                                f"Retrieved {len(rag_results)} RAG results for ToT scenario"
                            )
                    except Exception as e:
                        logger.warning(
                            f"Error querying RAG database for ToT scenario: {e}"
                        )

                is_exploitable, confidence, validation_details = (
                    mctsr_instance.validate(
                        vulnerability=mctsr_input_vuln, simulation_count=5
                    )
                )

                if is_exploitable and confidence > 0.3:
                    logger.info(
                        f"MCTSr validated scenario: {mctsr_input_vuln.get('type')} with confidence {confidence}"
                    )
                    final_vulnerability_report = mctsr_input_vuln
                    final_vulnerability_report["confidence"] = confidence
                    final_vulnerability_report["validation_details_mctsr"] = (
                        validation_details
                    )
                    final_vulnerability_report["exploitable_by_mctsr"] = True
                    final_vulnerability_report["scanner"] = "llm-analyzer-tot-mctsr"

                    if (
                        hasattr(mctsr_instance, "rag_enabled")
                        and mctsr_instance.rag_enabled
                    ):
                        final_vulnerability_report["rag_enhanced"] = True
                        if "rag_results_used" in validation_details:
                            final_vulnerability_report["rag_results_used"] = (
                                validation_details["rag_results_used"]
                            )

                    validated_vulnerabilities.append(final_vulnerability_report)
                else:
                    logger.debug(
                        f"MCTSr did not validate scenario (or low confidence): {mctsr_input_vuln.get('type')}"
                    )

            logger.info(
                f"Found {len(validated_vulnerabilities)} exploitable business logic vulnerabilities in {file_path} after ToT/MCTSr."
            )
            return validated_vulnerabilities
        except Exception as e:
            logger.error(
                f"Error during ToT/MCTSr file analysis for {file_path}: {e}",
                exc_info=True,
            )
            return []

    def analyze_code_snippet(
        self, code: str, language: str = "python"
    ) -> List[Dict[str, Any]]:
        """
        Analyze a code snippet for security vulnerabilities using the LLM.

        Args:
            code (str): The code snippet to analyze.
            language (str): The programming language of the snippet.

        Returns:
            List[Dict[str, Any]]: A list of potential vulnerability findings based on LLM's free-form analysis.
        """
        logger.info(f"Analyzing {language} code snippet with LLM")

        prompt = f"Analyze this {language} code snippet for security vulnerabilities:\n\n```\n{code}\n```\n\nList findings simply. If a vulnerability is found, describe it, estimate its severity (LOW, MEDIUM, HIGH, CRITICAL), and suggest a brief fix."
        analysis_text = self.model.generate(prompt)

        vulnerabilities = []
        if analysis_text and "vulnerability" in analysis_text.lower():
            vulnerabilities.append(
                {
                    "type": "llm-snippet-analysis",
                    "message": analysis_text,
                    "severity": "MEDIUM",
                    "exploitable": None,
                    "confidence": 0.5,
                    "technical": False,
                }
            )

        logger.info(
            f"Found {len(vulnerabilities)} potential issues in code snippet based on LLM analysis"
        )
        return vulnerabilities

    def analyze_vulnerabilities(
        self,
        technical_vulnerabilities: List[Dict[str, Any]],
        call_graph: Optional[nx.DiGraph] = None,
    ) -> Dict[str, Any]:
        """
        Analyzes a list of technical vulnerabilities (e.g., from SAST tools) using the LLM
        to provide a summary or potentially more detailed insights.

        Args:
            technical_vulnerabilities (List[Dict[str, Any]]): A list of vulnerability findings from other scanners.
            call_graph (Optional[nx.DiGraph]): The call graph, available for potential context.

        Returns:
            Dict[str, Any]: A dictionary containing 'insights' (potentially augmented findings) and a 'summary'.
        """
        logger.warning(
            "analyze_vulnerabilities is not using the ReAct loop currently. It performs a summary."
        )
        if not technical_vulnerabilities:
            return {
                "insights": [],
                "summary": "No technical vulnerabilities to analyze",
            }

        summary_prompt_list = [
            f"Summarize the main risks from these {len(technical_vulnerabilities)} findings:"
        ]
        for i, vuln in enumerate(technical_vulnerabilities[:5]):
            summary_prompt_list.append(
                f"{i+1}. Type: {vuln.get('type','N/A')}, File: {vuln.get('filename', 'N/A')}:{vuln.get('line_number', 'N/A')}, Message: {vuln.get('message','N/A')[:100]}..."
            )
        summary_prompt = "\n".join(summary_prompt_list)

        summary = (
            self.model.generate(summary_prompt)
            or "Summary generation failed or no risks identified by LLM."
        )

        parsed_insights = self._parse_vulnerability_analysis(
            summary, technical_vulnerabilities
        )

        return {
            "insights": parsed_insights or technical_vulnerabilities,
            "summary": summary,
        }

    def _parse_vulnerability_analysis(
        self, llm_full_analysis_text: str, original_findings: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Helper to parse detailed LLM analysis of technical findings.
        Note: This is a placeholder as current analyze_vulnerabilities only provides a summary.
        If the LLM output structure for per-finding analysis becomes defined, this function should parse it.

        Args:
            llm_full_analysis_text (str): The complete text response from the LLM's detailed analysis.
            original_findings (List[Dict[str, Any]]): The list of original findings that were analyzed.

        Returns:
            List[Dict[str, Any]]: A list of potentially augmented vulnerability findings.
        """
        logger.warning(
            "_parse_vulnerability_analysis is a basic parser for a hypothetical detailed LLM review."
        )
        return original_findings

    def _detect_language(self, file_path: str) -> str:
        """
        Detect the programming language from a file path's extension.

        Args:
            file_path (str): The path to the file.

        Returns:
            str: The detected language name (lowercase) or 'unknown'.
        """
        _, ext = os.path.splitext(file_path)
        ext = ext.lower()
        lang_map = {
            ".py": "python",
            ".js": "javascript",
            ".jsx": "javascript",
            ".ts": "typescript",
            ".tsx": "typescript",
            ".html": "html",
            ".htm": "html",
            ".css": "css",
            ".java": "java",
            ".go": "go",
            ".rb": "ruby",
            ".php": "php",
            ".c": "c",
            ".cpp": "cpp",
            ".h": "c",
            ".hpp": "cpp",
        }
        return lang_map.get(ext, "unknown")


if __name__ == "__main__":
    logging.basicConfig(level=logging.DEBUG)

    api_key_to_use = os.environ.get("YOUR_LLM_API_KEY_ENV_VAR")
    model_to_use = "gemini-pro"

    if not api_key_to_use:
        logger.warning(
            "API key not found in environment. Using DUMMY_KEY and dummy-model."
        )
        api_key_to_use = "DUMMY_KEY_FOR_TESTING_ONLY"
        model_to_use = "dummy-model"

    mock_config = {"llm_model": model_to_use, "react_max_iterations": 3}

    try:
        analyzer = LLMAnalyzer(api_key=api_key_to_use, config=mock_config)

        mock_sast_vulnerabilities = [
            {
                "filename": "app/routes.py",
                "line_number": 42,
                "type": "sql-injection",
                "message": "Use of insecure SQL query.",
                "severity": "HIGH",
                "code_snippet": 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
            },
            {
                "filename": "templates/user_profile.html",
                "line_number": 15,
                "type": "xss",
                "message": "Potential XSS vulnerability.",
                "severity": "MEDIUM",
                "code_snippet": "<div>{{ user_input | safe }}</div>",
            },
        ]

        if analyzer.model:
            print("\n--- Testing analyze_vulnerabilities (SAST summary) ---")
            sast_analysis = analyzer.analyze_vulnerabilities(mock_sast_vulnerabilities)
            print("LLM Analysis of SAST Findings Results:")
            print(json.dumps(sast_analysis, indent=2))

            print("\n--- Testing analyze_code_snippet ---")
            test_snippet = "def get_user_data(request):\n    user_id = request.GET.get('id')\n    return db.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")"
            snippet_analysis = analyzer.analyze_code_snippet(
                test_snippet, language="python"
            )
            print("LLM Snippet Analysis Results:")
            print(json.dumps(snippet_analysis, indent=2))

            print("\n--- Testing analyze_node (ReAct loop) ---")

            mock_graph = nx.DiGraph()
            mock_graph.add_node(
                "test_app.views.user_detail",
                file="app/views.py",
                type="function",
                code_range={"start": {"line": 10}},
            )
            mock_graph.add_node(
                "test_app.utils.get_user", file="app/utils.py", type="function"
            )
            mock_graph.add_edge("test_app.views.user_detail", "test_app.utils.get_user")

            class MockCallGraphGenerator:
                def __init__(self):
                    class MockAstNode:
                        def __init__(self, text_content):
                            self.text = text_content.encode("utf-8")

                    self.ast_nodes = {
                        "test_app.views.user_detail": MockAstNode(
                            "def user_detail(request, user_id):\n"
                            "    # Potentially unsafe if user_id is directly used in a query\n"
                            "    user = get_user(user_id)\n"
                            "    if not user.is_admin and user.id != request.current_user.id:\n"
                            "        return HttpResponseForbidden('Not allowed')\n"
                            "    return render(request, 'profile.html', {'user': user})"
                        ),
                        "test_app.utils.get_user": MockAstNode(
                            "def get_user(user_id):\n"
                            "    # Assume this function might fetch from DB\n"
                            "    # If user_id is not sanitized, it's a risk\n"
                            "    # For testing, let's say it's vulnerable to SQLi if not handled by caller\n"
                            "    return query_db(f\"SELECT * FROM users WHERE id = '{user_id}'\")"
                        ),
                    }

            mock_cg_generator = MockCallGraphGenerator()
            node_to_analyze_id = "test_app.views.user_detail"
            node_to_analyze_data = mock_graph.nodes[node_to_analyze_id]

            if model_to_use == "dummy-model":
                logger.info(
                    "Using dummy model for ReAct test. Expecting predefined responses."
                )

            react_findings = analyzer.analyze_node(
                node_to_analyze_id, node_to_analyze_data, mock_graph, mock_cg_generator
            )
            print("ReAct Node Analysis Findings:")
            print(json.dumps(react_findings, indent=2))

        else:
            print(
                "\nLLM Analyzer's model could not be initialized (likely an issue with LLMModel or API key)."
            )

    except Exception as e:
        logger.error(
            f"An error occurred during LLMAnalyzer setup or example execution: {e}",
            exc_info=True,
        )
        print(f"\nLLM Analyzer example failed: {e}")
