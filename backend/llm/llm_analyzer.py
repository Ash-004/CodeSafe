"""
Module for analyzing code using Large Language Models (LLMs) to detect complex security vulnerabilities.
"""

import logging
import os
import re # Added for parsing ReAct output
import json # Added for parsing tool args
import time # Add import for time.sleep
from typing import List, Dict, Any, Optional, Tuple
import networkx as nx

from .models import LLMModel
from .tot import TreeOfThoughts # Keep commented if primarily using ReAct path
from .mctsr import MCTSr # Keep commented if primarily using ReAct path
# Changed wildcard import to a qualified import or specific imports if known.
# If vp_prompts are not used by ToT/MCTSr or other methods, this import could be removed.
from .prompts import vulnerability_prompts as vp_prompts # Renamed for clarity

logger = logging.getLogger(__name__)

# ReAct Prompt Template (defined here for now)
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
""" # LLM continues from here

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
        self.react_max_iterations = self.config.get("react_max_iterations", 5) # Limit ReAct loops
        
        # Initialize model
        model_name = self.config.get("llm_model", "gemini-pro") # Default if not in config
        
        try:
            self.model = LLMModel(model_name=model_name, api_key=api_key)
        except ImportError as e:
            logger.error(f"Failed to import LLM dependencies: {e}")
            raise RuntimeError(f"Failed to import LLM dependencies: {e}") from e
        except Exception as e:
            logger.error(f"Error initializing LLMModel: {e}", exc_info=True)
            raise
        
        # Initialize ToT and MCTSr (can be used by ReAct agent later if needed, or by analyze_file)
        # These are lazily imported in methods that use them if not initialized here.
        # from .tot import TreeOfThoughts
        # from .mctsr import MCTSr
        # self.tot = TreeOfThoughts(self.model)
        # self.mctsr = MCTSr(self.model)
        
        logger.info(f"LLMAnalyzer initialized with model: {model_name}")
    
    # --- ReAct Tool Implementations --- 
    
    def _tool_get_code(self, node_id: str, call_graph_generator: Any) -> str: # Type hint Any for call_graph_generator
        logger.debug(f"ReAct Tool: get_code called for {node_id}")
        code = self.get_function_code(node_id, call_graph_generator)
        return code or f"Error: Could not retrieve code for node '{node_id}'."
    
    def _tool_get_callers(self, node_id: str, graph: nx.DiGraph) -> str:
        logger.debug(f"ReAct Tool: get_callers called for {node_id}")
        if node_id not in graph:
            return f"Error: Node '{node_id}' not found in the graph."
        callers = list(graph.predecessors(node_id))
        if not callers:
            return f"Node '{node_id}' has no callers in the graph."
        return f"Callers of '{node_id}': {', '.join(callers)}"
    
    def _tool_get_callees(self, node_id: str, graph: nx.DiGraph) -> str:
        logger.debug(f"ReAct Tool: get_callees called for {node_id}")
        if node_id not in graph:
            return f"Error: Node '{node_id}' not found in the graph."
        callees = list(graph.successors(node_id))
        if not callees:
            return f"Node '{node_id}' calls no other nodes in the graph."
        return f"Node '{node_id}' calls: {', '.join(callees)}"
    
    def _tool_lookup_graph_node(self, node_id: str, graph: nx.DiGraph) -> str:
        logger.debug(f"ReAct Tool: lookup_graph_node called for {node_id}")
        if node_id not in graph:
            return f"Error: Node '{node_id}' not found in the graph."
        # Exclude potentially large/complex attributes like AST object itself
        data_str = {k: v for k, v in graph.nodes[node_id].items() if k not in ['ast']} 
        return f"Attributes for node '{node_id}': {json.dumps(data_str, indent=2, default=str)}"
    
    # --- ReAct Core Logic --- 
    
    # TODO: Consider improving the parsing approach:
    # 1. Modify the prompt to request a specific JSON format for actions instead of free-text
    # 2. Use a more structured format like: {"action": "tool_name", "arguments": {"arg1": "value1"}}
    # 3. Have dedicated parsing for this JSON structure using json.loads() instead of regex
    # 4. Include fallback regex parsing only if JSON parsing fails
    # This would make parsing more reliable while keeping flexibility for LLM responses.

    def _parse_arguments_from_string(self, tool_name: str, args_str: str) -> Optional[Dict[str, Any]]:
        """Parses the arguments string for a given tool action."""
        args: Dict[str, Any] = {}
        if not args_str: # No arguments provided
            return args

        try:
            # Primary, stricter regex for well-formed key="value" or key='value' pairs
            arg_parts = re.findall(r'(\w+)\s*=\s*("[^"\\]*(?:\\.[^"\\]*)*"|\'[^\'\\]*(?:\\.[^\'\\]*)*\')', args_str)
            if arg_parts: # If primary regex found matches
                for key, quoted_value in arg_parts:
                    if quoted_value.startswith('"') and quoted_value.endswith('"'):
                        value = quoted_value[1:-1]
                    elif quoted_value.startswith("'") and quoted_value.endswith("'"):
                        value = quoted_value[1:-1]
                    else: 
                        value = quoted_value # Should not happen if regex matches correctly

                    value = value.replace('\\"', '"').replace("\\'", "'").replace('\\n', '\n').replace('\\\\', '\\')
                    args[key.strip()] = value
                logger.debug(f"Parsed arguments for {tool_name} using primary regex: {args}")
                return args
            
            if not args and args_str:
                 logger.warning(f"Primary argument regex found no key=\"value\" pairs in '{args_str}' for tool '{tool_name}'. Relying on fallbacks or returning empty args.")

        except Exception as e:
            logger.error(f"Error during primary argument parsing for '{tool_name}' with args '{args_str}': {e}")

        if tool_name == 'finish' and ('description=' in args_str or 'severity=' in args_str or 'vulnerability_type=' in args_str):
            logger.debug(f"Attempting fallback parsing for '{tool_name}' action with args: {args_str}")
            try:
                desc_match = re.search(r'description\s*=\s*"(.*?)(?:"|(?=,\s*\w+=)|$)', args_str, re.DOTALL | re.IGNORECASE)
                sev_match = re.search(r'severity\s*=\s*"(.*?)(?:"|(?=,\s*\w+=)|$)', args_str, re.DOTALL | re.IGNORECASE)
                type_match = re.search(r'vulnerability_type\s*=\s*"(.*?)(?:"|(?=,\s*\w+=)|$)', args_str, re.DOTALL | re.IGNORECASE)
                
                parsed_successfully = False
                current_args = {} # Use a temporary dict for fallback
                if desc_match and desc_match.group(1) is not None:
                    current_args['description'] = desc_match.group(1).strip().replace('\\"', '"').replace("\\'", "'").replace('\\n', '\n')
                    parsed_successfully = True
                if sev_match and sev_match.group(1) is not None:
                    current_args['severity'] = sev_match.group(1).strip().upper()
                    parsed_successfully = True
                if type_match and type_match.group(1) is not None:
                    current_args['vulnerability_type'] = type_match.group(1).strip().replace('\\"', '"').replace("\\'", "'").replace('\\n', '\n')
                    parsed_successfully = True

                if parsed_successfully:
                    logger.warning(f"Used fallback parsing for '{tool_name}' action. Parsed: {current_args}")
                    return current_args # Return the successfully parsed args from fallback
                else:
                    logger.error(f"Fallback parsing failed to extract any arguments for '{tool_name}' from '{args_str}'")
                    return None 
            except Exception as fallback_e:
                logger.error(f"Fallback parsing for '{tool_name}' itself raised an exception: {fallback_e}")
                return None 

        if not args and args_str: 
             logger.error(f"Could not parse arguments for tool '{tool_name}' from string: '{args_str}'. Returning None.")
             return None
        
        return args 

    def _extract_action_and_thought_from_response(self, response: str) -> Tuple[Optional[str], Optional[str], Optional[Dict[str, Any]], str]:
        """
        Parses the LLM response to extract the thought, Action tool name, raw arguments string, and parsed arguments.
        First tries JSON parsing for the action object, then falls back to regex-based parsing.
        """
        action_keyword_pattern = r"\**Action\**:" 
        # Match JSON in triple backtick code blocks after "Action:" with optional "json" language identifier
        code_block_pattern = r"```(?:json)?\s*([\s\S]*?)```"
        # Match any JSON object directly after "Action:" without code blocks
        json_pattern = r'\s*({[\s\S]*})'
        
        # Try to find an Action section first
        last_action_match = None
        for match in re.finditer(action_keyword_pattern, response, re.IGNORECASE):
            last_action_match = match
            
        if not last_action_match:
            thought = response.strip()
            return None, None, None, thought

        thought = response[:last_action_match.start()].strip()
        action_section = response[last_action_match.end():].strip() 
        
        # First try to extract from code blocks with triple backticks
        code_block_match = re.search(code_block_pattern, action_section)
        if code_block_match:
            json_str = code_block_match.group(1).strip()
            try:
                # Parse the JSON action object
                action_obj = json.loads(json_str)
                if isinstance(action_obj, dict) and "action" in action_obj:
                    tool_name = action_obj.get("action")
                    # Get arguments or empty dict
                    parsed_args = action_obj.get("arguments", {})
                    # Convert args dict to string for legacy compatibility
                    raw_args_str = json.dumps(parsed_args)
                    logger.debug(f"Successfully parsed JSON action from code block: {tool_name}, args: {parsed_args}")
                    return tool_name, raw_args_str, parsed_args, thought
            except json.JSONDecodeError as e:
                logger.warning(f"Found JSON-like code block but failed to parse it: {e}. Block: {json_str[:100]}...")
                # Continue to next parsing method
        
        # Try direct JSON parsing if no code blocks were found or parsing failed
        json_match = re.match(json_pattern, action_section)
        if json_match:
            json_str = json_match.group(1).strip()
            try:
                # Parse the JSON action object
                action_obj = json.loads(json_str)
                if isinstance(action_obj, dict) and "action" in action_obj:
                    tool_name = action_obj.get("action")
                    # Get arguments or empty dict
                    parsed_args = action_obj.get("arguments", {})
                    # Convert args dict to string for legacy compatibility
                    raw_args_str = json.dumps(parsed_args)
                    logger.debug(f"Successfully parsed JSON action: {tool_name}, args: {parsed_args}")
                    return tool_name, raw_args_str, parsed_args, thought
            except json.JSONDecodeError as e:
                logger.warning(f"Found JSON-like block but failed to parse it: {e}. Block: {json_str[:100]}...")
                # Fall back to the original regex parsing
        
        # Fall back to the original regex parsing approach
        tool_pattern_match = re.match(r"\s*([a-zA-Z_][\w_]*)\s*\((.*)\)\s*", action_section, re.DOTALL)
        
        tool_name = None
        raw_args_str = "" 
        
        if tool_pattern_match:
            tool_name = tool_pattern_match.group(1).strip()
            raw_args_str = tool_pattern_match.group(2).strip() 
        else:
            tool_pattern_no_args_match = re.match(r"\s*([a-zA-Z_][\w_]*)\s*\(\s*\)\s*", action_section)
            if tool_pattern_no_args_match:
                tool_name = tool_pattern_no_args_match.group(1).strip()
                raw_args_str = "" 
            else:
                logger.warning(f"Could not parse tool name or arguments from action section: '{action_section[:100]}...'. Falling back to old format.")
                # One more attempt with old format - try to extract a tool name directly from the text
                tool_match = re.search(r'["\']?action["\']?\s*:\s*["\']?([a-zA-Z_][\w_]*)["\']?', action_section)
                if tool_match:
                    tool_name = tool_match.group(1).strip()
                    # Try to infer arguments
                    args_match = re.search(r'["\']?arguments["\']?\s*:\s*{(.*)}', action_section, re.DOTALL)
                    raw_args_str = args_match.group(1).strip() if args_match else ""
                    
                    # Try to create a dict of args
                    arg_dict = {}
                    if raw_args_str:
                        # Very simple arg parser for key:value pairs inside JSON
                        arg_pairs = re.findall(r'["\']?([a-zA-Z_][\w_]*)["\']?\s*:\s*["\']?(.*?)["\']?\s*(?:,|$)', raw_args_str)
                        for key, value in arg_pairs:
                            arg_dict[key.strip()] = value.strip().strip('\'"')
                    
                    # If we managed to extract a tool name, return it with whatever args we found
                    if tool_name:
                        return tool_name, json.dumps(arg_dict), arg_dict, thought
                
                logger.warning(f"All parsing attempts failed for action section: '{action_section[:100]}...'")
                return None, None, None, thought

        if not tool_name: 
            logger.warning(f"Tool name could not be extracted from action section: '{action_section[:100]}...'")
            return None, None, None, thought

        # logger.debug(f"Extracted Tool: '{tool_name}', Raw Args: '{raw_args_str}', Thought: '{thought}'") # Thought can be long
        logger.debug(f"Extracted Tool: '{tool_name}', Raw Args: '{raw_args_str}'")
        
        parsed_args = self._parse_arguments_from_string(tool_name, raw_args_str)
        
        if parsed_args is None:
             logger.error(f"Critical failure parsing arguments for tool '{tool_name}' from '{raw_args_str}'. Thought: '{thought}'")
             return tool_name, raw_args_str, None, thought 

        return tool_name, raw_args_str, parsed_args, thought

    def analyze_node(self, node_id: str, node_data: Dict[str, Any], graph: nx.DiGraph, call_graph_generator: Any) -> List[Dict[str, Any]]:
        """
        Analyzes a single node using a ReAct loop.
        """
        logger.info(f"Starting ReAct analysis for node: {node_id}")
        node_file = node_data.get('file', 'unknown')
        # Ensure 'code_range' and its nested keys exist before trying to access 'line'
        code_range = node_data.get('code_range', {})
        start_info = code_range.get('start', {})
        start_line = start_info.get('line') # Will be None if any part of the path is missing

        original_code = self.get_function_code(node_id, call_graph_generator) 

        history = []
        findings = []
        final_i = -1 # To track if loop completed or maxed out

        for i in range(self.react_max_iterations):
            final_i = i
            logger.debug(f"ReAct Iteration {i+1}/{self.react_max_iterations} for {node_id}")
            
            history_str = "\n".join(history)
            prompt = REACT_VULN_ANALYSIS_PROMPT_TEMPLATE.format(
                node_id=node_id,
                node_file=node_file,
                history=history_str if history else "No history yet."
            )

            try:
                # --- Add delay to avoid hitting free tier rate limits ---
                # Consider making this configurable or more sophisticated for production
                if self.model.model_name != "dummy-model": # No need to sleep for dummy model
                    logger.debug(f"Waiting 4s before LLM call (model: {self.model.model_name}) to respect rate limits...")
                    time.sleep(4) 
                # --------------------------------------------------------- 
                response = self.model.generate(prompt)
                if not response:
                    logger.error(f"LLM returned empty response for {node_id}. Aborting ReAct loop.")
                    history.append("Observation: LLM returned empty response. Aborting.")
                    break
            except Exception as e:
                logger.error(f"LLM generation failed during ReAct loop for {node_id}: {e}", exc_info=True)
                history.append(f"Observation: LLM generation error: {e}. Aborting.")
                break 
                
            # Use the new parsing method
            tool_name, raw_args_str, args, thought = self._extract_action_and_thought_from_response(response)
            
            history.append(f"Thought: {thought}") 
            
            if not tool_name:
                observation = f"Error: Could not parse a valid Action from your previous response. Please provide your action in JSON format within a code block:\n```json\n{{\n  \"action\": \"tool_name\",\n  \"arguments\": {{\n    \"param1\": \"value1\"\n  }}\n}}\n```"
                history.append(f"Action: Invalid or missing action in response.") 
                history.append(f"Observation: {observation}")
                continue 
            
            action_log_str = f"{tool_name}({raw_args_str if raw_args_str is not None else ''})"
            history.append(f"Action: {action_log_str}")

            if args is None: 
                observation = f"Error: Failed to parse arguments for tool '{tool_name}'. Please format your action as a JSON object in a code block:\n```json\n{{\n  \"action\": \"{tool_name}\",\n  \"arguments\": {{\n    \"param1\": \"value1\",\n    \"param2\": \"value2\"\n  }}\n}}\n```"
                history.append(f"Observation: {observation}")
                logger.error(f"ReAct Observation (Critical Arg Parse Error): {observation} for tool {tool_name} with raw_args '{raw_args_str}'")
                continue
            
            logger.debug(f"ReAct Parsed Action: {tool_name}, Parsed Args: {args}")

            observation = ""
            action_executed = False
            if tool_name == "get_code":
                target_node = args.get('node_id')
                if target_node:
                    observation = self._tool_get_code(target_node, call_graph_generator)
                    action_executed = True
                else:
                    observation = "Error: Missing 'node_id' argument for get_code."
            elif tool_name == "get_callers":
                target_node = args.get('node_id')
                if target_node:
                    observation = self._tool_get_callers(target_node, graph)
                    action_executed = True
                else:
                    observation = "Error: Missing 'node_id' argument for get_callers."
            elif tool_name == "get_callees":
                target_node = args.get('node_id')
                if target_node:
                    observation = self._tool_get_callees(target_node, graph)
                    action_executed = True
                else:
                    observation = "Error: Missing 'node_id' argument for get_callees."
            elif tool_name == "lookup_graph_node":
                target_node = args.get('node_id')
                if target_node:
                    observation = self._tool_lookup_graph_node(target_node, graph)
                    action_executed = True
                else:
                    observation = "Error: Missing 'node_id' argument for lookup_graph_node."
            elif tool_name == "finish":
                vuln_type = args.get('vulnerability_type')
                description = args.get('description')
                severity = args.get('severity')
                if vuln_type and description and severity:
                    logger.info(f"ReAct analysis for {node_id} finished: Vulnerability found.")
                    findings.append({
                         'scanner': 'llm-analyzer-react',
                         'file': node_file,
                         'line': start_line, 
                         'type': f"llm-{vuln_type.lower().replace(' ', '-')}",
                         'severity': severity.upper(),
                         'confidence': 'MEDIUM', 
                         'message': description,
                         'code_snippet': (original_code[:200] + '...' if original_code and len(original_code) > 200 else original_code) or "",
                         'react_history': "\n".join(history) # Appended later after this observation
                     })
                    observation = f"Analysis finished. Vulnerability reported: {vuln_type}"
                    action_executed = True
                    history.append(f"Observation: {observation}") # Add observation before break
                    break 
                else:
                    observation = f"Error: Missing required arguments (vulnerability_type, description, severity) for finish action. Got: {args}"
            elif tool_name == "finish_no_finding":
                 logger.info(f"ReAct analysis for {node_id} finished: No significant vulnerability found.")
                 observation = "Analysis finished. No significant vulnerability found."
                 action_executed = True
                 history.append(f"Observation: {observation}") # Add observation before break
                 break 
            else:
                observation = f"Error: Unknown tool '{tool_name}'. Available tools: get_code, get_callers, get_callees, lookup_graph_node, finish, finish_no_finding."
            
            if not action_executed and not observation.startswith("Error:"):
                 # This case should ideally not be hit if all tools set observation or are erroring.
                 logger.warning(f"Tool '{tool_name}' executed but no observation was set and it wasn't an error case.")
                 observation = f"Tool {tool_name} executed. State might have changed. What next?"


            max_obs_len = 1000
            if len(observation) > max_obs_len:
                observation = observation[:max_obs_len] + "... (truncated)" 
                
            history.append(f"Observation: {observation}")
            logger.debug(f" ReAct Observation: {observation}")

        if final_i == self.react_max_iterations - 1 and tool_name not in ["finish", "finish_no_finding"]:
             logger.warning(f"ReAct analysis for {node_id} reached max iterations ({self.react_max_iterations}) without a 'finish' or 'finish_no_finding' action.")
             # Optionally, append a note to history or findings about maxing out.
             history.append("Observation: Reached max iterations without a final decision.")
             # If findings were made before maxing out, they are kept.
             # If no findings, this means the analysis is inconclusive within the iteration limit.

        # Update react_history for any findings made in the last step if loop broke
        for finding in findings:
            if 'react_history' in finding and finding['react_history'].endswith("... (truncated)"): # Placeholder
                finding['react_history'] = "\n".join(history)


        return findings

    def get_function_code(self, node_qname: str, call_graph_generator: Any) -> Optional[str]:
         """Retrieves the source code text for a function/method node."""
         # Assuming call_graph_generator has an 'ast_nodes' attribute (dict-like)
         if not hasattr(call_graph_generator, 'ast_nodes') or not isinstance(call_graph_generator.ast_nodes, dict):
             logger.error(f"call_graph_generator does not have a valid 'ast_nodes' dictionary attribute.")
             return None
             
         ast_node = call_graph_generator.ast_nodes.get(node_qname)
         if ast_node:
             try:
                 # tree-sitter node text is bytes
                 return ast_node.text.decode('utf-8', errors='ignore')
             except AttributeError:
                  logger.error(f"AST node for {node_qname} does not have a 'text' attribute.")
                  return None
             except Exception as e:
                  logger.error(f"Error decoding AST node text for {node_qname}: {e}")
                  return None
         else:
              logger.warning(f"Could not find AST node for {node_qname} in call_graph_generator.ast_nodes")
         return None

    def analyze_file(self, file_path: str, file_content: str, 
                   call_graph: Optional[nx.DiGraph] = None, # call_graph is available if needed by MCTSr later
                   call_graph_generator: Optional[Any] = None) -> List[Dict[str, Any]]: # For getting broader context if needed
        """
        Analyze a file for security vulnerabilities using LLM, focusing on ToT for business logic.
        NOTE: This path is NOT the primary one used by temp_analyze_django.py currently for ReAct.
        This is intended to be the entry point for ToT -> MCTSr based analysis.
        """
        logger.info(f"Analyzing file with ToT for Business Logic: {file_path}")
        
        try:
            # Imports are at class level now or assumed to be handled by __init__ if needed
            # from .tot import TreeOfThoughts 
            # from .mctsr import MCTSr
            # Ensure they are available via self.tot and self.mctsr if initialized in __init__
            # For now, we instantiate them here directly.
            tot_instance = TreeOfThoughts(self.model)
            mctsr_instance = MCTSr(self.model)
        except ImportError as e:
            logger.error(f"TreeOfThoughts or MCTSr modules not found or could not be imported: {e}")
            return []
        except AttributeError as e: # If self.model is not available, for example
            logger.error(f"Failed to initialize ToT/MCTSr, possibly due to model issue: {e}")
            return []

        code_context_summary = file_content 
        entry_point_description = file_path 

        try:
            if call_graph is not None:
                 mctsr_instance.call_graph = call_graph

            generated_scenarios = tot_instance.explore(
                code_context_summary=code_context_summary,
                entry_point_description=entry_point_description,
                max_depth=3, 
                beam_width=3  
            )
            
            logger.info(f"ToT generated {len(generated_scenarios)} potential business logic scenarios for {file_path}")
            
            validated_vulnerabilities = []
            if not generated_scenarios:
                logger.info(f"No business logic scenarios generated by ToT for {file_path}. Skipping MCTSr validation.")
                return []

            for scenario_from_tot in generated_scenarios:
                logger.debug(f"Validating ToT scenario with MCTSr: {scenario_from_tot.get('type', 'Unknown Scenario')}")
                
                mctsr_input_vuln = scenario_from_tot.copy()
                
                if 'description' in mctsr_input_vuln and 'attack_scenario' not in mctsr_input_vuln:
                    mctsr_input_vuln['attack_scenario'] = mctsr_input_vuln['description']
                if 'file' not in mctsr_input_vuln:
                     mctsr_input_vuln['file'] = file_path 
                if 'line' not in mctsr_input_vuln:
                     mctsr_input_vuln['line'] = 0 

                is_exploitable, confidence, validation_details = mctsr_instance.validate(
                    vulnerability=mctsr_input_vuln, 
                    simulation_count=5 
                )
                
                if is_exploitable and confidence > 0.3:
                    logger.info(f"MCTSr validated scenario: {mctsr_input_vuln.get('type')} with confidence {confidence}")
                    final_vulnerability_report = mctsr_input_vuln
                    final_vulnerability_report['confidence'] = confidence
                    final_vulnerability_report['validation_details_mctsr'] = validation_details
                    final_vulnerability_report['exploitable_by_mctsr'] = True
                    final_vulnerability_report['scanner'] = 'llm-analyzer-tot-mctsr'
                    validated_vulnerabilities.append(final_vulnerability_report)
                else:
                    logger.debug(f"MCTSr did not validate scenario (or low confidence): {mctsr_input_vuln.get('type')}")
            
            logger.info(f"Found {len(validated_vulnerabilities)} exploitable business logic vulnerabilities in {file_path} after ToT/MCTSr.")
            return validated_vulnerabilities
        except Exception as e:
             logger.error(f"Error during ToT/MCTSr file analysis for {file_path}: {e}", exc_info=True)
             return []

    def analyze_code_snippet(self, code: str, language: str = "python") -> List[Dict[str, Any]]:
        """Analyze a code snippet for security vulnerabilities."""
        logger.info(f"Analyzing {language} code snippet with LLM")
        
        prompt = f"Analyze this {language} code snippet for security vulnerabilities:\n\n```\n{code}\n```\n\nList findings simply. If a vulnerability is found, describe it, estimate its severity (LOW, MEDIUM, HIGH, CRITICAL), and suggest a brief fix." 
        analysis_text = self.model.generate(prompt)
        
        vulnerabilities = []
        if analysis_text and "vulnerability" in analysis_text.lower(): # Basic check
            # This parsing is very basic, LLM output structure would need to be more defined for robust parsing
            vulnerabilities.append({
                 'type': 'llm-snippet-analysis',
                 'message': analysis_text, # Contains full LLM response
                 'severity': 'MEDIUM', # Default, LLM might suggest one in text
                 'exploitable': None, # Snippet analysis usually doesn't determine this
                 'confidence': 0.5, # Default
                 'technical': False # Indicates it's an LLM finding, not from a traditional SAST
            })

        logger.info(f"Found {len(vulnerabilities)} potential issues in code snippet based on LLM analysis")
        return vulnerabilities
    
    def analyze_vulnerabilities(self, technical_vulnerabilities: List[Dict[str, Any]],
                              call_graph: Optional[nx.DiGraph] = None) -> Dict[str, Any]:
        """
        Analyze technical vulnerabilities (from SAST tools) using LLM.
        NOTE: This path is NOT the primary one used by temp_analyze_django.py currently.
        """
        logger.warning("analyze_vulnerabilities is not using the ReAct loop currently. It performs a summary.")
        if not technical_vulnerabilities:
            return {'insights': [], 'summary': "No technical vulnerabilities to analyze"}
        
        summary_prompt_list = [f"Summarize the main risks from these {len(technical_vulnerabilities)} findings:"]
        for i, vuln in enumerate(technical_vulnerabilities[:5]): # Summarize top 5 for brevity
             summary_prompt_list.append(f"{i+1}. Type: {vuln.get('type','N/A')}, File: {vuln.get('filename', 'N/A')}:{vuln.get('line_number', 'N/A')}, Message: {vuln.get('message','N/A')[:100]}...")
        summary_prompt = "\n".join(summary_prompt_list)
        
        summary = self.model.generate(summary_prompt) or "Summary generation failed or no risks identified by LLM."
        
        # For now, 'insights' will just be the original findings, possibly augmented later
        # If _parse_vulnerability_analysis were to be used, it would process LLM's detailed review of each
        parsed_insights = self._parse_vulnerability_analysis(summary, technical_vulnerabilities) # Example of how it might be used

        return {
            'insights': parsed_insights or technical_vulnerabilities, # Use parsed if available
            'summary': summary
        }

    def _parse_vulnerability_analysis(self, llm_full_analysis_text: str, 
                                    original_findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
       """
       Helper to parse LLM analysis of technical findings (if analyze_vulnerabilities is used with detailed review).
       This is a placeholder, as analyze_vulnerabilities currently only generates a summary.
       If LLM were to provide structured feedback per finding (e.g., FINDING_1: ...), this would parse it.
       """
       logger.warning("_parse_vulnerability_analysis is a basic parser for a hypothetical detailed LLM review.")
       insights = []
       # This regex assumes LLM might output "FINDING_1:", "FINDING_2:", etc.
       # sections = re.split(r"FINDING_\d+:", llm_full_analysis_text)[1:]
       # For now, as analyze_vulnerabilities provides a summary, we will just attach the summary
       # or return original findings if no structured detail is present.
       
       # If llm_full_analysis_text was a detailed per-finding review:
       # for i, section_text in enumerate(sections):
       #     if i < len(original_findings):
       #         insight = original_findings[i].copy()
       #         # Example parsing (highly dependent on LLM output format)
       #         tp_match = re.search(r"TRUE_POSITIVE:\s*(YES|NO)", section_text, re.IGNORECASE)
       #         exploit_match = re.search(r"EXPLOITABILITY:\s*(HIGH|MEDIUM|LOW)", section_text, re.IGNORECASE)
       #         insight['llm_true_positive'] = tp_match.group(1).upper() == 'YES' if tp_match else None
       #         insight['llm_exploitability'] = exploit_match.group(1).upper() if exploit_match else None
       #         insight['llm_assessment_detail'] = section_text.strip()
       #         insights.append(insight)
       # return insights
       
       # Since current analyze_vulnerabilities only produces a summary, we return originals
       # This function would need significant enhancement if detailed per-finding LLM review is implemented.
       return original_findings


    def _detect_language(self, file_path: str) -> str:
        """Detect the programming language from a file path."""
        _, ext = os.path.splitext(file_path)
        ext = ext.lower()
        lang_map = {
            '.py': 'python', '.js': 'javascript', '.jsx': 'javascript',
            '.ts': 'typescript', '.tsx': 'typescript', '.html': 'html',
            '.htm': 'html', '.css': 'css', '.java': 'java', '.go': 'go',
            '.rb': 'ruby', '.php': 'php', '.c': 'c', '.cpp': 'cpp',
            '.h': 'c', '.hpp': 'cpp'
        }
        return lang_map.get(ext, 'unknown')

# Example Usage (for testing purposes)
if __name__ == '__main__':
    logging.basicConfig(level=logging.DEBUG) # Changed to DEBUG for more verbose testing output
    
    # Get API key from environment or use a DUMMY one for dummy-model
    # Ensure LLMModel is designed to handle a "DUMMY_KEY" or use "dummy-model"
    api_key_to_use = os.environ.get("YOUR_LLM_API_KEY_ENV_VAR") # Replace YOUR_LLM_API_KEY_ENV_VAR
    model_to_use = "gemini-pro" # Or your preferred model

    if not api_key_to_use:
        logger.warning("API key not found in environment. Using DUMMY_KEY and dummy-model.")
        api_key_to_use = "DUMMY_KEY_FOR_TESTING_ONLY" # LLMModel should handle this for dummy-model
        model_to_use = "dummy-model" # LLMModel needs to support this for offline testing
    
    mock_config = {
        "llm_model": model_to_use,
        "react_max_iterations": 3 # Keep low for testing
        # "llm_api_key" is passed directly to constructor now
    }
    
    try:
        analyzer = LLMAnalyzer(api_key=api_key_to_use, config=mock_config)
        
        # Simulate vulnerability data for analyze_vulnerabilities (non-ReAct path)
        mock_sast_vulnerabilities = [
            {
                'filename': 'app/routes.py', 
                'line_number': 42, 
                'type': 'sql-injection', 
                'message': 'Use of insecure SQL query.', 
                'severity': 'HIGH',
                'code_snippet': 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")' 
            },
            {
                'filename': 'templates/user_profile.html', 
                'line_number': 15, 
                'type': 'xss', 
                'message': 'Potential XSS vulnerability.', 
                'severity': 'MEDIUM',
                'code_snippet': '<div>{{ user_input | safe }}</div>' 
            }
        ]
        
        if analyzer.model: # Check if model was initialized
            print("\n--- Testing analyze_vulnerabilities (SAST summary) ---")
            sast_analysis = analyzer.analyze_vulnerabilities(mock_sast_vulnerabilities)
            print("LLM Analysis of SAST Findings Results:")
            print(json.dumps(sast_analysis, indent=2))

            print("\n--- Testing analyze_code_snippet ---")
            test_snippet = "def get_user_data(request):\n    user_id = request.GET.get('id')\n    return db.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")"
            snippet_analysis = analyzer.analyze_code_snippet(test_snippet, language="python")
            print("LLM Snippet Analysis Results:")
            print(json.dumps(snippet_analysis, indent=2))

            # --- Test ReAct analyze_node ---
            # This requires a mock graph and a mock call_graph_generator
            print("\n--- Testing analyze_node (ReAct loop) ---")
            
            # Mocking graph components
            mock_graph = nx.DiGraph()
            mock_graph.add_node("test_app.views.user_detail", file="app/views.py", type="function", code_range={'start': {'line': 10}})
            mock_graph.add_node("test_app.utils.get_user", file="app/utils.py", type="function")
            mock_graph.add_edge("test_app.views.user_detail", "test_app.utils.get_user")

            class MockCallGraphGenerator:
                def __init__(self):
                    class MockAstNode:
                        def __init__(self, text_content):
                            self.text = text_content.encode('utf-8')
                    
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
                        )
                    }
            
            mock_cg_generator = MockCallGraphGenerator()
            node_to_analyze_id = "test_app.views.user_detail"
            node_to_analyze_data = mock_graph.nodes[node_to_analyze_id]

            if model_to_use == "dummy-model":
                logger.info("Using dummy model for ReAct test. Expecting predefined responses.")
                # For dummy model, the LLMModel's generate() method should be pre-programmed
                # to provide a sequence of ReAct steps.
            
            react_findings = analyzer.analyze_node(node_to_analyze_id, node_to_analyze_data, mock_graph, mock_cg_generator)
            print("ReAct Node Analysis Findings:")
            print(json.dumps(react_findings, indent=2))

        else:
            print("\nLLM Analyzer's model could not be initialized (likely an issue with LLMModel or API key).")
            
    except Exception as e:
        logger.error(f"An error occurred during LLMAnalyzer setup or example execution: {e}", exc_info=True)
        print(f"\nLLM Analyzer example failed: {e}")