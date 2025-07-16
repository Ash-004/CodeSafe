import logging
import json
import asyncio
from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional, Union

from backend.llm.utils.json_utils import robust_json_parse

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class BaseAgent(ABC):
    """Base class for all security analysis agents."""
    
    def __init__(self, 
                 llm_client=None, 
                 system_prompt: str = "", 
                 tools: List[Dict[str, Any]] = None,
                 knowledge_base=None,
                 temperature: float = 0.2, 
                 max_tokens: int = 65535):
        """
        Initialize the base agent.
        
        Args:
            llm_client: LLM client for agent reasoning
            system_prompt: System prompt defining agent role and capabilities
            tools: List of tools available to the agent
            knowledge_base: Knowledge base for agent reference
            temperature: Temperature for LLM generation
            max_tokens: Maximum tokens for LLM generation
        """
        self.llm_client = llm_client
        self.system_prompt = system_prompt
        self.tools = tools or []
        self.knowledge_base = knowledge_base
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.conversation_history = []
    
    def add_tool(self, tool: Dict[str, Any]):
        """Add a tool to the agent's toolkit."""
        self.tools.append(tool)
        
    def remove_tool(self, tool_name: str):
        """Remove a tool from the agent's toolkit."""
        self.tools = [tool for tool in self.tools if tool.get("name") != tool_name]
    
    async def async_call_llm(self, messages, temp=None, tokens=None, response_format=None):
        """Asynchronously call the LLM with the given messages."""
        if temp is None:
            temp = self.temperature
        if tokens is None:
            tokens = self.max_tokens

        # Prefer a native async LLM method if the client exposes one.
        if hasattr(self.llm_client, "async_generate_content"):
            return await self.llm_client.async_generate_content(
                messages=messages,
                temperature=temp,
                max_tokens=tokens,
                response_format=response_format,
            )

        # Fallback: run the blocking `_call_llm` in a thread.
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None,
            lambda: self._call_llm(messages, temp=temp, tokens=tokens, response_format=response_format),
        )

    def _call_llm(self, messages, temp=None, tokens=None, response_format=None):
        """
        Call the LLM with the given messages.
        
        Args:
            messages: List of message dictionaries
            temp: Temperature for generation
            tokens: Maximum tokens for generation
            response_format: Format specification for the response
            
        Returns:
            LLM response
        """
        if temp is None:
            temp = self.temperature
        if tokens is None:
            tokens = self.max_tokens
            
        # If we expect JSON, set the response format
        json_response = False
        if response_format is None and any("json" in msg.get("content", "").lower() for msg in messages):
            json_response = True
            response_format = {"type": "json_object"}
            
        try:
            # Check if the client is a VertexAIClient
            if hasattr(self.llm_client, '__class__') and self.llm_client.__class__.__name__ == 'VertexAIClient':
                response = self.llm_client.generate_content(
                    messages=messages,
                    temperature=temp,
                    max_tokens=tokens,
                    response_format=response_format
                )
            else:
                # Assume it's a GeminiClient or similar
                response = self.llm_client.generate_content(
                    messages=messages,
                    temperature=temp,
                    max_output_tokens=tokens,
                    response_format=response_format
                )

            # ------------------------------------------------------------------
            # Post-process the response to ensure we have the COMPLETE text.
            # Some Vertex/Gemini responses return the content split across
            # parts which can lead to truncated JSON when consumers use the
            # `.text` property directly.  We aggregate all parts here once so
            # that downstream parsing logic can rely on `response.text`.
            # ------------------------------------------------------------------
            response_text = ""

            # 1. Prefer an existing .text attribute if it looks non-empty – guard against
            #    Vertex "quick accessor" errors when the response is blocked.
            try:
                if hasattr(response, "text") and isinstance(response.text, str) and response.text.strip():
                    response_text = response.text.strip()
            except Exception as accessor_err:  # pragma: no cover
                logger.debug("[LLM] response.text accessor failed: %s", accessor_err)

            # 2. For Vertex responses – concatenate all parts of the first candidate.
            if (not response_text) and hasattr(response, "candidates") and response.candidates:
                first_candidate = response.candidates[0]
                if getattr(first_candidate, "content", None) and getattr(first_candidate.content, "parts", None):
                    parts = [part.text for part in first_candidate.content.parts if getattr(part, "text", None)]
                    response_text = "".join(parts).strip()

            # 3. Fallback for OpenAI-style responses with `.choices`.
            if (not response_text) and hasattr(response, "choices") and response.choices:
                response_text = response.choices[0].message.content.strip()

            # Attach the aggregated text back onto the response for convenience.
            try:
                setattr(response, "text", response_text)
            except Exception:
                # Some response objects may not allow attribute assignment – in
                # that case we simply ignore, consumers will have to aggregate
                # manually.
                pass

            return response
        except Exception as e:
            logger.error(f"Error calling LLM: {e}")
            # Return a dummy response to avoid breaking the calling code
            class DummyResponse:
                def __init__(self):
                    self.text = "{}"
            return DummyResponse()
    
    def _format_tool_call(self, tool_name: str, **kwargs) -> Dict[str, Any]:
        """Format a tool call for the agent."""
        return {
            "name": tool_name,
            "arguments": kwargs
        }
    
    def _parse_tool_calls(self, response: str) -> List[Dict[str, Any]]:
        """
        Parse tool calls from the LLM response.
        
        Args:
            response: LLM response string
            
        Returns:
            List of parsed tool calls
        """
        tool_calls = []
        try:
            # Simple JSON parsing for tool calls
            # This is a simplified implementation - in a real system,
            # you might need more robust parsing logic
            if "tool_call" in response or "function_call" in response:
                import re
                import json
                
                # Look for tool_call or function_call patterns
                pattern = r'(tool_call|function_call)[\s]*:[\s]*({[^}]+})'
                matches = re.findall(pattern, response)
                
                for match_type, match_json in matches:
                    try:
                        call_data = robust_json_parse(match_json)
                        if call_data is not None:
                            tool_calls.append(call_data)
                    except Exception:
                        logger.warning(f"Failed to parse tool call JSON: {match_json}")
        except Exception as e:
            logger.error(f"Error parsing tool calls: {e}")
        
        return tool_calls
    
    def _execute_tool(self, tool_call: Dict[str, Any]) -> Dict[str, Any]:
        """
        Execute a tool call.
        
        Args:
            tool_call: Tool call dictionary with name and arguments
            
        Returns:
            Tool execution result
        """
        tool_name = tool_call.get("name")
        arguments = tool_call.get("arguments", {})
        
        for tool in self.tools:
            if tool.get("name") == tool_name:
                function = tool.get("function")
                if function:
                    try:
                        return function(**arguments)
                    except Exception as e:
                        logger.error(f"Error executing tool {tool_name}: {e}")
                        return {"status": "error", "message": f"Tool execution failed: {str(e)}"}
        
        return {"status": "error", "message": f"Tool {tool_name} not found"}
    
    @abstractmethod
    def analyze(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze the input data and return results.
        
        Args:
            input_data: Input data for analysis
            
        Returns:
            Analysis results
        """
        pass
    
    def generate_reasoning(self, query: str) -> str:
        """
        Generate a reasoning trace for the given query.
        
        Args:
            query: Query to reason about
            
        Returns:
            Reasoning trace
        """
        if not self.llm_client:
            return "No LLM client available for reasoning."
        
        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": f"Reason step by step about the following: {query}"}
        ]
        
        response = self._call_llm(messages)
        return getattr(response, "text", "Failed to generate reasoning")
    
    def explain_result(self, result: Dict[str, Any], detail_level: str = "medium") -> str:
        """
        Generate an explanation for the analysis result.
        
        Args:
            result: Analysis result to explain
            detail_level: Level of detail for explanation (low, medium, high)
            
        Returns:
            Explanation of the result
        """
        if not self.llm_client:
            return "No LLM client available for explanation."
        
        detail_prompt = {
            "low": "Give a brief summary of the key findings.",
            "medium": "Explain the main findings and their implications.",
            "high": "Provide a detailed explanation of all findings, including technical details."
        }.get(detail_level, "Explain the main findings and their implications.")
        
        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": f"{detail_prompt} Result: {json.dumps(result)}"}
        ]
        
        response = self._call_llm(messages)
        return getattr(response, "text", "Failed to generate explanation")
    
    def save_conversation(self, file_path: str):
        """Save conversation history to a file."""
        with open(file_path, 'w') as f:
            json.dump(self.conversation_history, f, indent=2)
    
    def load_conversation(self, file_path: str):
        """Load conversation history from a file."""
        try:
            with open(file_path, 'r') as f:
                self.conversation_history = json.load(f)
        except Exception as e:
            logger.error(f"Error loading conversation history: {e}")
            self.conversation_history = [] 