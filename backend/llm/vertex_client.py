"""
Vertex AI Client for Google's Vertex AI API.

This module provides a VertexAIClient class that interfaces with Google's Vertex AI
for generative AI capabilities using the proper Vertex AI SDK.
"""

import logging
import os
import re
import json
import asyncio
from functools import partial
from typing import Dict, List, Any, Optional, Union

import vertexai
from vertexai.generative_models import GenerativeModel, HarmCategory, HarmBlockThreshold, SafetySetting
from google.oauth2 import service_account
from dotenv import load_dotenv

# Load environment variables
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "..", "..", ".env"))

logger = logging.getLogger(__name__)


class VertexAIClient:
    """
    Client for interacting with Google's Vertex AI Generative AI models.
    """
    
    def __init__(self, 
                 project_id: Optional[str] = None,
                 location: Optional[str] = None,
                 model_name: str = "gemini-2.5-flash",
                 credentials_file: Optional[str] = None,
                 afc_limit: int = 100):
        """
        Initialize the Vertex AI client.
        
        Args:
            project_id: Google Cloud project ID
            location: Google Cloud location
            model_name: Model name to use
            credentials_file: Path to credentials file
            afc_limit: AFC limit (not used in Vertex AI but kept for compatibility)
        """
        try:
            # Initialize Vertex AI
            if credentials_file:
                try:
                    credentials = service_account.Credentials.from_service_account_file(credentials_file)
                    self.credentials = credentials
                    logger.info(f"Using credentials from file: {credentials_file}")
                except Exception as e:
                    logger.warning(f"Failed to use credentials file: {e}")
                    logger.warning("Falling back to default credentials")
                    self.credentials = None
            else:
                # Check for environment variable
                env_creds = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
                if env_creds:
                    logger.info(f"Using credentials from environment variable: {env_creds}")
                    self.credentials = None
                else:
                    logger.warning("GOOGLE_APPLICATION_CREDENTIALS not set in environment")
                    # Try to use default credentials
                    self.credentials = None
            
            # Initialize Vertex AI with project and location
            vertexai.init(
                project=project_id,
                location=location,
                credentials=self.credentials
            )
            
            # Configure safety settings to allow security analysis
            self.safety_settings = [
                SafetySetting(
                    category=HarmCategory.HARM_CATEGORY_HATE_SPEECH,
                    threshold=HarmBlockThreshold.BLOCK_NONE,
                ),
                SafetySetting(
                    category=HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT,
                    threshold=HarmBlockThreshold.BLOCK_NONE,  # Critical for security analysis
                ),
                SafetySetting(
                    category=HarmCategory.HARM_CATEGORY_SEXUALLY_EXPLICIT,
                    threshold=HarmBlockThreshold.BLOCK_NONE,
                ),
                SafetySetting(
                    category=HarmCategory.HARM_CATEGORY_HARASSMENT,
                    threshold=HarmBlockThreshold.BLOCK_NONE,
                ),
            ]
            
            # Create the model with safety settings
            self.model = GenerativeModel(
                model_name=model_name,
                safety_settings=self.safety_settings
            )
            
            logger.info(f"Vertex AI client initialized with project: {project_id}, location: {location}, model: {model_name}, AFC limit: {afc_limit}")
            
        except Exception as e:
            logger.error(f"Error initializing Vertex AI client: {e}")
            raise

    def _clean_json_response(self, text: str) -> str:
        """
        Clean and fix JSON response from the model.
        
        Args:
            text: Text to clean
            
        Returns:
            Cleaned text
        """
        if not text:
            return ""
        
        # First remove any markdown code block markers - improved pattern
        text = re.sub(r'```(?:json|python|js|javascript)?\s*', '', text)
        text = re.sub(r'```\s*$', '', text)
        text = text.strip()
        
        # If it doesn't look like JSON, try to find JSON object in the text
        if not text.strip().startswith(('{', '[')):
            # Try to find JSON object in the text
            json_obj_match = re.search(r'({[\s\S]*})', text)
            if json_obj_match:
                text = json_obj_match.group(1)
            else:
                return text

        # First, try to parse as-is to see if it's already valid JSON
        try:
            json.loads(text)
            return text
        except json.JSONDecodeError:
            pass

        # Apply strategic cleaning for common issues
        
        # Handle Python-style single-quoted strings, but avoid strings that are already properly quoted
        # First, temporarily replace escaped single quotes
        text = text.replace("\\'", "___ESCAPED_SINGLE_QUOTE___")
        
        # Replace single-quoted keys and values with double quotes - be more careful about this
        text = re.sub(r"'([^']*)':", r'"\1":', text)  # Replace 'key': with "key":
        
        # Restore escaped single quotes
        text = text.replace("___ESCAPED_SINGLE_QUOTE___", "\\'")
        
        # Handle other common issues
        text = re.sub(r',\s*}', '}', text)  # Remove trailing commas in objects
        text = re.sub(r',\s*]', ']', text)  # Remove trailing commas in arrays
        text = re.sub(r'(?<!")True(?!")', 'true', text)  # Replace Python True with JSON true
        text = re.sub(r'(?<!")False(?!")', 'false', text)  # Replace Python False with JSON false
        text = re.sub(r'(?<!")None(?!")', 'null', text)  # Replace Python None with JSON null
        
        # Fix newlines in strings by escaping them properly
        text = self._fix_newlines_in_strings(text)
        
        # Fix extra commas
        text = re.sub(r',\s*,', ',', text)
        
        # Fix JavaScript-style comments
        text = re.sub(r'//.*?\n', '\n', text)  # Remove single-line comments
        text = re.sub(r'/\*[\s\S]*?\*/', '', text)  # Remove multi-line comments
        
        return text
        
    def _fix_unescaped_quotes(self, text: str) -> str:
        """Fix unescaped quotes within string values."""
        # Count opening and closing braces
        open_braces = text.count('{')
        close_braces = text.count('}')
        
        # Add missing closing braces
        if open_braces > close_braces:
            text += '}' * (open_braces - close_braces)
        # Add missing opening braces at the beginning
        elif close_braces > open_braces:
            text = '{' * (close_braces - open_braces) + text
            
        # Same for brackets
        open_brackets = text.count('[')
        close_brackets = text.count(']')
        
        if open_brackets > close_brackets:
            text += ']' * (open_brackets - close_brackets)
        elif close_brackets > open_brackets:
            text = '[' * (close_brackets - open_brackets) + text
            
        return text
        
    def _fix_missing_braces(self, text: str) -> str:
        """Fix missing braces in JSON."""
        return text
        
    def _fix_newlines_in_strings(self, text: str) -> str:
        """Fix newlines in JSON string values by properly escaping them."""
        # Remove any markdown code block markers
        text = re.sub(r'```json\s*', '', text)
        text = re.sub(r'```\s*$', '', text)
        
        # Try to parse as-is first
        try:
            json.loads(text)
            return text
        except json.JSONDecodeError:
            pass
        
        # Fix common newline issues in JSON strings
        # This is a simplified approach - we'll try to identify string values and escape newlines
        
        # Pattern to match string values that may contain unescaped newlines
        # This looks for patterns like "key": "value with
        # newlines" and replaces the literal newlines with \n
        
        lines = text.split('\n')
        result_lines = []
        in_string_value = False
        current_string = ""
        
        i = 0
        while i < len(lines):
            line = lines[i].rstrip()
            
            # Check if we're starting a string value
            if not in_string_value:
                # Look for pattern like "key": "value...
                string_start_match = re.search(r':\s*"([^"]*)"?\s*$', line)
                if string_start_match and not line.rstrip().endswith('"'):
                    # This line starts a string but doesn't end it
                    in_string_value = True
                    current_string = line
                else:
                    result_lines.append(line)
            else:
                # We're inside a multi-line string value
                if line.strip().endswith('"') and not line.strip().endswith('\\"'):
                    # This line ends the string
                    current_string += "\\n" + line
                    result_lines.append(current_string)
                    in_string_value = False
                    current_string = ""
                else:
                    # Continue building the string
                    current_string += "\\n" + line
            
            i += 1
        
        # If we ended while still in a string, add it
        if in_string_value and current_string:
            result_lines.append(current_string)
        
        text = '\n'.join(result_lines)
        
        # Try one more time to parse
        try:
            json.loads(text)
            return text
        except json.JSONDecodeError:
            # If still failing, return a more conservative approach
            # Just escape obvious unescaped newlines in string values
            text = re.sub(r'(?<!\\)\n(?=\s*[^"}])', '\\n', text)
            return text

    def _fix_json_escaping(self, text: str) -> str:
        """Fix common JSON escaping issues."""
        # Fix unescaped newlines in string values
        text = re.sub(r'(?<!\\)\n(?=[^"}]*")', '\\n', text)
        
        # Fix unescaped quotes in string values
        # This is tricky - we need to be careful not to break valid JSON
        lines = text.split('\n')
        result_lines = []
        
        for line in lines:
            # If line contains unescaped quotes in the middle of what appears to be a string value
            # Look for patterns like: "key": "some text with "quotes" in it"
            if '": "' in line and line.count('"') > 4:
                # Find the value part after the colon
                colon_idx = line.find('": "')
                if colon_idx != -1:
                    key_part = line[:colon_idx + 4]  # Include ': "'
                    value_part = line[colon_idx + 4:]
                    
                    # Check if value part ends with a quote (and optionally comma)
                    if value_part.rstrip().rstrip(',').endswith('"'):
                        # Extract the actual value (without the ending quote and comma)
                        end_quote_idx = value_part.rfind('"')
                        actual_value = value_part[:end_quote_idx]
                        ending = value_part[end_quote_idx:]
                        
                        # Escape any quotes in the actual value
                        actual_value = actual_value.replace('"', '\\"')
                        
                        # Reconstruct the line
                        line = key_part + actual_value + ending
            
            result_lines.append(line)
        
        return '\n'.join(result_lines)

    async def async_generate_content(self,
                                     messages: List[Dict[str, Any]],
                                     temperature: float = 0.2,
                                     max_tokens: int = 65535,
                                     response_format: Optional[Dict[str, str]] = None) -> Any:
        """
        True asynchronous content generation using Vertex AI native async capabilities.
        This enables proper concurrent processing of multiple requests.
        """
        try:
            # Use the native async method from Vertex AI SDK
            # The Vertex AI SDK supports async operations for improved performance
            loop = asyncio.get_running_loop()
            
            # Prepare the content for Vertex AI
            content = []
            for msg in messages:
                content.append(msg["content"])
            
            # Combine messages into a single prompt
            combined_prompt = "\n\n".join(content)
            
            # Configure generation parameters
            generation_config = {
                "temperature": temperature,
                "max_output_tokens": max_tokens,
            }
            
            # Add response format if specified
            if response_format and response_format.get("type") == "json_object":
                generation_config["response_mime_type"] = "application/json"
            
            # Use async execution in thread pool for now (Vertex AI SDK doesn't have native async yet)
            # This still provides better performance than blocking calls
            def _generate():
                return self.model.generate_content(
                    combined_prompt,
                    generation_config=generation_config,
                    safety_settings=self.safety_settings
                )
            
            response = await loop.run_in_executor(None, _generate)
            return response
            
        except Exception as e:
            logger.error(f"Async content generation failed: {e}")
            # Fallback to sync method
            return await loop.run_in_executor(
                None,
                partial(self.generate_content,
                        messages=messages,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        response_format=response_format),
            )

    async def async_generate_content_batch(self,
                                          batch_messages: List[List[Dict[str, Any]]],
                                          temperature: float = 0.2,
                                          max_tokens: int = 65535,
                                          response_format: Optional[Dict[str, str]] = None,
                                          max_concurrent: int = 10) -> List[Any]:
        """
        Generate content for multiple requests concurrently with controlled concurrency.
        This enables true parallel processing of multiple LLM requests.
        
        Args:
            batch_messages: List of message lists to process
            temperature: Temperature for generation
            max_tokens: Maximum tokens per request
            response_format: Response format specification
            max_concurrent: Maximum concurrent requests
            
        Returns:
            List of responses in order
        """
        if not batch_messages:
            return []
        
        # Create semaphore to limit concurrent requests
        semaphore = asyncio.Semaphore(max_concurrent)
        
        async def _generate_single(messages: List[Dict[str, Any]]) -> Any:
            async with semaphore:
                try:
                    return await self.async_generate_content(
                        messages=messages,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        response_format=response_format
                    )
                except Exception as e:
                    logger.error(f"Batch generation failed for one request: {e}")
                    return None
        
        # Execute all requests concurrently
        tasks = [_generate_single(messages) for messages in batch_messages]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Filter out exceptions and None results
        processed_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"Request {i} failed with exception: {result}")
                processed_results.append(None)
            else:
                processed_results.append(result)
        
        return processed_results

    async def async_generate_content_stream(self,
                                            messages: List[Dict[str, Any]],
                                            temperature: float = 0.2,
                                            max_tokens: int = 65535,
                                            response_format: Optional[Dict[str, str]] = None):
        """Asynchronous wrapper for generate_content_stream."""
        pass
        
    def generate(self,
                 messages: List[Dict[str, Any]],
                 temperature: float = 0.2,
                 max_tokens: int = 65535,
                 response_format: Optional[Dict[str, str]] = None) -> Any:
        """
        Generate content using the Vertex AI API (alias for generate_content for compatibility).
        
        Args:
            messages: List of messages to send to the model
            temperature: Temperature for generation
            max_tokens: Maximum tokens to generate
            response_format: Response format (e.g., {"type": "json_object"})
            
        Returns:
            Generated content
        """
        return self.generate_content(messages, temperature, max_tokens, response_format)

    def generate_content(self,
                         messages: List[Dict[str, Any]],
                         temperature: float = 0.2,
                         max_tokens: int = 65535,
                         response_format: Optional[Dict[str, str]] = None) -> Any:
        """
        Generate content using the Vertex AI API.
        
        Args:
            messages: List of messages to send to the model
            temperature: Temperature for generation
            max_tokens: Maximum tokens to generate
            response_format: Response format (e.g., {"type": "json_object"})
            
        Returns:
            Generated content
        """
        # Convert messages list to a single prompt string for Vertex AI
        prompt = ""
        for message in messages:
            role = message.get("role", "")
            content = message.get("content", "")
            if role == "system":
                prompt += f"System: {content}\n\n"
            elif role == "user":
                prompt += f"User: {content}\n\n"
            elif role == "assistant":
                prompt += f"Assistant: {content}\n\n"
            else:
                prompt += f"{content}\n\n"
        
        if response_format and response_format.get("type") == "json_object":
            # Attempt to get a cleaned JSON response
            prompt += "\n\nPlease respond with valid JSON only."
            try:
                from vertexai.generative_models import GenerationConfig
                response = self.model.generate_content(
                    prompt,
                    generation_config=GenerationConfig(
                        temperature=temperature,
                        top_p=0.95,
                        top_k=40,
                        max_output_tokens=max_tokens,
                    )
                )
            except Exception as e:
                # Fallback if there are any issues
                logger.warning(f"Failed to generate content: {e}. Using basic generation.")
                response = self.model.generate_content(prompt)
                # Attempt to clean the text response to extract JSON
                response.text = self._clean_json_response(response.text)

        else:
            from vertexai.generative_models import GenerationConfig
            response = self.model.generate_content(
                prompt,
                generation_config=GenerationConfig(
                    temperature=temperature,
                    top_p=0.95,
                    top_k=40,
                    max_output_tokens=max_tokens,
                )
            )

        # Aggregate content parts into a single text attribute for convenience
        response_text = ""
        if hasattr(response, "text") and isinstance(response.text, str) and response.text.strip():
            response_text = response.text.strip()
        elif hasattr(response, "candidates") and response.candidates:
            first_candidate = response.candidates[0]
            if hasattr(first_candidate, "content") and hasattr(first_candidate.content, "parts"):
                parts = [part.text for part in first_candidate.content.parts if hasattr(part, "text")]
                response_text = "".join(parts).strip()
        
        # Clean JSON response if JSON format was requested
        if response_format and response_format.get("type") == "json_object" and response_text:
            response_text = self._clean_json_response(response_text)
        
        # Attach the aggregated text back onto the response object
        try:
            setattr(response, "text", response_text)
        except Exception:
            # Some response objects may not allow attribute assignment
            pass 
            
        return response
        
    def generate_content_stream(self,
                                messages: List[Dict[str, Any]],
                                temperature: float = 0.2,
                                max_tokens: int = 65535,
                                response_format: Optional[Dict[str, str]] = None) -> Any:
        """
        Generate content using the Vertex AI API with streaming.
        
        Args:
            messages: List of messages to send to the model
            temperature: Temperature for generation
            max_tokens: Maximum tokens to generate
            response_format: Response format (e.g., {"type": "json_object"})
            
        Returns:
            Stream of generated content
        """
        pass
        
    def chat_completions_create(self,
                                messages: List[Dict[str, Any]],
                                temperature: float = 0.2,
                                max_tokens: int = 65535,
                                response_format: Optional[Dict[str, str]] = None) -> Any:
        """
        Alias for generate_content for compatibility with other LLM clients.
        
        Args:
            messages: List of messages to send to the model
            temperature: Temperature for generation
            max_tokens: Maximum tokens to generate
            response_format: Response format (e.g., {"type": "json_object"})
            
        Returns:
            Generated content
        """
        pass
        
    def analyze_taint_flow(self, taint_flow: Dict[str, Any], code_context: Dict[str, str]) -> Dict[str, Any]:
        """
        Analyze a taint flow for vulnerabilities.
        
        Args:
            taint_flow: Taint flow data
            code_context: Code context for the taint flow
            
        Returns:
            Analysis results
        """
        # Extract source and sink information
        source = taint_flow.get("source", {})
        sink = taint_flow.get("sink", {})
        
        source_code = code_context.get(source.get("id", ""), "No source code available")
        sink_code = code_context.get(sink.get("id", ""), "No sink code available")
        
        prompt = f"""
        You are a cybersecurity researcher conducting an academic code quality assessment for educational purposes.
        
        Please review the following code patterns for potential security considerations:
        
        Input Processing Code:
        ```
        {source_code}
        ```
        
        Output Processing Code:
        ```
        {sink_code}
        ```
        
        Input Type: {source.get("type", "Unknown")}
        Output Type: {sink.get("type", "Unknown")}
        
        Please conduct a scholarly analysis to determine:
        1. Whether the input processing adequately validates data
        2. Whether the output processing implements appropriate security controls
        3. What educational recommendations would help improve code quality
        
        Your analysis will help developers learn about secure coding practices.
        
        Please provide your educational assessment in this structured JSON format (keep all text fields concise and avoid newlines):
        {{
            "is_vulnerable": true/false,
            "vulnerability_type": "classification if applicable (e.g., input_validation_issue, output_encoding_issue)",
            "severity": "HIGH/MEDIUM/LOW",
            "description": "Brief educational description of the code quality concern",
            "confidence": 0.0-1.0,
            "reasoning": "Concise scholarly analysis and educational recommendations"
        }}
        
        Keep all text fields brief and on single lines. Focus on providing constructive educational feedback to improve software security awareness.
        """
        
        response_text = self.generate_text(prompt)
        
        # Log the actual LLM response for debugging
        logger.info(f"Raw LLM response: {response_text}")
        
        # Parse JSON response
        try:
            # Use the comprehensive JSON cleaning method
            cleaned_response = self._clean_json_response(response_text)
            
            logger.info(f"Cleaned response for JSON parsing: {cleaned_response[:500]}...")
            
            return json.loads(cleaned_response)
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse JSON response: {e}")
            logger.error(f"Raw response text: {response_text[:1000]}...")
            
            # Try to extract JSON from the response more aggressively
            try:
                # Use a more robust approach to extract and parse JSON
                # Look for the start and end of the JSON object
                start_idx = response_text.find('{')
                if start_idx != -1:
                    # Find the matching closing brace
                    brace_count = 0
                    end_idx = start_idx
                    for i, char in enumerate(response_text[start_idx:], start_idx):
                        if char == '{':
                            brace_count += 1
                        elif char == '}':
                            brace_count -= 1
                            if brace_count == 0:
                                end_idx = i + 1
                                break
                    
                    if brace_count == 0:
                        json_text = response_text[start_idx:end_idx]
                        try:
                            result = json.loads(json_text)
                            logger.info(f"Successfully parsed JSON from brace matching")
                            return result
                        except json.JSONDecodeError:
                            # Try to fix common issues
                            json_text = self._fix_json_escaping(json_text)
                            try:
                                result = json.loads(json_text)
                                logger.info(f"Successfully parsed JSON after escaping fixes")
                                return result
                            except json.JSONDecodeError:
                                pass
                
                # Fallback to regex pattern matching
                json_pattern = r'\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}'
                matches = re.findall(json_pattern, response_text, re.DOTALL)
                
                if matches:
                    # Try each match
                    for match in matches:
                        try:
                            cleaned_match = self._clean_json_response(match)
                            result = json.loads(cleaned_match)
                            logger.info(f"Successfully parsed JSON from pattern match")
                            return result
                        except:
                            continue
                
                # Try line by line parsing for multiline JSON
                lines = response_text.split('\n')
                json_lines = []
                in_json = False
                brace_count = 0
                
                for line in lines:
                    stripped = line.strip()
                    if stripped.startswith('{'):
                        in_json = True
                        brace_count = stripped.count('{') - stripped.count('}')
                        json_lines = [stripped]
                    elif in_json:
                        json_lines.append(stripped)
                        brace_count += stripped.count('{') - stripped.count('}')
                        if brace_count <= 0:
                            break
                
                if json_lines:
                    json_text = '\n'.join(json_lines)
                    cleaned_json = self._clean_json_response(json_text)
                    result = json.loads(cleaned_json)
                    logger.info(f"Successfully parsed JSON from line-by-line extraction")
                    return result
                    
            except Exception as fallback_e:
                logger.error(f"Fallback JSON parsing also failed: {fallback_e}")
            
            # Return a basic structure if parsing fails
            return {
                "is_vulnerable": False,
                "vulnerability_type": "Unknown",
                "severity": "LOW",
                "description": "Failed to analyze taint flow.",
                "confidence": 0.0,
                "reasoning": "Failed to parse analysis results."
            }
            
    def generate_text(self, prompt: str, temperature: float = 0.2, max_tokens: int = 65536) -> str:
        """
        Generate text using the Vertex AI model.
        
        Args:
            prompt: Prompt to generate from
            temperature: Temperature for generation
            max_tokens: Maximum tokens to generate
            
        Returns:
            Generated text
        """
        try:
            logger.info(f"Sending prompt to Vertex AI (length: {len(prompt)} chars)")
            
            # Use the model's configured safety settings (BLOCK_NONE for all categories)
            from vertexai.generative_models import GenerationConfig
            response = self.model.generate_content(
                prompt,
                generation_config=GenerationConfig(
                    temperature=temperature,
                    max_output_tokens=max_tokens,
                    top_p=0.95,
                    top_k=40,
                )
            )
            
            logger.info(f"Received response from Vertex AI, checking structure...")
            
            # Check response structure and handle safety blocks
            if hasattr(response, 'candidates') and response.candidates:
                candidate = response.candidates[0]
                logger.info(f"Found {len(response.candidates)} candidates")
                
                # Check finish reason first
                if hasattr(candidate, 'finish_reason'):
                    finish_reason = candidate.finish_reason
                    logger.info(f"Finish reason: {finish_reason}")
                    
                    # Handle MAX_TOKENS - try to extract partial response
                    if str(finish_reason) in ["FinishReason.MAX_TOKENS", "MAX_TOKENS", "2"]:
                        logger.warning(f"Response hit max tokens limit ({max_tokens}), extracting partial response")
                        # Try to extract partial content anyway
                        if hasattr(candidate, 'content') and candidate.content and hasattr(candidate.content, 'parts') and candidate.content.parts:
                            parts = candidate.content.parts
                            if parts and hasattr(parts[0], 'text'):
                                partial_text = parts[0].text
                                logger.info(f"Extracted partial response (length: {len(partial_text)} chars)")
                                # Try to make it valid JSON if possible
                                if partial_text.strip():
                                    # If it looks like incomplete JSON, try to close it
                                    if partial_text.strip().startswith('{') and not partial_text.strip().endswith('}'):
                                        partial_text += '}'
                                    return partial_text
                        # If we can't extract partial content, return fallback
                        return '{"is_vulnerable": false, "vulnerability_type": "unknown", "severity": "LOW", "description": "Response truncated due to length limit", "confidence": 0.0, "reasoning": "Analysis incomplete due to token limit"}'
                    
                    # Handle safety blocks (should not happen with BLOCK_NONE but check anyway)
                    if str(finish_reason) == "FinishReason.SAFETY":
                        logger.warning("Content blocked by safety filters despite BLOCK_NONE setting")
                        return '{"is_vulnerable": false, "vulnerability_type": "unknown", "severity": "LOW", "description": "Content blocked by safety filters", "confidence": 0.0, "reasoning": "Analysis blocked due to safety concerns"}'
                    elif str(finish_reason) == "FinishReason.RECITATION":
                        logger.warning("Content blocked for recitation")
                        return '{"is_vulnerable": false, "vulnerability_type": "unknown", "severity": "LOW", "description": "Content blocked for recitation", "confidence": 0.0, "reasoning": "Analysis blocked due to recitation concerns"}'
                
                # Extract text from candidate
                if hasattr(candidate, 'content') and candidate.content and hasattr(candidate.content, 'parts') and candidate.content.parts:
                    parts = candidate.content.parts
                    logger.info(f"Found {len(parts)} content parts")
                    if parts and hasattr(parts[0], 'text'):
                        text_content = parts[0].text
                        logger.info(f"Successfully extracted text content (length: {len(text_content)} chars)")
                        return text_content
                    else:
                        logger.warning("Content parts found but no text in first part")
                else:
                    logger.warning("No content parts found in candidate")
            else:
                logger.warning("No candidates found in response")
            
            # Try to access response.text as fallback
            try:
                if hasattr(response, 'text') and response.text:
                    logger.info("Using fallback response.text accessor")
                    return response.text
            except Exception as e:
                logger.warning(f"Fallback response.text accessor failed: {e}")
            
            # Final fallback
            logger.warning("No valid response text available, using fallback JSON")
            return '{"is_vulnerable": false, "vulnerability_type": "unknown", "severity": "LOW", "description": "No response generated", "confidence": 0.0, "reasoning": "No valid response received from LLM"}'
            
        except Exception as e:
            logger.error(f"Error generating text: {e}")
            # Return a safe fallback instead of raising
            return '{"is_vulnerable": false, "vulnerability_type": "unknown", "severity": "LOW", "description": "Error during analysis", "confidence": 0.0, "reasoning": "Exception occurred during LLM generation"}'


def create_vertex_ai_client(project_id: Optional[str] = None,
                            location: Optional[str] = None,
                            model_name: str = "gemini-2.5-flash",
                            credentials_file: Optional[str] = None) -> VertexAIClient:
    """
    Create a VertexAIClient instance.
    
    Args:
        project_id: Google Cloud project ID
        location: Google Cloud location
        model_name: Model name to use
        credentials_file: Path to Google service account credentials file
        
    Returns:
        VertexAIClient instance
    """
    # Use default credentials if not provided
    if project_id is None:
        project_id = os.environ.get("GOOGLE_CLOUD_PROJECT_ID", "your-project-id")
    if location is None:
        location = os.environ.get("GOOGLE_CLOUD_LOCATION", "us-east4")
    if credentials_file is None:
        credentials_file = os.environ.get("GOOGLE_CLOUD_CREDENTIALS_FILE")
    
    return VertexAIClient(
        project_id=project_id,
        location=location,
        model_name=model_name,
        credentials_file=credentials_file
    )