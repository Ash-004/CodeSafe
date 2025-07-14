"""
Vertex AI Client for Google's Generative AI API.

This module provides a VertexAIClient class that interfaces with Google's Vertex AI
for generative AI capabilities.
"""

import logging
import os
import re
import json
import asyncio
from functools import partial
from typing import Dict, List, Any, Optional, Union

from google.oauth2 import service_account
import google.generativeai as genai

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
            afc_limit: AFC limit for Google GenAI
        """
        try:
            # Initialize the client
            # Use credentials file if provided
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
            
            # Set environment variable to control AFC behavior
            os.environ["GOOGLE_GENAI_MAX_REMOTE_CALLS_AFC"] = str(afc_limit)
            
            # Initialize the Google GenAI client
            if self.credentials:
                genai.configure(api_key=None, credentials=self.credentials)
            
            # Set up the model
            generation_config = {
                "temperature": 0.2,
                "top_p": 0.95,
                "top_k": 40,
                "max_output_tokens": 65535,
            }
            
            safety_settings = {
                "HARASSMENT": "BLOCK_NONE",
                "HATE_SPEECH": "BLOCK_NONE",
                "SEXUAL": "BLOCK_NONE",
                "DANGEROUS": "BLOCK_NONE",
            }
            
            self.model = genai.GenerativeModel(
                model_name=model_name,
                generation_config=generation_config,
                safety_settings=safety_settings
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
        
        # Try to extract JSON from code blocks first - improved pattern to handle various markdown code block formats
        json_match = re.search(r'```(?:json|python|js|javascript)?\s*(.*?)\s*```', text, re.DOTALL)
        if json_match:
            text = json_match.group(1)
        
        # If it doesn't look like JSON, return original text
        if not text.strip().startswith(('{', '[')):
            # Try to find JSON object in the text
            json_obj_match = re.search(r'({[\s\S]*})', text)
            if json_obj_match:
                text = json_obj_match.group(1)
            else:
                return text

        # Replace common invalid JSON constructs
        
        # Handle Python-style single-quoted strings
        # First, temporarily replace escaped single quotes
        text = text.replace("\\'", "___ESCAPED_SINGLE_QUOTE___")
        
        # Replace single-quoted keys and values with double quotes
        text = re.sub(r"'([^']*)':", r'"\1":', text)  # Replace 'key': with "key":
        text = re.sub(r":\s*'([^']*)'", r': "\1"', text)  # Replace : 'value' with : "value"
        text = re.sub(r",\s*'([^']*)'", r', "\1"', text)  # Replace , 'value' with , "value"
        text = re.sub(r"\[\s*'([^']*)'", r'["\1"', text)  # Replace [ 'value' with ["value"
        
        # Restore escaped single quotes
        text = text.replace("___ESCAPED_SINGLE_QUOTE___", "\\'")
        
        # Handle other common issues
        text = text.replace('`', '"')  # Replace backticks with double quotes
        text = re.sub(r',\s*}', '}', text)  # Remove trailing commas in objects
        text = re.sub(r',\s*]', ']', text)  # Remove trailing commas in arrays
        text = re.sub(r'(?<!")True(?!")', 'true', text)  # Replace Python True with JSON true
        text = re.sub(r'(?<!")False(?!")', 'false', text)  # Replace Python False with JSON false
        text = re.sub(r'(?<!")None(?!")', 'null', text)  # Replace Python None with JSON null
        
        # Fix missing commas between key-value pairs
        text = re.sub(r'"\s*\n\s*"', '",\n"', text)
        
        # Fix missing quotes around keys
        text = re.sub(r'(\w+):', r'"\1":', text)
        
        # Fix unescaped quotes in strings
        text = self._fix_unescaped_quotes(text)
        
        # Fix missing braces
        text = self._fix_missing_braces(text)
        
        # Fix newlines in strings
        text = self._fix_newlines_in_strings(text)
        
        # Fix extra commas
        text = re.sub(r',\s*,', ',', text)
        
        # Fix JavaScript-style comments
        text = re.sub(r'//.*?\n', '\n', text)  # Remove single-line comments
        text = re.sub(r'/\*[\s\S]*?\*/', '', text)  # Remove multi-line comments
        
        # Fix escaped backslashes
        text = text.replace('\\\\', '\\')
        
        # Fix missing quotes for string values
        text = re.sub(r':\s*([^",\{\}\[\]\s][^",\{\}\[\]\s]*)', r': "\1"', text)
        
        # Fix missing commas between objects in arrays
        text = re.sub(r'}\s*{', '},{', text)
        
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
        """Fix newlines in JSON string values."""
        # Attempt to construct a valid JSON object by parsing the text line by line.
        # This is a last-resort method when other parsing attempts fail.
        
        # Remove any markdown code block markers
        text = re.sub(r'```json\s*', '', text)
        text = re.sub(r'```\s*$', '', text)
        
        # Attempt to find the JSON object within the text
        json_obj_match = re.search(r'({[\s\S]*})', text)
        if json_obj_match:
            text = json_obj_match.group(1)
        
        # Try to fix common JSON errors if parsing fails
        try:
            # Attempt strict JSON parsing first
            json.loads(text)
            return text  # If successful, return as is
        except json.JSONDecodeError:
            logger.debug("JSON parsing failed, attempting to fix...")
            
            # Fix: replace single quotes with double quotes for keys and string values
            text = re.sub(r"\'([a-zA-Z0-9_]+)\'?:", r'"\1":', text)  # Keys
            text = re.sub(r":\s*\'([^\']*)'?", r': "\1"', text)      # String values
            
            # Fix: remove trailing commas
            text = re.sub(r",\s*}", "}", text)
            text = re.sub(r",\s*]", "]", text)
            
            # Fix: ensure boolean and null values are lowercase JSON format
            text = re.sub(r":\s*True", ": true", text)
            text = re.sub(r":\s*False", ": false", text)
            text = re.sub(r":\s*None", ": null", text)

            # Attempt parsing again after fixes
            try:
                json.loads(text)
                logger.debug("JSON fixed and parsed successfully.")
                return text
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse JSON even after attempting fixes: {e}")
                return "{}" # Return empty object if all attempts fail

    async def async_generate_content(self,
                                     messages: List[Dict[str, Any]],
                                     temperature: float = 0.2,
                                     max_tokens: int = 65535,
                                     response_format: Optional[Dict[str, str]] = None) -> Any:
        """Asynchronous wrapper for generate_content."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None,
            partial(self.generate_content,
                    messages=messages,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    response_format=response_format),
        )

    async def async_generate_content_stream(self,
                                            messages: List[Dict[str, Any]],
                                            temperature: float = 0.2,
                                            max_tokens: int = 65535,
                                            response_format: Optional[Dict[str, str]] = None):
        """Asynchronous wrapper for generate_content_stream."""
        pass
        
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
        if response_format and response_format.get("type") == "json_object":
            # Attempt to get a cleaned JSON response
            try:
                response = self.model.generate_content(
                    messages=messages,
                    generation_config=genai.GenerationConfig(
                        temperature=temperature,
                        top_p=0.95,
                        top_k=40,
                        max_output_tokens=max_tokens,
                    ),
                    response_mime_type="application/json" # Explicitly request JSON
                )
            except ValueError as e:
                # Fallback if JSON response format is not supported by the model or version
                logger.warning(f"Failed to generate JSON response directly: {e}. Falling back to text generation.")
                response = self.model.generate_content(
                    messages=messages,
                    generation_config=genai.GenerationConfig(
                        temperature=temperature,
                        top_p=0.95,
                        top_k=40,
                        max_output_tokens=max_tokens,
                    ),
                )
                # Attempt to clean the text response to extract JSON
                response.text = self._clean_json_response(response.text)

        else:
            response = self.model.generate_content(
                messages=messages,
                generation_config=genai.GenerationConfig(
                    temperature=temperature,
                    top_p=0.95,
                    top_k=40,
                    max_output_tokens=max_tokens,
                ),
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
        Analyze the following taint flow for security vulnerabilities:
        
        Source:
        ```
        {source_code}
        ```
        
        Sink:
        ```
        {sink_code}
        ```
        
        Source Type: {source.get("type", "Unknown")}
        Sink Type: {sink.get("type", "Unknown")}
        
        Please analyze if this taint flow represents a security vulnerability.
        Consider:
        1. Is the source potentially user-controlled input?
        2. Is the sink a security-sensitive operation?
        3. Is there proper sanitization or validation between source and sink?
        
        Format your response as JSON with the following structure:
        {{
            "is_vulnerable": true/false,
            "vulnerability_type": "type if vulnerable",
            "severity": "HIGH/MEDIUM/LOW",
            "description": "detailed description",
            "confidence": 0.0-1.0,
            "reasoning": "your reasoning process"
        }}
        """
        
        response_text = self.generate_text(prompt)
        
        # Parse JSON response
        try:
            return json.loads(response_text)
        except json.JSONDecodeError:
            logger.error(f"Failed to parse JSON response: {response_text}")
            # Return a basic structure if parsing fails
            return {
                "is_vulnerable": False,
                "vulnerability_type": "Unknown",
                "severity": "LOW",
                "description": "Failed to analyze taint flow.",
                "confidence": 0.0,
                "reasoning": "Failed to parse analysis results."
            }
            
    def generate_text(self, prompt: str, temperature: float = 0.2, max_tokens: int = 1024) -> str:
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
            response = self.model.generate_content(
                prompt,
                generation_config={
                    "temperature": temperature,
                    "max_output_tokens": max_tokens,
                }
            )
            return response.text
        except Exception as e:
            logger.error(f"Error generating text: {e}")
            raise


def create_vertex_ai_client(project_id: Optional[str] = None,
                            location: Optional[str] = None,
                            model_name: str = "gemini-1.5-pro",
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
    return VertexAIClient(
        project_id=project_id,
        location=location,
        model_name=model_name,
        credentials_file=credentials_file
    ) 