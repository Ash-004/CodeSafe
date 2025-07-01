"""
GeminiClient - A wrapper for Google's Gemini API to match the OpenAI interface.

This module provides a GeminiClient class that wraps the Google Generative AI API
to match the interface expected by code that uses the OpenAI API.
"""

import logging
import google.generativeai as genai

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class GeminiClient:
    """
    Wrapper for Google's Gemini API to match the interface expected by code that uses OpenAI.
    """
    
    def __init__(self, api_key, model="gemini-2.0-flash-lite"):
        """
        Initialize the Gemini client.
        
        Args:
            api_key (str): The API key for Google's Generative AI API
            model (str): The model to use for generation
        """
        genai.configure(api_key=api_key)
        self.model = model
        self.genai = genai
        
        # Create a proper client structure that matches OpenAI's
        self.chat = self
        self.completions = self
        
    def create(self, model=None, messages=None, temperature=0.7, max_tokens=None, response_format=None):
        """
        Create a completion using Gemini that mimics OpenAI's interface.
        
        Args:
            model (str): The model to use for generation
            messages (list): A list of message objects
            temperature (float): The temperature to use for generation
            max_tokens (int): The maximum number of tokens to generate
            response_format (dict): The format of the response
            
        Returns:
            obj: An object that mimics the OpenAI response structure
        """
        if not model:
            model = self.model
            
        # Extract the prompt from messages
        prompt = ""
        for message in messages:
            if message["role"] == "user":
                prompt = message["content"]
                break
        
        # Configure response format
        generation_config = {
            "temperature": temperature,
            "max_output_tokens": max_tokens if max_tokens else 1024,
        }
        
        # Handle JSON response format
        is_json = False
        if response_format and response_format.get("type") == "json_object":
            prompt += "\n\nPlease format your response as a valid JSON object."
            is_json = True
            
        try:
            # Generate response
            model = self.genai.GenerativeModel(model_name=model)
            response = model.generate_content(prompt, generation_config=generation_config)
            
            # Format response to match OpenAI's structure
            content = response.text
            
            # Clean up JSON if needed
            if is_json:
                # Try to ensure we have valid JSON
                content = content.strip()
                if content.startswith("```json"):
                    content = content[7:]
                if content.endswith("```"):
                    content = content[:-3]
                content = content.strip()
            
            # Create a response object similar to OpenAI's
            return type('obj', (object,), {
                'choices': [
                    type('obj', (object,), {
                        'message': type('obj', (object,), {
                            'content': content
                        })
                    })
                ]
            })
        except Exception as e:
            logger.error(f"Error generating content with Gemini: {e}")
            raise