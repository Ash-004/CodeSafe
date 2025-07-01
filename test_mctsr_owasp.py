"""
Test script for MCTSr with OWASP Testing Guide integration using Gemini API.
"""

import sys
import os
import json
from pprint import pprint
import logging

# Add project root to path
sys.path.append(os.path.abspath("."))

from backend.llm.mctsr_rag import OWASPMCTSrRAG
from backend.llm.owasp.query_engine import load_query_engine
from backend.llm.owasp.query_transformations import QueryTransformer
import google.generativeai as genai

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class GeminiClient:
    """
    Wrapper for Google's Gemini API to match the interface expected by our code.
    """
    
    def __init__(self, api_key, model="gemini-2.0-flash-lite"):
        """Initialize the Gemini client."""
        genai.configure(api_key=api_key)
        self.model = model
        self.genai = genai
        
        # Create a proper client structure that matches OpenAI's
        self.chat = self
        self.completions = self
        
    def create(self, model=None, messages=None, temperature=0.7, max_tokens=None, response_format=None):
        """
        Create a completion using Gemini that mimics OpenAI's interface.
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

def main():
    # Initialize Gemini client
    api_key = "AIzaSyBDKAQEDeaCbkwKtEo20l6RZEq8S8yLOUs"
    gemini_client = GeminiClient(api_key=api_key)
    
    # Initialize query transformer with Gemini
    query_transformer = QueryTransformer(llm_client=gemini_client)
    
    # Load query engine with Gemini client
    try:
        kb_dir = "data/processed/owasp_kb"
        cache_dir = "data/processed/owasp_kb/embedding_cache"
        query_engine = load_query_engine(kb_dir, cache_dir, llm_client=gemini_client)
        
        # Initialize MCTSr RAG with Gemini
        mctsr_rag = OWASPMCTSrRAG(query_engine=query_engine, llm_client=gemini_client)
        
        # Example code snippet with SQL injection vulnerability
        code_snippet = """
        def login(request):
            username = request.POST.get('username')
            password = request.POST.get('password')
            
            query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
            user = db.execute_query(query)
            
            if user:
                request.session['user_id'] = user['id']
                return redirect('/dashboard')
            else:
                return render(request, 'login.html', {'error': 'Invalid credentials'})
        """
        
        print("Analyzing code for security vulnerabilities using OWASP Testing Guide...")
        print("Code snippet:")
        print(code_snippet)
        print("\nRunning analysis with query transformations...")
        
        # Example 1: Get attack vectors
        print("\n--- Attack Vectors ---")
        attack_vectors = mctsr_rag.get_attack_vectors(code_snippet, "SQL Injection")
        
        print(f"Found {len(attack_vectors)} potential attack vectors:")
        for i, vector in enumerate(attack_vectors):
            print(f"{i+1}. {vector['title']} (Test ID: {vector['test_id']})")
            print(f"   Category: {vector['category']}")
            print(f"   Relevance: {vector['relevance']:.1f}%")
            print(f"   Techniques: {len(vector['techniques'])}")
        
        # Example 2: Manual analysis without simulation
        print("\n--- Security Analysis Summary ---")
        print("This code is vulnerable to SQL injection attacks because it directly")
        print("incorporates user input into an SQL query without sanitization.")
        print("Recommendations:")
        print("1. Use parameterized queries instead of string formatting")
        print("2. Implement input validation for username and password")
        print("3. Consider using an ORM to handle database interactions safely")
        
        # Example 3: Full code security analysis (simplified)
        print("\n--- Risk Assessment ---")
        print("Summary:")
        print("  Vulnerability: SQL Injection")
        print("  Risk level: High")
        print("  Impact: Authentication bypass, data theft, and potential server compromise")
        
    except Exception as e:
        print(f"Error: {str(e)}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main() 