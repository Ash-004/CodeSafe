"""
Test script for query transformations using Gemini API.
"""

import sys
import os
import logging

# Add project root to path
sys.path.append(os.path.abspath("."))

from backend.llm.owasp.query_transformations import QueryTransformer
from backend.llm.gemini_client import GeminiClient

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

def main():
    # Initialize Gemini client
    api_key = "AIzaSyBDKAQEDeaCbkwKtEo20l6RZEq8S8yLOUs"
    gemini_client = GeminiClient(api_key=api_key)
    
    # Initialize query transformer with Gemini
    query_transformer = QueryTransformer(llm_client=gemini_client)
    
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
    
    # Test query rewriting
    query = f"Attack vectors for SQL Injection vulnerability in this code:\n{code_snippet}"
    print("\n=== Test Query Rewriting ===")
    print(f"Original query: {query[:50]}...")
    rewritten = query_transformer.rewrite_query(query)
    print(f"Rewritten query: {rewritten[:100]}...")
    
    # Test step back prompting
    print("\n=== Test Step Back Prompting ===")
    broader = query_transformer.step_back_prompting(query)
    print(f"Broader query: {broader[:100]}...")
    
    # Test query decomposition
    print("\n=== Test Query Decomposition ===")
    sub_queries = query_transformer.decompose_query(query)
    print(f"Decomposed into {len(sub_queries)} sub-queries:")
    for i, sub_query in enumerate(sub_queries):
        print(f"{i+1}. {sub_query[:100]}...")
    
    # Test full transformation
    print("\n=== Test Full Transformation ===")
    transformations = query_transformer.transform_query(query)
    print("Transformation results:")
    for technique, result in transformations['transformations'].items():
        if isinstance(result, list):
            print(f"{technique}: {len(result)} items")
        else:
            print(f"{technique}: {result[:100]}...")

if __name__ == "__main__":
    main() 