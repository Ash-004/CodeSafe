"""
Test script for querying the OWASP knowledge base.
"""

import sys
import os
import json

# Add project root to path
sys.path.append(os.path.abspath("."))

from backend.llm.owasp.query_engine import load_query_engine
from backend.llm.prompts.owasp_prompts import generate_owasp_prompt, add_few_shot_examples

def main():
    # Load the query engine
    kb_dir = "data/processed/owasp_kb"
    cache_dir = "data/processed/owasp_kb/embedding_cache"
    
    try:
        # Try to load existing knowledge base
        query_engine = load_query_engine(kb_dir, cache_dir)
        print("Query engine loaded successfully")
        
        # Example 1: Basic search
        print("\n--- Basic Search ---")
        results = query_engine.search("How to test for SQL injection", k=2)
        for i, result in enumerate(results):
            print(f"{i+1}. {result['title']} (Relevance: {result['relevance']:.1f}%)")
            print(f"   Category: {result['category_name']}")
            print(f"   Test ID: {result['test_id']}")
            print(f"   Content snippet: {result['content'][:100]}...")
        
        # Example 2: Search with query expansion
        print("\n--- Search with Query Expansion ---")
        results = query_engine.search_with_expansion("xss vulnerability", k=2)
        for i, result in enumerate(results):
            print(f"{i+1}. {result['title']} (Relevance: {result['relevance']:.1f}%)")
            print(f"   Category: {result['category_name']}")
            print(f"   Test ID: {result['test_id']}")
        
        # Example 3: Get testing methodology
        print("\n--- Testing Methodology ---")
        test_id = results[0]['test_id'] if results else "OTG-INPVAL-001"  # Default to XSS if no results
        methodology = query_engine.get_testing_methodology(test_id)
        print(f"Test ID: {methodology['test_id']}")
        print(f"Title: {methodology['title']}")
        print(f"Category: {methodology['category']}")
        print(f"Summary: {methodology['summary'][:200]}...")
        print(f"Black box techniques: {len(methodology['black_box_techniques'])}")
        print(f"Gray box techniques: {len(methodology['gray_box_techniques'])}")
        
        # Example 4: Generate prompt with references
        print("\n--- Generate Prompt ---")
        code_to_analyze = """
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
        
        # Get relevant references
        references = query_engine.search("SQL injection authentication", k=3)
        
        # Generate prompt
        prompt = generate_owasp_prompt(
            template_type='authentication',
            input_text=code_to_analyze,
            context="This is a login function from a web application.",
            owasp_references=references
        )
        
        # Add few-shot examples
        prompt_with_examples = add_few_shot_examples(prompt, ['sql_injection'])
        
        print("Generated prompt with examples (first 500 chars):")
        print(prompt_with_examples[:500] + "...")
        
    except FileNotFoundError:
        print(f"Knowledge base not found in {kb_dir}. Please build it first using embedding.py")
    except Exception as e:
        print(f"Error: {str(e)}")

if __name__ == "__main__":
    main() 