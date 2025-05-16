#!/usr/bin/env python
"""
Test script for LLM analyzer components.
"""

import os
import logging
import json
import argparse
from dotenv import load_dotenv

from llm_analyzer import LLMAnalyzer
from models import LLMModel

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("llm_test")

# Load environment variables from .env file if present
load_dotenv()

# Sample vulnerable code for testing
SAMPLE_VULNERABLE_CODE = """
def login(request):
    username = request.POST.get('username')
    password = request.POST.get('password')
    
    # SQL Injection vulnerability
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    user = db.execute(query).fetchone()
    
    if user:
        # Insecure session management
        session_id = username + str(os.urandom(4).hex())
        response = redirect('/dashboard')
        response.set_cookie('session', session_id)
        return response
    
    return render(request, 'login.html', {'error': 'Invalid credentials'})

def get_user_profile(request, user_id):
    # Missing authorization check
    user_data = db.query(f"SELECT * FROM users WHERE id = {user_id}")
    
    # XSS vulnerability
    return render(request, 'profile.html', {
        'user_profile': user_data,
        'custom_header': request.GET.get('header', '')
    })

def upload_file(request):
    file = request.FILES.get('file')
    filename = file.name
    
    # Path traversal vulnerability
    with open(f"uploads/{filename}", "wb") as f:
        f.write(file.read())
    
    return success("File uploaded successfully")
"""

def test_analyzer():
    """Test the LLM analyzer with a sample vulnerable code snippet."""
    # Get API key from environment variable
    api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("ANTHROPIC_API_KEY")
    
    if not api_key:
        logger.error("No API key found. Set OPENAI_API_KEY or ANTHROPIC_API_KEY in environment variables.")
        return
    
    # Create model with configuration from environment
    model_name = os.environ.get("LLM_MODEL")
    provider = os.environ.get("LLM_PROVIDER")
    
    logger.info(f"Testing with model: {model_name or 'default'}, provider: {provider or 'auto-detect'}")
    
    model = LLMModel(
        model_name=model_name,
        api_key=api_key,
        provider=provider
    )
    
    # Create analyzer
    analyzer = LLMAnalyzer(config={"llm_model": model_name, "llm_api_key": api_key})
    
    # Analyze code snippet
    logger.info("Analyzing code snippet for vulnerabilities...")
    results = analyzer.analyze_code_snippet(SAMPLE_VULNERABLE_CODE, "python")
    
    # Display results
    logger.info(f"Analysis complete. Found {len(results.get('vulnerabilities', []))} vulnerabilities")
    print("\nVulnerabilities found:")
    for i, vuln in enumerate(results.get('vulnerabilities', []), 1):
        print(f"\n--- Vulnerability {i} ---")
        print(f"Type: {vuln.get('type', 'Unknown')}")
        print(f"Line: {vuln.get('line', 'Unknown')}")
        print(f"Description: {vuln.get('description', 'No description')}")
        print(f"Impact: {vuln.get('impact', 'Unknown')}")
        print(f"Recommendation: {vuln.get('recommendation', 'No recommendation')}")
    
    # Save results to file
    with open("vulnerability_analysis.json", "w") as f:
        json.dump(results, f, indent=2)
    
    logger.info("Results saved to vulnerability_analysis.json")

def test_tree_of_thoughts():
    """Test the Tree of Thoughts reasoning component."""
    # Get API key from environment variable
    api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("ANTHROPIC_API_KEY")
    
    if not api_key:
        logger.error("No API key found. Set OPENAI_API_KEY or ANTHROPIC_API_KEY in environment variables.")
        return
    
    # Create analyzer
    analyzer = LLMAnalyzer(config={"llm_api_key": api_key})
    
    # Create a sample file for analysis
    test_file_path = "test_vulnerable.py"
    with open(test_file_path, "w") as f:
        f.write(SAMPLE_VULNERABLE_CODE)
    
    # Analyze the file
    logger.info("Analyzing file with Tree of Thoughts...")
    
    code_context = {
        'file_path': test_file_path,
        'content': SAMPLE_VULNERABLE_CODE,
        'language': 'python'
    }
    
    # Run Tree of Thoughts exploration
    scenarios = analyzer.tot.explore(code_context, max_depth=2, beam_width=3)
    
    # Display results
    logger.info(f"ToT exploration complete. Generated {len(scenarios)} attack scenarios")
    
    for i, scenario in enumerate(scenarios, 1):
        print(f"\n--- Attack Scenario {i} ---")
        print(f"Type: {scenario.get('type', 'Unknown')}")
        print(f"File: {scenario.get('file', 'Unknown')}")
        print(f"Line: {scenario.get('line', 'Unknown')}")
        print(f"Severity: {scenario.get('severity', 'Unknown')}")
        print("\nScenario:")
        print(scenario.get('attack_scenario', 'No scenario details')[:500] + "...")  # Show first 500 chars
    
    # Clean up
    try:
        os.remove(test_file_path)
    except:
        pass

def main():
    """Main function to run tests based on command line arguments."""
    parser = argparse.ArgumentParser(description="Test LLM analyzer components")
    parser.add_argument("--test", choices=["basic", "tot", "all"], default="basic",
                        help="Test to run: basic=code analysis, tot=Tree of Thoughts, all=everything")
    
    args = parser.parse_args()
    
    if args.test in ["basic", "all"]:
        test_analyzer()
    
    if args.test in ["tot", "all"]:
        test_tree_of_thoughts()

if __name__ == "__main__":
    main() 