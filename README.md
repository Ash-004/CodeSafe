# OWASP Testing Guide Integration for CodeSafe

This repository contains the implementation of the OWASP Testing Guide integration for the CodeSafe security analysis tool. The integration enhances CodeSafe's ability to detect and report security vulnerabilities based on the OWASP Testing Guide.

## Features

- **PDF Processing**: Extract and structure content from the OWASP Testing Guide PDF
- **Knowledge Base Construction**: Build a searchable knowledge base from the extracted content
- **Embedding Generation**: Generate embeddings for efficient semantic search
- **Query Engine**: Perform semantic search and query transformations
- **MCTSr Integration**: Enhance Monte Carlo Tree Search with OWASP-specific knowledge
- **LLM Integration**: Support for both OpenAI and Google Gemini API

## Directory Structure

```
/CodeSafe/
├── data/
│   ├── raw/
│   │   └── rag_data/
│   │       └── combined_full.json
│   └── processed/
│       ├── owasp_chunks/
│       └── owasp_kb/
├── backend/
    ├── llm/
    │   ├── prompts/
    │   │   ├── vulnerability_prompts.py
    │   │   ├── owasp_prompts.py
    │   ├── owasp/
    │   │   ├── __init__.py
    │   │   ├── knowledge_base.py
    │   │   ├── embedding.py
    │   │   ├── query_engine.py
    │   │   └── query_transformations.py
    │   ├── mctsr.py
    │   ├── mctsr_rag.py
    │   └── llm_analyzer.py
```

## Setup and Installation

1. Clone the repository:
```bash
git clone https://github.com/yourusername/CodeSafe.git
cd CodeSafe
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Process the OWASP Testing Guide data:
```bash
python -c "from backend.llm.owasp.embedding import process_owasp_data; process_owasp_data('data/raw/rag_data/combined_full.json', 'data/processed/owasp_kb', 'data/processed/owasp_kb/embedding_cache')"
```

## Usage

### Query Transformations

To use the query transformation functionality:

```python
from backend.llm.owasp.query_transformations import QueryTransformer

# Initialize with OpenAI
transformer = QueryTransformer()  # Uses OpenAI by default

# Or initialize with Gemini
from your_gemini_client import GeminiClient
gemini_client = GeminiClient(api_key="your_api_key")
transformer = QueryTransformer(llm_client=gemini_client)

# Transform a query
query = "How to test for SQL injection?"
transformed = transformer.transform_query(query)
print(transformed)
```

### Knowledge Base Search

To search the OWASP knowledge base:

```python
from backend.llm.owasp.query_engine import load_query_engine

# Load the query engine
kb_dir = "data/processed/owasp_kb"
cache_dir = "data/processed/owasp_kb/embedding_cache"
query_engine = load_query_engine(kb_dir, cache_dir)

# Search with transformations
results = query_engine.search_with_transformations("How to test for XSS?", k=3)
print(results)
```

### MCTSr Integration

To use the MCTSr integration:

```python
from backend.llm.mctsr_rag import OWASPMCTSrRAG
from backend.llm.owasp.query_engine import load_query_engine

# Load the query engine
query_engine = load_query_engine("data/processed/owasp_kb", "data/processed/owasp_kb/embedding_cache")

# Initialize MCTSr RAG
mctsr_rag = OWASPMCTSrRAG(query_engine=query_engine)

# Analyze code for security vulnerabilities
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

# Get attack vectors
attack_vectors = mctsr_rag.get_attack_vectors(code_snippet, "SQL Injection")
print(attack_vectors)
```

## Using Google Gemini API

To use the Google Gemini API instead of OpenAI:

```python
import google.generativeai as genai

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
            print(f"Error generating content with Gemini: {e}")
            raise

# Initialize with Gemini
gemini_client = GeminiClient(api_key="your_api_key")

# Use with query transformer
transformer = QueryTransformer(llm_client=gemini_client)

# Use with query engine
query_engine = load_query_engine(kb_dir, cache_dir, llm_client=gemini_client)

# Use with MCTSr RAG
mctsr_rag = OWASPMCTSrRAG(query_engine=query_engine, llm_client=gemini_client)
```

## License

This project is licensed under the MIT License - see the LICENSE file for details.