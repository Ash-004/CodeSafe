"""
MCTSr with RAG Integration for OWASP Testing Guide

This module extends the Monte Carlo Tree Search for Reasoning (MCTSr) with
Retrieval-Augmented Generation (RAG) capabilities using the OWASP Testing Guide.
"""

import os
import logging
from typing import List, Dict, Any, Optional, Union, Tuple
import json
from dotenv import load_dotenv

# Load environment variables
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "..", "..", ".env"))

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class MCTSrNode:
    """
    Represents a node in the Monte Carlo Tree Search for security testing.
    """
    
    def __init__(self, state: Dict[str, Any], parent=None, action=None):
        """
        Initialize a node in the MCTSr tree.
        
        Args:
            state: Current state representation
            parent: Parent node
            action: Action that led to this state
        """
        self.state = state
        self.parent = parent
        self.action = action
        self.children = []
        self.visits = 0
        self.value = 0.0
        self.untried_actions = self._get_untried_actions()
        
    def _get_untried_actions(self) -> List[str]:
        """Get list of untried actions from current state."""
        # This would be implemented based on the security testing domain
        # For example, different types of tests to try
        return []
    
    def add_child(self, action: str, state: Dict[str, Any]) -> 'MCTSrNode':
        """Add a child node with the given action and state."""
        child = MCTSrNode(state, self, action)
        self.untried_actions.remove(action)
        self.children.append(child)
        return child
    
    def update(self, result: float) -> None:
        """Update node statistics with simulation result."""
        self.visits += 1
        self.value += result
        
    def get_ucb_score(self, exploration_weight: float = 1.0) -> float:
        """Calculate UCB score for node selection."""
        if self.visits == 0:
            return float('inf')
        
        exploitation = self.value / self.visits
        exploration = exploration_weight * (2 * self.parent.visits / self.visits) ** 0.5
        
        return exploitation + exploration


class OWASPMCTSrRAG:
    """
    Monte Carlo Tree Search for Reasoning with OWASP Testing Guide integration.
    """
    
    def __init__(self, query_engine=None, llm_client=None):
        """
        Initialize the MCTSr RAG system.
        
        Args:
            query_engine: OWASP query engine
            llm_client: LLM client for reasoning
        """
        self.query_engine = query_engine
        self.llm_client = llm_client
        self.owasp_context = {}  # Cache for OWASP context
        
    def _get_llm_client(self):
        """Get or initialize LLM client."""
        if self.llm_client is None:
            try:
                from backend.llm.vertex_client import create_vertex_ai_client
                self.llm_client = create_vertex_ai_client(
                    project_id=os.environ.get("GOOGLE_CLOUD_PROJECT_ID"),
                    location=os.environ.get("GOOGLE_CLOUD_LOCATION", "us-east4"),
                    credentials_file=os.environ.get("GOOGLE_CLOUD_CREDENTIALS_FILE")
                )
                logger.info("Initialized Vertex AI client for MCTSR RAG")
            except Exception as e:
                logger.error(f"Failed to initialize Vertex AI client: {e}")
                raise
        return self.llm_client
    
    def _get_query_engine(self):
        """Get or initialize OWASP query engine."""
        if self.query_engine is None:
            try:
                from backend.llm.owasp.query_engine import load_query_engine
                kb_dir = "data/processed/owasp_kb"
                cache_dir = "data/processed/owasp_kb/embedding_cache"
                self.query_engine = load_query_engine(kb_dir, cache_dir)
            except ImportError:
                logger.error("Failed to import OWASP query engine")
                raise
        return self.query_engine
    
    def query(self, query_text: str, k: int = 3) -> str:
        """
        Query the OWASP knowledge base and return relevant context as a formatted string.
        This method provides a unified interface for the MCTS validator.
        
        Args:
            query_text: The query text (typically vulnerability type)
            k: Number of results to return
            
        Returns:
            Formatted string containing relevant OWASP context
        """
        try:
            # Retrieve OWASP context using existing method
            context_items = self.retrieve_owasp_context(query_text, k=k, use_transformations=True)
            
            if not context_items:
                return f"No OWASP context found for query: {query_text}"
            
            # Format the context items into a readable string
            formatted_context = f"OWASP Knowledge Base - {query_text.upper()} Analysis:\n\n"
            
            for i, item in enumerate(context_items, 1):
                test_id = item.get('test_id', 'Unknown')
                title = item.get('title', 'Unknown Title')
                category = item.get('category_name', 'Unknown Category')
                content = item.get('content', '')[:300] + "..." if len(item.get('content', '')) > 300 else item.get('content', '')
                relevance = item.get('relevance', 0)
                
                formatted_context += f"{i}. {test_id}: {title}\n"
                formatted_context += f"   Category: {category}\n"
                formatted_context += f"   Relevance: {relevance:.2f}\n"
                formatted_context += f"   Content: {content}\n\n"
            
            return formatted_context
            
        except Exception as e:
            logger.error(f"Error in query method: {e}")
            return f"Error retrieving OWASP context: {str(e)}"

    def retrieve_owasp_context(self, query: str, k: int = 3, use_transformations: bool = True) -> List[Dict[str, Any]]:
        """
        Retrieve relevant OWASP context for a security testing query.
        
        Args:
            query: Security testing query
            k: Number of results to return
            use_transformations: Whether to use query transformations
            
        Returns:
            List of relevant OWASP context items
        """
        query_engine = self._get_query_engine()
        
        # Cache check
        cache_key = f"{query}_{k}_{use_transformations}"
        if cache_key in self.owasp_context:
            return self.owasp_context[cache_key]
        
        # Retrieve context
        if use_transformations:
            results = query_engine.search_with_transformations(query, k=k)
            context = results.get('combined_results', [])
        else:
            context = query_engine.search(query, k=k)
            
        # Cache results
        self.owasp_context[cache_key] = context
        
        return context
    
    def get_attack_vectors(self, code_snippet: str, vulnerability_type: str = None) -> List[Dict[str, Any]]:
        """
        Get potential attack vectors for a code snippet based on OWASP Testing Guide.
        
        Args:
            code_snippet: Code to analyze
            vulnerability_type: Optional vulnerability type to focus on
            
        Returns:
            List of attack vectors with OWASP references
        """
        # Construct query based on code and vulnerability type
        if vulnerability_type:
            query = f"Attack vectors for {vulnerability_type} vulnerability in this code: {code_snippet[:300]}"
        else:
            query = f"Potential security vulnerabilities in this code: {code_snippet[:300]}"
            
        # Retrieve OWASP context with query transformations
        context = self.retrieve_owasp_context(query, k=3, use_transformations=True)
        
        # Extract attack vectors from context
        attack_vectors = []
        for item in context:
            # Extract test ID and title
            test_id = item.get('test_id', '')
            title = item.get('title', '')
            
            # Get testing methodology for more details
            if test_id:
                try:
                    methodology = self._get_query_engine().get_testing_methodology(test_id)
                    
                    # Extract attack techniques
                    techniques = []
                    for technique in methodology.get('black_box_techniques', []):
                        techniques.append({
                            'name': technique.get('title', ''),
                            'description': technique.get('content', '')
                        })
                    
                    attack_vectors.append({
                        'test_id': test_id,
                        'title': title,
                        'category': item.get('category_name', ''),
                        'techniques': techniques,
                        'relevance': item.get('relevance', 0)
                    })
                except Exception as e:
                    logger.error(f"Error getting methodology for {test_id}: {e}")
        
        return attack_vectors
    
    def simulate_attack(self, code_snippet: str, attack_vector: Dict[str, Any]) -> Dict[str, Any]:
        """
        Simulate an attack on the code snippet using the given attack vector.
        
        Args:
            code_snippet: Code to analyze
            attack_vector: Attack vector to simulate
            
        Returns:
            Simulation results
        """
        llm = self._get_llm_client()
        
        # Construct prompt
        techniques = attack_vector.get('techniques', [])
        technique_text = ""
        
        for i, technique in enumerate(techniques[:2]):  # Limit to 2 techniques for brevity
            technique_text += f"\nTechnique {i+1}: {technique.get('name', '')}\n"
            technique_text += f"{technique.get('description', '')[:200]}...\n"
        
        prompt = f"""
        You are a security expert simulating an attack on a code snippet.
        
        ## Code Snippet
        ```
        {code_snippet}
        ```
        
        ## Attack Vector
        Test ID: {attack_vector.get('test_id', '')}
        Title: {attack_vector.get('title', '')}
        Category: {attack_vector.get('category', '')}
        
        ## Techniques
        {technique_text}
        
        Simulate this attack on the code snippet. Provide:
        1. Whether the attack would likely succeed (Yes/No/Maybe)
        2. Explanation of how the attack would work
        3. Potential impact if successful
        4. Recommendations to fix the vulnerability
        
        Format your response as JSON:
        {{
            "success_likelihood": "Yes/No/Maybe",
            "explanation": "explanation text",
            "impact": "impact description",
            "recommendations": ["rec1", "rec2", ...]
        }}
        """
        
        try:
            # Use Vertex AI client with generate method
            messages = [{"role": "user", "content": prompt}]
            response = llm.generate(
                messages,
                temperature=0.3,
                max_tokens=65536,
                response_format={"type": "json_object"}
            )
            
            # Extract text from response
            response_text = response.text if hasattr(response, 'text') else str(response)
            result = json.loads(response_text)
            
            # Add attack vector info to result
            result['attack_vector'] = {
                'test_id': attack_vector.get('test_id', ''),
                'title': attack_vector.get('title', ''),
                'category': attack_vector.get('category', '')
            }
            
            return result
        except Exception as e:
            logger.error(f"Error simulating attack: {e}")
            return {
                'success_likelihood': 'Error',
                'explanation': f"Error simulating attack: {str(e)}",
                'impact': 'Unknown',
                'recommendations': [],
                'attack_vector': {
                    'test_id': attack_vector.get('test_id', ''),
                    'title': attack_vector.get('title', ''),
                    'category': attack_vector.get('category', '')
                }
            }
    
    def analyze_code_security(self, code_snippet: str, vulnerability_types: List[str] = None) -> Dict[str, Any]:
        """
        Analyze code security using OWASP Testing Guide and MCTSr.
        
        Args:
            code_snippet: Code to analyze
            vulnerability_types: Optional list of vulnerability types to focus on
            
        Returns:
            Security analysis results
        """
        results = {
            'vulnerabilities': [],
            'owasp_references': [],
            'summary': {}
        }
        
        # If specific vulnerability types provided, analyze each
        if vulnerability_types:
            for vuln_type in vulnerability_types:
                attack_vectors = self.get_attack_vectors(code_snippet, vuln_type)
                
                for vector in attack_vectors:
                    simulation = self.simulate_attack(code_snippet, vector)
                    
                    # Only include likely vulnerabilities
                    if simulation.get('success_likelihood', '').lower() in ['yes', 'maybe']:
                        results['vulnerabilities'].append({
                            'type': vuln_type,
                            'test_id': vector.get('test_id', ''),
                            'title': vector.get('title', ''),
                            'likelihood': simulation.get('success_likelihood', ''),
                            'explanation': simulation.get('explanation', ''),
                            'impact': simulation.get('impact', ''),
                            'recommendations': simulation.get('recommendations', [])
                        })
                        
                    # Add OWASP reference
                    results['owasp_references'].append({
                        'test_id': vector.get('test_id', ''),
                        'title': vector.get('title', ''),
                        'category': vector.get('category', '')
                    })
        else:
            # General security analysis
            # First, get potential vulnerability types from code
            query = f"What types of security vulnerabilities might be present in this code: {code_snippet[:300]}"
            context = self.retrieve_owasp_context(query, k=5, use_transformations=True)
            
            # Extract unique categories
            categories = set()
            for item in context:
                category = item.get('category_name', '')
                if category:
                    categories.add(category)
            
            # Analyze each category
            for category in categories:
                attack_vectors = self.get_attack_vectors(code_snippet, category)
                
                for vector in attack_vectors:
                    simulation = self.simulate_attack(code_snippet, vector)
                    
                    # Only include likely vulnerabilities
                    if simulation.get('success_likelihood', '').lower() in ['yes', 'maybe']:
                        results['vulnerabilities'].append({
                            'type': category,
                            'test_id': vector.get('test_id', ''),
                            'title': vector.get('title', ''),
                            'likelihood': simulation.get('success_likelihood', ''),
                            'explanation': simulation.get('explanation', ''),
                            'impact': simulation.get('impact', ''),
                            'recommendations': simulation.get('recommendations', [])
                        })
                        
                    # Add OWASP reference
                    results['owasp_references'].append({
                        'test_id': vector.get('test_id', ''),
                        'title': vector.get('title', ''),
                        'category': vector.get('category', '')
                    })
        
        # Generate summary
        num_vulnerabilities = len(results['vulnerabilities'])
        if num_vulnerabilities > 0:
            results['summary'] = {
                'total_vulnerabilities': num_vulnerabilities,
                'risk_level': 'High' if num_vulnerabilities > 3 else 'Medium' if num_vulnerabilities > 1 else 'Low',
                'main_categories': list(set(v.get('type', '') for v in results['vulnerabilities'])),
                'owasp_coverage': len(set(r.get('test_id', '') for r in results['owasp_references']))
            }
        else:
            results['summary'] = {
                'total_vulnerabilities': 0,
                'risk_level': 'Low',
                'main_categories': [],
                'owasp_coverage': len(set(r.get('test_id', '') for r in results['owasp_references']))
            }
        
        return results


# Example usage
if __name__ == "__main__":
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
    
    # Initialize MCTSr RAG
    mctsr_rag = OWASPMCTSrRAG()
    
    # Analyze code security
    results = mctsr_rag.analyze_code_security(code_snippet)
    
    # Print results
    print(json.dumps(results, indent=2))