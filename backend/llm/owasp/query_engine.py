"""
Query Engine for OWASP Testing Guide Knowledge Base

This module provides functionality for querying the OWASP Testing Guide knowledge base
with semantic search capabilities and context-aware filtering.
"""

import os
import json
import sqlite3
import numpy as np
from typing import List, Dict, Any, Optional, Tuple, Union
import logging
from pathlib import Path
import re

# Import the knowledge base and embedding modules
from backend.llm.owasp.knowledge_base import OWASPKnowledgeBase
from backend.llm.owasp.embedding import OWASPEmbeddingGenerator
from backend.llm.owasp.query_transformations import QueryTransformer

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class OWASPQueryEngine:
    """
    Query engine for retrieving information from the OWASP Testing Guide knowledge base.
    """
    
    def __init__(self, kb: OWASPKnowledgeBase, embedding_generator: OWASPEmbeddingGenerator, llm_client=None):
        """
        Initialize the query engine.
        
        Args:
            kb: OWASPKnowledgeBase instance
            embedding_generator: OWASPEmbeddingGenerator instance
            llm_client: Optional LLM client for query transformations
        """
        self.kb = kb
        self.embedding_generator = embedding_generator
        self.query_log = []
        self.query_transformer = QueryTransformer(llm_client)
        
    def search(self, query: str, k: int = 5, category: str = None, 
               test_id: str = None, chunk_type: str = None) -> List[Dict[str, Any]]:
        """
        Search the knowledge base for relevant information.
        
        Args:
            query: Search query
            k: Number of results to return
            category: Filter by category (e.g., "Information Gathering")
            test_id: Filter by test ID (e.g., "OTG-INFO-001")
            chunk_type: Filter by chunk type (e.g., "summary", "remediation")
            
        Returns:
            List of matching items with their content and metadata
        """
        # Log the query for continuous improvement
        self.query_log.append({
            'query': query,
            'filters': {
                'category': category,
                'test_id': test_id,
                'chunk_type': chunk_type
            }
        })
        
        # Generate embedding for the query
        query_embedding = self.embedding_generator.embed_mixed_content(query)
        
        # Get initial results from vector search
        results = self.kb.search(query_embedding, k=k*2)  # Get more results than needed for filtering
        
        # Apply filters if specified
        if category or test_id or chunk_type:
            filtered_results = []
            for result in results:
                if category and result.get('category_name', '').lower() != category.lower():
                    continue
                if test_id and result.get('test_id', '') != test_id:
                    continue
                if chunk_type and result.get('chunk_type', '') != chunk_type:
                    continue
                filtered_results.append(result)
            results = filtered_results
        
        # Limit to k results
        results = results[:k]
        
        # Add relevance score (convert distance to similarity score)
        for result in results:
            # Convert distance to similarity score (0-100)
            result['relevance'] = max(0, min(100, 100 * (1 - result.get('distance', 0))))
            
        return results
    
    def expand_query(self, query: str) -> str:
        """
        Expand the query with relevant terms to improve recall.
        
        Args:
            query: Original query
            
        Returns:
            Expanded query
        """
        # Simple query expansion based on common OWASP terminology
        expansions = {
            'xss': 'cross site scripting',
            'csrf': 'cross site request forgery',
            'sqli': 'sql injection',
            'rce': 'remote code execution',
            'ssrf': 'server side request forgery',
            'idor': 'insecure direct object reference',
            'auth': 'authentication authorization',
            'authn': 'authentication',
            'authz': 'authorization',
            'password': 'password credentials authentication',
            'injection': 'injection sql command os ldap',
            'session': 'session management cookie',
            'config': 'configuration misconfiguration',
        }
        
        expanded = query
        for term, expansion in expansions.items():
            # Only expand if the term is found as a whole word
            pattern = r'\b' + re.escape(term) + r'\b'
            if re.search(pattern, query.lower()):
                expanded = f"{expanded} {expansion}"
                
        return expanded
    
    def search_with_expansion(self, query: str, k: int = 5, **kwargs) -> List[Dict[str, Any]]:
        """
        Search with query expansion for improved recall.
        
        Args:
            query: Search query
            k: Number of results to return
            **kwargs: Additional filters (category, test_id, chunk_type)
            
        Returns:
            List of matching items with their content and metadata
        """
        # Expand the query
        expanded_query = self.expand_query(query)
        
        # If query was expanded, do two searches and combine results
        if expanded_query != query:
            # Search with original query
            original_results = self.search(query, k=k, **kwargs)
            
            # Search with expanded query
            expanded_results = self.search(expanded_query, k=k, **kwargs)
            
            # Combine results, removing duplicates
            seen_ids = set()
            combined_results = []
            
            # Add original results first (higher priority)
            for result in original_results:
                result_id = result.get('id')
                if result_id not in seen_ids:
                    seen_ids.add(result_id)
                    combined_results.append(result)
            
            # Add expanded results
            for result in expanded_results:
                result_id = result.get('id')
                if result_id not in seen_ids:
                    seen_ids.add(result_id)
                    combined_results.append(result)
            
            # Return top k results
            return combined_results[:k]
        else:
            # No expansion, just do regular search
            return self.search(query, k=k, **kwargs)
    
    def get_related_tests(self, test_id: str) -> List[Dict[str, Any]]:
        """
        Get related tests for a given test ID.
        
        Args:
            test_id: OWASP test ID (e.g., "OTG-INFO-001")
            
        Returns:
            List of related test information
        """
        # Get test information
        test_info = self.kb.get_test_by_id(test_id)
        if not test_info:
            return []
            
        # Get related test IDs
        related_ids = test_info.get('related_tests', [])
        
        # Get information for each related test
        related_tests = []
        for related_id in related_ids:
            related_info = self.kb.get_test_by_id(related_id)
            if related_info:
                # Include only summary information
                summary = next((chunk for chunk in related_info.get('chunks', []) 
                               if chunk.get('chunk_type') == 'summary'), {})
                
                related_tests.append({
                    'test_id': related_id,
                    'title': related_info.get('title', ''),
                    'category': related_info.get('category_name', ''),
                    'summary': summary.get('content', '')
                })
                
        return related_tests
    
    def get_test_by_vulnerability(self, vulnerability_type: str) -> List[Dict[str, Any]]:
        """
        Find tests related to a specific vulnerability type.
        
        Args:
            vulnerability_type: Type of vulnerability (e.g., "SQL Injection")
            
        Returns:
            List of relevant tests
        """
        # Search by metadata (key concepts)
        results = self.kb.search_by_metadata('key_concept', vulnerability_type)
        
        # If no results, try semantic search
        if not results:
            query = f"vulnerability test for {vulnerability_type}"
            results = self.search_with_expansion(query, k=5)
            
        return results
    
    def get_testing_methodology(self, test_id: str) -> Dict[str, Any]:
        """
        Get complete testing methodology for a specific test.
        
        Args:
            test_id: OWASP test ID (e.g., "OTG-INFO-001")
            
        Returns:
            Complete test methodology with all relevant information
        """
        # Get test information
        test_info = self.kb.get_test_by_id(test_id)
        if not test_info:
            return {}
            
        # Extract relevant chunks
        summary = next((chunk for chunk in test_info.get('chunks', []) 
                       if chunk.get('chunk_type') == 'summary'), {}).get('content', '')
                       
        remediation = next((chunk for chunk in test_info.get('chunks', []) 
                           if chunk.get('chunk_type') == 'remediation'), {}).get('content', '')
        
        # Extract attack techniques
        black_box_techniques = [chunk for chunk in test_info.get('chunks', []) 
                               if chunk.get('chunk_type', '').startswith('black_box')]
                               
        gray_box_techniques = [chunk for chunk in test_info.get('chunks', []) 
                              if chunk.get('chunk_type', '').startswith('gray_box')]
        
        # Format the methodology
        methodology = {
            'test_id': test_id,
            'title': test_info.get('title', ''),
            'category': test_info.get('category_name', ''),
            'summary': summary,
            'remediation': remediation,
            'black_box_techniques': [
                {
                    'title': technique.get('title', '').split(' - ')[-1] if ' - ' in technique.get('title', '') else '',
                    'content': technique.get('content', '')
                }
                for technique in black_box_techniques
            ],
            'gray_box_techniques': [
                {
                    'title': technique.get('title', '').split(' - ')[-1] if ' - ' in technique.get('title', '') else '',
                    'content': technique.get('content', '')
                }
                for technique in gray_box_techniques
            ],
            'metadata': test_info.get('metadata', {}),
            'related_tests': self.get_related_tests(test_id)
        }
        
        return methodology
    
    def search_by_category(self, category: str, k: int = 10) -> List[Dict[str, Any]]:
        """
        Get all tests in a specific category.
        
        Args:
            category: Test category (e.g., "Information Gathering")
            k: Maximum number of results
            
        Returns:
            List of tests in the category
        """
        conn = sqlite3.connect(self.kb.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute(
            """
            SELECT DISTINCT ti.test_id, ti.title, tc.name as category_name 
            FROM test_items ti 
            JOIN test_categories tc ON ti.category_id = tc.id 
            WHERE tc.name LIKE ? AND ti.chunk_type = 'summary'
            LIMIT ?
            """,
            (f"%{category}%", k)
        )
        
        results = []
        for row in cursor.fetchall():
            results.append(dict(row))
            
        conn.close()
        return results

    def search_with_transformations(self, query: str, k: int = 5, 
                                   transformations: List[str] = None, 
                                   combine_results: bool = True,
                                   **kwargs) -> Dict[str, Any]:
        """
        Search with query transformations for improved retrieval.
        
        Args:
            query: Original search query
            k: Number of results to return
            transformations: List of transformation techniques to apply ('rewrite', 'step_back', 'decompose')
                            If None, applies all techniques
            combine_results: Whether to combine results from all transformations
            **kwargs: Additional filters (category, test_id, chunk_type)
            
        Returns:
            Dictionary with original query, transformed queries, and search results
        """
        # Apply transformations
        transformed = self.query_transformer.transform_query(query, techniques=transformations)
        
        # Initialize results dictionary
        results = {
            'original_query': query,
            'transformations': transformed['transformations'],
            'results': {}
        }
        
        # Search with original query
        results['results']['original'] = self.search(query, k=k, **kwargs)
        
        # Search with rewritten query if available
        if 'rewrite' in transformed['transformations']:
            rewritten = transformed['transformations']['rewrite']
            results['results']['rewrite'] = self.search(rewritten, k=k, **kwargs)
            
        # Search with broader query if available
        if 'step_back' in transformed['transformations']:
            broader = transformed['transformations']['step_back']
            results['results']['step_back'] = self.search(broader, k=k, **kwargs)
            
        # Search with decomposed queries if available
        if 'decompose' in transformed['transformations']:
            sub_queries = transformed['transformations']['decompose']
            sub_results = []
            
            for sub_query in sub_queries:
                sub_results.extend(self.search(sub_query, k=max(1, k // len(sub_queries)), **kwargs))
                
            # Remove duplicates
            seen_ids = set()
            unique_sub_results = []
            
            for result in sub_results:
                result_id = result.get('id')
                if result_id not in seen_ids:
                    seen_ids.add(result_id)
                    unique_sub_results.append(result)
                    
            results['results']['decompose'] = unique_sub_results[:k]
            
        # Combine results if requested
        if combine_results:
            # Combine all results, removing duplicates and preserving order
            combined = []
            seen_ids = set()
            
            # Process results in order of priority
            result_types = ['original', 'rewrite', 'step_back', 'decompose']
            
            for result_type in result_types:
                if result_type in results['results']:
                    for result in results['results'][result_type]:
                        result_id = result.get('id')
                        if result_id not in seen_ids:
                            seen_ids.add(result_id)
                            combined.append(result)
            
            results['combined_results'] = combined[:k]
            
        return results


def load_query_engine(kb_dir: str, cache_dir: str = None, use_gpu: bool = True, llm_client=None) -> OWASPQueryEngine:
    """
    Load the query engine from existing knowledge base files.
    
    Args:
        kb_dir: Directory containing knowledge base files
        cache_dir: Directory for embedding cache
        use_gpu: Whether to use GPU for embedding generation
        llm_client: Optional LLM client for query transformations
        
    Returns:
        Initialized OWASPQueryEngine
    """
    # Check if knowledge base files exist
    db_path = os.path.join(kb_dir, "owasp_kb.db")
    index_path = os.path.join(kb_dir, "owasp_vectors.index")
    
    if not os.path.exists(db_path) or not os.path.exists(index_path):
        raise FileNotFoundError(f"Knowledge base files not found in {kb_dir}")
    
    # Initialize knowledge base
    kb = OWASPKnowledgeBase(db_path)
    kb.load_index(index_path)
    
    # Initialize embedding generator
    embedding_generator = OWASPEmbeddingGenerator(cache_dir=cache_dir, use_gpu=use_gpu)
    
    # Initialize query engine
    query_engine = OWASPQueryEngine(kb, embedding_generator, llm_client)
    
    return query_engine


if __name__ == "__main__":
    # Example usage
    kb_dir = "data/processed/owasp_kb"
    cache_dir = "data/processed/owasp_kb/embedding_cache"
    
    try:
        # Try to load existing knowledge base
        query_engine = load_query_engine(kb_dir, cache_dir)
        print("Query engine loaded successfully")
        
        # Example queries
        results = query_engine.search("How to test for SQL injection", k=3)
        print("\nSearch results for 'How to test for SQL injection':")
        for i, result in enumerate(results):
            print(f"{i+1}. {result['title']} (Relevance: {result['relevance']:.1f}%)")
            print(f"   Category: {result['category_name']}")
            print(f"   Test ID: {result['test_id']}")
            print(f"   Content snippet: {result['content'][:100]}...")
            
    except FileNotFoundError:
        print(f"Knowledge base not found in {kb_dir}. Please build it first using embedding.py") 