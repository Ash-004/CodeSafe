"""
Query Transformations for OWASP Knowledge Base

This module provides techniques to transform user queries to improve retrieval effectiveness
from the OWASP Testing Guide knowledge base.
"""

import logging
from typing import List, Dict, Any, Optional, Union
import re
import os

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class QueryTransformer:
    """
    Implements various query transformation techniques to improve retrieval from OWASP knowledge base.
    """
    
    def __init__(self, llm_client=None):
        """
        Initialize the query transformer.
        
        Args:
            llm_client: LLM client for generating transformations (if None, will use default)
        """
        self.llm_client = llm_client
        
    def _get_llm_client(self):
        """Get or initialize LLM client."""
        if self.llm_client is None:
            try:
                from openai import OpenAI
                api_key = os.environ.get("OPENAI_API_KEY")
                if not api_key:
                    logger.warning("No OpenAI API key found in environment variables.")
                self.llm_client = OpenAI(api_key=api_key)
            except ImportError:
                logger.error("Failed to import OpenAI. Please install with: pip install openai")
                raise
        return self.llm_client
    
    def rewrite_query(self, query: str) -> str:
        """
        Rewrite the query to better match security testing terminology.
        
        Args:
            query: Original user query
            
        Returns:
            Rewritten query
        """
        llm = self._get_llm_client()
        
        prompt = f"""
        You are a security expert specializing in the OWASP Testing Guide.
        Rewrite the following query to better match security testing terminology and concepts from OWASP:
        
        Query: {query}
        
        Rewritten query:
        """
        
        try:
            # Check if we're using a Gemini client or OpenAI client
            if hasattr(llm, 'create'):  # Gemini client
                response = llm.create(
                    model="gemini-2.0-flash-lite",  # Use Gemini model instead of OpenAI model
                    messages=[{"role": "user", "content": prompt}],
                    temperature=0.3,
                    max_tokens=100
                )
            else:  # OpenAI client
                response = llm.chat.completions.create(
                    model="gpt-3.5-turbo",
                    messages=[{"role": "user", "content": prompt}],
                    temperature=0.3,
                    max_tokens=100
                )
            rewritten = response.choices[0].message.content.strip()
            logger.info(f"Rewritten query: '{query}' -> '{rewritten}'")
            return rewritten
        except Exception as e:
            logger.error(f"Error rewriting query: {e}")
            return query
    
    def step_back_prompting(self, query: str) -> str:
        """
        Generate a broader query to capture more context.
        
        Args:
            query: Original user query
            
        Returns:
            Broader query
        """
        llm = self._get_llm_client()
        
        prompt = f"""
        You are a security expert specializing in the OWASP Testing Guide.
        Take a step back from the specific query below and generate a broader query that captures 
        the security testing category or methodology this would fall under in OWASP:
        
        Specific query: {query}
        
        Broader query:
        """
        
        try:
            # Check if we're using a Gemini client or OpenAI client
            if hasattr(llm, 'create'):  # Gemini client
                response = llm.create(
                    model="gemini-2.0-flash-lite",  # Use Gemini model instead of OpenAI model
                    messages=[{"role": "user", "content": prompt}],
                    temperature=0.3,
                    max_tokens=100
                )
            else:  # OpenAI client
                response = llm.chat.completions.create(
                    model="gpt-3.5-turbo",
                    messages=[{"role": "user", "content": prompt}],
                    temperature=0.3,
                    max_tokens=100
                )
            broader = response.choices[0].message.content.strip()
            logger.info(f"Broader query: '{query}' -> '{broader}'")
            return broader
        except Exception as e:
            logger.error(f"Error generating broader query: {e}")
            return query
    
    def decompose_query(self, query: str) -> List[str]:
        """
        Break down a complex query into simpler sub-queries.
        
        Args:
            query: Original complex user query
            
        Returns:
            List of simpler sub-queries
        """
        llm = self._get_llm_client()
        
        prompt = f"""
        You are a security expert specializing in the OWASP Testing Guide.
        Break down the following complex security testing query into 2-4 simpler sub-queries 
        that together would help answer the original question:
        
        Complex query: {query}
        
        Format your response as a numbered list of sub-queries only, one per line:
        1. [First sub-query]
        2. [Second sub-query]
        ...
        """
        
        try:
            # Check if we're using a Gemini client or OpenAI client
            if hasattr(llm, 'create'):  # Gemini client
                response = llm.create(
                    model="gemini-2.0-flash-lite",  # Use Gemini model instead of OpenAI model
                    messages=[{"role": "user", "content": prompt}],
                    temperature=0.3,
                    max_tokens=200
                )
            else:  # OpenAI client
                response = llm.chat.completions.create(
                    model="gpt-3.5-turbo",
                    messages=[{"role": "user", "content": prompt}],
                    temperature=0.3,
                    max_tokens=200
                )
            
            sub_queries_text = response.choices[0].message.content.strip()
            # Extract sub-queries using regex
            sub_queries = re.findall(r'\d+\.\s*(.*)', sub_queries_text)
            
            if not sub_queries:
                logger.warning(f"Failed to extract sub-queries from: {sub_queries_text}")
                return [query]
                
            logger.info(f"Decomposed query: '{query}' -> {len(sub_queries)} sub-queries")
            return sub_queries
        except Exception as e:
            logger.error(f"Error decomposing query: {e}")
            return [query]
    
    def transform_query(self, query: str, techniques: List[str] = None) -> Dict[str, Union[str, List[str]]]:
        """
        Apply multiple transformation techniques to a query.
        
        Args:
            query: Original user query
            techniques: List of techniques to apply ('rewrite', 'step_back', 'decompose')
                        If None, applies all techniques
        
        Returns:
            Dictionary with original and transformed queries
        """
        if techniques is None:
            techniques = ['rewrite', 'step_back', 'decompose']
            
        result = {
            'original': query,
            'transformations': {}
        }
        
        if 'rewrite' in techniques:
            result['transformations']['rewrite'] = self.rewrite_query(query)
            
        if 'step_back' in techniques:
            result['transformations']['step_back'] = self.step_back_prompting(query)
            
        if 'decompose' in techniques:
            result['transformations']['decompose'] = self.decompose_query(query)
        
        return result


# Utility functions for direct use
def rewrite_security_query(query: str, llm_client=None) -> str:
    """Utility function to rewrite a security query."""
    transformer = QueryTransformer(llm_client)
    return transformer.rewrite_query(query)

def get_broader_security_context(query: str, llm_client=None) -> str:
    """Utility function to get broader security context."""
    transformer = QueryTransformer(llm_client)
    return transformer.step_back_prompting(query)

def decompose_security_query(query: str, llm_client=None) -> List[str]:
    """Utility function to decompose a security query."""
    transformer = QueryTransformer(llm_client)
    return transformer.decompose_query(query) 