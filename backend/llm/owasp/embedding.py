"""
Embedding Generation for OWASP Testing Guide

This module handles the generation of embeddings for OWASP Testing Guide content
using sentence transformers for general text and code-specific models for code snippets.
"""

import os
import json
import sqlite3
import numpy as np
from typing import List, Dict, Any, Optional, Tuple, Union
import logging
from pathlib import Path
import hashlib
from tqdm import tqdm
import torch

# Import the knowledge base module
from backend.llm.owasp.knowledge_base import OWASPKnowledgeBase

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class OWASPEmbeddingGenerator:
    """
    Generates and manages embeddings for OWASP Testing Guide content.
    """
    
    def __init__(self, cache_dir: str = None, use_gpu: bool = True):
        """
        Initialize the embedding generator.
        
        Args:
            cache_dir: Directory to cache embeddings
            use_gpu: Whether to use GPU for embedding generation if available
        """
        self.cache_dir = cache_dir
        if cache_dir:
            os.makedirs(cache_dir, exist_ok=True)
            
        self.use_gpu = use_gpu and torch.cuda.is_available()
        self.device = torch.device('cuda' if self.use_gpu else 'cpu')
        
        # Initialize models lazily when needed
        self._text_model = None
        self._code_model = None
        
        logger.info(f"Embedding generator initialized (GPU: {self.use_gpu})")
    
    @property
    def text_model(self):
        """Lazy-load text embedding model."""
        if self._text_model is None:
            try:
                from sentence_transformers import SentenceTransformer
                logger.info("Loading text embedding model: all-MiniLM-L6-v2")
                self._text_model = SentenceTransformer('all-MiniLM-L6-v2', device=self.device)
            except ImportError:
                logger.error("Failed to import SentenceTransformer. Please install with: pip install sentence-transformers")
                raise
        return self._text_model
    
    @property
    def code_model(self):
        """Lazy-load code embedding model."""
        if self._code_model is None:
            try:
                from sentence_transformers import SentenceTransformer
                logger.info("Loading code embedding model: microsoft/codebert-base")
                self._code_model = SentenceTransformer('microsoft/codebert-base', device=self.device)
            except ImportError:
                logger.error("Failed to import SentenceTransformer. Please install with: pip install sentence-transformers")
                raise
        return self._code_model
    
    def _get_cache_path(self, text: str, model_name: str) -> str:
        """Get cache file path for a given text and model."""
        if not self.cache_dir:
            return None
            
        # Create a hash of the text to use as filename
        text_hash = hashlib.md5(text.encode()).hexdigest()
        return os.path.join(self.cache_dir, f"{model_name}_{text_hash}.npy")
    
    def _load_from_cache(self, text: str, model_name: str) -> Optional[np.ndarray]:
        """Try to load embedding from cache."""
        if not self.cache_dir:
            return None
            
        cache_path = self._get_cache_path(text, model_name)
        if cache_path and os.path.exists(cache_path):
            try:
                return np.load(cache_path)
            except Exception as e:
                logger.warning(f"Failed to load embedding from cache: {e}")
                return None
        return None
    
    def _save_to_cache(self, text: str, embedding: np.ndarray, model_name: str) -> None:
        """Save embedding to cache."""
        if not self.cache_dir:
            return
            
        cache_path = self._get_cache_path(text, model_name)
        if cache_path:
            try:
                np.save(cache_path, embedding)
            except Exception as e:
                logger.warning(f"Failed to save embedding to cache: {e}")
    
    def embed_text(self, text: str) -> np.ndarray:
        """
        Generate embedding for general text.
        
        Args:
            text: Text to embed
            
        Returns:
            Embedding as numpy array
        """
        # Check cache first
        cached = self._load_from_cache(text, "text")
        if cached is not None:
            return cached
            
        # Generate embedding
        embedding = self.text_model.encode(text, normalize_embeddings=True)
        
        # Save to cache
        self._save_to_cache(text, embedding, "text")
        
        return embedding
    
    def embed_code(self, code: str) -> np.ndarray:
        """
        Generate embedding for code snippets.
        
        Args:
            code: Code to embed
            
        Returns:
            Embedding as numpy array
        """
        # Check cache first
        cached = self._load_from_cache(code, "code")
        if cached is not None:
            return cached
            
        # Generate embedding
        embedding = self.code_model.encode(code, normalize_embeddings=True)
        
        # Save to cache
        self._save_to_cache(code, embedding, "code")
        
        return embedding
    
    def embed_mixed_content(self, content: str) -> np.ndarray:
        """
        Generate embedding for mixed content (text with possible code snippets).
        Uses a heuristic to detect code blocks and combines embeddings.
        
        Args:
            content: Mixed content to embed
            
        Returns:
            Combined embedding as numpy array
        """
        # Simple heuristic to detect code blocks: look for indentation patterns
        # and common code indicators
        code_indicators = [
            '```', 'def ', 'class ', 'function', 'import ', 'from ', '<script', 
            '<html', '<?php', 'SELECT ', 'CREATE TABLE', 'curl ', 'wget '
        ]
        
        has_code = any(indicator in content for indicator in code_indicators)
        
        if has_code:
            # For mixed content, we'll use only the text embedding model for consistency
            # This avoids dimension mismatch issues between different models
            logger.info("Mixed content detected, using text embedding model for consistency")
            return self.embed_text(content)
        else:
            # For pure text, just use the text model
            return self.embed_text(content)
    
    def process_knowledge_base(self, kb: OWASPKnowledgeBase, batch_size: int = 32) -> None:
        """
        Process all items in the knowledge base and add embeddings.
        
        Args:
            kb: OWASPKnowledgeBase instance
            batch_size: Batch size for processing
        """
        # Get all items from database
        conn = sqlite3.connect(kb.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("SELECT id, content FROM test_items")
        items = cursor.fetchall()
        conn.close()
        
        logger.info(f"Processing {len(items)} items for embedding generation")
        
        # Process in batches
        for i in tqdm(range(0, len(items), batch_size), desc="Generating embeddings"):
            batch = items[i:i+batch_size]
            
            for item in batch:
                item_id = item['id']
                content = item['content']
                
                # Generate embedding
                embedding = self.embed_mixed_content(content)
                
                # Add to knowledge base
                kb.add_embeddings(item_id, embedding)
                
        logger.info(f"Completed embedding generation for {len(items)} items")


def process_owasp_data(json_path: str, output_dir: str, cache_dir: str = None, use_gpu: bool = True) -> Tuple[OWASPKnowledgeBase, OWASPEmbeddingGenerator]:
    """
    Process OWASP data from JSON and create a knowledge base with embeddings.
    
    Args:
        json_path: Path to the combined JSON file
        output_dir: Directory to store the knowledge base files
        cache_dir: Directory to cache embeddings
        use_gpu: Whether to use GPU for embedding generation
        
    Returns:
        Tuple of (knowledge_base, embedding_generator)
    """
    os.makedirs(output_dir, exist_ok=True)
    if cache_dir:
        os.makedirs(cache_dir, exist_ok=True)
    
    # Initialize knowledge base
    db_path = os.path.join(output_dir, "owasp_kb.db")
    index_path = os.path.join(output_dir, "owasp_vectors.index")
    
    kb = OWASPKnowledgeBase(db_path)
    
    # Load data if not already loaded
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='test_items'")
    tables_exist = cursor.fetchone()[0] > 0
    
    if tables_exist:
        cursor.execute("SELECT COUNT(*) FROM test_items")
        item_count = cursor.fetchone()[0]
        conn.close()
        
        if item_count == 0:
            # Database exists but is empty, load data
            kb.load_data_from_json(json_path)
    else:
        conn.close()
        # Database doesn't exist or tables don't exist, initialize and load data
        kb.load_data_from_json(json_path)
    
    # Initialize embedding generator
    embedding_generator = OWASPEmbeddingGenerator(cache_dir=cache_dir, use_gpu=use_gpu)
    
    # Process knowledge base with embeddings
    embedding_generator.process_knowledge_base(kb)
    
    # Save the index
    kb.save_index(index_path)
    
    return kb, embedding_generator


if __name__ == "__main__":
    # Example usage
    json_path = "data/raw/rag_data/combined_full.json"
    output_dir = "data/processed/owasp_kb"
    cache_dir = "data/processed/owasp_kb/embedding_cache"
    
    kb, _ = process_owasp_data(json_path, output_dir, cache_dir)
    print(f"Knowledge base with embeddings built successfully at {output_dir}") 