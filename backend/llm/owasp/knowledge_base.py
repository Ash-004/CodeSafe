"""
Knowledge Base Construction for OWASP Testing Guide

This module implements functionality for building a knowledge base from the OWASP Testing Guide data.
It handles chunking, indexing, and storage of the data for efficient retrieval.
"""

import json
import os
import sqlite3
from pathlib import Path
import faiss
import numpy as np
from typing import List, Dict, Any, Optional, Tuple
import logging

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class OWASPKnowledgeBase:
    """
    Knowledge base for OWASP Testing Guide data with vector search capabilities.
    """
    
    def __init__(self, db_path: str, vector_dimension: int = 384):
        """
        Initialize the OWASP Knowledge Base.
        
        Args:
            db_path: Path to SQLite database
            vector_dimension: Dimension of embedding vectors (default: 384 for all-MiniLM-L6-v2)
        """
        self.db_path = db_path
        self.vector_dimension = vector_dimension
        self.index = faiss.IndexFlatL2(vector_dimension)  # L2 distance for similarity search
        self._initialize_db()
        
    def _initialize_db(self):
        """Initialize SQLite database with required schema."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Create tables if they don't exist
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS test_categories (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL
        )
        ''')
        
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS test_items (
            id TEXT PRIMARY KEY,
            test_id TEXT NOT NULL,
            title TEXT NOT NULL,
            category_id TEXT NOT NULL,
            content TEXT NOT NULL,
            chunk_type TEXT NOT NULL,
            vector_id INTEGER,
            FOREIGN KEY (category_id) REFERENCES test_categories(id)
        )
        ''')
        
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS test_metadata (
            test_id TEXT NOT NULL,
            key TEXT NOT NULL,
            value TEXT NOT NULL,
            PRIMARY KEY (test_id, key, value)
        )
        ''')
        
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS test_relationships (
            source_id TEXT NOT NULL,
            target_id TEXT NOT NULL,
            relationship_type TEXT NOT NULL,
            PRIMARY KEY (source_id, target_id, relationship_type),
            FOREIGN KEY (source_id) REFERENCES test_items(test_id),
            FOREIGN KEY (target_id) REFERENCES test_items(test_id)
        )
        ''')
        
        conn.commit()
        conn.close()
        
    def load_data_from_json(self, json_path: str):
        """
        Load OWASP data from combined JSON file.
        
        Args:
            json_path: Path to the combined JSON file
        """
        logger.info(f"Loading data from {json_path}")
        
        try:
            with open(json_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Insert categories
            categories = set()
            for item in data:
                categories.add(item.get("category", "Uncategorized"))
                
            for category in categories:
                cursor.execute(
                    "INSERT OR IGNORE INTO test_categories (id, name) VALUES (?, ?)",
                    (category.lower().replace(" ", "_"), category)
                )
            
            # Insert test items
            for item in data:
                test_id = item.get("test_id", "")
                title = item.get("test_name", "")
                category = item.get("category", "Uncategorized")
                category_id = category.lower().replace(" ", "_")
                
                # Insert main summary
                content = item.get("summary", "")
                if content:
                    cursor.execute(
                        "INSERT OR IGNORE INTO test_items (id, test_id, title, category_id, content, chunk_type) VALUES (?, ?, ?, ?, ?, ?)",
                        (f"{test_id}-summary", test_id, title, category_id, content, "summary")
                    )
                
                # Insert remediation
                content = item.get("remediation", "")
                if content:
                    cursor.execute(
                        "INSERT OR IGNORE INTO test_items (id, test_id, title, category_id, content, chunk_type) VALUES (?, ?, ?, ?, ?, ?)",
                        (f"{test_id}-remediation", test_id, title, category_id, content, "remediation")
                    )
                
                # Insert attack vectors
                attack_vectors = item.get("attack_vectors", {})
                for method, techniques in attack_vectors.items():
                    if isinstance(techniques, dict) and "techniques" in techniques:
                        for i, technique in enumerate(techniques["techniques"]):
                            technique_name = technique.get("name", f"Technique {i+1}")
                            content = technique.get("description", "")
                            if content:
                                cursor.execute(
                                    "INSERT OR IGNORE INTO test_items (id, test_id, title, category_id, content, chunk_type) VALUES (?, ?, ?, ?, ?, ?)",
                                    (f"{test_id}-{method}-{i}", test_id, f"{title} - {technique_name}", 
                                     category_id, content, f"{method}_technique")
                                )
                
                # Insert metadata
                key_concepts = item.get("key_concepts_and_threats", [])
                for concept in key_concepts:
                    cursor.execute(
                        "INSERT OR IGNORE INTO test_metadata (test_id, key, value) VALUES (?, ?, ?)",
                        (test_id, "key_concept", concept)
                    )
                
                tools = item.get("tools", [])
                for tool in tools:
                    cursor.execute(
                        "INSERT OR IGNORE INTO test_metadata (test_id, key, value) VALUES (?, ?, ?)",
                        (test_id, "tool", tool)
                    )
                
                references = item.get("references", [])
                for ref in references:
                    cursor.execute(
                        "INSERT OR IGNORE INTO test_metadata (test_id, key, value) VALUES (?, ?, ?)",
                        (test_id, "reference", ref)
                    )
                
                # Insert relationships
                related_tests = item.get("related_tests", [])
                for related in related_tests:
                    cursor.execute(
                        "INSERT OR IGNORE INTO test_relationships (source_id, target_id, relationship_type) VALUES (?, ?, ?)",
                        (test_id, related, "related")
                    )
            
            conn.commit()
            conn.close()
            logger.info(f"Successfully loaded data from {json_path}")
            
        except Exception as e:
            logger.error(f"Error loading data: {str(e)}")
            raise
    
    def add_embeddings(self, item_id: str, embedding: np.ndarray):
        """
        Add embedding vector for a test item.
        
        Args:
            item_id: ID of the test item
            embedding: Embedding vector as numpy array
        """
        # Add to FAISS index
        vector_id = self.index.ntotal
        self.index.add(np.array([embedding], dtype=np.float32))
        
        # Update database with vector ID
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE test_items SET vector_id = ? WHERE id = ?",
            (vector_id, item_id)
        )
        conn.commit()
        conn.close()
    
    def search(self, query_embedding: np.ndarray, k: int = 5) -> List[Dict[str, Any]]:
        """
        Search for similar items using vector similarity.
        
        Args:
            query_embedding: Embedding vector for the query
            k: Number of results to return
            
        Returns:
            List of matching items with their content and metadata
        """
        # Ensure we don't request more items than we have
        k = min(k, self.index.ntotal)
        if k == 0:
            return []
            
        # Perform similarity search
        distances, indices = self.index.search(np.array([query_embedding], dtype=np.float32), k)
        
        # Get corresponding items from database
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        results = []
        for i, idx in enumerate(indices[0]):
            cursor.execute(
                """
                SELECT ti.*, tc.name as category_name 
                FROM test_items ti 
                JOIN test_categories tc ON ti.category_id = tc.id 
                WHERE ti.vector_id = ?
                """, 
                (int(idx),)
            )
            item = dict(cursor.fetchone())
            
            # Add metadata
            cursor.execute(
                "SELECT key, value FROM test_metadata WHERE test_id = ?",
                (item['test_id'],)
            )
            metadata = {}
            for row in cursor.fetchall():
                key, value = row['key'], row['value']
                if key not in metadata:
                    metadata[key] = []
                metadata[key].append(value)
                
            item['metadata'] = metadata
            item['distance'] = float(distances[0][i])
            results.append(item)
            
        conn.close()
        return results
    
    def search_by_metadata(self, key: str, value: str) -> List[Dict[str, Any]]:
        """
        Search for items by metadata.
        
        Args:
            key: Metadata key (e.g., 'key_concept', 'tool')
            value: Value to search for
            
        Returns:
            List of matching items
        """
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute(
            """
            SELECT DISTINCT ti.*, tc.name as category_name 
            FROM test_items ti 
            JOIN test_categories tc ON ti.category_id = tc.id 
            JOIN test_metadata tm ON ti.test_id = tm.test_id 
            WHERE tm.key = ? AND tm.value LIKE ?
            """,
            (key, f"%{value}%")
        )
        
        results = []
        for row in cursor.fetchall():
            results.append(dict(row))
            
        conn.close()
        return results
    
    def get_test_by_id(self, test_id: str) -> Dict[str, Any]:
        """
        Get complete test information by test ID.
        
        Args:
            test_id: OWASP test ID (e.g., 'OTG-INFO-001')
            
        Returns:
            Complete test information with all chunks and metadata
        """
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # Get basic test info from summary
        cursor.execute(
            """
            SELECT ti.*, tc.name as category_name 
            FROM test_items ti 
            JOIN test_categories tc ON ti.category_id = tc.id 
            WHERE ti.test_id = ? AND ti.chunk_type = 'summary'
            """,
            (test_id,)
        )
        
        row = cursor.fetchone()
        if not row:
            conn.close()
            return {}
            
        test_info = dict(row)
        
        # Get all chunks
        cursor.execute(
            "SELECT * FROM test_items WHERE test_id = ? ORDER BY chunk_type",
            (test_id,)
        )
        
        chunks = []
        for row in cursor.fetchall():
            chunks.append(dict(row))
        
        test_info['chunks'] = chunks
        
        # Get metadata
        cursor.execute(
            "SELECT key, value FROM test_metadata WHERE test_id = ?",
            (test_id,)
        )
        
        metadata = {}
        for row in cursor.fetchall():
            key, value = row['key'], row['value']
            if key not in metadata:
                metadata[key] = []
            metadata[key].append(value)
            
        test_info['metadata'] = metadata
        
        # Get related tests
        cursor.execute(
            "SELECT target_id FROM test_relationships WHERE source_id = ?",
            (test_id,)
        )
        
        related_tests = [row[0] for row in cursor.fetchall()]
        test_info['related_tests'] = related_tests
        
        conn.close()
        return test_info
    
    def save_index(self, index_path: str):
        """Save the FAISS index to disk."""
        faiss.write_index(self.index, index_path)
        logger.info(f"Saved FAISS index to {index_path}")
    
    def load_index(self, index_path: str):
        """Load the FAISS index from disk."""
        self.index = faiss.read_index(index_path)
        logger.info(f"Loaded FAISS index from {index_path}")


def build_knowledge_base(json_path: str, output_dir: str):
    """
    Build a complete knowledge base from the OWASP Testing Guide JSON data.
    
    Args:
        json_path: Path to the combined JSON file
        output_dir: Directory to store the knowledge base files
    """
    os.makedirs(output_dir, exist_ok=True)
    
    db_path = os.path.join(output_dir, "owasp_kb.db")
    index_path = os.path.join(output_dir, "owasp_vectors.index")
    
    kb = OWASPKnowledgeBase(db_path)
    kb.load_data_from_json(json_path)
    
    # At this point, embeddings would be generated and added,
    # but that will be implemented in the embedding.py module
    
    # Save empty index for now
    kb.save_index(index_path)
    
    return kb


if __name__ == "__main__":
    # Example usage
    json_path = "data/raw/rag_data/combined_full.json"
    output_dir = "data/processed/owasp_kb"
    
    kb = build_knowledge_base(json_path, output_dir)
    print(f"Knowledge base built successfully at {output_dir}") 