"""
Test script for processing OWASP data with fixed embedding code.
"""

import os
import sys
import logging

# Add project root to path
sys.path.append(os.path.abspath("."))

from backend.llm.owasp.embedding import process_owasp_data

def main():
    # Set paths
    json_path = "data/raw/rag_data/combined_full.json"
    output_dir = "data/processed/owasp_kb"
    cache_dir = "data/processed/owasp_kb/embedding_cache"
    
    # Ensure directories exist
    os.makedirs(output_dir, exist_ok=True)
    os.makedirs(cache_dir, exist_ok=True)
    
    print(f"Processing OWASP data from {json_path}")
    print(f"Output directory: {output_dir}")
    print(f"Cache directory: {cache_dir}")
    
    try:
        # Process data
        kb, _ = process_owasp_data(json_path, output_dir, cache_dir)
        print(f"Knowledge base with embeddings built successfully at {output_dir}")
    except Exception as e:
        print(f"Error processing OWASP data: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main() 