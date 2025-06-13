

import os
import json
import re
from typing import List, Dict, Any
import chromadb
from chromadb.utils import embedding_functions
import uuid


INPUT_FILE = os.path.join(
    os.path.dirname(__file__), "businesslogicflaws"
)  
OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "business_logic_rag")
CHUNK_SIZE = 1000  
CHUNK_OVERLAP = 200  


def extract_sections(text: str) -> List[Dict[str, Any]]:
    """
    Extract sections from the business logic flaws document.
    Each section will become a document in the RAG database.
    """
    
    
    sections = []

    
    heading_pattern = r"([A-Z][A-Za-z\s]+:|\n- [A-Z][A-Za-z\s]+)"
    headings = re.finditer(heading_pattern, text)

    start_positions = [0]
    for match in headings:
        start_positions.append(match.start())

    
    start_positions.append(len(text))

    
    for i in range(len(start_positions) - 1):
        start = start_positions[i]
        end = start_positions[i + 1]
        section_text = text[start:end].strip()

        if len(section_text) < 50:  
            continue

        
        title_match = re.match(r"^([A-Za-z\s\-:]+)", section_text)
        title = title_match.group(1).strip() if title_match else "Untitled Section"

        sections.append({"title": title, "content": section_text, "id": f"section-{i}"})

    return sections


def chunk_sections(sections: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Break down sections into smaller chunks for better RAG performance.
    """
    chunks = []
    for section in sections:
        content = section["content"]
        section_id = section["id"]

        
        if len(content) <= CHUNK_SIZE:
            
            chunks.append(
                {
                    "title": section["title"],
                    "content": content,
                    "id": f"{section_id}-{str(uuid.uuid4())[:8]}",
                }
            )
            continue

        
        chunk_count = 0
        for i in range(0, len(content), CHUNK_SIZE - CHUNK_OVERLAP):
            chunk_content = content[i : i + CHUNK_SIZE]
            if len(chunk_content) < 100:  
                continue

            
            chunks.append(
                {
                    "title": section["title"],
                    "content": chunk_content,
                    "id": f"{section_id}-chunk-{chunk_count}-{str(uuid.uuid4())[:8]}",
                }
            )
            chunk_count += 1

    return chunks


def create_chroma_db(chunks: List[Dict[str, Any]]):
    """
    Create a Chroma DB from the chunks.
    """
    
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    
    embedding_function = embedding_functions.DefaultEmbeddingFunction()

    
    client = chromadb.PersistentClient(path=OUTPUT_DIR)

    
    try:
        client.delete_collection(name="business_logic_flaws")
        print("Deleted existing collection")
    except:
        pass

    collection = client.create_collection(
        name="business_logic_flaws", embedding_function=embedding_function
    )

    
    documents = [chunk["content"] for chunk in chunks]
    ids = [chunk["id"] for chunk in chunks]
    metadatas = [{"title": chunk["title"]} for chunk in chunks]

    
    unique_ids = set(ids)
    if len(unique_ids) != len(ids):
        print(
            f"Warning: {len(ids) - len(unique_ids)} duplicate IDs found. Generating new unique IDs."
        )
        ids = [f"doc-{i}-{str(uuid.uuid4())}" for i in range(len(documents))]

    
    batch_size = 100
    for i in range(0, len(documents), batch_size):
        end_idx = min(i + batch_size, len(documents))
        collection.add(
            documents=documents[i:end_idx],
            ids=ids[i:end_idx],
            metadatas=metadatas[i:end_idx],
        )
        print(
            f"Added batch {i//batch_size + 1}/{(len(documents) + batch_size - 1)//batch_size}"
        )

    print(f"Successfully created RAG database with {len(documents)} chunks")
    print(f"Database stored in: {os.path.abspath(OUTPUT_DIR)}")


def main():
    
    if not os.path.exists(INPUT_FILE):
        print(f"Error: Input file '{INPUT_FILE}' not found")
        return

    
    with open(INPUT_FILE, "r", encoding="utf-8") as f:
        text = f.read()

    
    print("Extracting sections from the document...")
    sections = extract_sections(text)
    print(f"Found {len(sections)} sections")

    print("Chunking sections for better RAG performance...")
    chunks = chunk_sections(sections)
    print(f"Created {len(chunks)} chunks")

    print("Creating Chroma database...")
    create_chroma_db(chunks)

    
    with open(os.path.join(OUTPUT_DIR, "chunks.json"), "w", encoding="utf-8") as f:
        json.dump(chunks, f, indent=2)

    print("Done! You can now query the RAG database using query_business_logic_rag.py")


if __name__ == "__main__":
    main()
