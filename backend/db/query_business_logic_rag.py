

import os
import sys
import argparse
import chromadb
from chromadb.utils import embedding_functions


RAG_DIR = os.path.join(os.path.dirname(__file__), "business_logic_rag")
COLLECTION_NAME = "business_logic_flaws"


def query_rag(query: str, n_results: int = 3):
    """
    Query the RAG database for business logic flaws related to the query.

    Args:
        query: The query string
        n_results: Number of results to return

    Returns:
        List of matching documents
    """
    
    if not os.path.exists(RAG_DIR):
        print(f"Error: RAG database not found at {RAG_DIR}")
        print("Please run create_business_logic_rag.py first")
        return []

    
    embedding_function = embedding_functions.DefaultEmbeddingFunction()
    client = chromadb.PersistentClient(path=RAG_DIR)

    try:
        
        collection = client.get_collection(
            name=COLLECTION_NAME, embedding_function=embedding_function
        )

        
        results = collection.query(query_texts=[query], n_results=n_results)

        
        documents = results["documents"][0]
        metadatas = results["metadatas"][0]
        distances = results["distances"][0]

        
        formatted_results = []
        for i, (doc, meta, dist) in enumerate(zip(documents, metadatas, distances)):
            formatted_results.append(
                {
                    "rank": i + 1,
                    "title": meta.get("title", "Untitled"),
                    "content": doc,
                    "relevance_score": 1 - dist,  
                }
            )

        return formatted_results

    except Exception as e:
        print(f"Error querying RAG database: {e}")
        return []


def main():
    parser = argparse.ArgumentParser(
        description="Query the business logic flaws RAG database"
    )
    parser.add_argument("query", nargs="*", help="The query string")
    parser.add_argument(
        "-n", "--num-results", type=int, default=3, help="Number of results to return"
    )
    parser.add_argument(
        "-i", "--interactive", action="store_true", help="Run in interactive mode"
    )

    args = parser.parse_args()

    if args.interactive:
        print("Business Logic Flaws RAG Query Tool")
        print("Type 'exit' or 'quit' to exit")
        print("-" * 50)

        while True:
            query = input("\nEnter your query: ")
            if query.lower() in ["exit", "quit"]:
                break

            results = query_rag(query, args.num_results)
            if not results:
                print("No results found.")
                continue

            print(f"\nFound {len(results)} results:\n")
            for result in results:
                print(
                    f"[{result['rank']}] {result['title']} (Score: {result['relevance_score']:.2f})"
                )
                print("-" * 80)
                print(
                    result["content"][:500] + "..."
                    if len(result["content"]) > 500
                    else result["content"]
                )
                print("-" * 80 + "\n")

    elif args.query:
        query = " ".join(args.query)
        results = query_rag(query, args.num_results)

        if not results:
            print("No results found.")
            return

        print(f"Found {len(results)} results for query: '{query}'\n")
        for result in results:
            print(
                f"[{result['rank']}] {result['title']} (Score: {result['relevance_score']:.2f})"
            )
            print("-" * 80)
            print(
                result["content"][:500] + "..."
                if len(result["content"]) > 500
                else result["content"]
            )
            print("-" * 80 + "\n")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
