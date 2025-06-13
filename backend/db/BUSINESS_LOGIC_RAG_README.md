

This system creates a Retrieval Augmented Generation (RAG) database from business logic flaw descriptions and uses it to analyze code for potential business logic vulnerabilities.



1. Install the required dependencies:

```bash
pip install -r requirements-rag.txt
```

2. Create the RAG database from the business logic flaws document:

```bash
python create_business_logic_rag.py
```

This will process the `logicflaws` file and create a Chroma database in the `business_logic_rag` directory.





You can query the RAG database directly using the query script:

```bash

python query_business_logic_rag.py -i


python query_business_logic_rag.py "discount code reuse vulnerability"


python query_business_logic_rag.py -n 5 "authentication bypass"
```



To analyze code for business logic flaws and integrate with the existing Semgrep enricher:

```bash
python integrate_logic_flaws_rag.py --graph input_graph.gml --output enriched_graph.gml --code-dir /path/to/code --file-pattern "*.py"
```

This will:
1. Load the existing graph from `input_graph.gml`
2. Analyze all Python files in the specified directory for potential business logic flaws
3. Enrich the graph with nodes representing the found flaws
4. Save the enriched graph to `enriched_graph.gml`



1. **RAG Database Creation**:
   - The business logic flaws document is split into sections and chunks
   - Each chunk is embedded using a sentence transformer model
   - The embeddings are stored in a Chroma vector database

2. **Code Analysis**:
   - Code files are read and embedded using the same model
   - The RAG system retrieves the most relevant business logic flaw descriptions
   - The results are used to identify potential vulnerabilities in the code

3. **Graph Enrichment**:
   - The system adds nodes for each potential business logic flaw
   - These nodes are connected to the corresponding file nodes
   - The enriched graph can be used for further analysis or visualization



- Modify `create_business_logic_rag.py` to adjust chunking parameters or section extraction
- Edit `query_business_logic_rag.py` to change the query format or results display
- Update `integrate_logic_flaws_rag.py` to customize how flaws are identified or how the graph is enriched 