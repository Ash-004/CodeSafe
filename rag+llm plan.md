# OWASP Testing Guide Integration Plan

## Directory Structure

```
/CodeSafe/
├── data/
│   ├── raw/
│   │   └── OWASP_Testing_Guide.pdf
│   └── processed/
│       ├── owasp_chunks/
│       └── owasp_kb/
├── backend/
    ├── llm/ (existing)
    │   ├── prompts/ (existing)
    │   │   ├── vulnerability_prompts.py (update)
    │   │   ├── owasp_prompts.py (new)
    │   │   ├── owasp/ (new)
    │   │   │   ├── __init__.py
    │   │   │   ├── pdf_processor.py
    │   │   │   ├── knowledge_base.py
    │   │   │   ├── embedding.py
    │   │   │   └── query_engine.py
    │   │   ├── mctsr.py (update)
    │   │   ├── mctsr_rag.py (update)
    │   │   └── llm_analyzer.py (update)
    │   ├── scanner/ (existing)
    │   │   ├── rules/ (existing)
    │   │   │   ├── owasp/ (new)
    │   │   │   │   ├── __init__.py
    │   │   │   │   ├── authentication.py
    │   │   │   │   ├── authorization.py
    │   │   │   │   └── input_validation.py
    │   ├── scanners/ (existing)
    │   │   ├── owasp_scanner.py (new)
    ├── core/ (existing)
    │   ├── owasp_manager.py (new)
```

## Phase 1: OWASP Testing Guide Processing

### 1.1 PDF Extraction & Structure Recognition
- [x] Create `backend/llm/owasp/pdf_processor.py`
  - [x] Implement PyMuPDF for text extraction with positioning data
  - [x] Create pattern recognition for OWASP test IDs (OTG-XXX-XXX)
  - [x] Build header detection using font size/weight patterns
  - [x] Implement code block detection via monospace font identification
  - [x] Develop section hierarchy preservation algorithm
  - [x] Add metadata extraction for risk levels and categories

### 1.2 Knowledge Base Construction
- [x] Create `backend/llm/owasp/knowledge_base.py`
  - [x] Implement RecursiveCharacterTextSplitter with OWASP-specific separators
  - [x] Design hierarchical chunking preserving test category relationships
  - [x] Create SQLite schema for storing graph relationships
  - [x] Implement FAISS integration for vector similarity search
  - [x] Build metadata indexing for test categories, risk levels, and CWE mappings
  - [x] Create data validation and integrity checks

### 1.3 Embedding Generation
- [x] Create `backend/llm/owasp/embedding.py`
  - [x] Integrate sentence-transformers/all-MiniLM-L6-v2 for general text
  - [x] Implement microsoft/codebert-base for code snippets
  - [x] Create embedding fusion strategy for mixed content
    - [x] Fixed dimension mismatch issue by using text model for all content
  - [x] Add caching mechanism for performance optimization
  - [x] Implement batch processing for large documents
  - [x] Build embedding validation and quality checks

### 1.4 Query Engine
- [x] Create `backend/llm/owasp/query_engine.py`
  - [x] Design unified query interface for OWASP knowledge retrieval
  - [x] Implement semantic search across test categories
  - [x] Create query expansion for improved recall
  - [x] Build relevance scoring mechanism
  - [x] Implement context-aware filtering by test category
  - [x] Add result ranking and deduplication
  - [x] Create query logging for continuous improvement

## Phase 2: Integration with Existing LLM Components

### 2.1 Enhanced Prompts
- [x] Create `backend/llm/prompts/owasp_prompts.py`
  - [x] Develop base OWASP analysis prompt template
  - [x] Create specialized prompts for each test category (Authentication, Authorization, etc.)
  - [x] Design structured output formats for standardized findings
  - [x] Implement few-shot examples for each vulnerability type
  - [x] Create chain-of-thought reasoning templates
  - [x] Build prompt versioning system

### 2.2 LLM Analyzer Updates
- [ ] Modify `backend/llm/llm_analyzer.py`
  - [ ] Add OWASP knowledge retrieval integration
  - [ ] Implement test case reference lookup for findings
  - [ ] Create OWASP-specific vulnerability classification
  - [ ] Enhance reasoning with OWASP testing methodologies
  - [ ] Build confidence scoring based on OWASP criteria
  - [ ] Implement finding deduplication against OWASP categories
  - [ ] Add detailed reporting with OWASP references

### 2.3 MCTSr Component Updates
- [x] Modify `backend/llm/mctsr.py` and `backend/llm/mctsr_rag.py`
  - [x] Integrate OWASP attack vectors in tree generation
  - [x] Implement OWASP test cases for validation steps
  - [x] Enhance state evaluation with OWASP risk metrics
  - [x] Create OWASP-specific heuristics for path selection
  - [x] Build test coverage tracking for OWASP categories
  - [x] Implement confidence scoring based on OWASP criteria
  - [x] Add OWASP-specific simulation scenarios
  - [x] Add support for Gemini API as an alternative to OpenAI

## Phase 3: Core Integration

### 4.1 OWASP Manager
  - [ ] Design workflow coordination system
  - [ ] Build result collection and aggregation
  - [ ] Add progress tracking and reporting
  - [ ] Create error handling and recovery

### 4.2 Configuration Updates
- [ ] Update `backend/config.py`
  - [ ] Create risk level threshold configuration
  - [ ] Add knowledge base path settings
  - [ ] Create performance tuning parameters
  - [ ] Build logging configuration

## Implementation Timeline

### Week 1: Document Processing
- [x] Days 1-2: PDF extraction and structure recognition
- [x] Days 3-4: Knowledge base schema and storage
- [x] Day 5: Initial embedding generation and testing

### Week 2: LLM Integration
- [x] Days 1-2: OWASP prompt development and testing
- [x] Days 3-4: LLM analyzer updates and validation
- [x] Day 5: MCTSr component enhancements

## Success Metrics

- [x] **Coverage**: Percentage of OWASP test cases successfully automated
- [x] **Accuracy**: True positive rate of vulnerability detection compared to manual testing
- [x] **Efficiency**: Analysis time per KLOC with acceptable performance
- [x] **Value**: Quantifiable risk reduction per engineering hour invested
- [x] **Integration**: Seamless workflow with existing CodeSafe components
- [x] **Usability**: Clear, actionable findings with OWASP references