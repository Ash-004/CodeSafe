# Parser Module Directory Structure

This document explains the organization of the CodeSafe parser module.

## Directory Structure

```
backend/parser/
├── ast/                  # Abstract Syntax Tree related components
│   ├── ast_generator.py  # Low-level AST generation using tree-sitter
│   ├── ast_parser.py     # Enhanced AST parser with symbol resolution
│   └── normalized_ast.py # Normalized AST representation
│
├── core/                 # Core analysis components
│   ├── symbol_resolver.py # Symbol resolution across files
│   └── type_inference.py  # Type inference system
│
├── graph/                # Graph construction components
│   ├── call_graph_builder.py    # Call graph construction
│   └── control_flow_builder.py  # Control flow graph construction
│
├── utils/                # Utility components
│   └── custom_analyzer.py       # Framework detection and security analyzers
│
├── grammars/             # Tree-sitter grammars for supported languages
│
├── main.py               # Main entry point for the parser
├── __init__.py           # Module exports
└── requirements.txt      # Dependencies
```

## Component Descriptions

### AST Components

- **ast_generator.py**: Low-level AST generation using tree-sitter
- **ast_parser.py**: Enhanced AST parser with symbol resolution and cross-file analysis
- **normalized_ast.py**: Language-agnostic AST representation

### Core Components

- **symbol_resolver.py**: Resolves symbols across files and modules
- **type_inference.py**: Infers types for variables and expressions

### Graph Components

- **call_graph_builder.py**: Builds a call graph from ASTs
- **control_flow_builder.py**: Builds control flow graphs for functions

### Utility Components

- **custom_analyzer.py**: Framework detection and security control analyzers

## Usage

The main entry points for the parser are:

```python
from backend.parser import analyze_target, visualize_call_graph

# Analyze a target directory or file
results = analyze_target(
    target_path="path/to/code", 
    output_path="output.json",
    security_analysis=True
)

# Visualize the call graph
visualize_call_graph(results, "output.json")
```

For more advanced usage, you can directly use the individual components:

```python
from backend.parser import EnhancedASTParser, CallGraphBuilder

# Parse files and build call graph
parser = EnhancedASTParser()
call_graph_builder = CallGraphBuilder(parser)
call_graph = call_graph_builder.build_call_graph("path/to/code")
``` 