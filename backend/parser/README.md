# CodeSafe Parser Module

A powerful Python AST parser and call graph generator for security analysis.

## Overview

The CodeSafe Parser module provides advanced code analysis capabilities:

- **Enhanced AST Parsing**: Parse Python code into detailed Abstract Syntax Trees with rich semantic information
- **Comprehensive Call Graph Generation**: Build complete call graphs with function/method relationships
- **Data Flow Analysis**: Track data dependencies and flow between functions
- **Security Analysis**: Identify potential taint flows from untrusted sources to sensitive sinks
- **Visualization**: Generate visual representations of call graphs

## Installation

### Prerequisites

- Python 3.8+
- pip package manager

### Install from source

```bash
# Clone the repository
git clone https://github.com/yourusername/codesafe.git
cd codesafe

# Install dependencies
pip install -r backend/parser/requirements.txt
```

## Usage

### Basic Usage

```python
from backend.parser import EnhancedASTParser, CallGraphBuilder

# Initialize the parser and call graph builder
ast_parser = EnhancedASTParser()
call_graph_builder = CallGraphBuilder()

# Parse a Python file
result = ast_parser.parse_file("path/to/your/file.py")

# Build a call graph for a directory
call_graph = call_graph_builder.build_call_graph("path/to/your/project")

# Save the call graph to a file
call_graph_builder.save_to_file("call_graph.json")
```

### Command Line Interface

The module provides a command-line interface for easy usage:

```bash
# Analyze a single file
python -m backend.parser.main path/to/your/file.py

# Analyze a directory
python -m backend.parser.main path/to/your/project

# Analyze with security checks and visualization
python -m backend.parser.main path/to/your/project --security-analysis --visualize

# For more options
python -m backend.parser.main --help
```

## Features

### Enhanced AST Parsing

- Multi-pass parsing for complete symbol resolution
- Detailed metadata for each node
- Type inference for variables and parameters
- Cross-file symbol resolution

### Call Graph Analysis

- Function and method call relationships
- Class inheritance hierarchies
- Module dependencies
- Entry point detection

### Security Analysis

- Taint flow tracking from sources to sinks
- Identification of potential vulnerabilities
- Data flow analysis for security-sensitive operations

### Visualization

- Generate visual representations of call graphs
- Filter by node types and relationships
- Export as PNG images

## Architecture

The module consists of these main components:

1. **EnhancedASTParser**: Parses Python files into enhanced AST structures
2. **ASTNode**: Represents a node in the enhanced AST with rich metadata
3. **CallGraphBuilder**: Constructs call graphs from the enhanced ASTs
4. **Visualization Tools**: Generate visual representations of the call graphs

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

This project is licensed under the MIT License - see the LICENSE file for details. 