# CodeSafe Parser Module

The CodeSafe parser module provides advanced code analysis capabilities for detecting security vulnerabilities in Python code. It combines multiple analysis techniques to provide precise and comprehensive security analysis:

1. **Precise Intra-procedural Data Flow Analysis (DFG)**: Track variable definitions, uses, and taint propagation within functions
2. **Inter-procedural Context-sensitive Summaries**: Generate function summaries with sources, sinks, sanitizers, and side effects
3. **Control Flow Reachability & Constraints**: Model path conditions, loop bounds, and authentication guards
4. **Framework-specific Attack Surface Expansion**: Automatically detect implicit sources, sinks, and security controls in web frameworks

## Installation

```bash
pip install -r requirements.txt
```

## Basic Usage

```python
from backend.parser import analyze_target

# Analyze a target directory or file
results = analyze_target(
    target_path="path/to/code",
    output_path="output.json",
    advanced_analysis=True  # Enable advanced analysis features
)
```

## Command Line Usage

```bash
# Basic analysis
python -m backend.parser path/to/code -o output.json

# Advanced analysis with all features
python -m backend.parser path/to/code -o output.json --advanced-analysis --security-analysis --framework-detection
```

## Advanced Analysis Components

### Data Flow Analysis

The `DataFlowBuilder` creates precise intra-procedural data flow graphs:

```python
from backend.parser import DataFlowBuilder, EnhancedASTParser

# Initialize components
ast_parser = EnhancedASTParser()
dfg_builder = DataFlowBuilder(ast_parser)

# Parse a file to get AST
parsed_file = ast_parser.parse_file("path/to/file.py")
function_node = parsed_file.find_function("function_name")

# Build a data flow graph for a function
dfg = dfg_builder.build_dfg_for_function(function_node, "path/to/file.py")
```

### Function Summaries

The `FunctionSummaryBuilder` generates inter-procedural function summaries:

```python
from backend.parser import FunctionSummaryBuilder, CallGraphBuilder

# Initialize components
call_graph_builder = CallGraphBuilder()
summary_builder = FunctionSummaryBuilder(call_graph_builder)

# Build the call graph
call_graph = call_graph_builder.build_call_graph("path/to/code")

# Generate summaries for all functions
summaries = summary_builder.build_all_function_summaries(call_graph)

# Export summaries to JSON
summary_builder.export_summaries_to_json("function_summaries.json")
```

### Control Flow Constraints

The `ControlFlowConstraintBuilder` enhances CFGs with path conditions:

```python
from backend.parser import ControlFlowConstraintBuilder, ControlFlowBuilder

# Initialize components
cfg_builder = ControlFlowBuilder()
constraint_builder = ControlFlowConstraintBuilder()

# Build a basic CFG
cfg = cfg_builder.build_cfg_for_function(function_node)

# Enhance with constraints
enhanced_cfg = constraint_builder.enhance_cfg_with_constraints(cfg, function_node, file_path)

# Analyze path feasibility
is_feasible, constraints = constraint_builder.analyze_path_feasibility(enhanced_cfg, path)
```

### Framework Analysis

The `WebFrameworkAnalyzer` detects and analyzes web frameworks:

```python
from backend.parser import WebFrameworkAnalyzer, CallGraphBuilder

# Initialize components
call_graph_builder = CallGraphBuilder()
framework_analyzer = WebFrameworkAnalyzer()

# Build the call graph
call_graph = call_graph_builder.build_call_graph("path/to/code")

# Analyze the framework
enriched_call_graph = framework_analyzer.analyze(call_graph)

# Get the detected framework
framework = framework_analyzer.get_framework()  # "django", "flask", or "fastapi"
```

### Integrated Analysis Engine

The `AdvancedAnalysisEngine` combines all components for comprehensive analysis:

```python
from backend.parser import AdvancedAnalysisEngine, EnhancedASTParser, CallGraphBuilder

# Initialize components
ast_parser = EnhancedASTParser()
call_graph_builder = CallGraphBuilder()
analysis_engine = AdvancedAnalysisEngine(ast_parser, call_graph_builder)

# Perform comprehensive analysis
results = analysis_engine.analyze("path/to/code", "advanced_results.json")

# Access individual results
function_summaries = analysis_engine.function_summaries
data_flow_graphs = analysis_engine.function_dfgs
control_flow_graphs = analysis_engine.function_cfgs
vulnerabilities = results["vulnerabilities"]
```

## Output Format

The advanced analysis output is a JSON file with the following structure:

```json
{
  "call_graph": {
    "nodes": 150,
    "edges": 320
  },
  "web_framework": "django",
  "function_summaries": 78,
  "data_flow_graphs": 78,
  "control_flow_graphs": 78,
  "vulnerabilities": [
    {
      "type": "sql_injection",
      "sink_node": "function_id",
      "source_path": ["source_node", "...", "sink_node"],
      "description": "Potential SQL injection vulnerability",
      "confidence": "medium"
    }
  ]
}
```

## Supported Web Frameworks

- Django
- Flask
- FastAPI

## Supported Vulnerability Types

- SQL Injection
- Cross-Site Scripting (XSS)
- Command Injection
- Open Redirects
- Path Traversal
- Server-Side Template Injection (SSTI)
- Code Execution 