# Backend Parser Module
# Exposes key components for code analysis and vulnerability detection

# AST components
from .ast.ast_generator import ASTGenerator
from .ast.ast_parser import EnhancedASTParser
from .ast.normalized_ast import NormalizedASTNode

# Graph components
from .graph.call_graph_builder import CallGraphBuilder
from .graph.control_flow_builder import ControlFlowBuilder
from .graph.graph_enricher import GraphEnricher

# Core components
from .core.symbol_resolver import SymbolResolver
from .core.type_inference import TypeInference

# Utility components
from .utils.custom_analyzer import (
    CustomAnalyzer,
    FrameworkDetectionAnalyzer,
    SecurityControlAnalyzer
)

# Main entry point
from .main import analyze_target, visualize_call_graph

__all__ = [
    # AST components
    'ASTGenerator',
    'EnhancedASTParser',
    'NormalizedASTNode',
    
    # Graph components
    'CallGraphBuilder',
    'ControlFlowBuilder',
    'GraphEnricher',
    
    # Core components
    'SymbolResolver',
    'TypeInference',
    
    # Utility components
    'CustomAnalyzer',
    'FrameworkDetectionAnalyzer',
    'SecurityControlAnalyzer',
    
    # Main entry point
    'analyze_target',
    'visualize_call_graph'
]

# Version information
__version__ = '0.1.0'
