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
from .graph.data_flow_builder import DataFlowBuilder
from .graph.function_summary_builder import FunctionSummaryBuilder
from .graph.control_flow_constraints import ControlFlowConstraintBuilder

# Core components
from .core.symbol_resolver import SymbolResolver
from .core.type_inference import TypeInference

# Utility components
from .utils.custom_analyzer import (
    CustomAnalyzer,
    FrameworkDetectionAnalyzer,
    SecurityControlAnalyzer
)

# Framework analyzers
from .framework_analyzers.web_framework_analyzer import WebFrameworkAnalyzer

# Advanced analysis engine
from .advanced_analysis_engine import AdvancedAnalysisEngine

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
    'DataFlowBuilder',
    'FunctionSummaryBuilder',
    'ControlFlowConstraintBuilder',
    
    # Core components
    'SymbolResolver',
    'TypeInference',
    
    # Utility components
    'CustomAnalyzer',
    'FrameworkDetectionAnalyzer',
    'SecurityControlAnalyzer',
    
    # Framework analyzers
    'WebFrameworkAnalyzer',
    
    # Advanced analysis engine
    'AdvancedAnalysisEngine',
    
    # Main entry point
    'analyze_target',
    'visualize_call_graph'
]

# Version information
__version__ = '0.2.0'
