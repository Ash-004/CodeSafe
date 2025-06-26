"""
Language configuration module for the parser.
Provides language-specific configurations and customizations for parsing.
"""

import logging
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)

# Language configuration dictionary
# Each language has specific configuration parameters
LANGUAGE_CONFIGS = {
    'python': {
        'module_definition_types': ['module'],
        'class_definition_types': ['class_definition'],
        'function_definition_types': ['function_definition'],
        'import_statement_types': ['import_statement', 'import_from_statement'],
        'variable_definition_types': ['assignment'],
        'object_instantiation_types': ['call'],
        'builtin_types': ['int', 'str', 'float', 'bool', 'list', 'dict', 'set', 'tuple'],
    },
    'javascript': {
        'module_definition_types': ['program'],
        'class_definition_types': ['class_declaration', 'class_expression'],
        'function_definition_types': ['function_declaration', 'function', 'arrow_function', 'method_definition'],
        'import_statement_types': ['import_statement', 'import_specifier', 'import_clause'],
        'variable_definition_types': ['variable_declarator', 'lexical_declaration'],
        'object_instantiation_types': ['new_expression'],
        'builtin_types': ['number', 'string', 'boolean', 'object', 'array'],
    }
    # Add configurations for other languages as they are supported
}


def get_language_config(language: str) -> Optional[Dict[str, Any]]:
    """
    Get the configuration for a specific language.
    
    Args:
        language: The language identifier (e.g., 'python', 'javascript')
        
    Returns:
        A dictionary with language-specific configuration or None if not supported
    """
    if language not in LANGUAGE_CONFIGS:
        logger.warning(f"No configuration available for language: {language}")
        return None
    
    return LANGUAGE_CONFIGS[language]


def get_node_type_category(node_type: str, language: str) -> Optional[str]:
    """
    Determine the category of a node type for a specific language.
    
    Args:
        node_type: The type of the node in the AST
        language: The language identifier
        
    Returns:
        A category string (e.g., 'class', 'function', 'import') or None
    """
    config = get_language_config(language)
    if not config:
        return None
    
    for category, types in config.items():
        if node_type in types:
            return category.replace('_types', '')
    
    return None 