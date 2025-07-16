"""
LLM Integration Module

This package contains LLM clients and utilities for the CodeSafe vulnerability analysis system.
"""

from .vertex_client import VertexAIClient

__all__ = [
    'VertexAIClient'
]
