"""
Multi-Agent System for Vulnerability Analysis

This package contains the agent-based system for analyzing security vulnerabilities
in code callgraphs.
"""

from .agent_manager import AgentManager
from .callgraph_client import CallGraphClient
from .knowledge_repository import KnowledgeRepository, Evidence, Hypothesis

__all__ = [
    'AgentManager',
    'CallGraphClient', 
    'KnowledgeRepository',
    'Evidence',
    'Hypothesis'
]
