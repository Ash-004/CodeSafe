"""
Callgraph Client for accessing and querying the callgraph data.
"""

import json
import logging
import os
import networkx as nx
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)

class CallGraphClient:
    """
    Client for interacting with a code callgraph.
    Provides methods to query and analyze code relationships.
    """
    
    def __init__(self, callgraph_data: Dict[str, Any]):
        """
        Initialize the callgraph client with callgraph data.
        
        Args:
            callgraph_data: Dictionary containing nodes, edges, and other callgraph information
        """
        self.callgraph_data = callgraph_data
        self.graph = self._build_graph()
        logger.info(f"Built graph with {len(self.graph.nodes)} nodes and {len(self.graph.edges)} edges")
        logger.info("Built graph from provided callgraph data")
        
        # Infer project root from the callgraph data
        self.project_root = self._infer_project_root()
        logger.info(f"Inferred project root: {self.project_root}")
    
    def _build_graph(self) -> nx.DiGraph:
        """
        Build a directed graph from the callgraph data.
        
        Returns:
            NetworkX DiGraph representing the callgraph
        """
        graph = nx.DiGraph()
        
        # Add nodes
        nodes = self.callgraph_data.get("nodes", [])
        for node in nodes:
            node_id = node.get("id")
            if node_id:
                graph.add_node(node_id, **node)
        
        # Add edges
        edges = self.callgraph_data.get("edges", [])
        for edge in edges:
            source = edge.get("source")
            target = edge.get("target")
            if source and target:
                graph.add_edge(source, target, **edge)
        
        return graph
    
    def _infer_project_root(self) -> str:
        """
        Infer the project root directory from file paths in the callgraph.
        
        Returns:
            String path to the project root directory
        """
        # Try to infer from node file paths
        file_paths = []
        for node_id, node_data in self.graph.nodes(data=True):
            file_path = node_data.get("file")
            if file_path:
                file_paths.append(file_path)
        
        if not file_paths:
            return "./"
        
        # Find common prefix
        common_prefix = os.path.commonpath(file_paths) if file_paths else "./"
        
        # If the common prefix is a file, get its directory
        if os.path.isfile(common_prefix):
            common_prefix = os.path.dirname(common_prefix)
        
        return common_prefix + "/"
    
    def get_node(self, node_id: str) -> Optional[Dict[str, Any]]:
        """
        Get a node by its ID.
        
        Args:
            node_id: ID of the node to retrieve
            
        Returns:
            Dictionary with node data or None if not found
        """
        if node_id in self.graph:
            return dict(self.graph.nodes[node_id])
        return None
    
    def get_node_code(self, node_id: str) -> Optional[str]:
        """
        Get the code for a node.
        
        Args:
            node_id: ID of the node
            
        Returns:
            String containing the node's code or None if not found
        """
        node = self.get_node(node_id)
        if node:
            return node.get("code")
        return None
    
    def get_node_file(self, node_id: str) -> Optional[str]:
        """
        Get the file path for a node.
        
        Args:
            node_id: ID of the node
            
        Returns:
            String containing the node's file path or None if not found
        """
        node = self.get_node(node_id)
        if node:
            return node.get("file")
        return None
    
    def get_node_type(self, node_id: str) -> Optional[str]:
        """
        Get the type of a node.
        
        Args:
            node_id: ID of the node
            
        Returns:
            String containing the node's type or None if not found
        """
        node = self.get_node(node_id)
        if node:
            return node.get("type")
        return None
    
    def get_callers(self, node_id: str) -> List[str]:
        """
        Get the IDs of nodes that call the specified node.
        
        Args:
            node_id: ID of the node
            
        Returns:
            List of node IDs that call this node
        """
        if node_id in self.graph:
            return list(self.graph.predecessors(node_id))
        return []
    
    def get_callees(self, node_id: str) -> List[str]:
        """
        Get the IDs of nodes that are called by the specified node.
        
        Args:
            node_id: ID of the node
            
        Returns:
            List of node IDs called by this node
        """
        if node_id in self.graph:
            return list(self.graph.successors(node_id))
        return []
    
    def get_taint_flows(self) -> List[Dict[str, Any]]:
        """
        Get all taint flows from the callgraph data.
        
        Returns:
            List of taint flow dictionaries
        """
        return self.callgraph_data.get("taint_flows", [])
    
    def get_decorators(self, node_id: str) -> List[str]:
        """
        Get decorators for a function node.
        
        Args:
            node_id: ID of the function node
            
        Returns:
            List of decorator strings
        """
        node = self.get_node(node_id)
        if node:
            return node.get("decorators", [])
        return []
    
    def find_nodes_by_type(self, node_type: str) -> List[str]:
        """
        Find all nodes of a specific type.
        
        Args:
            node_type: Type of nodes to find
            
        Returns:
            List of node IDs matching the type
        """
        result = []
        for node_id, node_data in self.graph.nodes(data=True):
            if node_data.get("type") == node_type:
                result.append(node_id)
        return result
    
    def find_nodes_by_name_pattern(self, pattern: str) -> List[str]:
        """
        Find nodes with names matching a pattern.
        
        Args:
            pattern: String pattern to match against node names
            
        Returns:
            List of node IDs with matching names
        """
        import re
        regex = re.compile(pattern)
        result = []
        for node_id, node_data in self.graph.nodes(data=True):
            name = node_data.get("name", "")
            if name and regex.search(name):
                result.append(node_id)
        return result
    
    def get_path_between_nodes(self, source_id: str, target_id: str) -> List[str]:
        """
        Find a path between two nodes in the callgraph.
        
        Args:
            source_id: ID of the source node
            target_id: ID of the target node
            
        Returns:
            List of node IDs forming a path from source to target, or empty list if no path exists
        """
        try:
            if source_id in self.graph and target_id in self.graph:
                return nx.shortest_path(self.graph, source=source_id, target=target_id)
        except nx.NetworkXNoPath:
            pass
        return [] 