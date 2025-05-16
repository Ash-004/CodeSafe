import os
import sys
import networkx as nx
from collections import Counter

def load_graph(gml_file):
    print(f"Loading graph from {gml_file}...")
    try:
        graph = nx.read_gml(gml_file)
        print(f"Loaded graph with {graph.number_of_nodes()} nodes and {graph.number_of_edges()} edges")
        return graph
    except Exception as e:
        print(f"Error loading graph: {e}")
        return None

def analyze_node_types(graph):
    """Count the different types of nodes in the graph."""
    node_types = Counter()
    for node, attrs in graph.nodes(data=True):
        node_type = attrs.get('type', 'unknown')
        node_types[node_type] += 1
    
    return node_types

def analyze_edge_types(graph):
    """Count the different types of edges in the graph."""
    edge_types = Counter()
    for u, v, attrs in graph.edges(data=True):
        edge_type = attrs.get('type', 'unknown')
        edge_types[edge_type] += 1
    
    return edge_types

def print_sample_nodes(graph, node_type, limit=5):
    """Print a sample of nodes of a specific type."""
    count = 0
    print(f"\nSample {node_type} nodes:")
    for node, attrs in graph.nodes(data=True):
        if attrs.get('type') == node_type:
            label = attrs.get('label', 'no_label')
            print(f"  Node ID: {node}")
            print(f"  Label: {label}")
            print(f"  Attributes: {attrs}")
            print()
            count += 1
            if count >= limit:
                break

def print_sample_edges(graph, edge_type, limit=5):
    """Print a sample of edges of a specific type."""
    count = 0
    print(f"\nSample {edge_type} edges:")
    for u, v, attrs in graph.edges(data=True):
        if attrs.get('type') == edge_type:
            print(f"  Edge: {u} -> {v}")
            print(f"  Attributes: {attrs}")
            print()
            count += 1
            if count >= limit:
                break

def main():
    if len(sys.argv) > 1:
        gml_file = sys.argv[1]
    else:
        gml_file = os.path.join('output', 'augmented_vulnerable_django_app.gml')
    
    graph = load_graph(gml_file)
    if not graph:
        return
    
    # Analyze node types
    node_types = analyze_node_types(graph)
    print("\nNode Types:")
    for node_type, count in node_types.most_common():
        print(f"  {node_type}: {count}")
    
    # Analyze edge types
    edge_types = analyze_edge_types(graph)
    print("\nEdge Types:")
    for edge_type, count in edge_types.most_common():
        print(f"  {edge_type}: {count}")
    
    # Print samples of important node types
    if node_types.get('django_url', 0) > 0:
        print_sample_nodes(graph, 'django_url')
    
    if node_types.get('db_table', 0) > 0:
        print_sample_nodes(graph, 'db_table')
    
    # Print samples of important edge types
    if edge_types.get('django_route', 0) > 0:
        print_sample_edges(graph, 'django_route')
    
    if edge_types.get('accesses_table_in_code', 0) > 0:
        print_sample_edges(graph, 'accesses_table_in_code')

if __name__ == "__main__":
    main() 