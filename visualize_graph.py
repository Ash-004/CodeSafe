import networkx as nx
import matplotlib.pyplot as plt
import os

def visualize_augmented_graph():
    # Define the path to the augmented graph GML file
    augmented_gml_path = os.path.join(os.getcwd(), 'output', 'augmented_vulnerable_django_app.gml')
    
    # Check if the file exists
    if not os.path.exists(augmented_gml_path):
        print(f"Error: Augmented graph GML file not found at {augmented_gml_path}")
        return
    
    # Load the augmented graph
    print(f"Loading graph from {augmented_gml_path}...")
    graph = nx.read_gml(augmented_gml_path)
    
    # Print some statistics
    total_nodes = graph.number_of_nodes()
    total_edges = graph.number_of_edges()
    print(f"Graph loaded with {total_nodes} nodes and {total_edges} edges.")
    
    # Count node types
    node_types = {}
    for node, attrs in graph.nodes(data=True):
        node_type = attrs.get('node_type', 'unknown')
        node_types[node_type] = node_types.get(node_type, 0) + 1
    
    print("\nNode types in the graph:")
    for node_type, count in node_types.items():
        print(f"  {node_type}: {count} nodes")
    
    # Check specifically for django_url nodes and db_table nodes
    url_nodes = [node for node, attrs in graph.nodes(data=True) if attrs.get('node_type') == 'django_url']
    db_table_nodes = [node for node, attrs in graph.nodes(data=True) if attrs.get('node_type') == 'db_table']
    
    print("\nURL nodes:")
    for url_node in url_nodes:
        print(f"  {url_node}")
    
    print("\nDB Table nodes:")
    for db_node in db_table_nodes:
        print(f"  {db_node}")
    
    # Optional: Plot a simple visualization (warning: may be crowded with many nodes)
    try:
        if total_nodes < 200:  # Only visualize if the graph is small enough
            plt.figure(figsize=(12, 12))
            
            # Set node colors based on node type
            node_colors = []
            for node in graph.nodes():
                node_type = graph.nodes[node].get('node_type', 'unknown')
                if node_type == 'django_url':
                    node_colors.append('red')
                elif node_type == 'db_table':
                    node_colors.append('blue')
                else:
                    node_colors.append('gray')
            
            pos = nx.spring_layout(graph, seed=42)  # For reproducibility
            nx.draw(graph, pos, with_labels=False, node_size=30, 
                   node_color=node_colors, edge_color='lightgray', 
                   width=0.5, alpha=0.8)
            
            plt.title(f"Augmented Graph ({total_nodes} nodes, {total_edges} edges)")
            plt.tight_layout()
            plt.savefig("augmented_graph_visualization.png", dpi=300)
            print("\nVisualization saved to augmented_graph_visualization.png")
        else:
            print("\nSkipping visualization due to large graph size.")
    except Exception as e:
        print(f"\nError creating visualization: {e}")

if __name__ == "__main__":
    visualize_augmented_graph() 