import networkx as nx
from pyvis.network import Network
import logging
import os
import json # For potentially parsing list attributes stored as strings

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

def safe_json_loads(s, default=None):
    """Safely load JSON string, returning default if it fails or input is not string."""
    if not isinstance(s, str):
        return default if default is not None else s # Return original value if not string
    try:
        return json.loads(s.replace("'", '"')) # Replace single quotes for JSON compatibility
    except json.JSONDecodeError:
        logging.warning(f"Could not parse string as JSON list: {s}")
        return default if default is not None else s # Return original string or default on error

def main():
    input_gml_file = "django_call_graph_enriched.gml"
    output_html_file = "enriched_graph_visualization.html"

    if not os.path.exists(input_gml_file):
        logging.error(f"Input graph file not found: {input_gml_file}")
        return

    logging.info(f"Loading graph from {input_gml_file}...")
    try:
        # Need to specify label='label' if node labels are stored under 'label' key
        # NetworkX's GML reader might default to using the node ID as label if 'label' key isn't present or specified
        # Let's assume the QName (node id) is the primary identifier and sufficient for the label initially.
        graph = nx.read_gml(input_gml_file) 
    except Exception as e:
        logging.error(f"Failed to load graph from {input_gml_file}: {e}")
        return
    
    logging.info(f"Loaded graph with {graph.number_of_nodes()} nodes and {graph.number_of_edges()} edges.")

    # Initialize PyVis network
    # Adjust height and width as needed
    net = Network(notebook=False, height='900px', width='100%', heading='Enriched Call Graph Visualization', directed=True)

    # Add nodes with styling
    logging.info("Processing nodes for visualization...")
    for node_id, data in graph.nodes(data=True):
        
        node_label = str(node_id) # Use QName as label
        node_title = f"<b>{node_id}</b><br>" # Hover text
        color = '#97c2fc' # Default color (light blue)
        size = 15 # Default size

        node_type = data.get('type', 'unknown')
        node_scope = data.get('scope', 'unknown')
        
        # --- Determine Color ---
        if data.get('is_endpoint'):
            color = '#ff75d1' # Pink for endpoints
            size = 25
        elif node_scope == 'project':
             color = '#add8e6' # Light blue for project nodes
             if node_type == 'class': size = 20
             elif node_type == 'function': size = 15
        elif node_scope == 'external' or node_type == 'unresolved':
             color = '#cccccc' # Gray for external/unresolved
             size = 10
        elif node_type == 'vulnerability': # Added case for vulnerability
             color = '#ff0000' # Red for vulnerabilities
             size = 30       # Make vulnerabilities stand out
        
        # --- Build Hover Title ---
        node_title += f"Type: {node_type}<br>"
        node_title += f"Scope: {node_scope}<br>"
        if 'file' in data: node_title += f"File: {os.path.basename(data['file'])}<br>"
        if 'decorators' in data: node_title += f"Decorators: {data['decorators']}<br>"
        # Endpoint specific info
        if data.get('is_endpoint'):
             # GML might store lists as strings, try to parse them
             urls = data.get('url_paths', [])
             if isinstance(urls, str): urls = safe_json_loads(urls, default=[urls]) # Handle single URL string case too
             node_title += f"URL Paths: {', '.join(urls)}<br>"
             
             methods = data.get('http_methods', [])
             if isinstance(methods, str): methods = safe_json_loads(methods, default=[methods]) 
             methods_str = ", ".join(methods) if methods else "Any"
             node_title += f"HTTP Methods: {methods_str}<br>"
             
             if data.get('auth_required'): node_title += "Auth: @login_required<br>"
             
             permissions = data.get('permissions', [])
             if isinstance(permissions, str): permissions = safe_json_loads(permissions, default=[permissions])
             if permissions: node_title += f"Permissions: {permissions}<br>"
             
             perm_classes = data.get('permission_classes_names', [])
             if isinstance(perm_classes, str): perm_classes = safe_json_loads(perm_classes, default=[perm_classes])
             if perm_classes: node_title += f"Permission Classes: {perm_classes}<br>"
             
             auth_classes = data.get('authentication_classes_names', [])
             if isinstance(auth_classes, str): auth_classes = safe_json_loads(auth_classes, default=[auth_classes])
             if auth_classes: node_title += f"Auth Classes: {auth_classes}<br>"
             
        # Vulnerability specific info
        if node_type == 'vulnerability':
             node_title += f"Vuln Type: {data.get('vulnerability_type', 'N/A')}<br>"
             node_title += f"Severity: {data.get('severity', 'N/A')}<br>"
             node_title += f"Confidence: {data.get('confidence', 'N/A')}<br>"
             node_title += f"CWE: {data.get('cwe', 'N/A')}<br>"
             node_title += f"Code Range: {data.get('code_range', 'N/A')}<br>"
             node_title += f"Source Pattern: {data.get('source_pattern', 'N/A')}<br>"
             node_title += f"Sink Pattern: {data.get('sink_pattern', 'N/A')}<br>"
             if 'unsafe_rendering' in data: node_title += f"Unsafe Rendering: {data['unsafe_rendering']}<br>"
             # Add description carefully, maybe truncate
             description = data.get('description', '')
             node_title += f"Desc: {description[:100]}{ '...' if len(description) > 100 else ''}<br>"
             
        net.add_node(node_id, label=node_label, title=node_title, color=color, size=size)

    # Add edges
    logging.info("Processing edges for visualization...")
    for source, target, data in graph.edges(data=True):
        # Ensure both source and target nodes were added (might not be if graph is inconsistent)
        if source in net.node_map and target in net.node_map:
            net.add_edge(source, target)
        else:
            logging.warning(f"Skipping edge ({source} -> {target}) due to missing node(s) in pyvis map.")

    # Configure physics/layout for better display
    # Experiment with these options
    net.options.physics.enabled = True
    net.options.physics.barnesHut = {
        "gravitationalConstant": -30000, # Increase repulsion
        "centralGravity": 0.1,        # Lower central gravity
        "springLength": 150,           # Increase spring length
        "springConstant": 0.05,
        "damping": 0.1,
        "avoidOverlap": 0.5           # Increase overlap avoidance
    }
    # net.show_buttons(filter_=['physics']) # Add buttons to tweak physics in browser
    
    logging.info(f"Saving visualization to {output_html_file}...")
    try:
        net.save_graph(output_html_file)
        logging.info(f"Visualization saved successfully. Open '{output_html_file}' in a web browser.")
    except Exception as e:
        logging.error(f"Failed to save visualization: {e}")

if __name__ == "__main__":
    main() 