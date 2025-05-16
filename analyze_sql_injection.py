import os
import sys
import networkx as nx
import json

# Load the augmented graph and analyze for potential SQL injection vulnerabilities
def load_graph(gml_file):
    print(f"Loading graph from {gml_file}...")
    try:
        graph = nx.read_gml(gml_file)
        print(f"Loaded graph with {graph.number_of_nodes()} nodes and {graph.number_of_edges()} edges")
        return graph
    except Exception as e:
        print(f"Error loading graph: {e}")
        return None

def find_url_endpoints(graph):
    """Find all URL nodes in the graph."""
    url_nodes = []
    for node, attrs in graph.nodes(data=True):
        if attrs.get('type') == 'django_url':
            url_nodes.append(node)
    
    print(f"Found {len(url_nodes)} URL endpoint nodes")
    return url_nodes

def find_db_tables(graph):
    """Find all database table nodes in the graph."""
    db_nodes = []
    for node, attrs in graph.nodes(data=True):
        if attrs.get('type') == 'db_table':
            db_nodes.append(node)
    
    print(f"Found {len(db_nodes)} database table nodes")
    return db_nodes

def find_raw_sql_edges(graph):
    """Find edges that might represent raw SQL operations."""
    sql_edges = []
    for u, v, attrs in graph.edges(data=True):
        # Look for edges with 'raw' or 'execute' in the label or type
        edge_label = str(attrs.get('label', '')).lower()
        edge_type = str(attrs.get('type', '')).lower()
        
        if 'raw' in edge_label or 'execute' in edge_label or 'sql' in edge_label:
            sql_edges.append((u, v, attrs))
        elif 'raw' in edge_type or 'execute' in edge_type or 'sql' in edge_type:
            sql_edges.append((u, v, attrs))
    
    print(f"Found {len(sql_edges)} potential raw SQL operation edges")
    return sql_edges

def find_url_to_db_paths(graph, url_nodes, db_nodes):
    """Find all paths from URL endpoints to database tables."""
    all_paths = []
    
    for url_node in url_nodes:
        for db_node in db_nodes:
            try:
                # Try to find a shortest path between the URL and DB node
                path = nx.shortest_path(graph, url_node, db_node)
                all_paths.append((url_node, db_node, path))
                print(f"Found path from {url_node} to {db_node} with {len(path)} nodes")
            except nx.NetworkXNoPath:
                # No path exists between these nodes
                continue
            except Exception as e:
                print(f"Error finding path between {url_node} and {db_node}: {e}")
    
    print(f"Found {len(all_paths)} potential URL-to-database paths")
    return all_paths

def analyze_paths_for_sql_injection(graph, paths):
    """Analyze the paths for potential SQL injection vulnerabilities."""
    potential_vulnerabilities = []
    
    for url_node, db_node, path in paths:
        vulnerability = {
            'url': url_node,
            'db_table': db_node,
            'path_length': len(path),
            'path': path,
            'risk_factors': []
        }
        
        # Check for raw SQL usage
        for i in range(len(path) - 1):
            u, v = path[i], path[i+1]
            if graph.has_edge(u, v):
                edge_attrs = graph.get_edge_data(u, v)
                edge_label = str(edge_attrs.get('label', '')).lower()
                
                # Look for indicators of raw SQL
                if 'raw' in edge_label or 'execute' in edge_label or 'sql' in edge_label:
                    vulnerability['risk_factors'].append({
                        'type': 'raw_sql_usage',
                        'node': v,
                        'edge_label': edge_label
                    })
        
        # Check for lack of parameterization/sanitization
        # This is a simplistic check - in a real tool we'd do deeper analysis
        has_sanitization = False
        for node in path:
            node_label = str(graph.nodes[node].get('label', '')).lower()
            if 'sanitize' in node_label or 'param' in node_label or 'escape' in node_label:
                has_sanitization = True
                break
        
        if not has_sanitization:
            vulnerability['risk_factors'].append({
                'type': 'no_apparent_sanitization',
                'description': 'No sanitization or parameterization detected in the path'
            })
        
        # Only include if we found risk factors
        if vulnerability['risk_factors']:
            potential_vulnerabilities.append(vulnerability)
    
    print(f"Identified {len(potential_vulnerabilities)} potential SQL injection vulnerabilities")
    return potential_vulnerabilities

def main():
    if len(sys.argv) > 1:
        gml_file = sys.argv[1]
    else:
        gml_file = os.path.join('output', 'augmented_vulnerable_django_app.gml')
    
    graph = load_graph(gml_file)
    if not graph:
        return
    
    url_nodes = find_url_endpoints(graph)
    db_nodes = find_db_tables(graph)
    sql_edges = find_raw_sql_edges(graph)
    
    # For each URL, try to find a path to a DB node
    paths = find_url_to_db_paths(graph, url_nodes, db_nodes)
    vulnerabilities = analyze_paths_for_sql_injection(graph, paths)
    
    # Print detailed information about the vulnerabilities
    if vulnerabilities:
        print("\n=== POTENTIAL SQL INJECTION VULNERABILITIES ===\n")
        for i, vuln in enumerate(vulnerabilities, 1):
            print(f"Vulnerability #{i}:")
            print(f"  URL: {vuln['url']}")
            print(f"  Database Table: {vuln['db_table']}")
            print(f"  Path Length: {vuln['path_length']}")
            print(f"  Path: {' -> '.join(vuln['path'])}")
            print(f"  Risk Factors:")
            for factor in vuln['risk_factors']:
                print(f"    - {factor['type']}: {factor.get('description', '')}")
                if 'node' in factor:
                    print(f"      at node: {factor['node']}")
                if 'edge_label' in factor:
                    print(f"      edge label: {factor['edge_label']}")
            print()
    else:
        print("\nNo potential SQL injection vulnerabilities identified.")

if __name__ == "__main__":
    main() 