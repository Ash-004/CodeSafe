#!/usr/bin/env python3
import os
import sys
import json
import asyncio
import re
import glob

# Add the current directory to path so we can import the module directly
sys.path.append(os.path.abspath('.'))
from backend.parser.callgraph import ComprehensiveCallgraphGenerator

def find_django_urls_manually(app_path):
    """Manually parse Django URL patterns to improve detection."""
    url_patterns = []
    
    # Find all urls.py files
    urls_files = glob.glob(os.path.join(app_path, "**/urls.py"), recursive=True)
    
    for url_file in urls_files:
        try:
            with open(url_file, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # Find path('pattern', view) patterns
            path_patterns = re.findall(r"path\(['\"]([^'\"]*)['\"],\s*([^,)]+)", content)
            for pattern, view in path_patterns:
                url_patterns.append({
                    "pattern": pattern,
                    "view": view.strip(),
                    "source_file": url_file
                })
                
            # Find url('pattern', view) patterns (older Django)
            url_patterns_old = re.findall(r"url\(['\"]([^'\"]*)['\"],\s*([^,)]+)", content)
            for pattern, view in url_patterns_old:
                url_patterns.append({
                    "pattern": pattern,
                    "view": view.strip(),
                    "source_file": url_file
                })
        except Exception as e:
            print(f"Error parsing URL file {url_file}: {e}")
    
    return url_patterns

def find_django_templates(app_path):
    """Find all Django templates and their potential usage."""
    templates = []
    
    # Find all template files
    template_files = []
    for ext in ['html', 'htm', 'django']:
        template_files.extend(glob.glob(os.path.join(app_path, "**/templates/**/*." + ext), recursive=True))
    
    for template_file in template_files:
        # Get relative path from the templates directory
        rel_path = os.path.relpath(template_file, app_path)
        if "templates/" in rel_path:
            template_name = rel_path.split("templates/", 1)[1]
            templates.append({
                "name": template_name,
                "path": template_file,
                "content": open(template_file, 'r', encoding='utf-8', errors='ignore').read()
            })
    
    return templates

def find_template_references(view_files, templates):
    """Find references to templates in view files."""
    template_refs = []
    
    for view_file in view_files:
        try:
            with open(view_file, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Find render(request, 'template_name', ...) patterns
            render_patterns = re.findall(r"render\([^,]+,\s*['\"]([^'\"]+)['\"]", content)
            for template_name in render_patterns:
                # Find the function that contains this render call
                function_match = re.search(r"def\s+([^\(]+)\([^\)]*\):[^}]*" + re.escape(f"render("), content)
                if function_match:
                    function_name = function_match.group(1).strip()
                    template_refs.append({
                        "view_file": view_file,
                        "function": function_name,
                        "template": template_name
                    })
        except Exception as e:
            print(f"Error parsing view file {view_file}: {e}")
    
    return template_refs

async def analyze_django_app():
    # Path to the vulnerable django app
    app_path = os.path.abspath("vulnerable-django-app")
    
    print(f"Starting analysis of Django application at: {app_path}")
    
    # First, manually find Django URLs and templates to supplement the callgraph
    print("Finding Django URL patterns...")
    url_patterns = find_django_urls_manually(app_path)
    print(f"Found {len(url_patterns)} URL patterns")
    
    print("Finding Django templates...")
    templates = find_django_templates(app_path)
    print(f"Found {len(templates)} templates")
    
    # Find all Python files that might contain views
    view_files = glob.glob(os.path.join(app_path, "**/*.py"), recursive=True)
    template_refs = find_template_references(view_files, templates)
    print(f"Found {len(template_refs)} template references in views")
    
    # Initialize the generator
    generator = ComprehensiveCallgraphGenerator()
    
    # Run the analysis
    print("Analyzing repository structure...")
    graph_data = await generator.analyze_repository(
        repo_path_or_url=app_path,
        enrich_with_llm=False,  # Set to True if you have GEMINI_API_KEY configured
        perform_cleanup=False   # Don't clean up since it's a local directory
    )
    
    if graph_data and "nodes" in graph_data:
        print(f"\n--- Analysis Complete ---")
        print(f"Framework: {graph_data['metadata'].get('framework_analyzed_as')}")
        print(f"Nodes found: {len(graph_data['nodes'])}")
        print(f"Links found: {len(graph_data['links'])}")
        print(f"Analysis time: {graph_data['metadata'].get('analysis_time_seconds')}s")
        
        # Enhance the graph with our manually found information
        enhanced = enhance_graph_with_manual_findings(graph_data, url_patterns, templates, template_refs)
        
        # Save to file
        output_file = "vulnerable_django_callgraph.json"
        with open(output_file, "w") as f:
            json.dump(enhanced, f, indent=2)
        print(f"\nGraph data saved to {output_file}")
        
        # Print some interesting findings
        print("\n--- Top 5 Most Complex Functions ---")
        complex_functions = sorted(
            [n for n in enhanced['nodes'] if n.get('type') == 'function' and 'complexity' in n],
            key=lambda x: x.get('complexity', 0),
            reverse=True
        )[:5]
        
        for func in complex_functions:
            print(f"Function: {func['id']}")
            print(f"  Complexity: {func.get('complexity')}")
            print(f"  File: {func.get('file_path')}")
            
        # Print Django URL routes if any were found
        url_routes = [l for l in enhanced['links'] if l.get('type') == 'url_route']
        if url_routes:
            print("\n--- Django URL Routes ---")
            for route in url_routes[:10]:  # Show first 10 only
                print(f"URL: {route['source'].replace('django_url:', '')} → View: {route['target']}")
            if len(url_routes) > 10:
                print(f"... and {len(url_routes) - 10} more routes")
    else:
        print("Analysis failed or returned no data.")
        print(f"Metadata: {graph_data.get('metadata')}")

def enhance_graph_with_manual_findings(graph_data, url_patterns, templates, template_refs):
    """Enhance the callgraph with manually found Django-specific information."""
    nodes = graph_data['nodes']
    links = graph_data['links']
    
    # Create a map of function names to their FQNs for easier lookup
    function_map = {}
    for node in nodes:
        if node.get('type') == 'function':
            function_name = node['id'].split('.')[-1]
            function_map[function_name] = node['id']
    
    # Add URL patterns as nodes and links
    for url in url_patterns:
        view_name = url['view'].split('.')[-1] if '.' in url['view'] else url['view']
        
        # Try to find the view function in our nodes
        target_node = None
        for fqn in function_map:
            if fqn == view_name or function_map[fqn].endswith('.' + view_name):
                target_node = function_map[fqn]
                break
        
        if target_node:
            # Create URL node if it doesn't exist
            url_node_id = f"django_url:{url['pattern']}"
            if not any(n['id'] == url_node_id for n in nodes):
                nodes.append({
                    "id": url_node_id,
                    "label": url['pattern'] or '/',
                    "type": "url_pattern",
                    "group": 11,  # Different group for URL patterns
                    "metadata": {
                        "source_file": url['source_file']
                    }
                })
            
            # Create link if it doesn't exist
            if not any(l['source'] == url_node_id and l['target'] == target_node for l in links):
                links.append({
                    "source": url_node_id,
                    "target": target_node,
                    "type": "url_route",
                    "value": 1
                })
    
    # Add templates as nodes
    for template in templates:
        template_node_id = f"template:{template['name']}"
        if not any(n['id'] == template_node_id for n in nodes):
            nodes.append({
                "id": template_node_id,
                "label": template['name'],
                "type": "template",
                "group": 12,  # Different group for templates
                "metadata": {
                    "path": template['path']
                }
            })
    
    # Add template references as links
    for ref in template_refs:
        function_name = ref['function']
        template_name = ref['template']
        
        # Find the function node
        target_node = None
        for fqn in function_map:
            if fqn == function_name or function_map[fqn].endswith('.' + function_name):
                target_node = function_map[fqn]
                break
        
        if target_node:
            template_node_id = f"template:{template_name}"
            # Make sure template node exists
            if not any(n['id'] == template_node_id for n in nodes):
                nodes.append({
                    "id": template_node_id,
                    "label": template_name,
                    "type": "template",
                    "group": 12,
                    "metadata": {}
                })
            
            # Create link if it doesn't exist
            if not any(l['source'] == target_node and l['target'] == template_node_id for l in links):
                links.append({
                    "source": target_node,
                    "target": template_node_id,
                    "type": "renders",
                    "value": 1
                })
    
    # Update the graph data
    graph_data['nodes'] = nodes
    graph_data['links'] = links
    
    # Update metadata
    graph_data['metadata']['manually_enhanced'] = True
    graph_data['metadata']['url_patterns_found'] = len(url_patterns)
    graph_data['metadata']['templates_found'] = len(templates)
    
    return graph_data

if __name__ == "__main__":
    asyncio.run(analyze_django_app()) 