#!/usr/bin/env python
"""
Script to generate and analyze the call graph for the cloned Django project.
"""

import os
import glob
import logging
import networkx as nx
from typing import Dict, Any
import uuid # For unique vuln IDs
import time # Add import for time.sleep

# Adjust imports based on actual structure
from backend.parser.ast_generator import ASTGenerator
from backend.parser.call_graph import CallGraphGenerator
from backend.parser.graph_enricher import GraphEnricher
from backend.llm.llm_analyzer import LLMAnalyzer

# Configure logging
logging.basicConfig(
    level=logging.INFO, # Use INFO or DEBUG
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("analyze_django")

def main():
    project_path = "vulnerable-django-app" # Path to the new repo
    if not os.path.isdir(project_path):
        logger.error(f"Project directory not found: {project_path}")
        return

    logger.info(f"Analyzing project: {os.path.abspath(project_path)}")

    # 1. Find Python files
    python_files = glob.glob(os.path.join(project_path, "**", "*.py"), recursive=True)
    if not python_files:
        logger.error("No Python files found in the project.")
        return
    logger.info(f"Found {len(python_files)} Python files.")

    # 2. Initialize Generators
    ast_generator = ASTGenerator()
    call_graph_generator = CallGraphGenerator()

    # 3. Parse ASTs
    asts = []
    asts_dict: Dict[str, Dict[str, Any]] = {}
    logger.info("Parsing ASTs...")
    for file_path in python_files:
        logger.debug(f" Parsing {file_path}")
        ast_data = ast_generator.parse_file(file_path)
        if ast_data:
            asts.append(ast_data)
            asts_dict[ast_data['path']] = ast_data
        else:
             logger.warning(f" Could not parse AST for {file_path}")

    if not asts:
        logger.error("Failed to parse ASTs for any Python files.")
        return
    
    if not asts_dict:
        logger.error("Failed to generate AST dictionary for enrichment.")
        return

    # 4. Build Call Graph
    logger.info("Building call graph...")
    graph = call_graph_generator.build_from_asts(asts, project_path)

    # 4.5 Enrich Graph
    logger.info("Enriching call graph...")
    try:
        abs_project_path = os.path.abspath(project_path)
        python_lang = ast_generator.python_language # Correct attribute access
        if not python_lang:
            logging.error("Could not get Python language object from ASTGenerator. Enrichment might fail.")
        enricher = GraphEnricher(project_root=abs_project_path, graph=graph, asts_absolute=asts_dict, call_graph_generator=call_graph_generator, language=python_lang)
        enriched_graph = enricher.enrich()
        logger.info("Graph enrichment complete.")
    except Exception as e:
        logger.error(f"Graph enrichment failed: {e}", exc_info=True)
        logger.warning("Continuing analysis with non-enriched graph.")
        enriched_graph = graph

    # --- 5. LLM Analysis Step ---
    logger.info("Starting LLM analysis...")
    
    llm_api_key = "AIzaSyD2E-piqJKcatO7fqtaR0Cpl293os4FkR4" # IMPORTANT: Replace with your actual API key
    
    if not llm_api_key or "placeholder" in llm_api_key.lower():
        logger.warning("LLM API key not set or is a placeholder. Skipping LLM analysis.")
    else:
        try:
            llm_config = {
                "llm_model": "gemini-1.5-flash-latest",
                "llm_provider": "google"
            }
            llm_analyzer = LLMAnalyzer(api_key=llm_api_key, config=llm_config)
            
            # --- Existing ReAct Node-by-Node Analysis (kept for now, can be disabled/removed later) ---
            logger.info("--- Starting ReAct (Node-by-Node) LLM Analysis ---")
            react_findings_count = 0
            nodes_to_analyze = [(nid, data) for nid, data in enriched_graph.nodes(data=True) 
                                 if data.get('scope') == 'project' and 
                                 data.get('type') in ['function_definition', 'method_definition']]
            
            logger.info(f"Analyzing {len(nodes_to_analyze)} function/method nodes with ReAct LLM...")
            
            for node_id, node_data in nodes_to_analyze:
                logger.debug(f"ReAct analyzing node: {node_id}")
                react_findings = llm_analyzer.analyze_node(node_id, node_data, enriched_graph, call_graph_generator)
                
                for finding in react_findings:
                    vuln_id = f"vulnerability::{uuid.uuid4()}"
                    finding_line = finding.get('line') 
                    finding_file = finding.get('file', node_data.get('file')) 
                    node_code_range = node_data.get('code_range')
                    if isinstance(node_code_range, dict):
                         vuln_code_range = node_code_range
                    elif finding_line:
                         vuln_code_range = {'start': {'line': finding_line}, 'end': {'line': finding_line}}
                    else:
                         vuln_code_range = None
                         
                    enriched_graph.add_node(vuln_id,
                                type='vulnerability',
                                scanner=finding.get('scanner', 'llm-analyzer-react'), # Keep react scanner type
                                vulnerability_type=finding.get('type', 'N/A'),
                                severity=finding.get('severity', 'INFO'),
                                confidence=finding.get('confidence', 'UNKNOWN'),
                                description=finding.get('message', 'N/A'),
                                code_snippet=finding.get('code_snippet', ''),
                                code_range=str(vuln_code_range) if vuln_code_range else 'None',
                                file=finding_file,
                                line=finding_line,
                                framework=enricher.framework if 'enricher' in locals() else 'unknown',
                                node_scope='internal'
                                )
                    enriched_graph.add_edge(node_id, vuln_id, type='affected_by')
                    react_findings_count += 1
                    logging.debug(f"Added ReAct LLM vulnerability node {vuln_id} linked to {node_id}")

            logger.info(f"ReAct LLM Analysis completed. Found {react_findings_count} potential vulnerabilities.")

            # --- NEW: ToT/MCTSr Business Logic Analysis (File-by-File) ---
            logger.info("--- Starting ToT/MCTSr (File-by-File) Business Logic LLM Analysis ---")
            tot_mctsr_findings_count = 0
            # python_files is already defined earlier in the script
            for file_path in python_files:
                logger.info(f"ToT/MCTSr analyzing file: {file_path}")
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        file_content = f.read()
                    
                    # Call analyze_file, passing the graph and generator for context
                    business_logic_findings = llm_analyzer.analyze_file(
                        file_path=file_path,
                        file_content=file_content,
                        call_graph=enriched_graph, # Pass the main graph
                        call_graph_generator=call_graph_generator # Pass the generator
                    )
                    
                    for finding in business_logic_findings:
                        vuln_id = f"vulnerability::{uuid.uuid4()}"
                        # For file-level analysis, the finding might not be tied to a specific AST node's code_range
                        # It might have its own file/line if ToT/MCTSr can determine it.
                        finding_line = finding.get('line')
                        finding_file = finding.get('file', file_path) # Default to the analyzed file
                        
                        # Business logic flaws might not have a precise "code_range" in the same way
                        # as a typical SAST finding tied to a single line.
                        # The 'description' or 'validation_details_mctsr' from the finding should explain it.
                        vuln_code_range_str = str(finding.get('code_range', {'file': finding_file, 'line': finding_line}))

                        enriched_graph.add_node(vuln_id,
                                    type='vulnerability',
                                    scanner=finding.get('scanner', 'llm-analyzer-tot-mctsr'), # New scanner type
                                    vulnerability_type=finding.get('type', 'Business Logic Flaw'),
                                    severity=finding.get('severity', 'MEDIUM'),
                                    confidence=finding.get('confidence', 'UNKNOWN'),
                                    description=finding.get('description', 'N/A'),
                                    code_snippet=finding.get('code_snippet', ''), # May not be applicable
                                    code_range=vuln_code_range_str,
                                    file=finding_file,
                                    line=finding_line,
                                    framework=enricher.framework if 'enricher' in locals() else 'unknown',
                                    node_scope='internal',
                                    # Add any extra fields from ToT/MCTSr like validation_details
                                    mctsr_validation=str(finding.get('validation_details_mctsr', {}))
                                    )
                        # How to link file-level business logic vulns to the graph?
                        # Option 1: Don't link to a specific code node if it's a general file/app logic flaw.
                        # Option 2: Try to find a relevant function node in that file to link to (heuristic).
                        # For now, let's not add an edge if it's a general file-level finding,
                        # unless ToT/MCTSr provides a specific source_node_id.
                        source_node_id = finding.get('source_node_id')
                        if source_node_id and enriched_graph.has_node(source_node_id):
                            enriched_graph.add_edge(source_node_id, vuln_id, type='affected_by_business_logic')
                        
                        tot_mctsr_findings_count += 1
                        logging.debug(f"Added ToT/MCTSr business logic vulnerability node {vuln_id} for file {finding_file}")

                except Exception as e_file_analysis:
                    logger.error(f"Error during ToT/MCTSr analysis for file {file_path}: {e_file_analysis}", exc_info=True)
            
            logger.info(f"ToT/MCTSr Business Logic LLM Analysis completed. Found {tot_mctsr_findings_count} potential vulnerabilities.")
            logger.info(f"Total LLM findings (ReAct + ToT/MCTSr): {react_findings_count + tot_mctsr_findings_count}")

        except ImportError as ie:
             logger.error(f"Failed to import LLM dependencies. Skipping LLM analysis: {ie}")
        except Exception as e:
             logger.error(f"LLM analysis failed: {e}", exc_info=True)
             logger.warning("Continuing analysis without LLM results.")
    # --- END LLM Analysis Step ---

    # 5. Analyze and Print Graph Info
    num_nodes = enriched_graph.number_of_nodes()
    num_edges = enriched_graph.number_of_edges()
    logger.info(f"Enriched call graph analyzed: {num_nodes} nodes, {num_edges} edges.")

    project_nodes = [n for n, data in enriched_graph.nodes(data=True) if data.get('scope') == 'project']
    external_nodes = [n for n, data in enriched_graph.nodes(data=True) if data.get('scope') == 'external']
    unresolved_nodes = [n for n, data in enriched_graph.nodes(data=True) if data.get('type') == 'unresolved']
    endpoint_nodes = [n for n, data in enriched_graph.nodes(data=True) if data.get('is_endpoint')]

    logger.info(f" Project nodes: {len(project_nodes)}")
    logger.info(f" External/Likely Library nodes: {len(external_nodes)}")
    logger.info(f" Unresolved nodes: {len(unresolved_nodes)}")
    logger.info(f" Detected Endpoints: {len(endpoint_nodes)}")

    # Example: Print endpoints
    print("\n--- Detected Django Endpoints ---")
    if not endpoint_nodes:
        print(" No endpoints found.")
    for node_qname in sorted(endpoint_nodes):
        data = enriched_graph.nodes[node_qname]
        urls = data.get('url_paths', ['(No URL found)'])
        methods = data.get('http_methods') # Get list or None
        methods_str = ", ".join(methods) if methods else "Any" # Format for printing
        print(f"\nEndpoint Handler: {node_qname}")
        print(f"  URLs: {', '.join(urls)}")
        print(f"  Methods: {methods_str}")
        # Add other info
        if data.get('auth_required'): print("  Auth Required: Yes (via @login_required or similar)")
        if data.get('permissions'): print(f"  Permissions Required: {data['permissions']}")
        if data.get('permission_classes_names'): print(f"  Permission Classes: {data['permission_classes_names']}")
        if data.get('authentication_classes_names'): print(f"  Authentication Classes: {data['authentication_classes_names']}")

        # TODO: Explore called functions/methods from this endpoint
        called_functions = list(enriched_graph.successors(node_qname))
        if called_functions:
            print(f"  Calls:")
            # Filter out non-callable nodes if necessary, though successors should generally be calls
            for func_qname in sorted(called_functions):
                # Optional: Add checks here if successors could include non-call targets
                print(f"    - {func_qname}")
                
    # Print detected vulnerabilities
    print("\n--- Detected Vulnerabilities ---")
    # Include findings from both Semgrep and LLM (now potentially ReAct)
    vulnerability_nodes = [n for n, data in enriched_graph.nodes(data=True) 
                           if data.get('type') == 'vulnerability' and 
                           data.get('scanner') in ['semgrep', 'semgrep-custom', 'llm-analyzer', 'llm-analyzer-react']] # Added react scanner name
    
    if not vulnerability_nodes:
        print(" No vulnerabilities found.")
    else:
        print(f" Found {len(vulnerability_nodes)} potential vulnerabilities.")
        
    for vuln_node in sorted(vulnerability_nodes):
        data = enriched_graph.nodes[vuln_node]
        vuln_type = data.get('vulnerability_type', 'unknown')
        severity = data.get('severity', 'unknown')
        confidence = data.get('confidence', 'unknown')
        cwe = data.get('cwe', 'unknown')
        description = data.get('description', 'No description available')
        code_range = data.get('code_range', 'unknown')
        source_pattern = data.get('source_pattern', 'unknown')
        sink_pattern = data.get('sink_pattern', 'unknown')
        unsafe_rendering = data.get('unsafe_rendering')
        
        print(f"\nVulnerability: {vuln_node}")
        print(f"  Type: {vuln_type}")
        print(f"  Severity: {severity}")
        print(f"  Confidence: {confidence}")
        print(f"  CWE: {cwe}")
        print(f"  Description: {description}")
        print(f"  Code Range: {code_range}")
        print(f"  Source Pattern Hint: {source_pattern}")
        print(f"  Sink Pattern Hint: {sink_pattern}")
        if unsafe_rendering is not None:
            print(f"  Unsafe Rendering Detected: {unsafe_rendering}")
        
        # Print affected nodes
        affected_nodes = []
        for _, target in enriched_graph.out_edges(vuln_node):
            affected_nodes.append(target)
            
        if affected_nodes:
            print("  Affects:")
            for node in affected_nodes:
                print(f"    - {node}")

    # Print some example cross-file edges within the project
    logger.info("\nExample Project Cross-File Edges:")
    count = 0
    for u, v, data in enriched_graph.edges(data=True):
        u_data = enriched_graph.nodes[u]
        v_data = enriched_graph.nodes[v]
        if u_data.get('scope') == 'project' and v_data.get('scope') == 'project':
            u_file = u_data.get('file')
            v_file = v_data.get('file')
            if u_file and v_file and u_file != v_file:
                print(f"  {os.path.basename(u_file)}::{u.split('::')[-1]} -> {os.path.basename(v_file)}::{v.split('::')[-1]}")
                count += 1
                if count >= 15: # Limit output
                    break
    if count == 0:
        print("  No cross-file project edges found.")

    # Print some example calls to external/unresolved
    logger.info("\nExample Calls to External/Unresolved Targets:")
    count = 0
    for u, v, data in enriched_graph.edges(data=True):
        u_data = enriched_graph.nodes[u]
        v_data = enriched_graph.nodes[v]
        if u_data.get('scope') == 'project' and v_data.get('scope') != 'project':
             print(f"  {os.path.basename(u_data.get('file', 'unknown'))}::{u.split('::')[-1]} -> {v}")
             count += 1
             if count >= 15:
                 break
    if count == 0:
        print("  No calls to external/unresolved targets found.")

    # Optional: Save the graph
    try:
        output_file = "django_call_graph_enriched.gml"
        
        # Clean graph attributes for GML format
        def clean_graph_attributes(g):
            """Convert None values to 'None' strings and ensure all attributes are string-compatible."""
            for node, data in g.nodes(data=True):
                for key, value in list(data.items()):
                    if value is None:
                        g.nodes[node][key] = 'None'
                    elif isinstance(value, dict):
                        # Convert dict to string representation
                        g.nodes[node][key] = str(value)
            for u, v, data in g.edges(data=True):
                for key, value in list(data.items()):
                    if value is None:
                        g[u][v][key] = 'None'
                    elif isinstance(value, dict):
                        g[u][v][key] = str(value)
            return g
            
        # Clean and save graph
        cleaned_graph = clean_graph_attributes(enriched_graph)
        nx.write_gml(cleaned_graph, output_file)
        logger.info(f"Enriched graph saved to {output_file}")
        
        # Copy the file out of the container
        logger.info("Copying graph file to /app/output/")
        os.makedirs("/app/output", exist_ok=True)
        import shutil
        shutil.copy(output_file, "/app/output/")
        
    except Exception as e:
        logger.error(f"Failed to save enriched graph: {e}", exc_info=True)

if __name__ == "__main__":
    main() 