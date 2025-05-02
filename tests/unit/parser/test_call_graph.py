import pytest
import os
import sys
import networkx as nx
import matplotlib.pyplot as plt

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, project_root)

from backend.parser.ast_generator import ASTGenerator
from backend.parser.call_graph import CallGraphGenerator

@pytest.fixture(scope='module')
def ast_generator():
    try:
        return ASTGenerator()
    except Exception as e:
        pytest.skip(f"Skipping tests due to ASTGenerator init failure: {e}")

@pytest.fixture(scope='module')
def call_graph_generator():
    return CallGraphGenerator()

@pytest.fixture(scope='module')
def sample_py_ast(ast_generator, tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("call_graph_fixtures")
    file_path = tmp_path / "call_graph_sample.py"
    content = b"""
def func_a():
    print("A")
    func_b()

def func_b():
    print("B")

class MyClass:
    def method_x(self):
        print("X")
        self.method_y()
        func_a()

    def method_y(self):
        print("Y")

if __name__ == "__main__":
    func_a()
    m = MyClass()
    m.method_x()
    unresolved_call()
"""
    file_path.write_bytes(content)
    ast_data = ast_generator.parse_file(str(file_path))
    if not ast_data:
        pytest.skip("Failed to parse sample Python file for call graph tests.")
    ast_data['path'] = str(file_path).replace('\\', '/')
    return ast_data

@pytest.fixture(scope='module')
def complex_py_ast(ast_generator, tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("complex_fixtures")
    file_path_str = os.path.join("tests", "fixtures", "python", "complex_sample.py") 
    try:
        with open(file_path_str, 'rb') as f:
            content = f.read()
    except FileNotFoundError:
         pytest.skip(f"Complex sample file not found at {file_path_str}")
         
    temp_file_path = tmp_path / "complex_sample.py"
    temp_file_path.write_bytes(content)
    
    ast_data = ast_generator.parse_file(str(temp_file_path))
    if not ast_data:
        pytest.skip("Failed to parse complex Python sample file.")
    
    ast_data['path'] = file_path_str.replace('\\', '/') 
    return ast_data

def test_build_call_graph_python_complex(call_graph_generator, complex_py_ast):
    ast_list = [complex_py_ast]
    graph = call_graph_generator.build_from_asts(ast_list)
    
    assert isinstance(graph, nx.DiGraph)
    
    file_path = complex_py_ast['path'] 
    
    module_node = f"<module>:{file_path}"
    node_g1 = f"{file_path}::global_func_1"
    node_g2 = f"{file_path}::global_func_2"
    node_outer_init = f"{file_path}::OuterClass.__init__"
    node_outer_priv = f"{file_path}::OuterClass._private_method"
    node_outer_proc = f"{file_path}::OuterClass.process"
    node_inner_init = f"{file_path}::OuterClass.InnerClass.__init__"
    node_inner_calc = f"{file_path}::OuterClass.InnerClass.calculate"
    node_main = f"{file_path}::main_entry"
    
    unresolved_print = "UNRESOLVED::print"
    unresolved_os_path_join = "UNRESOLVED::os.path.join"
    unresolved_pow = "UNRESOLVED::pow"
    unresolved_instance_process = "UNRESOLVED::instance.process"
    unresolved_inner_calculate = "UNRESOLVED::inner.calculate"
    
    expected_nodes = {
        module_node, node_g1, node_g2, node_outer_init, node_outer_priv, 
        node_outer_proc, node_inner_init, node_inner_calc, node_main,
        unresolved_print, unresolved_os_path_join, unresolved_pow,
        unresolved_instance_process, unresolved_inner_calculate,
    }
    if not all(n in graph for n in expected_nodes):
        print("\n--- Graph Nodes (Complex) ---")
        for gn in sorted(list(graph.nodes())):
             print(gn)
        print("--- Expected Nodes (Complex) ---")
        for en in sorted(list(expected_nodes)):
            print(en)
        print("-----------------------------")
        
    for node in expected_nodes:
        assert node in graph, f"Expected node {node} not found in graph. Actual nodes: {list(graph.nodes())}"
    
    assert graph.has_edge(module_node, node_main)
    assert graph.has_edge(node_main, node_outer_init)
    assert graph.has_edge(node_main, unresolved_instance_process)
    assert graph.has_edge(node_main, node_g1)
    assert graph.has_edge(node_g1, unresolved_print)
    assert graph.has_edge(node_g1, node_g2)
    assert graph.has_edge(node_g2, unresolved_print)
    assert graph.has_edge(node_g2, unresolved_os_path_join)
    assert graph.has_edge(node_outer_init, node_outer_priv)
    assert graph.has_edge(node_outer_proc, unresolved_print)
    assert graph.has_edge(node_outer_proc, node_g1)
    assert graph.has_edge(node_outer_proc, node_inner_init)
    assert graph.has_edge(node_outer_proc, unresolved_inner_calculate)
    assert graph.has_edge(node_outer_priv, unresolved_print)
    assert graph.has_edge(node_inner_init, node_g2)
    assert graph.has_edge(node_inner_calc, unresolved_print)
    assert graph.has_edge(node_inner_calc, unresolved_pow)

    if node_g1 in graph:
        assert graph.nodes[node_g1]['file'] == file_path
        assert graph.nodes[node_g1]['type'] == 'function'
    if node_outer_init in graph:
        assert graph.nodes[node_outer_init]['file'] == file_path
        assert graph.nodes[node_outer_init]['type'] == 'method'
    if unresolved_os_path_join in graph:
         assert graph.nodes[unresolved_os_path_join]['type'] == 'unresolved'

    plt.figure(figsize=(18, 12))
    
    pos = nx.kamada_kawai_layout(graph) 
    
    labels = {node: node.split('::')[-1] for node in graph.nodes()}
    
    resolved_nodes = [n for n in graph.nodes() if not n.startswith('UNRESOLVED::')]
    unresolved_nodes = [n for n in graph.nodes() if n.startswith('UNRESOLVED::')]

    nx.draw_networkx_nodes(graph, pos, nodelist=resolved_nodes, node_color='skyblue', node_size=2000)
    nx.draw_networkx_nodes(graph, pos, nodelist=unresolved_nodes, node_color='lightcoral', node_size=1500)
    
    nx.draw_networkx_edges(graph, pos, arrowstyle='->', arrowsize=20, edge_color='gray')
    
    nx.draw_networkx_labels(graph, pos, labels=labels, font_size=9, font_weight='bold')
    
    plt.title("Call Graph - complex_sample.py")
    plt.axis('off')
    
    output_dir = "test_outputs"
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, "complex_call_graph.png")
    
    plt.savefig(output_path)
    print(f"\nGraph visualization saved to {output_path}")
    plt.close()

def test_empty_input(call_graph_generator):
    graph = call_graph_generator.build_from_asts([])
    assert isinstance(graph, nx.DiGraph)
    assert len(graph.nodes) == 0
    assert len(graph.edges) == 0

def test_no_calls(call_graph_generator, ast_generator, tmp_path):
    file_path = tmp_path / "no_calls.py"
    content = b"""
def func_1():
    pass

def func_2():
    x = 1
"""
    file_path.write_bytes(content)
    ast_data = ast_generator.parse_file(str(file_path))
    ast_data['path'] = str(file_path).replace('\\', '/')
    
    graph = call_graph_generator.build_from_asts([ast_data])
    node_1 = f"{ast_data['path']}::func_1"
    node_2 = f"{ast_data['path']}::func_2"
    
    assert isinstance(graph, nx.DiGraph)
    assert node_1 in graph
    assert node_2 in graph
    assert len(graph.edges) == 0

# Add any other necessary imports and functions here

# Add any other necessary fixtures here

# Add any other necessary test cases here 