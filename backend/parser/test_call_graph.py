import unittest
import os
import tempfile
import shutil
import networkx as nx
import logging # Added logging import
from typing import List, Dict, Any

# Assuming ASTGenerator and CallGraphGenerator are accessiblea
# Adjust imports based on your project structure if necessary
from backend.parser.ast_generator import ASTGenerator
from backend.parser.call_graph import CallGraphGenerator

# Sample Python code snippets for testing
# File 1: main.py
MAIN_PY_CONTENT = """
import utils
from models import User
import os
from external_lib import external_func

class MainApp:
    def __init__(self):
        self.user = User("test")
        print("App Initialized") # Built-in call

    def run(self):
        data = utils.fetch_data("some_url")
        processed = self.process(data)
        utils.save_data(processed)
        external_func() # External call

    def process(self, data):
        return data.upper()

def main_func():
    app = MainApp()
    app.run()
    utils.helper_func() # Call function in utils
    val = len("test") # Built-in call

if __name__ == "__main__":
    main_func()
"""

# File 2: utils.py
UTILS_PY_CONTENT = """
import requests # External import

class DataProcessor:
    def normalize(self, text):
         # Method within utils.py
         return text.lower().strip()

def fetch_data(url):
    print(f"Fetching from {url}")
    # Example of using an imported library method
    response = requests.get(url)
    return response.text # Accessing attribute

def save_data(data):
    processor = DataProcessor()
    normalized = processor.normalize(data)
    print(f"Saving data: {normalized[:20]}...")

def helper_func():
    print("Utils helper called")

# Function defined but not called within this structure
def unused_util_func():
    pass
"""

# File 3: models.py
MODELS_PY_CONTENT = """
class User:
    def __init__(self, name):
        self.name = name
        self._setup_profile() # Call private method

    def get_name(self):
        return self.name

    def _setup_profile(self):
        print(f"Setting up profile for {self.name}")
"""

# File 4: external_lib.py (Simulated external library - outside project root usually)
# For testing, we'll place it inside but treat calls to it as potentially external
EXTERNAL_LIB_PY_CONTENT = """
def external_func():
    print("Executing external function")
"""


class TestCallGraphGenerator(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        """Initialize ASTGenerator once for all tests."""
        # Suppress expected INFO/DEBUG logs from generator during tests
        logging.getLogger('backend.parser.call_graph').setLevel(logging.WARNING)
        logging.getLogger('backend.parser.ast_generator').setLevel(logging.WARNING) # Also suppress ASTGenerator logs
        cls.ast_generator = ASTGenerator()

    def setUp(self):
        """Create a temporary directory structure for each test."""
        self.temp_dir = tempfile.mkdtemp()
        self.project_root = self.temp_dir

        # Create dummy files
        self.main_py_path = os.path.join(self.temp_dir, "main.py")
        self.utils_py_path = os.path.join(self.temp_dir, "utils.py")
        self.models_py_path = os.path.join(self.temp_dir, "models.py")
        self.external_py_path = os.path.join(self.temp_dir, "external_lib.py") # Keep inside for parsing

        with open(self.main_py_path, "w") as f:
            f.write(MAIN_PY_CONTENT)
        with open(self.utils_py_path, "w") as f:
            f.write(UTILS_PY_CONTENT)
        with open(self.models_py_path, "w") as f:
            f.write(MODELS_PY_CONTENT)
        with open(self.external_py_path, "w") as f: # Write external lib file
             f.write(EXTERNAL_LIB_PY_CONTENT)


        # Parse all files
        self.asts = []
        for file_path in [self.main_py_path, self.utils_py_path, self.models_py_path, self.external_py_path]:
             ast_data = self.ast_generator.parse_file(file_path)
             if ast_data:
                 self.asts.append(ast_data)

        self.call_graph_generator = CallGraphGenerator()
        # Build the graph - Treat external_lib.py as part of project for AST parsing,
        # but the logic should ideally mark calls *to* it based on path or import source later
        # For this test setup, is_project_file will consider all files inside temp_dir as project files.
        # We will test resolution and UNRESOLVED marking based on imports and definitions.
        self.graph = self.call_graph_generator.build_from_asts(self.asts, self.project_root)

        # Helper to get absolute paths qualified
        self.q_main = lambda name: f"{self.main_py_path}::{name}"
        self.q_utils = lambda name: f"{self.utils_py_path}::{name}"
        self.q_models = lambda name: f"{self.models_py_path}::{name}"
        self.q_ext = lambda name: f"{self.external_py_path}::{name}"


    def tearDown(self):
        """Remove the temporary directory after each test."""
        shutil.rmtree(self.temp_dir)
        # Restore logging level if needed
        # logging.getLogger('backend.parser.call_graph').setLevel(logging.INFO)
        # logging.getLogger('backend.parser.ast_generator').setLevel(logging.INFO) # Restore AST Generator log level if necessary

    def test_find_definitions(self):
        """Verify that all project functions/methods are correctly identified."""
        defs = self.call_graph_generator.definitions
        self.assertIn(self.q_main("MainApp.__init__"), defs)
        self.assertIn(self.q_main("MainApp.run"), defs)
        self.assertIn(self.q_main("MainApp.process"), defs)
        self.assertIn(self.q_main("main_func"), defs)
        self.assertIn(self.q_utils("DataProcessor.normalize"), defs)
        self.assertIn(self.q_utils("fetch_data"), defs)
        self.assertIn(self.q_utils("save_data"), defs)
        self.assertIn(self.q_utils("helper_func"), defs)
        self.assertIn(self.q_utils("unused_util_func"), defs)
        self.assertIn(self.q_models("User.__init__"), defs)
        self.assertIn(self.q_models("User.get_name"), defs)
        self.assertIn(self.q_models("User._setup_profile"), defs)
        self.assertIn(self.q_ext("external_func"), defs) # Included as it was parsed

        # Check definition types
        self.assertEqual(defs[self.q_main("MainApp.__init__")]['type'], 'method')
        self.assertEqual(defs[self.q_main("main_func")]['type'], 'function')
        self.assertEqual(defs[self.q_utils("DataProcessor.normalize")]['type'], 'method')
        self.assertEqual(defs[self.q_utils("fetch_data")]['type'], 'function')


    def test_find_imports(self):
        """Verify that imports are parsed correctly."""
        main_imports = self.call_graph_generator.imports.get(self.main_py_path, {})
        utils_imports = self.call_graph_generator.imports.get(self.utils_py_path, {})

        self.assertIn('utils', main_imports)
        self.assertEqual(main_imports['utils']['module'], 'utils')
        self.assertIsNone(main_imports['utils']['name']) # import utils

        self.assertIn('User', main_imports)
        self.assertEqual(main_imports['User']['module'], 'models')
        self.assertEqual(main_imports['User']['name'], 'User') # from models import User

        self.assertIn('os', main_imports) # import os
        self.assertEqual(main_imports['os']['module'], 'os')

        self.assertIn('external_func', main_imports) # from external_lib import external_func
        self.assertEqual(main_imports['external_func']['module'], 'external_lib')
        self.assertEqual(main_imports['external_func']['name'], 'external_func')

        self.assertIn('requests', utils_imports) # import requests
        self.assertEqual(utils_imports['requests']['module'], 'requests')

    def test_nodes_and_scopes(self):
        """Verify nodes exist and have correct scopes."""
        # Project nodes
        project_nodes = [
            # main.py
            self.q_main("<module>"),
            self.q_main("MainApp.__init__"), self.q_main("MainApp.run"),
            self.q_main("MainApp.process"), self.q_main("main_func"),
            # utils.py
            self.q_utils("<module>"), # Added module node
            # self.q_utils("DataProcessor.<implicit_init>"), # Node for implicit init - handled below
            self.q_utils("DataProcessor.normalize"), self.q_utils("fetch_data"),
            self.q_utils("save_data"), self.q_utils("helper_func"),
            self.q_utils("unused_util_func"),
            # models.py
            self.q_models("<module>"), # Added module node
            self.q_models("User.__init__"), self.q_models("User.get_name"),
            self.q_models("User._setup_profile"),
            # external_lib.py
            self.q_ext("<module>"), # Added module node
            self.q_ext("external_func")
        ]
        # Add implicit init node separately for clarity
        implicit_init_node = self.q_utils("DataProcessor.<implicit_init>")
        project_nodes_with_implicit = project_nodes + [implicit_init_node]

        # Check project nodes exist
        for node in project_nodes_with_implicit:
            self.assertTrue(self.graph.has_node(node), f"Node {node} missing")
            node_data = self.graph.nodes[node]
            self.assertEqual(node_data.get('scope'), 'project', f"Node {node} scope mismatch")
            expected_type = 'method' if '.' in node.split('::')[1] and '<implicit_init>' not in node else \
                            'module' if '<module>' in node else \
                            'implicit_init' if '<implicit_init>' in node else \
                            'function'
            # Handle potential None type if node creation failed
            self.assertEqual(node_data.get('type'), expected_type, f"Node {node} type mismatch (Expected: {expected_type}, Got: {node_data.get('type')})")


        # External/Unresolved nodes (checks for absence)
        # ... (unexpected_nodes definition and checks remain the same) ...
        unexpected_nodes = [
             "EXTERNAL_UNRESOLVED::requests.get",
             "EXTERNAL_UNRESOLVED::print",
             "EXTERNAL_UNRESOLVED::len",
        ]
        for node in unexpected_nodes:
            self.assertFalse(self.graph.has_node(node), f"Unexpected external/unresolved node {node} FOUND in graph")

        # Verify total node count
        expected_unresolved_project_nodes = [n for n, d in self.graph.nodes(data=True) if d.get('type') == 'unresolved_project']
        expected_node_count = len(project_nodes_with_implicit) + len(expected_unresolved_project_nodes)
        self.assertEqual(self.graph.number_of_nodes(), expected_node_count, f"Graph node count mismatch. Expected {expected_node_count}, Got {self.graph.number_of_nodes()}. Unresolved: {expected_unresolved_project_nodes}")

    def test_intra_file_calls(self):
        """Verify edges for calls within the same file."""
        # main.py
        self.assertIn(self.q_main("MainApp.process"), list(self.graph.successors(self.q_main("MainApp.run"))))
        self.assertIn(self.q_main("MainApp.run"), list(self.graph.successors(self.q_main("main_func"))))
        # Constructor call test might be fragile depending on exact resolution, test presence of caller->constructor edge
        self.assertIn(self.q_models("User.__init__"), list(self.graph.successors(self.q_main("MainApp.__init__"))))

        # utils.py
        self.assertIn(self.q_utils("DataProcessor.normalize"), list(self.graph.successors(self.q_utils("save_data"))))
        # Implicit constructor call resolution check
        # Check that save_data calls something in DataProcessor, likely init if resolved
        processor_calls = [n for n in self.graph.successors(self.q_utils("save_data")) if 'DataProcessor' in n]
        self.assertTrue(any("__init__" in n or ".normalize" in n for n in processor_calls), "Call from save_data to DataProcessor missing/incorrect")

        # models.py
        self.assertIn(self.q_models("User._setup_profile"), list(self.graph.successors(self.q_models("User.__init__"))))

    def test_cross_file_calls(self):
        """Verify edges for calls resolved across project files."""
         # main.py calls utils.py
        self.assertIn(self.q_utils("fetch_data"), list(self.graph.successors(self.q_main("MainApp.run"))))
        self.assertIn(self.q_utils("save_data"), list(self.graph.successors(self.q_main("MainApp.run"))))
        self.assertIn(self.q_utils("helper_func"), list(self.graph.successors(self.q_main("main_func"))))
         # main.py calls models.py (Constructor) - Already tested in intra-file implicitly via MainApp.__init__

         # main.py calls external_lib.py (via from import)
        self.assertIn(self.q_ext("external_func"), list(self.graph.successors(self.q_main("MainApp.run"))))


    def test_unresolved_and_external_calls(self):
        """Verify edges to unresolved or external nodes (calls should be filtered out)."""
        # Calls to built-ins (should be filtered out, so no edges expected)
        self.assertNotIn("EXTERNAL_UNRESOLVED::print", list(self.graph.successors(self.q_main("MainApp.__init__"))))
        self.assertNotIn("EXTERNAL_UNRESOLVED::print", list(self.graph.successors(self.q_utils("fetch_data"))))
        self.assertNotIn("EXTERNAL_UNRESOLVED::print", list(self.graph.successors(self.q_utils("save_data"))))
        self.assertNotIn("EXTERNAL_UNRESOLVED::print", list(self.graph.successors(self.q_utils("helper_func"))))
        # This was the failing one - print is called, but the edge should not be added
        self.assertNotIn("EXTERNAL_UNRESOLVED::print", list(self.graph.successors(self.q_models("User._setup_profile"))))
        self.assertNotIn("EXTERNAL_UNRESOLVED::len", list(self.graph.successors(self.q_main("main_func"))))

        # Call to external library function (requests.get - should be filtered)
        self.assertNotIn("EXTERNAL_UNRESOLVED::requests.get", list(self.graph.successors(self.q_utils("fetch_data"))))

        # Verify NO successors for User._setup_profile other than internal calls if any existed
        # (In this case, print was the only call, so successors should be empty)
        self.assertEqual(len(list(self.graph.successors(self.q_models("User._setup_profile")))), 0, "_setup_profile should have no project/external successors in graph")


# Main execution block
if __name__ == '__main__':
    # Setup logging for tests if needed, or rely on setUpClass
    # logging.basicConfig(level=logging.DEBUG)
    unittest.main() 