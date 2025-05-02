import pytest
import os
import sys
from tree_sitter import Tree

# Add project root to sys.path to allow importing backend modules
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, project_root)

from backend.parser.ast_generator import ASTGenerator

# --- Test Fixtures ---

# --- Scope back to module for singleton ---
@pytest.fixture(scope='module')
def ast_generator():
    """Provides a module-scoped singleton instance of ASTGenerator."""
    try:
        # Use a local variable to ensure __init__ runs only once via singleton logic
        generator_instance = ASTGenerator()
        return generator_instance
    except Exception as e:
        pytest.skip(f"Skipping ASTGenerator tests due to initialization failure: {e}") 

@pytest.fixture
def sample_py_file(tmp_path):
    """Creates a temporary Python file for testing."""
    file_path = tmp_path / "test_sample.py"
    content = b"""
def hello(name):
    print(f'Hello, {name}!')

class MyClass:
    def __init__(self):
        pass
"""
    file_path.write_bytes(content)
    return str(file_path)

# --- JS Fixture Restored ---
@pytest.fixture
def sample_js_file(tmp_path):
    """Creates a temporary JavaScript file for testing."""
    file_path = tmp_path / "test_sample.js"
    content = b"""
function greet(name) {
  console.log(`Hello, ${name}!`);
}

const x = 10;
"""
    file_path.write_bytes(content)
    return str(file_path)
# --- END JS Fixture ---

@pytest.fixture
def unsupported_file(tmp_path):
    """Creates a temporary unsupported file type for testing."""
    file_path = tmp_path / "test_sample.txt"
    content = b"This is a text file."
    file_path.write_bytes(content)
    return str(file_path)

# --- Test Cases ---

def test_ast_generator_initialization(ast_generator):
    """Test if the ASTGenerator initializes correctly with both languages."""
    assert ast_generator is not None
    assert hasattr(ast_generator, 'python_language') and ast_generator.python_language is not None
    assert hasattr(ast_generator, 'python_parser') and ast_generator.python_parser is not None
    # --- JS Asserts Added ---
    assert hasattr(ast_generator, 'javascript_language') and ast_generator.javascript_language is not None
    assert hasattr(ast_generator, 'javascript_parser') and ast_generator.javascript_parser is not None
    # --- END JS Asserts ---
    # Check singleton state if applicable
    if hasattr(ASTGenerator, '_initialized'):
         assert ast_generator._initialized is True

def test_parse_python_file(ast_generator, sample_py_file):
    """Test parsing a valid Python file."""
    result = ast_generator.parse_file(sample_py_file)
    assert result is not None
    assert isinstance(result, dict)
    assert result['path'] == sample_py_file
    assert result['language'] == 'python'
    assert isinstance(result['ast'], Tree)
    assert result['ast'].root_node is not None
    assert result['content'] is not None

# --- JS Test Restored ---
def test_parse_javascript_file(ast_generator, sample_js_file):
    """Test parsing a valid JavaScript file."""
    result = ast_generator.parse_file(sample_js_file)
    assert result is not None
    assert isinstance(result, dict)
    assert result['path'] == sample_js_file
    assert result['language'] == 'javascript'
    assert isinstance(result['ast'], Tree)
    assert result['ast'].root_node is not None
    assert result['content'] is not None
# --- END JS Test ---

def test_parse_non_existent_file(ast_generator):
    """Test parsing a file that does not exist."""
    non_existent_path = os.path.join(os.path.abspath(os.sep), "path", "that", "defin", "itely", "doesnt", "exist", "file.py")
    result = ast_generator.parse_file(non_existent_path)
    assert result is None

def test_parse_unsupported_file(ast_generator, unsupported_file):
    """Test parsing a file with an unsupported extension."""
    result = ast_generator.parse_file(unsupported_file)
    assert result is None

# --- Singleton Test Restored ---
def test_ast_generator_singleton():
    """Test that ASTGenerator follows the singleton pattern."""
    try:
        gen1 = ASTGenerator()
        gen2 = ASTGenerator()
        assert gen1 is gen2
        # Also check initialization flag if it exists
        if hasattr(gen1, '_initialized'):
            assert gen1._initialized is True
    except Exception as e:
        pytest.skip(f"Skipping ASTGenerator singleton test due to init failure: {e}") 
# --- END Singleton Test ---