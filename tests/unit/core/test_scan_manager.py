import unittest
from unittest.mock import patch, MagicMock, ANY, call
import os
import sys

# Ensure the backend directory is in the Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../../..')))

# Import ScanManager and related components / constants
from backend.core.scan_manager import (
    ScanManager, 
    CONFIG_SCANNER_TIMEOUT, CONFIG_EXCLUDED_DIRS, CONFIG_EXCLUDED_FILES,
    CONFIG_SUPPORTED_EXTENSIONS, CONFIG_RUN_AST_PARSING, CONFIG_RUN_CALL_GRAPH,
    CONFIG_RUN_SCA, CONFIG_RUN_LLM, CONFIG_DEDUPLICATION_LEVEL,
    DEFAULT_SCANNER_TIMEOUT, DEFAULT_EXCLUDED_DIRS, DEFAULT_SUPPORTED_EXTENSIONS,
    DEFAULT_DEDUPLICATION_LEVEL
)
# Mock the components ScanManager tries to initialize
from backend.scanner.scanners.bandit_scanner import BanditScanner
from backend.scanner.scanners.semgrep_scanner import SemgrepScanner
from backend.scanner.scanners.eslint_scanner import ESLintScanner, DEFAULT_JS_EXTENSIONS
from backend.core.stack_detector import TechDetector
from backend.parser.ast_generator import ASTGenerator
from backend.parser.call_graph import CallGraphGenerator
# Import LLMAnalyzer for type hinting/mocking if needed
from backend.llm.llm_analyzer import LLMAnalyzer 

# --- Mock Components ---
# We create mock classes here to make patching easier in tests
class MockBanditScanner:
    def __init__(self, timeout=None):
        self.timeout = timeout
        self.scan_files = MagicMock(return_value=[])

class MockSemgrepScanner:
    def __init__(self, timeout=None):
        self.timeout = timeout
        self.scan_files = MagicMock(return_value=[])

class MockESLintScanner:
    def __init__(self, extensions=None, config_file=None):
        self.extensions = extensions or DEFAULT_JS_EXTENSIONS
        self.config_file = config_file
        self.scan_files = MagicMock(return_value=[])

class MockTechDetector:
    def __init__(self):
        self.detect = MagicMock(return_value=set())

class MockASTGenerator:
     def __init__(self):
         self.supports_file = MagicMock(return_value=True)
         self.parse_files = MagicMock(return_value={})

class MockCallGraphGenerator:
     def __init__(self):
         self.build_from_asts = MagicMock(return_value=None) # Or return a mock graph object

# Mock class for LLM Analyzer
class MockLLMAnalyzer:
    def __init__(self, config=None):
        self.config = config
        # Simulate client initialization based on config (e.g., API key presence)
        self.llm_client = "MockClient" if config and config.get("llm_api_key") else None
        print(f"[DEBUG] MockLLMAnalyzer initialized. Client: {self.llm_client}")

    def analyze_vulnerabilities(self, vulnerabilities):
        print(f"[DEBUG] MockLLMAnalyzer analyze_vulnerabilities called with {len(vulnerabilities)} vulns.")
        if not self.llm_client:
            return {}
        return {"summary": "LLM analysis complete.", "details_count": len(vulnerabilities)}

# --- Test Class ---
class TestScanManager(unittest.TestCase):

    # Apply patches needed across multiple tests here if desired,
    # or apply them per-test method for more granular control.
    # Using per-test patching for clarity on dependencies.

    # --- Test Initialization --- 

    @patch('backend.core.scan_manager.TechDetector', new=MockTechDetector)
    @patch('backend.core.scan_manager.BanditScanner', new=MockBanditScanner)
    @patch('backend.core.scan_manager.SemgrepScanner', new=MockSemgrepScanner)
    @patch('backend.core.scan_manager.ESLintScanner', new=MockESLintScanner)
    @patch('backend.core.scan_manager.LLMAnalyzer') # Patch the class
    def test_scan_manager_init_defaults(self, MockLLMAnalyzerClass):
        """Test ScanManager initializes basic components, LLM Analyzer is None by default."""
        manager = ScanManager(config={})
        self.assertIsInstance(manager.tech_detector, MockTechDetector)
        self.assertIsInstance(manager.bandit_scanner, MockBanditScanner)
        self.assertIsInstance(manager.semgrep_scanner, MockSemgrepScanner)
        self.assertIsInstance(manager.eslint_scanner, MockESLintScanner)
        self.assertIsNone(manager.llm_analyzer)
        MockLLMAnalyzerClass.assert_not_called() # Class constructor shouldn't be called

    @patch('backend.core.scan_manager.TechDetector', new=MockTechDetector)
    @patch('backend.core.scan_manager.BanditScanner', new=MockBanditScanner)
    @patch('backend.core.scan_manager.SemgrepScanner', new=MockSemgrepScanner)
    @patch('backend.core.scan_manager.ESLintScanner', new=MockESLintScanner)
    @patch('backend.core.scan_manager.LLMAnalyzer') # Patch the class
    def test_scan_manager_init_llm_enabled_no_api_key(self, MockLLMAnalyzerClass):
        """Test ScanManager initializes LLM (no client) when enabled but config lacks API key."""
        # Configure the *mock class* to simulate the behavior of the real one
        mock_instance_no_client = MockLLMAnalyzer(config={}) # Create an instance as the mock class would
        self.assertIsNone(mock_instance_no_client.llm_client)
        MockLLMAnalyzerClass.return_value = mock_instance_no_client # Set the return value of the constructor call
        
        config = {"RUN_LLM_ANALYSIS": True, "LLM_CONFIG": {}} # Enable analysis, empty LLM config
        manager = ScanManager(config=config)
        
        MockLLMAnalyzerClass.assert_called_once_with(config={}) # Verify constructor call
        # self.assertIsNotNone(manager.llm_analyzer) # Instance IS created initially
        # self.assertIsInstance(manager.llm_analyzer, MockLLMAnalyzer) # Check it's our mock type
        # Because the mock instance we provided had no client, the manager should disable it
        self.assertIsNone(manager.llm_analyzer) # Manager should set it back to None if client init fails

    @patch('backend.core.scan_manager.TechDetector', new=MockTechDetector)
    @patch('backend.core.scan_manager.BanditScanner', new=MockBanditScanner)
    @patch('backend.core.scan_manager.SemgrepScanner', new=MockSemgrepScanner)
    @patch('backend.core.scan_manager.ESLintScanner', new=MockESLintScanner)
    @patch('backend.core.scan_manager.LLMAnalyzer') # Patch the class
    def test_scan_manager_init_llm_enabled_with_api_key(self, MockLLMAnalyzerClass):
        """Test ScanManager initializes LLM successfully when enabled and config has API key."""
        llm_specific_config = {"llm_api_key": "TEST_KEY", "llm_model": "test_model"}
        # Configure the mock class's return value for the constructor
        mock_instance_with_client = MockLLMAnalyzer(config=llm_specific_config) # Instance with client
        self.assertIsNotNone(mock_instance_with_client.llm_client)
        MockLLMAnalyzerClass.return_value = mock_instance_with_client
        
        config = {"RUN_LLM_ANALYSIS": True, "LLM_CONFIG": llm_specific_config}
        manager = ScanManager(config=config)
        
        MockLLMAnalyzerClass.assert_called_once_with(config=llm_specific_config)
        self.assertIsNotNone(manager.llm_analyzer) # Instance should be kept
        self.assertIsInstance(manager.llm_analyzer, MockLLMAnalyzer)
        self.assertIsNotNone(manager.llm_analyzer.llm_client) # Client should be present

    # Test robustness (component failure) - Remove patches from definition
    # Rely on patching within the test or class-level if needed
    def test_component_init_failure_robustness(self):
        """Test ScanManager handles failure of one component (e.g., Bandit)."""
        # Use context manager for patching within the test
        with patch('backend.core.scan_manager.TechDetector', new=MockTechDetector), \
             patch('backend.core.scan_manager.BanditScanner', side_effect=Exception("Bandit init failed")) as mock_bandit_init, \
             patch('backend.core.scan_manager.SemgrepScanner', new=MockSemgrepScanner), \
             patch('backend.core.scan_manager.ESLintScanner', new=MockESLintScanner), \
             patch('backend.core.scan_manager.LLMAnalyzer') as MockLLMAnalyzerClass: 

            # Manager should still init other components
            manager = ScanManager(config={}) # LLM disabled by default
            self.assertIsNone(manager.bandit_scanner) 
            self.assertIsNotNone(manager.semgrep_scanner)
            self.assertIsNotNone(manager.tech_detector)
            self.assertIsNotNone(manager.eslint_scanner)
            self.assertIsNone(manager.llm_analyzer)
            MockLLMAnalyzerClass.assert_not_called()

    # --- Test _scan_files Orchestration (Core static scan logic) ---
    @patch('os.path.isdir', return_value=True)
    @patch('os.path.commonpath')
    @patch('backend.core.scan_manager.TechDetector') # Patch class
    @patch('backend.core.scan_manager.BanditScanner') # Patch class
    @patch('backend.core.scan_manager.SemgrepScanner') # Patch class
    @patch('backend.core.scan_manager.ESLintScanner') # Patch class
    def test_scan_files_calls_scanners(self, MockESLintScannerClass, MockSemgrepScannerClass, MockBanditScannerClass, MockTechDetectorClass, mock_commonpath, mock_isdir):
        """Test _scan_files calls detect and static scanners, returns results (no LLM call)."""
        # Arrange
        # Configure mock class return values (instances)
        mock_tech_instance = MockTechDetector()
        mock_bandit_instance = MockBanditScanner()
        mock_semgrep_instance = MockSemgrepScanner()
        mock_eslint_instance = MockESLintScanner()
        MockTechDetectorClass.return_value = mock_tech_instance
        MockBanditScannerClass.return_value = mock_bandit_instance
        MockSemgrepScannerClass.return_value = mock_semgrep_instance
        MockESLintScannerClass.return_value = mock_eslint_instance
        
        # Mock specific instance methods
        mock_tech_instance.detect = MagicMock(return_value={'python', 'javascript', 'flask'})
        mock_bandit_instance.scan_files = MagicMock()
        mock_semgrep_instance.scan_files = MagicMock()
        mock_eslint_instance.scan_files = MagicMock()
        
        manager = ScanManager(config={}) # LLM disabled
        test_path = os.path.abspath('/common/path')
        mock_commonpath.return_value = test_path
        file_a = os.path.join(test_path, 'a.py')
        file_b = os.path.join(test_path, 'b.js')
        files = [file_a, file_b]
        
        # Define mock vulnerabilities returned by scanners
        mock_bandit_vuln = {'scanner': 'bandit', 'file': file_a, 'line': 1, 'type': 'B101'}
        mock_semgrep_vuln = {'scanner': 'semgrep', 'file': file_b, 'line': 2, 'type': 'framework-rule'}
        mock_eslint_vuln = {'scanner': 'eslint', 'file': file_b, 'line': 5, 'type': 'some-eslint-rule'}
        mock_bandit_instance.scan_files.return_value = [mock_bandit_vuln]
        mock_semgrep_instance.scan_files.return_value = [mock_semgrep_vuln]
        mock_eslint_instance.scan_files.return_value = [mock_eslint_vuln]

        # Act
        # Call _scan_files directly - project_root=None tests commonpath logic
        results = manager._scan_files(files_to_scan=files, project_root=None)

        # Assert
        # isdir is not guaranteed to be called by _determine_project_root in this path
        # mock_isdir.assert_called_once() 
        mock_commonpath.assert_called_once_with([os.path.abspath(f) for f in files])
        mock_tech_instance.detect.assert_called_once_with(test_path)
        mock_bandit_instance.scan_files.assert_called_once_with([file_a])
        mock_semgrep_instance.scan_files.assert_called_once_with(
            files,
            framework_configs=['p/flask'] 
        )
        mock_eslint_instance.scan_files.assert_called_once_with([file_b])
        
        # Check combined results from _scan_files
        self.assertEqual(len(results['vulnerabilities']), 3)
        self.assertCountEqual(results['vulnerabilities'], [mock_bandit_vuln, mock_semgrep_vuln, mock_eslint_vuln])
        self.assertIn('statistics', results)
        self.assertNotIn('llm_analysis', results) # LLM analysis happens in scan_directory

    # --- Test scan_directory Orchestration (Including LLM Call) ---

    @patch('os.path.isdir', return_value=True)
    @patch('os.walk')
    @patch('backend.core.scan_manager.ScanManager._scan_files') # Mock the internal scan method
    @patch('backend.core.scan_manager.LLMAnalyzer') # Mock the LLM Analyzer class
    def test_scan_directory_calls_llm_when_enabled(self, MockLLMAnalyzerClass, mock_scan_files, mock_walk, mock_isdir):
        """Test scan_directory calls LLM Analyzer when enabled and vulns exist."""
        # Arrange
        llm_config = {"llm_api_key": "TEST_KEY"}
        config = {"RUN_LLM_ANALYSIS": True, "LLM_CONFIG": llm_config}
        
        # Configure the mock LLMAnalyzer instance that will be created
        mock_llm_instance = MockLLMAnalyzer(config=llm_config) # Has client
        mock_llm_instance.analyze_vulnerabilities = MagicMock() # Mock the analysis method on the instance
        MockLLMAnalyzerClass.return_value = mock_llm_instance # Set constructor return value

        manager = ScanManager(config=config)
        # Verify manager has the *correct* instance
        self.assertIs(manager.llm_analyzer, mock_llm_instance)
        self.assertIsNotNone(manager.llm_analyzer.llm_client)
        
        # Ensure mock_walk yields a LIST for dirs, using the correct absolute base path
        base_dir = 'testdir'
        abs_base_dir = os.path.abspath(base_dir)
        mock_walk.return_value = [(abs_base_dir, ['subdir'], ['file1.py'])] 
        
        # Simulate result from _scan_files
        mock_vulnerabilities = [{'scanner': 'bandit', 'file': 'file1.py', 'line': 10}]
        mock_scan_files_result = {
            'scan_id': 123,
            'project_root': '/testdir',
            'vulnerabilities': mock_vulnerabilities,
            'statistics': {'total_findings': 1}
        }
        mock_scan_files.return_value = mock_scan_files_result
        
        # Configure the return value of the mocked analyze_vulnerabilities
        mock_llm_analysis_output = {"summary": "Mock analysis done", "details_count": 1}
        mock_llm_instance.analyze_vulnerabilities.return_value = mock_llm_analysis_output

        # Act
        results = manager.scan_directory('/testdir')

        # Assert
        mock_isdir.assert_called_once_with(os.path.abspath('/testdir'))
        mock_walk.assert_called_once_with(os.path.abspath('/testdir'), topdown=True)
        # Check _scan_files was called with correct files
        mock_scan_files.assert_called_once()
        call_args, call_kwargs = mock_scan_files.call_args
        # Use os.path.abspath to match actual behavior on different OS
        # Construct relative path using os.path.join for cross-platform compatibility
        expected_file = os.path.abspath(os.path.join(base_dir, 'file1.py')) 
        self.assertCountEqual([os.path.abspath(f) for f in call_args[0]], [expected_file]) # Normalize paths before comparing
        # Check project_root kwarg - it should match how scan_directory calculates it
        expected_project_root = os.path.abspath('/' + base_dir if base_dir != 'testdir' else '/testdir') # Hacky way to match os.path.abspath behavior
        expected_project_root_calc = os.path.abspath('/testdir') # How scan_directory calculates it
        self.assertEqual(call_kwargs.get('project_root'), expected_project_root_calc)

        # Assert LLM analysis was called correctly
        mock_llm_instance.analyze_vulnerabilities.assert_called_once_with(mock_vulnerabilities)
        
        # Assert final results include LLM analysis
        self.assertIn('llm_analysis', results)
        self.assertEqual(results['llm_analysis'], mock_llm_analysis_output)
        self.assertEqual(results['vulnerabilities'], mock_vulnerabilities)
        self.assertEqual(results['statistics']['files_analyzed'], 1)

    @patch('os.path.isdir', return_value=True)
    @patch('os.walk')
    @patch('backend.core.scan_manager.ScanManager._scan_files')
    @patch('backend.core.scan_manager.LLMAnalyzer') 
    def test_scan_directory_skips_llm_when_disabled(self, MockLLMAnalyzerClass, mock_scan_files, mock_walk, mock_isdir):
        """Test scan_directory skips LLM when disabled in config."""
        # Arrange
        manager = ScanManager(config={"RUN_LLM_ANALYSIS": False}) # Disabled
        self.assertIsNone(manager.llm_analyzer)
        MockLLMAnalyzerClass.assert_not_called() # Constructor not called

        # Ensure mock_walk yields a LIST for dirs
        mock_walk.return_value = [('/testdir', [], ['file1.py'])] 
        mock_vulnerabilities = [{'scanner': 'bandit', 'file': 'file1.py', 'line': 10}]
        mock_scan_files_result = {'scan_id': 124, 'project_root': '/testdir', 'vulnerabilities': mock_vulnerabilities, 'statistics': {'total_findings': 1}}
        mock_scan_files.return_value = mock_scan_files_result
        
        # Act
        results = manager.scan_directory('/testdir')

        # Assert
        mock_scan_files.assert_called_once() 
        # Key should exist but be empty when LLM is disabled
        self.assertIn('llm_analysis', results)
        self.assertEqual(results['llm_analysis'], {})


    @patch('os.path.isdir', return_value=True)
    @patch('os.walk')
    @patch('backend.core.scan_manager.ScanManager._scan_files')
    @patch('backend.core.scan_manager.LLMAnalyzer') 
    def test_scan_directory_skips_llm_when_no_vulns(self, MockLLMAnalyzerClass, mock_scan_files, mock_walk, mock_isdir):
        """Test scan_directory skips LLM call when enabled but no vulnerabilities found."""
        # Arrange
        llm_config = {"llm_api_key": "TEST_KEY"}
        config = {"RUN_LLM_ANALYSIS": True, "LLM_CONFIG": llm_config}
        mock_llm_instance = MockLLMAnalyzer(config=llm_config)
        mock_llm_instance.analyze_vulnerabilities = MagicMock()
        MockLLMAnalyzerClass.return_value = mock_llm_instance
        
        manager = ScanManager(config=config)
        self.assertIs(manager.llm_analyzer, mock_llm_instance)

        # Ensure mock_walk yields a LIST for dirs
        mock_walk.return_value = [('/testdir', [], ['file1.py'])] 
        mock_scan_files_result = {'scan_id': 125, 'project_root': '/testdir', 'vulnerabilities': [], 'statistics': {'total_findings': 0}} # NO vulns
        mock_scan_files.return_value = mock_scan_files_result
        
        # Act
        results = manager.scan_directory('/testdir')

        # Assert
        mock_scan_files.assert_called_once()
        mock_llm_instance.analyze_vulnerabilities.assert_not_called() # IMPORTANT: Check not called
        # Key should exist but be empty when no vulns found
        self.assertIn('llm_analysis', results) 
        self.assertEqual(results['llm_analysis'], {}) 

    # --- Test File Collection (Keep existing tests) ---
    @patch('os.path.isdir', return_value=True)
    @patch('os.walk')
    @patch('backend.core.scan_manager.ScanManager._scan_files')
    def test_scan_directory_finds_files(self, mock_scan_files, mock_walk, mock_isdir):
        """Test that scan_directory correctly finds and filters files."""
        # Arrange
        base_dir = 'testdir' # Use a variable for the base test directory name
        manager = ScanManager() # Default config
        # Ensure mock_walk yields LISTS for dirs
        mock_walk.return_value = [
            (os.path.abspath(base_dir), ['subdir', '.git', 'node_modules'], ['file1.py', 'config.txt', 'main.js']),
            (os.path.abspath(os.path.join(base_dir, 'subdir')), [], ['subfile.py', 'ignoreme.test', 'image.png'])
        ]
        mock_scan_files.return_value = {'vulnerabilities': [], 'statistics': {}, 'scan_id': 1, 'llm_analysis':{}}

        # Act
        manager.scan_directory(base_dir)

        # Assert
        mock_isdir.assert_called_once_with(os.path.abspath(base_dir))
        mock_walk.assert_called_once_with(os.path.abspath(base_dir), topdown=True)
        # Construct expected paths using os.path.join
        expected_files_relative = [
            os.path.join(base_dir, 'file1.py'),
            os.path.join(base_dir, 'main.js'),
            os.path.join(base_dir, 'subdir', 'subfile.py')
        ]
        expected_files_abs = [os.path.abspath(p) for p in expected_files_relative]
        mock_scan_files.assert_called_once()
        call_args, call_kwargs = mock_scan_files.call_args
        actual_files_abs = [os.path.abspath(p) for p in call_args[0]] # Normalize actual paths
        self.assertCountEqual(actual_files_abs, expected_files_abs)
        self.assertEqual(call_kwargs.get('project_root'), os.path.abspath(base_dir))

    @patch('os.path.isdir', return_value=True)
    @patch('os.walk')
    @patch('backend.core.scan_manager.ScanManager._scan_files')
    def test_scan_directory_custom_exclusions(self, mock_scan_files, mock_walk, mock_isdir):
        """Test custom directory and file exclusions."""
        # Arrange
        base_dir = 'testdir' # Use a variable for the base test directory name
        custom_config = {
            'excluded_dirs': ['.git', 'dist'],
            'excluded_files': ['*.log', '*_test.py'],
            'supported_extensions': ['.py']
        }
        manager = ScanManager(config=custom_config)
        # Ensure mock_walk yields LISTS for dirs
        mock_walk.return_value = [
            (os.path.abspath(base_dir), ['src', 'dist'], ['main.py', 'setup.py', 'debug.log']),
            (os.path.abspath(os.path.join(base_dir, 'src')), ['app'], ['utils.py', 'config.py']),
            (os.path.abspath(os.path.join(base_dir, 'src', 'app')), [], ['server.py', 'server_test.py', 'routes.py'])
        ]
        mock_scan_files.return_value = {'vulnerabilities': [], 'statistics': {}, 'scan_id': 2, 'llm_analysis':{}}

        # Act
        manager.scan_directory(base_dir)

        # Assert
        # Construct expected paths using os.path.join
        expected_files_relative = [
            os.path.join(base_dir, 'main.py'),
            os.path.join(base_dir, 'setup.py'),
            os.path.join(base_dir, 'src', 'utils.py'),
            os.path.join(base_dir, 'src', 'config.py'),
            os.path.join(base_dir, 'src', 'app', 'server.py'),
            os.path.join(base_dir, 'src', 'app', 'routes.py')
        ]
        expected_files_abs = [os.path.abspath(p) for p in expected_files_relative]
        mock_scan_files.assert_called_once()
        call_args, call_kwargs = mock_scan_files.call_args
        actual_files_abs = [os.path.abspath(p) for p in call_args[0]] # Normalize actual paths
        self.assertCountEqual(actual_files_abs, expected_files_abs)


if __name__ == '__main__':
    unittest.main() 