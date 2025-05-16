import unittest
from unittest.mock import patch, mock_open, MagicMock
import os
import json

# Ensure the detector can be imported
from backend.core.stack_detector import TechDetector

# Mock data for external libraries if needed
class MockToml:
    def loads(self, content):
        if "invalid-toml" in content:
            raise self.TomlDecodeError("Mock TOML decode error")
        if "project" in content:
             # Simulate standard pyproject structure
             return { 
                 'project': {'dependencies': ['django'], 'optional-dependencies': {'test': ['pytest']}},
                 'tool': {'somethingelse': {}}
                 }
        # Simulate poetry structure
        return {
            'tool': {
                'poetry': {
                    'dependencies': {'python': '>=3.8', 'flask': '*', 'requests': '^'},
                    'group': {'dev': {'dependencies': {'pytest': '>=6'}}}
                }
            }
        }
    class TomlDecodeError(Exception): pass

# Define mock io.open before patching it globally for the class if needed
mock_io_open = mock_open()

class TestTechDetector(unittest.TestCase):

    def setUp(self): 
        self.detector = TechDetector()

    # --- Test Language Detection --- 

    @patch('os.walk')
    def test_detect_languages(self, mock_walk):
        """Test basic language detection based on file extensions."""
        # Arrange: Simulate os.walk finding these files
        mock_walk.return_value = [
            ('/project', ('subdir',), ('main.py', 'app.js', 'style.css')), 
            ('/project/subdir', (), ('component.ts', 'index.jsx', 'config.vue'))
        ]
        
        # Act
        detected_tech = self.detector.detect('/project')
        
        # Assert
        self.assertIn('python', self.detector.detected_langs)
        self.assertIn('javascript', self.detector.detected_langs)
        self.assertIn('typescript', self.detector.detected_langs)
        self.assertNotIn('css', self.detector.detected_langs) # Not explicitly detected
        self.assertIn('vue', self.detector.detected_frameworks) # Vue detected directly
        self.assertIn('python', detected_tech)
        self.assertIn('javascript', detected_tech)
        self.assertIn('typescript', detected_tech)
        self.assertIn('vue', detected_tech)

    # --- Test Dependency Parsing --- 

    @patch('os.path.isdir', return_value=True)
    @patch('os.walk')
    @patch('backend.core.stack_detector.io.open', new_callable=mock_open, read_data="requests\nFlask>=1.0\n# comment\ndjango-rest-framework")
    def test_parse_requirements_txt(self, mock_file, mock_walk, mock_isdir):
        """Test parsing requirements.txt for frameworks."""
        mock_walk.return_value = [('/project', (), ('requirements.txt', 'app.py'))]
        self.detector.detect('/project')
        self.assertIn('flask', self.detector.detected_frameworks)
        self.assertNotIn('django', self.detector.detected_frameworks) # django-rest-framework != django
        mock_file.assert_called_once_with('/project/requirements.txt', 'r', encoding='utf-8', errors='ignore')
        self.assertEqual(len(self.detector._checked_dep_files), 1)

    # Mock toml if it's conditionally imported
    @patch.dict('sys.modules', {'toml': MockToml()})
    @patch('os.path.isdir', return_value=True)
    @patch('os.walk')
    @patch('backend.core.stack_detector.io.open', new_callable=mock_open, read_data="[tool.poetry.dependencies]\nflask = '1.2.3'")
    def test_parse_pyproject_toml_poetry(self, mock_file, mock_walk, mock_isdir):
        """Test parsing pyproject.toml (Poetry) for frameworks."""
        mock_walk.return_value = [('/project', (), ('pyproject.toml', 'app.py'))]
        # We need to re-import the module if toml was mocked *after* initial import
        # This is tricky, easier to ensure toml is available or handle absence
        from backend.core.stack_detector import TechDetector # Re-import might be needed depending on structure
        self.detector = TechDetector()
        self.detector.detect('/project')
        self.assertIn('flask', self.detector.detected_frameworks)
        mock_file.assert_called_once_with('/project/pyproject.toml', 'r', encoding='utf-8', errors='ignore')
        self.assertEqual(len(self.detector._checked_dep_files), 1)

    @patch.dict('sys.modules', {'toml': MockToml()})
    @patch('os.path.isdir', return_value=True)
    @patch('os.walk')
    @patch('backend.core.stack_detector.io.open', new_callable=mock_open, read_data="[project]\ndependencies = [\"django\"]")
    def test_parse_pyproject_toml_standard(self, mock_file, mock_walk, mock_isdir):
        """Test parsing pyproject.toml (Standard) for frameworks."""
        mock_walk.return_value = [('/project', (), ('pyproject.toml', 'app.py'))]
        from backend.core.stack_detector import TechDetector
        self.detector = TechDetector()
        self.detector.detect('/project')
        self.assertIn('django', self.detector.detected_frameworks)
        mock_file.assert_called_once_with('/project/pyproject.toml', 'r', encoding='utf-8', errors='ignore')


    @patch('os.path.isdir', return_value=True)
    @patch('os.walk')
    @patch('backend.core.stack_detector.io.open') # Patch io.open used by _read_file_safe
    @patch('json.loads') # Patch json.loads used after reading
    def test_parse_package_json(self, mock_json_loads, mock_file_open, mock_walk, mock_isdir):
        """Test parsing package.json for frameworks."""
        # Arrange
        mock_walk.return_value = [('/project', (), ('package.json', 'app.js'))]
        # Simulate successful file read via mock_open
        mock_file_open.return_value.read.return_value = '{"dependencies": {"react": "^17", "express": "*"}, "devDependencies": {"@angular/core":"12"}}'
        # Simulate json.loads returning the parsed dict
        mock_json_loads.return_value = {
            "dependencies": {"react": "^17", "express": "*"},
            "devDependencies": {"@angular/core": "12"}
        }
        
        # Act
        self.detector.detect('/project')
        
        # Assert
        self.assertIn('react', self.detector.detected_frameworks)
        self.assertIn('express', self.detector.detected_frameworks)
        self.assertIn('angular', self.detector.detected_frameworks)
        mock_file_open.assert_called_once_with('/project/package.json', 'r', encoding='utf-8', errors='ignore')
        mock_json_loads.assert_called_once()
        self.assertEqual(len(self.detector._checked_dep_files), 1)

    # --- Test Filename-based Detection ---
    @patch('os.walk')
    def test_detect_framework_by_filename(self, mock_walk):
        mock_walk.return_value = [
            ('/project', (), ('manage.py', 'angular.json', 'vue.config.js', 'next.config.js'))
        ]
        self.detector.detect('/project')
        self.assertIn('django', self.detector.detected_frameworks)
        self.assertIn('angular', self.detector.detected_frameworks)
        self.assertIn('vue', self.detector.detected_frameworks)
        self.assertIn('nextjs', self.detector.detected_frameworks)

    # --- Test Error Handling & Limits ---
    @patch('os.walk')
    @patch('backend.core.stack_detector.io.open', side_effect=PermissionError("Cannot read"))
    def test_read_file_safe_handles_error(self, mock_open, mock_walk):
        """Test that parsing continues even if a dependency file cannot be read."""
        mock_walk.return_value = [('/project', (), ('requirements.txt', 'package.json'))]
        # package.json read will fail due to PermissionError
        # We expect requirements.txt to still be processed if readable before the error mock
        # (This setup is slightly contrived, better to test _read_file_safe directly)
        
        # Let's test _read_file_safe directly
        result = self.detector._read_file_safe("/project/locked_file.txt")
        self.assertIsNone(result)
        # TODO: Improve test to show detection proceeds despite one file error

    @patch('os.walk')
    @patch('backend.core.stack_detector.io.open', new_callable=mock_open, read_data="invalid-json")
    @patch('json.loads', side_effect=json.JSONDecodeError("err", "doc", 0))
    def test_parse_package_json_invalid_json(self, mock_json_loads, mock_file, mock_walk):
        mock_walk.return_value = [('/project', (), ('package.json',))]
        self.detector.detect('/project')
        self.assertEqual(len(self.detector.detected_frameworks), 0) # No frameworks detected
        mock_json_loads.assert_called_once() # Ensure parse was attempted

    @patch('os.walk')
    def test_directory_depth_limit(self, mock_walk):
        mock_walk.return_value = [
            ('/project', ('d1',), ('a.py',)),
            ('/project/d1', ('d2',), ('b.py',)),
            ('/project/d1/d2', ('d3',), ('c.py',)),
            ('/project/d1/d2/d3', ('d4',), ('d.py',)),
            ('/project/d1/d2/d3/d4', ('d5',), ('e.py',)), # Depth 4
            ('/project/d1/d2/d3/d4/d5', (), ('f.py',)),   # Depth 5 - should be skipped
        ]
        self.detector.MAX_DEPTH = 5 # Set for test
        self.detector.detect('/project')
        # Check that f.py was not processed (we infer this by language detection)
        # A more direct test would mock _check_file and assert it wasn't called for f.py
        self.assertIn('python', self.detector.detected_langs)
        # TODO: Verify f.py was not checked

if __name__ == '__main__':
    unittest.main() 