import unittest
from unittest.mock import patch, MagicMock
import os
import json

# Adjust the import path based on your project structure
from backend.scanner.scanners.eslint_scanner import ESLintScanner, DEFAULT_JS_EXTENSIONS

# Sample ESLint JSON output for mocking
SAMPLE_ESLINT_OUTPUT_VALID = [
    {
        "filePath": "/project/src/vulnerable.js",
        "messages": [
            {
                "ruleId": "security/detect-object-injection",
                "severity": 2,
                "message": "Potential object injection found.",
                "line": 15,
                "column": 10,
                "nodeType": "MemberExpression",
                "messageId": "unsanitized"
            },
            {
                "ruleId": "no-unused-vars",
                "severity": 1,
                "message": "'unusedVar' is defined but never used.",
                "line": 5,
                "column": 7,
                "nodeType": "Identifier",
                "messageId": "unusedVar"
            }
        ],
        "errorCount": 1,
        "warningCount": 1,
        "fixableErrorCount": 0,
        "fixableWarningCount": 0,
        "source": "const unusedVar = 1; \n\nfunction vulnerable(req) {\n  const key = req.query.key;\n  let obj = {};\n  obj[key] = 'value'; // Line 15\n}"
    },
    {
        "filePath": "/project/src/clean.ts",
        "messages": [],
        "errorCount": 0,
        "warningCount": 0,
        "fixableErrorCount": 0,
        "fixableWarningCount": 0
    }
]

SAMPLE_ESLINT_OUTPUT_EMPTY = []

class TestESLintScanner(unittest.TestCase):

    def test_init_defaults(self):
        """Test ESLintScanner initializes with default extensions."""
        scanner = ESLintScanner()
        self.assertEqual(scanner.extensions, DEFAULT_JS_EXTENSIONS)
        self.assertIsNone(scanner.config_file)

    def test_init_custom_config(self):
        """Test ESLintScanner initializes with a custom config file."""
        scanner = ESLintScanner(config_file='/path/to/.eslintrc.json')
        self.assertEqual(scanner.config_file, '/path/to/.eslintrc.json')

    def test_is_relevant_file(self):
        """Test file relevance check."""
        scanner = ESLintScanner(extensions=['.js', '.ts'])
        self.assertTrue(scanner._is_relevant_file('test.js'))
        self.assertTrue(scanner._is_relevant_file('test.TS'))
        self.assertFalse(scanner._is_relevant_file('test.py'))
        self.assertFalse(scanner._is_relevant_file('test'))

    @patch('subprocess.run')
    def test_scan_files_success(self, mock_subprocess_run):
        """Test scan_files with successful ESLint execution and valid JSON output."""
        # Mock subprocess result
        mock_result = MagicMock()
        mock_result.returncode = 0 # Success code
        mock_result.stdout = json.dumps(SAMPLE_ESLINT_OUTPUT_VALID)
        mock_result.stderr = ""
        mock_subprocess_run.return_value = mock_result

        scanner = ESLintScanner()
        files_to_scan = ['/project/src/vulnerable.js', '/project/src/clean.ts']
        vulnerabilities = scanner.scan_files(files_to_scan)

        # Assertions
        mock_subprocess_run.assert_called_once()
        # Check command arguments (flexible check for file paths)
        cmd_args = mock_subprocess_run.call_args[0][0]
        self.assertIn('npx', cmd_args)
        self.assertIn('eslint', cmd_args)
        self.assertIn('--format', cmd_args)
        self.assertIn('json', cmd_args)
        self.assertIn('/project/src/vulnerable.js', cmd_args)
        self.assertIn('/project/src/clean.ts', cmd_args)

        self.assertEqual(len(vulnerabilities), 2) # Finds the error and warning

        vuln1 = vulnerabilities[0]
        self.assertEqual(vuln1['scanner'], 'eslint')
        # Use os.path.normpath for cross-platform path comparison if needed
        self.assertTrue(vuln1['file'].endswith('vulnerable.js')) 
        self.assertEqual(vuln1['line'], 15)
        self.assertEqual(vuln1['type'], 'security/detect-object-injection')
        self.assertEqual(vuln1['severity'], 'HIGH') # Mapped from severity 2
        self.assertTrue(vuln1['is_security']) 

        vuln2 = vulnerabilities[1]
        self.assertEqual(vuln2['scanner'], 'eslint')
        self.assertTrue(vuln2['file'].endswith('vulnerable.js'))
        self.assertEqual(vuln2['line'], 5)
        self.assertEqual(vuln2['type'], 'no-unused-vars')
        self.assertEqual(vuln2['severity'], 'MEDIUM') # Mapped from severity 1
        self.assertFalse(vuln2['is_security'])

    @patch('subprocess.run')
    def test_scan_files_no_relevant_files(self, mock_subprocess_run):
        """Test scan_files when no relevant files are provided."""
        scanner = ESLintScanner()
        vulnerabilities = scanner.scan_files(['file.py', 'document.txt'])
        mock_subprocess_run.assert_not_called()
        self.assertEqual(len(vulnerabilities), 0)

    @patch('subprocess.run')
    def test_scan_files_eslint_error_no_output(self, mock_subprocess_run):
        """Test scan_files when ESLint fails without producing JSON."""
        mock_result = MagicMock()
        mock_result.returncode = 1
        mock_result.stdout = "" # No JSON
        mock_result.stderr = "ESLint configuration error!"
        mock_subprocess_run.return_value = mock_result

        scanner = ESLintScanner()
        vulnerabilities = scanner.scan_files(['/project/src/app.js'])
        mock_subprocess_run.assert_called_once()
        self.assertEqual(len(vulnerabilities), 0)

    @patch('subprocess.run')
    def test_scan_files_json_decode_error(self, mock_subprocess_run):
        """Test scan_files when ESLint output is not valid JSON."""
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = "This is not JSON" 
        mock_result.stderr = ""
        mock_subprocess_run.return_value = mock_result

        scanner = ESLintScanner()
        vulnerabilities = scanner.scan_files(['/project/src/app.js'])
        mock_subprocess_run.assert_called_once()
        self.assertEqual(len(vulnerabilities), 0)

    @patch('subprocess.run', side_effect=FileNotFoundError("npx not found"))
    def test_scan_files_command_not_found(self, mock_subprocess_run):
        """Test scan_files when the eslint command is not found."""
        scanner = ESLintScanner()
        vulnerabilities = scanner.scan_files(['/project/src/app.js'])
        mock_subprocess_run.assert_called_once()
        self.assertEqual(len(vulnerabilities), 0)

if __name__ == '__main__':
    unittest.main() 