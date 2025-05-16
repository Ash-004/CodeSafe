import unittest
from unittest.mock import patch, MagicMock
import subprocess
import json

# Ensure the scanner can be imported (adjust path as needed)
from backend.scanner.scanners.semgrep_scanner import SemgrepScanner, DEFAULT_TIMEOUT

class TestSemgrepScanner(unittest.TestCase):

    @patch('subprocess.run')
    def test_scan_files_success_with_findings(self, mock_run):
        """Test successful scan identifying vulnerabilities."""
        # Arrange
        scanner = SemgrepScanner()
        mock_process = MagicMock()
        mock_process.returncode = 1 # Semgrep exits 1 if findings
        mock_process.stdout = json.dumps({
            "results": [
                {
                    "check_id": "python.lang.security.dangerous-subprocess-use",
                    "path": "app.py",
                    "start": {"line": 5},
                    "extra": {
                        "message": "Use of 'subprocess' without shell=False is dangerous.",
                        "metadata": {"impact": "HIGH", "confidence": "HIGH"},
                        "lines": "subprocess.run(cmd, shell=True)"
                    }
                }
            ],
            "errors": []
        })
        mock_process.stderr = ""
        mock_run.return_value = mock_process
        framework_configs = ['p/flask']
        
        # Act
        results = scanner.scan_files(["app.py"], framework_configs=framework_configs)
        
        # Assert
        self.assertEqual(len(results), 1)
        vuln = results[0]
        self.assertEqual(vuln['scanner'], 'semgrep')
        self.assertEqual(vuln['file'], 'app.py')
        self.assertEqual(vuln['line'], 5)
        self.assertEqual(vuln['type'], 'python.lang.security.dangerous-subprocess-use')
        self.assertEqual(vuln['severity'], 'HIGH')
        mock_run.assert_called_once()
        call_args, call_kwargs = mock_run.call_args
        # Check command includes base args, framework config, and file path
        self.assertIn('semgrep', call_args[0])
        self.assertIn('--json', call_args[0])
        self.assertIn('--config', call_args[0])
        self.assertIn('auto', call_args[0])
        self.assertIn('p/flask', call_args[0])
        self.assertIn('app.py', call_args[0])
        # Check default timeout
        self.assertEqual(call_kwargs.get('timeout'), DEFAULT_TIMEOUT)

    @patch('subprocess.run')
    def test_scan_files_success_no_findings(self, mock_run):
        """Test successful scan with no vulnerabilities found (exit 0)."""
        # Arrange
        scanner = SemgrepScanner()
        mock_process = MagicMock()
        mock_process.returncode = 0 # Semgrep exits 0 if no findings
        mock_process.stdout = json.dumps({"results": [], "errors": []})
        mock_process.stderr = ""
        mock_run.return_value = mock_process
        
        # Act
        results = scanner.scan_files(["app.py"])
        
        # Assert
        self.assertEqual(len(results), 0)
        mock_run.assert_called_once()

    @patch('subprocess.run')
    def test_scan_files_success_no_findings_empty_stdout(self, mock_run):
        """Test successful scan with no findings reported via empty stdout."""
        # Arrange
        scanner = SemgrepScanner()
        mock_process = MagicMock()
        mock_process.returncode = 0 
        mock_process.stdout = "" # Empty output even on success
        mock_process.stderr = ""
        mock_run.return_value = mock_process
        
        # Act
        results = scanner.scan_files(["app.py"])
        
        # Assert
        self.assertEqual(len(results), 0)
        mock_run.assert_called_once()
        
    @patch('subprocess.run')
    def test_scan_files_invalid_json(self, mock_run):
        """Test handling of invalid JSON output."""
        # Arrange
        scanner = SemgrepScanner(timeout=20)
        mock_process = MagicMock()
        mock_process.returncode = 1 # Findings reported, but output is bad
        mock_process.stdout = "Not JSON{" 
        mock_process.stderr = ""
        mock_run.return_value = mock_process
        
        # Act
        results = scanner.scan_files(["app.py"])
        
        # Assert
        self.assertEqual(len(results), 0)
        mock_run.assert_called_once()
        self.assertEqual(mock_run.call_args.kwargs.get('timeout'), 20)

    @patch('subprocess.run')
    def test_scan_files_execution_error(self, mock_run):
        """Test handling of semgrep execution error (exit code >= 2)."""
        # Arrange
        scanner = SemgrepScanner()
        mock_process = MagicMock()
        mock_process.returncode = 2 # Error exit code
        mock_process.stdout = ""
        mock_process.stderr = "Fatal error during execution"
        mock_run.return_value = mock_process
        
        # Act
        results = scanner.scan_files(["app.py"])
        
        # Assert
        self.assertEqual(len(results), 0)
        mock_run.assert_called_once()
        
    @patch('subprocess.run', side_effect=FileNotFoundError("Semgrep not found"))
    def test_scan_files_semgrep_not_found(self, mock_run):
        """Test FileNotFoundError handling."""
        # Arrange
        scanner = SemgrepScanner()
        
        # Act
        results = scanner.scan_files(["app.py"])
        
        # Assert
        self.assertEqual(len(results), 0)
        mock_run.assert_called_once()
        
    @patch('subprocess.run', side_effect=subprocess.TimeoutExpired(cmd='semgrep', timeout=30))
    def test_scan_files_timeout(self, mock_run):
        """Test TimeoutExpired handling."""
        # Arrange
        scanner = SemgrepScanner(timeout=30)
        
        # Act
        results = scanner.scan_files(["app.py"])
        
        # Assert
        self.assertEqual(len(results), 0)
        mock_run.assert_called_once()
        self.assertEqual(mock_run.call_args.kwargs.get('timeout'), 30)

    def test_scan_file_calls_scan_files(self):
        """Ensure scan_file is just a wrapper around scan_files."""
        scanner = SemgrepScanner()
        test_configs = ['p/test']
        with patch.object(scanner, 'scan_files', return_value=[]) as mock_scan_files:
            scanner.scan_file("single.py", framework_configs=test_configs)
            mock_scan_files.assert_called_once_with(["single.py"], framework_configs=test_configs)

if __name__ == '__main__':
    unittest.main() 