import unittest
from unittest.mock import patch, MagicMock
import subprocess
import json

# Ensure the scanner can be imported (adjust path as needed)
from backend.scanner.scanners.bandit_scanner import BanditScanner, DEFAULT_TIMEOUT

class TestBanditScanner(unittest.TestCase):

    @patch('subprocess.run')
    def test_scan_files_success_with_findings(self, mock_run):
        """Test successful scan identifying vulnerabilities."""
        # Arrange
        scanner = BanditScanner()
        mock_process = MagicMock()
        mock_process.returncode = 1 # Bandit exits 1 if findings
        mock_process.stdout = json.dumps({
            "results": [
                {
                    "filename": "./app.py",
                    "line_number": 10,
                    "test_id": "B101",
                    "issue_severity": "LOW",
                    "issue_confidence": "HIGH",
                    "issue_text": "assert_used",
                    "code": "assert result is True"
                }
            ]
        })
        mock_process.stderr = ""
        mock_run.return_value = mock_process
        
        # Act
        results = scanner.scan_files(["./app.py"])
        
        # Assert
        self.assertEqual(len(results), 1)
        vuln = results[0]
        self.assertEqual(vuln['scanner'], 'bandit')
        self.assertEqual(vuln['file'], './app.py')
        self.assertEqual(vuln['line'], 10)
        self.assertEqual(vuln['type'], 'B101')
        self.assertEqual(vuln['severity'], 'LOW')
        mock_run.assert_called_once()
        # Check timeout was default
        self.assertIn(f'timeout={DEFAULT_TIMEOUT}', str(mock_run.call_args))

    @patch('subprocess.run')
    def test_scan_files_success_no_findings(self, mock_run):
        """Test successful scan with no vulnerabilities found."""
        # Arrange
        scanner = BanditScanner()
        mock_process = MagicMock()
        mock_process.returncode = 0 # Bandit exits 0 if no findings
        mock_process.stdout = json.dumps({"results": []})
        mock_process.stderr = "No issues identified."
        mock_run.return_value = mock_process
        
        # Act
        results = scanner.scan_files(["./app.py"])
        
        # Assert
        self.assertEqual(len(results), 0)
        mock_run.assert_called_once()

    @patch('subprocess.run')
    def test_scan_files_empty_stdout(self, mock_run):
        """Test handling of empty stdout from bandit."""
        # Arrange
        scanner = BanditScanner()
        mock_process = MagicMock()
        mock_process.returncode = 0 
        mock_process.stdout = "" # Empty output
        mock_process.stderr = "No issues identified."
        mock_run.return_value = mock_process
        
        # Act
        results = scanner.scan_files(["./app.py"])
        
        # Assert
        self.assertEqual(len(results), 0)
        mock_run.assert_called_once()

    @patch('subprocess.run')
    def test_scan_files_invalid_json(self, mock_run):
        """Test handling of invalid JSON output."""
        # Arrange
        scanner = BanditScanner(timeout=10)
        mock_process = MagicMock()
        mock_process.returncode = 1 
        mock_process.stdout = "This is not JSON" 
        mock_process.stderr = ""
        mock_run.return_value = mock_process
        
        # Act
        results = scanner.scan_files(["./app.py"])
        
        # Assert
        self.assertEqual(len(results), 0) # Should return empty list on parse error
        mock_run.assert_called_once()
        self.assertIn('timeout=10', str(mock_run.call_args))

    @patch('subprocess.run')
    def test_scan_files_execution_error(self, mock_run):
        """Test handling of bandit execution error (exit code > 1)."""
        # Arrange
        scanner = BanditScanner()
        mock_process = MagicMock()
        mock_process.returncode = 2 # Error exit code
        mock_process.stdout = ""
        mock_process.stderr = "Something went wrong"
        mock_run.return_value = mock_process
        
        # Act
        results = scanner.scan_files(["./app.py"])
        
        # Assert
        self.assertEqual(len(results), 0)
        mock_run.assert_called_once()
        
    @patch('subprocess.run', side_effect=FileNotFoundError("Bandit not found"))
    def test_scan_files_bandit_not_found(self, mock_run):
        """Test FileNotFoundError handling."""
        # Arrange
        scanner = BanditScanner()
        
        # Act
        results = scanner.scan_files(["./app.py"])
        
        # Assert
        self.assertEqual(len(results), 0)
        mock_run.assert_called_once()
        
    @patch('subprocess.run', side_effect=subprocess.TimeoutExpired(cmd='bandit', timeout=10))
    def test_scan_files_timeout(self, mock_run):
        """Test TimeoutExpired handling."""
        # Arrange
        scanner = BanditScanner(timeout=10)
        
        # Act
        results = scanner.scan_files(["./app.py"])
        
        # Assert
        self.assertEqual(len(results), 0)
        mock_run.assert_called_once()
        self.assertIn('timeout=10', str(mock_run.call_args))

    def test_scan_file_calls_scan_files(self):
        """Ensure scan_file is just a wrapper around scan_files."""
        scanner = BanditScanner()
        with patch.object(scanner, 'scan_files', return_value=[]) as mock_scan_files:
            scanner.scan_file("single.py")
            mock_scan_files.assert_called_once_with(["single.py"])

if __name__ == '__main__':
    unittest.main() 