import pytest
import subprocess
import json
from unittest.mock import patch, MagicMock
import os
import sys

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, project_root)
from backend.scanner.scanners.bandit_scanner import BanditScanner

MOCK_FILE_PATH = "/path/to/mock_file.py"
MOCK_FILE_PATHS = ["/path/to/mock_file1.py", "/path/to/mock_file2.py"]

MOCK_BANDIT_JSON_SUCCESS = json.dumps({
    "results": [
        {
            "code": "subprocess.Popen('/bin/ls', shell=True)",
            "filename": MOCK_FILE_PATH,
            "issue_confidence": "HIGH",
            "issue_severity": "MEDIUM",
            "issue_text": "subprocess_popen_with_shell_equals_true",
            "line_number": 5,
            "line_range": [5],
            "more_info": "https://bandit.readthedocs.io/en/latest/plugins/b602_subprocess_popen_with_shell_equals_true.html",
            "test_id": "B602",
            "test_name": "subprocess_popen_with_shell_equals_true"
        },
        {
            "code": "password = \"password123\"",
            "filename": MOCK_FILE_PATH,
            "issue_confidence": "HIGH",
            "issue_severity": "LOW",
            "issue_text": "hardcoded_password_string",
            "line_number": 10,
            "line_range": [10],
            "more_info": "https://bandit.readthedocs.io/en/latest/plugins/b105_hardcoded_password_string.html",
            "test_id": "B105",
            "test_name": "hardcoded_password_string"
        }
    ],
    "errors": [],
    "metrics": {
        "_totals": {
            "CONFIDENCE.HIGH": 2,
            "CONFIDENCE.LOW": 0,
            "CONFIDENCE.MEDIUM": 0,
            "CONFIDENCE.UNDEFINED": 0,
            "SEVERITY.HIGH": 0,
            "SEVERITY.LOW": 1,
            "SEVERITY.MEDIUM": 1,
            "SEVERITY.UNDEFINED": 0,
            "loc": 20,
            "nosec": 0
        },
        MOCK_FILE_PATH: {
            "CONFIDENCE.HIGH": 2,
            "CONFIDENCE.LOW": 0,
            "CONFIDENCE.MEDIUM": 0,
            "CONFIDENCE.UNDEFINED": 0,
            "SEVERITY.HIGH": 0,
            "SEVERITY.LOW": 1,
            "SEVERITY.MEDIUM": 1,
            "SEVERITY.UNDEFINED": 0,
            "loc": 20,
            "nosec": 0
        }
    }
})

MOCK_BANDIT_JSON_NO_ISSUES = json.dumps({
    "results": [],
    "errors": [],
    "metrics": {
        
    }
})

MOCK_BANDIT_JSON_ERROR = json.dumps({
    "results": [],
    "errors": [
        {
            "filename": MOCK_FILE_PATH,
            "reason": "invalid syntax (<unknown>, line 1)"
        }
    ],
    "metrics": { 
        
     }
})

@pytest.fixture
def bandit_scanner():
    """Provides a BanditScanner instance for testing."""
    return BanditScanner()

@patch('subprocess.run')
def test_scan_files_success_with_issues(mock_run, bandit_scanner):
    """Test scan_files successful execution with vulnerabilities found."""
    
    mock_process = MagicMock(spec=subprocess.CompletedProcess)
    mock_process.stdout = MOCK_BANDIT_JSON_SUCCESS
    mock_process.stderr = ""
    mock_process.returncode = 1 
    mock_run.return_value = mock_process
    
    results = bandit_scanner.scan_files(MOCK_FILE_PATHS)
    
    
    expected_cmd = ['bandit', '-f', 'json', '-r'] + MOCK_FILE_PATHS
    mock_run.assert_called_once_with(
        expected_cmd, 
        capture_output=True, 
        text=True, 
        check=False
    )
    
    
    assert len(results) == 2
    assert results[0]['scanner'] == 'bandit'
    assert results[0]['file'] == MOCK_FILE_PATH
    assert results[0]['line'] == 5
    assert results[0]['type'] == 'B602'
    assert results[0]['severity'] == 'MEDIUM'
    assert results[0]['confidence'] == 'HIGH'
    assert results[0]['message'] == 'subprocess_popen_with_shell_equals_true'
    assert results[0]['code_snippet'] == "subprocess.Popen('/bin/ls', shell=True)"
    assert results[0]['technical'] is True
    
    assert results[1]['type'] == 'B105'
    assert results[1]['severity'] == 'LOW'
@patch('subprocess.run')
def test_scan_files_success_no_issues(mock_run, bandit_scanner):
    """Test scan_files successful execution with no vulnerabilities found."""
    mock_process = MagicMock(spec=subprocess.CompletedProcess)
    mock_process.stdout = MOCK_BANDIT_JSON_NO_ISSUES
    mock_process.stderr = "No issues identified."
    mock_process.returncode = 0 
    mock_run.return_value = mock_process
    
    results = bandit_scanner.scan_files(MOCK_FILE_PATHS)
    
    expected_cmd = ['bandit', '-f', 'json', '-r'] + MOCK_FILE_PATHS
    mock_run.assert_called_once_with(
        expected_cmd, 
        capture_output=True, 
        text=True, 
        check=False
    )
    assert len(results) == 0
@patch('subprocess.run')
def test_scan_files_bandit_not_found(mock_run, bandit_scanner):
    """Test scan_files when the bandit command is not found."""
    mock_run.side_effect = FileNotFoundError("[Errno 2] No such file or directory: 'bandit'")
    
    results = bandit_scanner.scan_files(MOCK_FILE_PATHS)
    
    mock_run.assert_called_once() 
    assert results == []
@patch('subprocess.run')
def test_scan_files_bandit_execution_error(mock_run, bandit_scanner):
    """Test scan_files when bandit returns a non-zero exit code indicating an error."""
    mock_process = MagicMock(spec=subprocess.CompletedProcess)
    mock_process.stdout = "" 
    mock_process.stderr = "Bandit internal error: ..."
    mock_process.returncode = 2 
    mock_run.return_value = mock_process
    
    results = bandit_scanner.scan_files(MOCK_FILE_PATHS)
    
    mock_run.assert_called_once()
    assert results == []
@patch('subprocess.run')
def test_scan_files_invalid_json_output(mock_run, bandit_scanner):
    """Test scan_files when bandit returns invalid JSON."""
    mock_process = MagicMock(spec=subprocess.CompletedProcess)
    mock_process.stdout = "This is not valid JSON{"
    mock_process.stderr = ""
    mock_process.returncode = 0 
    mock_run.return_value = mock_process
    
    results = bandit_scanner.scan_files(MOCK_FILE_PATHS)
    
    mock_run.assert_called_once()
    assert results == []
def test_scan_files_no_files_provided(bandit_scanner):
    """Test scan_files when an empty list of files is provided."""
    
    results = bandit_scanner.scan_files([])
    assert results == []
@patch('subprocess.run')
def test_scan_file_delegates_to_scan_files(mock_run, bandit_scanner):
    """Test that scan_file correctly calls scan_files."""
    
    mock_process = MagicMock(spec=subprocess.CompletedProcess)
    mock_process.stdout = MOCK_BANDIT_JSON_NO_ISSUES
    mock_process.stderr = ""
    mock_process.returncode = 0
    mock_run.return_value = mock_process
    
    bandit_scanner.scan_file(MOCK_FILE_PATH)
    
    
    expected_cmd = ['bandit', '-f', 'json', '-r', MOCK_FILE_PATH]
    mock_run.assert_called_once_with(
        expected_cmd, 
        capture_output=True, 
        text=True, 
        check=False
    )

