import pytest
import subprocess
import json
from unittest.mock import patch, MagicMock
import os
import sys

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, project_root)

from backend.scanner.scanners.semgrep_scanner import SemgrepScanner

MOCK_FILE_PATH_PY = "/path/to/mock_file.py"
MOCK_FILE_PATH_JS = "/path/to/mock_file.js"
MOCK_FILE_PATHS = [MOCK_FILE_PATH_PY, MOCK_FILE_PATH_JS]

MOCK_SEMGREP_JSON_SUCCESS = json.dumps({
    "errors": [],
    "paths": {
        "_comment": "<add --verbose for detailed info>",
        "scanned": MOCK_FILE_PATHS
    },
    "results": [
        {
            "check_id": "python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use",
            "path": MOCK_FILE_PATH_PY,
            "start": {"line": 5, "col": 12, "offset": 100},
            "end": {"line": 5, "col": 40, "offset": 128},
            "extra": {
                "message": "Detected use of 'subprocess.Popen' with 'shell=True'. This can be dangerous if the command string is influenced by external input.",
                "metadata": {
                    "category": "security",
                    "confidence": "HIGH",
                    "impact": "HIGH",
                    "likelihood": "MEDIUM",
                    "owasp": ["A1:2017-Injection", "A03:2021-Injection"],
                    "cwe": ["CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')"],
                    "technology": ["python"],
                    "source-rule-url": "https://github.com/returntocorp/semgrep-rules/blob/develop/python/lang/security/dangerous-subprocess-use.yaml",
                    "shortlink": "https://sg.run/W4Qp",
                    "license": "Commons Clause License Condition v1.0"
                },
                "severity": "WARNING", 
                "lines": "subprocess.Popen('/bin/ls', shell=True)",
                "metavars": {},
                "fix": None,
                "is_ignored": False
            }
        },
        {
            "check_id": "javascript.lang.security.detect-dangerous-html-string.detect-dangerous-html-string",
            "path": MOCK_FILE_PATH_JS,
            "start": {"line": 10, "col": 1, "offset": 200},
            "end": {"line": 10, "col": 30, "offset": 229},
            "extra": {
                "message": "Detected a string that looks like dangerous HTML. If this is rendered directly in the DOM, it can lead to XSS vulnerabilities.",
                "metadata": {
                    "category": "security",
                    "confidence": "MEDIUM",
                    "impact": "HIGH",
                    "likelihood": "MEDIUM",
                    "owasp": ["A7:2017-Cross-Site Scripting (XSS)", "A03:2021-Injection"],
                    "cwe": ["CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"],
                    "technology": ["javascript"],
                    "shortlink": "https://sg.run/4VqL",
                    "license": "LGPL-2.1-or-later"
                },
                "severity": "WARNING",
                "lines": "element.innerHTML = '<script>doEvil()</script>';",
                "metavars": {},
                "fix": None,
                "is_ignored": False
            }
        }
    ],
    "version": "1.x.x",
    "time": {}
})

MOCK_SEMGREP_JSON_NO_ISSUES = json.dumps({
    "errors": [],
    "paths": {
        "scanned": MOCK_FILE_PATHS
    },
    "results": [],
    "version": "1.x.x",
    "time": {}
})

@pytest.fixture
def semgrep_scanner():
    return SemgrepScanner()

@patch('subprocess.run')
def test_scan_files_success_with_issues_no_frameworks(mock_run, semgrep_scanner):
    mock_process = MagicMock(spec=subprocess.CompletedProcess)
    mock_process.stdout = MOCK_SEMGREP_JSON_SUCCESS
    mock_process.stderr = ""
    mock_process.returncode = 1
    mock_run.return_value = mock_process
    
    results = semgrep_scanner.scan_files(MOCK_FILE_PATHS)
    
    expected_cmd = ['semgrep', 'scan', '--json', '--config', 'auto'] + MOCK_FILE_PATHS
    mock_run.assert_called_once_with(
        expected_cmd, 
        capture_output=True, 
        text=True, 
        check=False
    )
    
    assert len(results) == 2
    assert results[0]['type'] == 'python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use'
    assert results[1]['type'] == 'javascript.lang.security.detect-dangerous-html-string.detect-dangerous-html-string'

@patch('subprocess.run')
def test_scan_files_success_with_issues_and_frameworks(mock_run, semgrep_scanner):
    mock_process = MagicMock(spec=subprocess.CompletedProcess)
    mock_process.stdout = MOCK_SEMGREP_JSON_SUCCESS
    mock_process.stderr = ""
    mock_process.returncode = 1
    mock_run.return_value = mock_process
    
    framework_configs = ['p/flask', 'p/react']
    results = semgrep_scanner.scan_files(MOCK_FILE_PATHS, framework_configs=framework_configs)
    
    expected_cmd = ['semgrep', 'scan', '--json', '--config', 'auto', 
                    '--config', 'p/flask', '--config', 'p/react'] + MOCK_FILE_PATHS
    mock_run.assert_called_once_with(
        expected_cmd, 
        capture_output=True, 
        text=True, 
        check=False
    )
    
    assert len(results) == 2

@patch('subprocess.run')
def test_scan_files_success_no_issues(mock_run, semgrep_scanner):
    mock_process = MagicMock(spec=subprocess.CompletedProcess)
    mock_process.stdout = MOCK_SEMGREP_JSON_NO_ISSUES
    mock_process.stderr = ""
    mock_process.returncode = 0
    mock_run.return_value = mock_process
    
    results = semgrep_scanner.scan_files(MOCK_FILE_PATHS)
    
    expected_cmd = ['semgrep', 'scan', '--json', '--config', 'auto'] + MOCK_FILE_PATHS
    mock_run.assert_called_once_with(
        expected_cmd, 
        capture_output=True, 
        text=True, 
        check=False
    )
    assert len(results) == 0

@patch('subprocess.run')
def test_scan_files_semgrep_not_found(mock_run, semgrep_scanner):
    mock_run.side_effect = FileNotFoundError("No such file or directory: 'semgrep'")
    results = semgrep_scanner.scan_files(MOCK_FILE_PATHS)
    mock_run.assert_called_once() 
    assert results == []

@patch('subprocess.run')
def test_scan_files_semgrep_execution_error(mock_run, semgrep_scanner):
    mock_process = MagicMock(spec=subprocess.CompletedProcess)
    mock_process.stdout = "" 
    mock_process.stderr = "Semgrep internal error: Configuration parse error ..."
    mock_process.returncode = 2 
    mock_run.return_value = mock_process
    results = semgrep_scanner.scan_files(MOCK_FILE_PATHS)
    mock_run.assert_called_once()
    assert results == []

@patch('subprocess.run')
def test_scan_files_invalid_json_output(mock_run, semgrep_scanner):
    mock_process = MagicMock(spec=subprocess.CompletedProcess)
    mock_process.stdout = "<!DOCTYPE html><html><body>Not JSON</body></html>"
    mock_process.stderr = ""
    mock_process.returncode = 0 
    mock_run.return_value = mock_process
    results = semgrep_scanner.scan_files(MOCK_FILE_PATHS)
    mock_run.assert_called_once()
    assert results == []

def test_scan_files_no_files_provided(semgrep_scanner):
    results = semgrep_scanner.scan_files([])
    assert results == []

@patch('subprocess.run')
def test_scan_file_delegates_to_scan_files(mock_run, semgrep_scanner):
    mock_process = MagicMock(spec=subprocess.CompletedProcess)
    mock_process.stdout = MOCK_SEMGREP_JSON_NO_ISSUES
    mock_process.stderr = ""
    mock_process.returncode = 0
    mock_run.return_value = mock_process
    
    framework_configs = ['p/flask']
    semgrep_scanner.scan_file(MOCK_FILE_PATH_PY, framework_configs=framework_configs)
    
    expected_cmd = ['semgrep', 'scan', '--json', '--config', 'auto', 
                    '--config', 'p/flask', MOCK_FILE_PATH_PY]
    mock_run.assert_called_once_with(
        expected_cmd, 
        capture_output=True, 
        text=True, 
        check=False
    ) 