import subprocess
import json
import logging
import time
from typing import List, Dict, Any
from ..static_scanner import StaticScanner

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 300

class BanditScanner(StaticScanner):
    
    def __init__(self, timeout: int = DEFAULT_TIMEOUT):
        self.timeout = timeout
        logger.info(f"BanditScanner initialized with timeout: {self.timeout}s")

    def scan_file(self, file_path: str) -> List[Dict[str, Any]]:
        return self.scan_files([file_path])
    
    def scan_files(self, file_paths: List[str]) -> List[Dict[str, Any]]:
        
        if not file_paths:
            logging.warning("BanditScanner: No file paths provided.")
            return []
            
        cmd = ['bandit', '-f', 'json', '-r'] + file_paths
        logged_cmd = ' '.join(cmd[:5]) + (' ...' if len(cmd) > 5 else '')
        logger.info(f"Running Bandit command: {logged_cmd}")
        logger.debug(f"Full Bandit command: {' '.join(cmd)}")
        
        vulnerabilities = []
        start_time = time.time()
        try:
            result = subprocess.run(
                cmd, 
                capture_output=True, 
                text=True, 
                check=False, 
                timeout=self.timeout
            )
            duration = time.time() - start_time
            logger.info(f"Bandit finished in {duration:.2f} seconds with exit code {result.returncode}.")

            if result.returncode > 1:
                 logging.error(f"Bandit execution failed (exit code {result.returncode}). Check stderr.")
                 logging.error(f"Bandit stderr: {result.stderr}")
                 logging.error(f"Bandit stdout: {result.stdout}")
                 return []

            if not result.stdout or result.stdout.isspace():
                if "No issues identified." in result.stderr:
                    logger.info("Bandit ran successfully and found no issues.")
                else:
                     logger.warning(f"Bandit returned empty stdout despite exit code {result.returncode}. Check stderr.")
                     logger.debug(f"Bandit stderr: {result.stderr}")
                return []
            
            return [] 
            
            try:
                output = json.loads(result.stdout)
                if not isinstance(output, dict) or 'results' not in output:
                     logging.error("Bandit JSON output is missing the expected 'results' key.")
                     logging.error(f"Bandit output: {result.stdout[:500]}...")
                     return []
            except json.JSONDecodeError as json_err:
                 logging.error(f"Failed to decode Bandit JSON output: {json_err}")
                 logging.error(f"Bandit stdout leading characters: {result.stdout[:100]}...")
                 return []

            for issue in output.get('results', []):
                 if not isinstance(issue, dict):
                     logger.warning(f"Skipping malformed Bandit result item: {issue}")
                     continue
                 
                 filename = issue.get('filename', 'N/A')
                 line_number = issue.get('line_number', 0)
                 test_id = issue.get('test_id', 'N/A')
                 severity = issue.get('issue_severity', 'UNKNOWN').upper()
                 confidence = issue.get('issue_confidence', 'UNKNOWN').upper()
                 message = issue.get('issue_text', 'N/A')
                 code_snippet = issue.get('code', '')

                 if filename == 'N/A' or test_id == 'N/A':
                      logger.warning(f"Skipping Bandit result with missing critical info: {issue}")
                      continue

                 vulnerabilities.append({
                    'scanner': 'bandit', 
                    'file': filename,
                    'line': line_number,
                    'type': test_id, 
                    'severity': severity, 
                    'confidence': confidence, 
                    'message': message.strip(),
                    'code_snippet': code_snippet.strip(), 
                    'technical': True 
                })

            if vulnerabilities:
                 logging.info(f"Bandit identified {len(vulnerabilities)} potential issues.")
            elif result.returncode == 0:
                 logging.info("Bandit exited successfully (code 0) and no issues were parsed.")
                 
            return vulnerabilities

        except subprocess.TimeoutExpired:
            duration = time.time() - start_time
            logging.error(f"Bandit command timed out after {duration:.2f} seconds.")
            return []
        except FileNotFoundError:
            logging.error("Bandit command not found. Ensure Bandit is installed and in PATH.")
            return []
        except Exception as e:
            logging.error(f"An unexpected error occurred while running Bandit: {e}", exc_info=True)
            return []


if __name__ == '__main__':
    import os
    
    logging.basicConfig(level=logging.INFO) 
    
    dummy_file = "temp_bandit_test.py"
    with open(dummy_file, "w") as f:
        f.write("import subprocess\n")
        f.write("subprocess.Popen('/bin/ls', shell=True)\n") 
        f.write("password = 'password123'\n") 
        
    scanner = BanditScanner()
    results = scanner.scan_file(dummy_file)
    
    print("\n--- Bandit Scan Results ---")
    if results:
        for vuln in results:
            print(f"  File: {vuln['file']}:{vuln['line']}")
            print(f"  Type: {vuln['type']}")
            print(f"  Severity: {vuln['severity']}")
            print(f"  Confidence: {vuln['confidence']}")
            print(f"  Message: {vuln['message']}")
            print("-" * 20)
    else:
        print("  No vulnerabilities found or error occurred.")
        
    os.remove(dummy_file) 