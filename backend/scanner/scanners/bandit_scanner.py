import subprocess
import json
import logging
from typing import List, Dict, Any
from ..static_scanner import StaticScanner

class BanditScanner(StaticScanner):
    
    
    def scan_file(self, file_path: str) -> List[Dict[str, Any]]:
        return self.scan_files([file_path])
    
    def scan_files(self, file_paths: List[str]) -> List[Dict[str, Any]]:
        
        if not file_paths:
            logging.warning("BanditScanner: No file paths provided.")
            return []
            
        cmd = ['bandit', '-f', 'json', '-r'] + file_paths
        logging.info(f"Running Bandit command: {' '.join(cmd)}")
        
        vulnerabilities = []
        try:
            result = subprocess.run(
                cmd, 
                capture_output=True, 
                text=True, 
                check=False 
            )

            if result.returncode != 0:
                 
                 
                 if "No issues identified." not in result.stderr and "results" not in result.stdout:
                     logging.error(f"Bandit execution failed with exit code {result.returncode}.")
                     logging.error(f"Bandit stderr: {result.stderr}")
                     logging.error(f"Bandit stdout: {result.stdout}")
                     
                     return [] 
                 
                 logging.info(f"Bandit scan completed with findings (exit code {result.returncode}).")

            
            try:
                output = json.loads(result.stdout)
            except json.JSONDecodeError as json_err:
                 logging.error(f"Failed to decode Bandit JSON output: {json_err}")
                 logging.error(f"Bandit stdout was: {result.stdout}")
                 return []

            
            for issue in output.get('results', []):
                vulnerabilities.append({
                    'scanner': 'bandit', 
                    'file': issue.get('filename', 'N/A'),
                    'line': issue.get('line_number', 0),
                    'type': issue.get('test_id', 'N/A'), 
                    'severity': issue.get('issue_severity', 'UNKNOWN').upper(), 
                    'confidence': issue.get('issue_confidence', 'UNKNOWN').upper(), 
                    'message': issue.get('issue_text', 'N/A'),
                    'code_snippet': issue.get('code', ''), 
                    'technical': True 
                })
                
            logging.info(f"Bandit identified {len(vulnerabilities)} potential issues.")
            return vulnerabilities
            
        except FileNotFoundError:
            logging.error("Bandit command not found. Make sure Bandit is installed and in your PATH.")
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