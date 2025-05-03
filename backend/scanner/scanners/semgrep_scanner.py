import subprocess
import json
import logging
from typing import List, Dict, Any
from ..static_scanner import StaticScanner

class SemgrepScanner(StaticScanner):
    
    def scan_file(self, file_path: str, framework_configs: List[str] = None) -> List[Dict[str, Any]]:
        return self.scan_files([file_path], framework_configs=framework_configs)
    
    def scan_files(self, file_paths: List[str], framework_configs: List[str] = None) -> List[Dict[str, Any]]:
        if not file_paths:
            logging.warning("SemgrepScanner: No file paths provided.")
            return []
            
        cmd = ['semgrep', 'scan', '--json', '--config', 'auto'] 
        
        if framework_configs:
            for config in framework_configs:
                 cmd.extend(['--config', config])
                 
        cmd.extend(file_paths)
        
        logging.info(f"Running Semgrep command: {' '.join(cmd)}")
        
        vulnerabilities = []
        try:
            result = subprocess.run(
                cmd, 
                capture_output=True, 
                text=True, 
                check=False 
            )

            if result.returncode >= 2:
                 logging.error(f"Semgrep execution failed with exit code {result.returncode}.")
                 logging.error(f"Semgrep stderr: {result.stderr}")
                 logging.error(f"Semgrep stdout: {result.stdout}")
                 return []
            elif result.returncode == 1:
                 logging.info("Semgrep scan completed with findings.")
            else:
                 logging.info("Semgrep scan completed with no findings.")

            try:
                output = json.loads(result.stdout)
            except json.JSONDecodeError as json_err:
                 logging.error(f"Failed to decode Semgrep JSON output: {json_err}")
                 logging.error(f"Semgrep stdout was: {result.stdout}")
                 return []

            for issue in output.get('results', []):
                check_id = issue.get('check_id', 'N/A')
                path = issue.get('path', 'N/A')
                start_line = issue.get('start', {}).get('line', 0)
                extra = issue.get('extra', {})
                message = extra.get('message', 'N/A')
                metadata = extra.get('metadata', {})
                severity = metadata.get('impact', 'INFO').upper()
                confidence = metadata.get('confidence', 'UNKNOWN').upper()
                code_snippet = extra.get('lines', '')

                vulnerabilities.append({
                    'scanner': 'semgrep',
                    'file': path,
                    'line': start_line,
                    'type': check_id,
                    'severity': severity,
                    'confidence': confidence,
                    'message': message.strip(),
                    'code_snippet': code_snippet.strip(),
                    'technical': True
                })
                
            logging.info(f"Semgrep identified {len(vulnerabilities)} potential issues.")
            return vulnerabilities
            
        except FileNotFoundError:
            logging.error("Semgrep command not found. Make sure Semgrep is installed and in your PATH.")
            return []
        except Exception as e:
            logging.error(f"An unexpected error occurred while running Semgrep: {e}", exc_info=True)
            return []
