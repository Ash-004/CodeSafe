import subprocess
import json
import os
import logging
from typing import List, Dict, Any

# Ensure this path is correct relative to the execution context
from ..static_scanner import StaticScanner 

logger = logging.getLogger(__name__)

# Default JS/TS file extensions ESLint might scan
DEFAULT_JS_EXTENSIONS = ['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx']

class ESLintScanner(StaticScanner):
    """Integration with ESLint for JavaScript/TypeScript vulnerability scanning."""

    def __init__(self, extensions: List[str] = DEFAULT_JS_EXTENSIONS, config_file: str = None):
        """Initialize ESLint scanner.
        
        Args:
            extensions: List of file extensions to scan.
            config_file: Path to a custom ESLint config file (.eslintrc.js, .eslintrc.json, etc.).
        """
        self.extensions = extensions
        self.config_file = config_file # Store config file path
        # TODO: Check if eslint executable is available?

    def _is_relevant_file(self, file_path: str) -> bool:
        """Check if the file extension is relevant for this scanner."""
        _, ext = os.path.splitext(file_path)
        return ext.lower() in self.extensions

    def scan_file(self, file_path: str) -> List[Dict[str, Any]]:
        """Scan a single JS/TS file using ESLint."""
        if not self._is_relevant_file(file_path):
            return []
        return self.scan_files([file_path])

    def scan_files(self, file_paths: List[str]) -> List[Dict[str, Any]]:
        """Scan multiple JS/TS files using ESLint."""
        relevant_files = [f for f in file_paths if self._is_relevant_file(f)]
        if not relevant_files:
            logger.debug("ESLintScanner: No relevant JS/TS files found to scan.")
            return []

        # Construct the ESLint command
        # Using --format json to get structured output
        # Using --no-eslintrc to potentially ignore project-specific configs if we want 
        # standardization, or omit it to use the project's config.
        # Using --resolve-plugins-relative-to . to help find plugins like eslint-plugin-security
        cmd = [
            'npx', 'eslint', 
            '--format', 'json', 
            # '--no-eslintrc', # Uncomment if you want to force a specific config
            '--resolve-plugins-relative-to', '.' # Adjust if needed
        ]
        
        # Add custom config if provided
        if self.config_file:
            cmd.extend(['--config', self.config_file])
            
        # Add target files
        cmd.extend(relevant_files)

        logger.debug(f"Running ESLint command: {' '.join(cmd)}")
        try:
            # It's crucial that the environment where this runs has Node.js and eslint installed.
            # Consider adding error handling for command not found.
            result = subprocess.run(cmd, capture_output=True, text=True, check=False) # check=False allows us to parse JSON even if ESLint exits with error code

            if result.returncode != 0 and not result.stdout:
                 # Handle cases where ESLint fails completely without JSON output
                 logger.error(f"ESLint command failed with return code {result.returncode}.")
                 logger.error(f"Stderr: {result.stderr}")
                 return []
            
            # Parse the JSON output
            try:
                output = json.loads(result.stdout)
            except json.JSONDecodeError:
                logger.error(f"Failed to decode ESLint JSON output.")
                logger.error(f"Stdout: {result.stdout}")
                logger.error(f"Stderr: {result.stderr}")
                return []

            vulnerabilities = []
            for file_result in output:
                file_path = file_result.get('filePath', 'unknown_file')
                for message in file_result.get('messages', []):
                    # Basic severity mapping (can be refined)
                    # ESLint severities: 2 = error, 1 = warning, 0 = off
                    severity_map = {2: 'HIGH', 1: 'MEDIUM'}
                    raw_severity = message.get('severity')
                    mapped_severity = severity_map.get(raw_severity, 'LOW')
                    
                    # Check if it's a security rule (requires eslint-plugin-security or similar)
                    is_security_rule = False
                    rule_id = message.get('ruleId')
                    if rule_id and 'security/' in rule_id:
                        is_security_rule = True
                        # Potentially adjust severity based on security plugin rules
                    
                    # Only include security-related rules if desired, or map severity differently
                    # For now, include all reported issues, assuming the config targets security
                    vuln = {
                        'scanner': 'eslint',
                        'file': os.path.relpath(file_path), # Use relative path
                        'line': message.get('line', 0),
                        'column': message.get('column', 0),
                        'type': rule_id or 'eslint_finding',
                        'severity': mapped_severity, 
                        'message': message.get('message', 'No message'),
                        'technical': True, # Assume ESLint finds technical issues
                        'is_security': is_security_rule # Flag if from security plugin
                    }
                    vulnerabilities.append(vuln)
                
            logger.info(f"ESLintScanner found {len(vulnerabilities)} potential issues in {len(relevant_files)} files.")
            return vulnerabilities

        except FileNotFoundError:
            logger.error("ESLint command ('npx eslint') not found. Make sure Node.js and ESLint are installed and in the system's PATH.")
            return []
        except Exception as e:
            logger.error(f"Error running ESLintScanner: {e}", exc_info=True)
            return [] 