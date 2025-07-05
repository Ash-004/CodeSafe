import subprocess
import json
import logging
import time
import os
import re
from typing import List, Dict, Any, Optional
from ..static_scanner import StaticScanner

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 900


class SemgrepScanner(StaticScanner):
    """
    A scanner that uses Semgrep to detect vulnerabilities in code.
    """

    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize the Semgrep scanner.
        
        Args:
            config_path: Path to Semgrep configuration (optional)
        """
        self.config_path = config_path
        self.results = None
        logger.info(f"SemgrepScanner initialized with config_path: {self.config_path}")

    def scan_file(
        self, file_path: str, framework_configs: List[str] = None
    ) -> List[Dict[str, Any]]:
        return self.scan_files([file_path], framework_configs=framework_configs)

    def scan_files(
        self, file_paths: List[str], framework_configs: List[str] = None
    ) -> List[Dict[str, Any]]:
        if not file_paths:
            logging.warning("SemgrepScanner: No file paths provided.")
            return []

        cmd = ["semgrep", "scan", "--json"]

        configs_to_use = ["r/all"]
        logger.info(f"Using registry default: r/all (entire Semgrep rule registry)")

        if framework_configs:
            logger.info(f"Using specific framework configs: {framework_configs}")
            for config in framework_configs:
                if config not in configs_to_use:
                    configs_to_use.append(config)

        for config in configs_to_use:
            cmd.extend(["--config", config])

        cmd.extend(["--metrics", "off"])
        cmd.extend(file_paths)

        logged_cmd = " ".join(cmd[:5]) + (" ..." if len(cmd) > 5 else "")
        logger.info(f"Running Semgrep command: {logged_cmd}")
        logger.debug(f"Full Semgrep command: {' '.join(cmd)}")

        vulnerabilities = []
        start_time = time.time()
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, check=False, timeout=DEFAULT_TIMEOUT
            )
            duration = time.time() - start_time
            logger.info(
                f"Semgrep finished in {duration:.2f} seconds with exit code {result.returncode}."
            )

            semgrep_findings = self._process_semgrep_output(result, file_paths)
            vulnerabilities.extend(semgrep_findings)

            custom_findings = self._check_custom_patterns(file_paths)
            vulnerabilities.extend(custom_findings)

            if vulnerabilities:
                logging.info(f"Total issues identified: {len(vulnerabilities)}")
            return vulnerabilities

        except subprocess.TimeoutExpired:
            duration = time.time() - start_time
            logging.error(f"Semgrep command timed out after {duration:.2f} seconds.")
            return []
        except FileNotFoundError:
            logging.error(
                "Semgrep command not found. Ensure Semgrep is installed and in PATH."
            )
            return []
        except Exception as e:
            logging.error(
                f"An unexpected error occurred while running Semgrep: {e}",
                exc_info=True,
            )
            return []

    def _process_semgrep_output(self, result, file_paths):
        vulnerabilities = []

        if result.returncode not in [0, 1, 7]:
            logging.error(
                f"Semgrep execution failed (exit code {result.returncode}). Check stderr."
            )
            logging.error(f"Semgrep stderr: {result.stderr}")
            return []
        elif result.returncode == 1:
            logging.info("Semgrep scan completed with findings.")
            if result.stderr and "METRICS:" not in result.stderr:
                logging.warning(f"Semgrep stderr (exit code 1):\n{result.stderr}")
        elif result.returncode == 7:
            logging.info(
                "Semgrep completed with metrics-related message (exit code 7)."
            )
            logging.debug(f"Metrics message: {result.stderr}")
        else:
            logging.info("Semgrep scan completed with no findings.")

        logger.debug(f"Raw Semgrep stdout (length {len(result.stdout)}):")
        logger.debug(result.stdout)

        if not result.stdout or result.stdout.isspace():
            logging.info(
                "Semgrep returned empty or whitespace-only output. Assuming no findings."
            )
            return []

        try:
            output = json.loads(result.stdout)
        except json.JSONDecodeError as json_err:
            logging.error(f"Failed to decode Semgrep JSON output: {json_err}")
            logging.error(
                f"Semgrep stdout leading characters: {result.stdout[:100]}..."
            )
            return []

        for issue in output.get("results", []):
            check_id = issue.get("check_id", "N/A")
            path = issue.get("path", "N/A")
            start_line = issue.get("start", {}).get("line", 0)
            extra = issue.get("extra", {})

            # --- Ensure absolute path ---
            # Semgrep paths in JSON are typically relative to the scan root.
            # Since we run from /app, make the path absolute from there.
            absolute_path = path
            if not os.path.isabs(path):
                absolute_path = os.path.normpath(os.path.join("/app", path))
                logging.debug(
                    f" Semgrep finding path '{path}' made absolute: {absolute_path}"
                )
            else:
                # It might already be absolute if Semgrep was given absolute targets
                absolute_path = os.path.normpath(path)
            # --- End Ensure absolute path ---

            message = extra.get("message", "N/A")
            metadata = extra.get("metadata", {})
            severity = metadata.get("impact", "INFO").upper()
            confidence = metadata.get("confidence", "UNKNOWN").upper()
            code_snippet = extra.get("lines", "")

            vulnerabilities.append(
                {
                    "scanner": "semgrep",
                    "file": absolute_path,
                    "line": start_line,
                    "type": check_id,
                    "severity": severity,
                    "confidence": confidence,
                    "message": message.strip(),
                    "code_snippet": code_snippet.strip(),
                    "technical": True,
                }
            )

        return vulnerabilities

    def _check_custom_patterns(self, file_paths):
        custom_findings = []

        custom_patterns = [
            {
                "name": "custom-hardcoded-api-key",
                "pattern": r'API_KEY\s*=\s*["\']([^"\']+)["\']',
                "message": "Hardcoded API key detected. Store sensitive values in environment variables or secure vaults.",
                "severity": "HIGH",
                "confidence": "MEDIUM",
            },
            {
                "name": "custom-sql-injection",
                "pattern": r'f["\']SELECT\s+.*\s+WHERE\s+.*=\s*[\'"]{[^}]+}[\'"]',
                "message": "Potential SQL injection vulnerability. Use parameterized queries instead of string formatting.",
                "severity": "HIGH",
                "confidence": "MEDIUM",
            },
            {
                "name": "custom-sql-injection-variant",
                "pattern": r'f["\'].*\s+FROM\s+.*\s+WHERE\s+.*=\s*[\'"]{[^}]+}[\'"]',
                "message": "Potential SQL injection vulnerability. Use parameterized queries instead of string formatting.",
                "severity": "HIGH",
                "confidence": "MEDIUM",
            },
        ]

        for file_path in file_paths:
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    content = f.read()
                    line_content = content.split("\n")

                    for pattern_info in custom_patterns:
                        matches = re.finditer(pattern_info["pattern"], content)
                        for match in matches:
                            line_index = content[: match.start()].count("\n")
                            line_number = line_index + 1

                            start_line = max(0, line_index - 2)
                            end_line = min(len(line_content), line_index + 3)
                            context = "\n".join(line_content[start_line:end_line])

                            # Ensure absolute path (input file_path should be absolute)
                            absolute_file_path = os.path.normpath(file_path)
                            if not os.path.isabs(absolute_file_path):
                                logging.warning(
                                    f"Custom pattern found non-absolute path: {file_path}. Attempting to fix relative to /app."
                                )
                                absolute_file_path = os.path.normpath(
                                    os.path.join("/app", file_path)
                                )

                            custom_findings.append(
                                {
                                    "scanner": "semgrep-custom",
                                    "file": absolute_file_path,
                                    "line": line_number,
                                    "type": pattern_info["name"],
                                    "severity": pattern_info["severity"],
                                    "confidence": pattern_info["confidence"],
                                    "message": pattern_info["message"],
                                    "code_snippet": context,
                                    "technical": True,
                                }
                            )

                            logger.info(
                                f"Custom pattern {pattern_info['name']} matched in {file_path} at line {line_number}"
                            )

            except Exception as e:
                logger.error(f"Error checking custom patterns in {file_path}: {e}")

        return custom_findings

    def scan(self, target_path: str) -> List[Dict[str, Any]]:
        """
        Scan a target path using Semgrep.
        
        Args:
            target_path: Path to the directory or file to scan
            
        Returns:
            List of findings
        """
        try:
            # Check if target path exists
            if not os.path.exists(target_path):
                logger.error(f"Target path does not exist: {target_path}")
                return []
                
            # Check if Semgrep is installed
            try:
                subprocess.run(['semgrep', '--version'], capture_output=True, check=True)
            except (subprocess.SubprocessError, FileNotFoundError):
                logger.error("Semgrep is not installed. Please install it with 'pip install semgrep'.")
                return []
            
            # Get absolute path of target
            target_abs_path = os.path.abspath(target_path)
            
            # Build the command
            cmd = ['semgrep', '--json', '--output=semgrep_results.json']
            
            if self.config_path:
                cmd.extend(['--config', self.config_path])
            else:
                # Use default rules for Python web frameworks
                cmd.extend(['--config', 'p/python'])
                cmd.extend(['--config', 'p/django'])
                cmd.extend(['--config', 'p/flask'])
                cmd.extend(['--config', 'p/owasp-top-ten'])
            
            # Add target path - use only the specified path, not the project root
            cmd.append(target_abs_path)
            
            # Run Semgrep
            logger.info(f"Running Semgrep scan on {target_abs_path}")
            logger.info(f"Running Semgrep with command: {' '.join(cmd)}")
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            # Check for errors
            if result.returncode != 0 and result.returncode != 1:  # Semgrep returns 1 when findings are found
                logger.error(f"Semgrep scan failed: {result.stderr}")
                return []
            
            # Load results from the output file
            try:
                with open('semgrep_results.json', 'r') as f:
                    self.results = json.load(f)
                
                # Save a copy of the results in the current directory for the call_graph_builder to use
                with open('semgrep_results.json', 'w') as f:
                    json.dump(self.results, f, indent=2)
                    
                # Process the results
                processed_results = self._process_results()
                logger.info(f"Processed {len(processed_results)} Semgrep findings")
                return processed_results
            except FileNotFoundError:
                # If the file wasn't created, try to use the stdout instead
                try:
                    self.results = json.loads(result.stdout)
                    # Save the results to a file for the call_graph_builder to use
                    with open('semgrep_results.json', 'w') as f:
                        json.dump(self.results, f, indent=2)
                    processed_results = self._process_results()
                    logger.info(f"Processed {len(processed_results)} Semgrep findings from stdout")
                    return processed_results
                except json.JSONDecodeError:
                    logger.error("Failed to parse Semgrep results from stdout as JSON.")
                    return []
            except json.JSONDecodeError:
                logger.error("Failed to parse Semgrep results as JSON.")
                return []
        except Exception as e:
            logger.error(f"Error running Semgrep scan: {str(e)}")
            return []
    
    def _process_results(self) -> List[Dict[str, Any]]:
        """
        Process Semgrep results into a standardized format.
        Enhanced to provide better integration with taint flow analysis.
        
        Returns:
            List of processed findings
        """
        if not self.results or 'results' not in self.results:
            return []
        
        processed_results = []
        
        for result in self.results.get('results', []):
            # Extract code context for better analysis
            code_snippet = result.get('extra', {}).get('lines', '')
            context_before = ""
            context_after = ""
            
            # Try to extract more context from the file
            file_path = result.get('path', '')
            start_line = result.get('start', {}).get('line', 0)
            
            try:
                if os.path.exists(file_path):
                    with open(file_path, 'r', encoding='utf-8') as f:
                        lines = f.readlines()
                        
                        # Get context before
                        context_start = max(0, start_line - 5)
                        if context_start < start_line:
                            context_before = ''.join(lines[context_start:start_line-1])
                        
                        # Get context after
                        end_line = result.get('end', {}).get('line', start_line)
                        context_end = min(len(lines), end_line + 5)
                        if context_end > end_line:
                            context_after = ''.join(lines[end_line:context_end])
            except Exception as e:
                logger.warning(f"Error extracting context for {file_path}: {str(e)}")
            
            # Determine if this is a source, sink, sanitizer, or validator
            is_source = self._is_source(result)
            is_sink = self._is_sink(result)
            is_sanitizer = self._is_sanitizer(result)
            is_validator = self._is_validator(result)
            
            # Map vulnerability type
            vuln_type = self._map_vulnerability_type(result.get('check_id', ''))
            
            # Determine confidence level
            confidence = self._map_confidence(result.get('extra', {}).get('confidence', ''))
            
            # Create detailed description
            description = result.get('extra', {}).get('message', '')
            detailed_desc = result.get('extra', {}).get('metadata', {}).get('description', '')
            if detailed_desc:
                description = f"{description}\n\n{detailed_desc}"
            
            # Generate fix recommendations
            fix_recommendations = self._generate_fix_recommendations(vuln_type)
            
            # Extract variable names from code
            var_match = re.search(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*request\.(GET|POST)\.get', code_snippet)
            variable_name = var_match.group(1) if var_match else ''
            
            # Extract parameter name if available
            param_match = re.search(r'get\([\'"]([^\'"]+)[\'"]', code_snippet)
            param_name = param_match.group(1) if param_match else ''
            
            # Extract method information
            method = var_match.group(2) if var_match else 'unknown'
            if 'GET' in code_snippet:
                method = 'GET'
            elif 'POST' in code_snippet:
                method = 'POST'
            
            # Determine source and sink details
            source_details = {
                'method': f"request.{method}.get" if method != 'unknown' else 'unknown',
                'parameter_name': param_name if param_name else 'unknown',
                'variable_name': variable_name if variable_name else 'unknown'
            }
            
            # Extract context variables for template rendering
            context_variables = []
            if vuln_type == 'xss' and 'render' in code_snippet:
                context_match = re.search(r'render\([^,]+,[^,]+,\s*({[^}]+})', code_snippet)
                if context_match:
                    context_str = context_match.group(1)
                    var_matches = re.findall(r'[\'"]?(\w+)[\'"]?\s*:\s*([^,}]+)', context_str)
                    for name, value in var_matches:
                        is_tainted = variable_name in value if variable_name else False
                        context_variables.append({
                            'name': name,
                            'is_tainted': is_tainted,
                            'value': value.strip()
                        })
            
            sink_details = {
                'method': self._extract_sink_method(code_snippet, vuln_type),
                'context_variables': context_variables
            }
            
            # Extract taint flow path
            taint_flow_path = self._extract_potential_taint_path(result)
            
            processed_result = {
                'tool': 'semgrep',
                'rule_id': result.get('check_id', ''),
                'rule_name': result.get('extra', {}).get('metadata', {}).get('name', ''),
                'severity': result.get('extra', {}).get('severity', 'unknown'),
                'confidence': confidence,
                'category': result.get('extra', {}).get('metadata', {}).get('category', ''),
                'vulnerability_type': vuln_type,
                'file_path': file_path,
                'line': start_line,
                'column': result.get('start', {}).get('col', 0),
                'end_line': result.get('end', {}).get('line', 0),
                'end_column': result.get('end', {}).get('col', 0),
                'code_snippet': code_snippet,
                'context_before': context_before,
                'context_after': context_after,
                'message': result.get('extra', {}).get('message', ''),
                'description': description,
                'cwe': result.get('extra', {}).get('metadata', {}).get('cwe', ''),
                'owasp': result.get('extra', {}).get('metadata', {}).get('owasp', ''),
                'references': result.get('extra', {}).get('metadata', {}).get('references', []),
                'is_source': is_source,
                'is_sink': is_sink,
                'is_sanitizer': is_sanitizer,
                'is_validator': is_validator,
                'fix_recommendations': fix_recommendations,
                'source_type': self._determine_source_type(result) if is_source else None,
                'sink_type': self._determine_sink_type(result) if is_sink else None,
                'taint_flow_path': taint_flow_path,
                'source_details': source_details,
                'sink_details': sink_details,
                'variable_name': variable_name,
                'parameter_name': param_name,
                'tainted_variables': [variable_name] if variable_name else []
            }
            
            processed_results.append(processed_result)
        
        logger.info(f"Processed {len(processed_results)} Semgrep findings")
        return processed_results
        
    def _extract_potential_taint_path(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """
        Extract potential taint flow path information from a Semgrep result.
        Enhanced to provide more detailed taint flow information including variable names and code snippets.
        
        Args:
            result: Semgrep result
            
        Returns:
            Dictionary containing taint flow path information
        """
        # Try to extract dataflow information if available
        dataflow = result.get('extra', {}).get('dataflow', {})
        if dataflow:
            steps = []
            # Process dataflow steps if available
            for step in dataflow.get('steps', []):
                step_info = {
                    'node_id': step.get('node_id', ''),
                    'action': step.get('description', 'Intermediate step'),
                    'variable_name': step.get('variable', ''),
                    'code_snippet': step.get('code', ''),
                    'file_path': step.get('file_path', ''),
                    'line': step.get('line', 0)
                }
                steps.append(step_info)
                
            return {
                'source': dataflow.get('source', {}),
                'sink': dataflow.get('sink', {}),
                'steps': steps
            }
        
        # If no dataflow info, try to extract from message, code and location
        message = result.get('extra', {}).get('message', '')
        code = result.get('extra', {}).get('lines', '')
        file_path = result.get('path', '')
        start_line = result.get('start', {}).get('line', 0)
        end_line = result.get('end', {}).get('line', 0)
        
        # Try to get the actual code from the file
        actual_code = ""
        if file_path and os.path.exists(file_path):
            try:
                with open(file_path, 'r') as f:
                    file_lines = f.readlines()
                    if start_line <= len(file_lines):
                        # Get a few lines before and after for context
                        start_idx = max(0, start_line - 3)
                        end_idx = min(len(file_lines), end_line + 2)
                        actual_code = ''.join(file_lines[start_idx:end_idx])
            except Exception as e:
                logger.warning(f"Could not read file {file_path}: {str(e)}")
                actual_code = code  # Fall back to the code snippet from Semgrep
        
        if not actual_code:
            actual_code = code
        
        # Look for common patterns in message and code
        source_match = re.search(r'from\s+([^\s]+)', message)
        sink_match = re.search(r'to\s+([^\s]+)', message)
        
        source = source_match.group(1) if source_match else None
        sink = sink_match.group(1) if sink_match else None
        
        # Extract variable names from code
        var_match = re.search(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*request\.(GET|POST)\.get', actual_code)
        variable_name = var_match.group(1) if var_match else ''
        
        # Extract parameter name if available
        param_match = re.search(r'get\([\'"]([^\'"]+)[\'"]', actual_code)
        param_name = param_match.group(1) if param_match else ''
        
        # Extract more context about the vulnerability
        vuln_type = self._map_vulnerability_type(result.get('check_id', ''))
        
        # Build steps with available information
        steps = []
        
        # Add source step if we have information
        if source or variable_name:
            source_step = {
                'node_id': f"{file_path}:{start_line}",
                'action': f"Source: User input from {'request parameter' if param_name else 'user input'}",
                'variable_name': variable_name,
                'parameter_name': param_name,
                'code_snippet': actual_code,
                'file_path': file_path,
                'line': start_line
            }
            steps.append(source_step)
        
        # For SQL injection, try to extract the SQL query construction
        if vuln_type == 'SQL_INJECTION':
            # Look for SQL query construction patterns
            sql_match = re.search(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*.*raw\(.*\+\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\+', actual_code)
            if sql_match:
                query_var = sql_match.group(1)
                tainted_var = sql_match.group(2)
                
                # Add intermediate step for SQL query construction
                sql_step = {
                    'node_id': f"{file_path}:{start_line+1}",
                    'action': f"SQL query constructed with tainted variable '{tainted_var}'",
                    'variable_name': query_var,
                    'code_snippet': actual_code,
                    'file_path': file_path,
                    'line': start_line+1
                }
                steps.append(sql_step)
        
        # For command injection, try to extract the command construction
        elif vuln_type == 'COMMAND_INJECTION':
            # Look for command construction patterns
            cmd_match = re.search(r'subprocess\.(?:check_output|call|Popen)\(([^)]+)\)', actual_code)
            if cmd_match:
                cmd_args = cmd_match.group(1)
                
                # Add intermediate step for command construction
                cmd_step = {
                    'node_id': f"{file_path}:{start_line+1}",
                    'action': f"Command constructed with potentially tainted input",
                    'variable_name': '',
                    'code_snippet': actual_code,
                    'file_path': file_path,
                    'line': start_line+1
                }
                steps.append(cmd_step)
        
        # For XSS, try to extract the template rendering
        elif vuln_type == 'XSS':
            # Look for render call patterns
            render_match = re.search(r'render\([^,]+,[^,]+,\s*({[^}]+})', actual_code)
            if render_match:
                context_dict = render_match.group(1)
                
                # Add intermediate step for template context construction
                xss_step = {
                    'node_id': f"{file_path}:{start_line+1}",
                    'action': f"Template rendered with potentially tainted context variables",
                    'variable_name': '',
                    'code_snippet': actual_code,
                    'file_path': file_path,
                    'line': start_line+1
                }
                steps.append(xss_step)
        
        # Add sink step if we have a sink
        if sink or end_line > start_line:
            sink_step = {
                'node_id': f"{file_path}:{end_line}",
                'action': f"Sink: Tainted data used in {self._determine_sink_type(result)}",
                'variable_name': variable_name,
                'code_snippet': actual_code,
                'file_path': file_path,
                'line': end_line
            }
            steps.append(sink_step)
        
        # Extract source and sink details
        source_details = {
            'name': source or 'user_input',
            'type': self._determine_source_type(result),
            'parameter_name': param_name,
            'method': var_match.group(2) if var_match else 'unknown'
        }
        
        sink_details = {
            'name': sink or 'vulnerable_operation',
            'type': self._determine_sink_type(result)
        }
        
        return {
            'source': source_details,
            'sink': sink_details,
            'steps': steps,
            'tainted_variables': [variable_name] if variable_name else []
        }
    
    def _determine_source_type(self, result: Dict[str, Any]) -> str:
        """
        Determine the type of source from a Semgrep result.
        
        Args:
            result: Semgrep result
            
        Returns:
            Source type
        """
        rule_id = result.get('check_id', '').lower()
        message = result.get('extra', {}).get('message', '').lower()
        code = result.get('extra', {}).get('lines', '').lower()
        
        if 'request' in code or 'request' in message:
            if 'get' in code or 'get' in message:
                return 'http_get_parameter'
            elif 'post' in code or 'post' in message:
                return 'http_post_parameter'
            elif 'cookie' in code or 'cookie' in message:
                return 'http_cookie'
            else:
                return 'http_parameter'
        elif 'input' in code or 'input' in message:
            return 'user_input'
        elif 'file' in code or 'file' in message:
            return 'file_input'
        else:
            return 'unknown'
    
    def _determine_sink_type(self, result: Dict[str, Any]) -> str:
        """
        Determine the type of sink from a Semgrep result.
        
        Args:
            result: Semgrep result
            
        Returns:
            Sink type
        """
        rule_id = result.get('check_id', '').lower()
        message = result.get('extra', {}).get('message', '').lower()
        code = result.get('extra', {}).get('lines', '').lower()
        
        if 'sql' in rule_id or 'sql' in message or 'query' in code:
            return 'sql_operation'
        elif 'render' in code or 'template' in code or 'html' in code:
            return 'template_rendering'
        elif 'exec' in code or 'system' in code or 'popen' in code or 'subprocess' in code:
            return 'command_execution'
        elif 'open' in code or 'file' in code or 'path' in code:
            return 'file_operation'
        else:
            return 'unknown'
    
    def _generate_fix_recommendations(self, vuln_type: str) -> List[Dict[str, str]]:
        """
        Generate recommendations for fixing a vulnerability.
        
        Args:
            vuln_type: Type of vulnerability
            
        Returns:
            List of fix recommendations
        """
        fix_recommendations = []
        
        if vuln_type == 'sql_injection':
            fix_recommendations.append({
                'type': 'sanitization',
                'description': 'Use parameterized queries instead of string concatenation',
                'example': "cursor.execute('SELECT * FROM users WHERE username = %s', [username])"
            })
            fix_recommendations.append({
                'type': 'validation',
                'description': 'Validate and sanitize user input before using in SQL queries',
                'example': "def validate_input(input_str):\n    # Remove dangerous characters\n    return re.sub(r'[^a-zA-Z0-9_]', '', input_str)"
            })
        elif vuln_type == 'xss':
            fix_recommendations.append({
                'type': 'sanitization',
                'description': 'Use HTML escaping for user-controlled content',
                'example': "from django.utils.html import escape\noutput = escape(user_input)"
            })
            fix_recommendations.append({
                'type': 'framework',
                'description': 'Use template auto-escaping features',
                'example': "# In Django templates, auto-escaping is enabled by default\n{{ user_input }}"
            })
        elif vuln_type == 'command_injection':
            fix_recommendations.append({
                'type': 'sanitization',
                'description': 'Use safe alternatives to os.system or validate command arguments',
                'example': "import shlex\nsafe_args = shlex.quote(user_input)\nsubprocess.run(['ping', safe_args], shell=False)"
            })
            fix_recommendations.append({
                'type': 'validation',
                'description': 'Validate command arguments against a whitelist',
                'example': "allowed_commands = ['ls', 'cat', 'grep']\nif command in allowed_commands:\n    subprocess.run([command, arg], shell=False)"
            })
        elif vuln_type == 'path_traversal':
            fix_recommendations.append({
                'type': 'validation',
                'description': 'Validate file paths to prevent directory traversal',
                'example': "import os\nfrom pathlib import Path\n\ndef is_safe_path(basedir, path):\n    return os.path.abspath(path).startswith(basedir)"
            })
            fix_recommendations.append({
                'type': 'sanitization',
                'description': 'Sanitize file paths to remove dangerous sequences',
                'example': "safe_path = os.path.normpath(os.path.join(safe_root, filename))\nif not safe_path.startswith(safe_root):\n    raise ValueError('Path traversal detected')"
            })
        
        return fix_recommendations
    
    def _map_vulnerability_type(self, rule_id: str) -> str:
        """
        Map Semgrep rule ID to vulnerability type.
        
        Args:
            rule_id: Semgrep rule ID
            
        Returns:
            Vulnerability type
        """
        if 'sql' in rule_id.lower() or 'sqli' in rule_id.lower():
            return 'sql_injection'
        elif 'xss' in rule_id.lower():
            return 'xss'
        elif 'command' in rule_id.lower() or 'cmd' in rule_id.lower() or 'exec' in rule_id.lower():
            return 'command_injection'
        elif 'path' in rule_id.lower() or 'file' in rule_id.lower() or 'traversal' in rule_id.lower():
            return 'path_traversal'
        elif 'deserial' in rule_id.lower() or 'pickle' in rule_id.lower() or 'yaml' in rule_id.lower():
            return 'deserialization'
        elif 'csrf' in rule_id.lower():
            return 'csrf'
        elif 'ssrf' in rule_id.lower():
            return 'ssrf'
        elif 'auth' in rule_id.lower() or 'password' in rule_id.lower():
            return 'authentication'
        elif 'crypto' in rule_id.lower() or 'cipher' in rule_id.lower():
            return 'cryptographic'
        else:
            return 'unknown'
    
    def _map_confidence(self, confidence: str) -> str:
        """
        Map Semgrep confidence to standardized confidence.
        
        Args:
            confidence: Semgrep confidence
            
        Returns:
            Standardized confidence
        """
        if confidence.lower() == 'high':
            return 'high'
        elif confidence.lower() == 'medium':
            return 'medium'
        elif confidence.lower() == 'low':
            return 'low'
        else:
            return 'medium'  # Default
    
    def _is_source(self, result: Dict[str, Any]) -> bool:
        """
        Check if a finding is a source.
        
        Args:
            result: Semgrep result
            
        Returns:
            True if the finding is a source
        """
        # Check if the rule metadata indicates this is a source
        metadata = result.get('extra', {}).get('metadata', {})
        if metadata.get('source', False):
            return True
        
        # Check rule ID for common source patterns
        rule_id = result.get('check_id', '').lower()
        return any(pattern in rule_id for pattern in ['input', 'source', 'request', 'parameter'])
    
    def _is_sink(self, result: Dict[str, Any]) -> bool:
        """
        Check if a finding is a sink.
        
        Args:
            result: Semgrep result
            
        Returns:
            True if the finding is a sink
        """
        # Check if the rule metadata indicates this is a sink
        metadata = result.get('extra', {}).get('metadata', {})
        if metadata.get('sink', False):
            return True
        
        # Check rule ID for common sink patterns
        rule_id = result.get('check_id', '').lower()
        return any(pattern in rule_id for pattern in ['sink', 'exec', 'sql', 'xss', 'render'])
    
    def _is_sanitizer(self, result: Dict[str, Any]) -> bool:
        """
        Check if a finding is a sanitizer.
        
        Args:
            result: Semgrep result
            
        Returns:
            True if the finding is a sanitizer
        """
        # Check if the rule metadata indicates this is a sanitizer
        metadata = result.get('extra', {}).get('metadata', {})
        if metadata.get('sanitizer', False):
            return True
        
        # Check rule ID for common sanitizer patterns
        rule_id = result.get('check_id', '').lower()
        return any(pattern in rule_id for pattern in ['sanitize', 'escape', 'clean'])
    
    def _is_validator(self, result: Dict[str, Any]) -> bool:
        """
        Check if a finding is a validator.
        
        Args:
            result: Semgrep result
            
        Returns:
            True if the finding is a validator
        """
        # Check if the rule metadata indicates this is a validator
        metadata = result.get('extra', {}).get('metadata', {})
        if metadata.get('validator', False):
            return True
        
        # Check rule ID for common validator patterns
        rule_id = result.get('check_id', '').lower()
        return any(pattern in rule_id for pattern in ['valid', 'check', 'verify'])

    def _extract_sink_method(self, code_snippet: str, vuln_type: str) -> str:
        """
        Extract the sink method from code snippet based on vulnerability type.
        
        Args:
            code_snippet: Code snippet
            vuln_type: Vulnerability type
            
        Returns:
            Sink method name
        """
        if vuln_type == 'sql_injection':
            sql_match = re.search(r'(raw|execute|cursor\.execute|query)\(', code_snippet)
            if sql_match:
                return sql_match.group(1)
        elif vuln_type == 'xss':
            render_match = re.search(r'(render|render_template|render_to_response)\(', code_snippet)
            if render_match:
                return render_match.group(1)
        elif vuln_type == 'command_injection':
            cmd_match = re.search(r'(system|popen|subprocess\.run|subprocess\.check_output|exec)\(', code_snippet)
            if cmd_match:
                return cmd_match.group(1)
        elif vuln_type == 'path_traversal':
            file_match = re.search(r'(open|file|read|write)\(', code_snippet)
            if file_match:
                return file_match.group(1)
        
        return 'unknown'
