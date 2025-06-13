import subprocess
import json
import logging
import time
import os
import re
from typing import List, Dict, Any
from ..static_scanner import StaticScanner

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 900


class SemgrepScanner(StaticScanner):

    def __init__(self, timeout: int = DEFAULT_TIMEOUT):
        self.timeout = timeout
        logger.info(f"SemgrepScanner initialized with timeout: {self.timeout}s")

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
                cmd, capture_output=True, text=True, check=False, timeout=self.timeout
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
