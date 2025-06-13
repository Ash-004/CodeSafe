import os
import logging
import time  # For timing scans
import fnmatch  # For filtering files
from typing import Dict, Any, List, Optional, Tuple
import json
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import defaultdict

# Use relative imports for sibling/parent packages
from ..parser.ast_generator import ASTGenerator
from ..parser.call_graph import CallGraphGenerator
from ..scanner.scanners.bandit_scanner import BanditScanner
from ..scanner.scanners.semgrep_scanner import SemgrepScanner
from ..scanner.scanners.eslint_scanner import ESLintScanner, DEFAULT_JS_EXTENSIONS

# from backend.sca.scanners.safety_scanner import SafetyScanner # Placeholder
# from backend.sca.scanners.npm_scanner import NPMScanner # Placeholder
from .stack_detector import (
    TechDetector,
    TECH_TO_SEMGREP_CONFIG,
)  # Use relative for same package
from ..config import load_config  # Use relative for parent package

# from backend.core.file_processor import FileProcessor # Removed
from ..llm.llm_analyzer import LLMAnalyzer  # Use relative for parent package

logger = logging.getLogger(__name__)

# --- Configuration Keys --- (Use these in self.config.get)
CONFIG_SCANNER_TIMEOUT = "scanner_timeout_seconds"
CONFIG_EXCLUDED_DIRS = "excluded_dirs"
CONFIG_EXCLUDED_FILES = "excluded_files"  # Glob patterns
CONFIG_SUPPORTED_EXTENSIONS = "supported_extensions"
CONFIG_RUN_AST_PARSING = "run_ast_parsing"  # For LLM
CONFIG_RUN_CALL_GRAPH = "run_call_graph"  # For LLM
CONFIG_RUN_SCA = "run_sca_scans"
CONFIG_RUN_LLM = "run_llm_analysis"
CONFIG_AUTO_GENERATE_PATCHES = "auto_generate_patches"
CONFIG_AUTO_SUBMIT_FIXES = "auto_submit_fixes"
CONFIG_LLM_MODEL_PATH = "llm_model_path"
CONFIG_GITHUB_TOKEN = "github_token"
CONFIG_DEDUPLICATION_LEVEL = "deduplication_level"  # e.g., 'strict', 'moderate'

# --- Defaults ---
DEFAULT_SCANNER_TIMEOUT = 300
DEFAULT_EXCLUDED_DIRS = [
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    "build",
    "dist",
    "tests",
    "test",
]
DEFAULT_EXCLUDED_FILES: List[str] = []  # No default file exclusions
DEFAULT_SUPPORTED_EXTENSIONS = [".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"]
DEFAULT_DEDUPLICATION_LEVEL = "moderate"  # Key includes scanner, file, line, type


# Severity mapping (can be made configurable)
SEVERITY_MAP = {
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",  # Semgrep impact
    # Add mappings for ESLint, SCA tools etc. as they are added
    # Basic ESLint mapping (can refine based on rule IDs)
    "HIGH": "HIGH",  # ESLint error (severity 2 mapped to HIGH in scanner)
    "MEDIUM": "MEDIUM",  # ESLint warning (severity 1 mapped to MEDIUM in scanner)
}
SEVERITY_LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]  # Order matters


class ScanManager:
    """Orchestrates the scanning process based on configuration."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        logger.info("Initializing ScanManager...")

        self._load_components()

        logger.info("ScanManager initialized.")

    def _load_components(self):
        """Loads components based on config, handling errors individually."""
        self.ast_generator: Optional[ASTGenerator] = None
        self.call_graph_generator: Optional[CallGraphGenerator] = None
        self.tech_detector: Optional[TechDetector] = None
        self.bandit_scanner: Optional[BanditScanner] = None
        self.semgrep_scanner: Optional[SemgrepScanner] = None
        self.eslint_scanner: Optional[ESLintScanner] = None
        self.safety_scanner = None  # Placeholder
        self.npm_scanner = None  # Placeholder
        self.llm_analyzer = None  # Placeholder for LLM Analyzer instance

        timeout = self.config.get(CONFIG_SCANNER_TIMEOUT, DEFAULT_SCANNER_TIMEOUT)

        try:
            self.tech_detector = TechDetector()
        except Exception as e:
            logger.error(f"Failed to initialize TechDetector: {e}", exc_info=True)

        if self.config.get(CONFIG_RUN_AST_PARSING, False) or self.config.get(
            CONFIG_RUN_LLM, False
        ):
            try:
                self.ast_generator = ASTGenerator()
            except Exception as e:
                logger.error(f"Failed to initialize ASTGenerator: {e}", exc_info=True)

        if self.config.get(CONFIG_RUN_CALL_GRAPH, False) or self.config.get(
            CONFIG_RUN_LLM, False
        ):
            try:
                self.call_graph_generator = CallGraphGenerator()
            except Exception as e:
                logger.error(
                    f"Failed to initialize CallGraphGenerator: {e}", exc_info=True
                )

        try:
            self.bandit_scanner = BanditScanner(timeout=timeout)
        except Exception as e:
            logger.error(f"Failed to initialize BanditScanner: {e}", exc_info=True)

        try:
            self.semgrep_scanner = SemgrepScanner(timeout=timeout)
        except Exception as e:
            logger.error(f"Failed to initialize SemgrepScanner: {e}", exc_info=True)

        # Initialize ESLint
        try:
            # TODO: Allow passing custom config/extensions via main config dict
            self.eslint_scanner = ESLintScanner()
        except Exception as e:
            logger.error(f"Failed to initialize ESLintScanner: {e}", exc_info=True)

        # Initialize LLM Analyzer if enabled in config
        if self.config.get("RUN_LLM_ANALYSIS", False):
            try:
                self.llm_analyzer = LLMAnalyzer(
                    config=self.config.get("LLM_CONFIG", {})
                )
                if not self.llm_analyzer.llm_client:
                    logger.warning(
                        "LLM Analyzer initialized but client setup failed/skipped."
                    )
                    self.llm_analyzer = None  # Disable if client isn't ready
                else:
                    logger.info("LLM Analyzer initialized.")
            except Exception as e:
                logger.error(f"Failed to initialize LLMAnalyzer: {e}", exc_info=True)
                self.llm_analyzer = None

        self._initialize_components()

    def _initialize_components(self):
        """Initializes additional components based on config."""
        if self.config.get(CONFIG_RUN_SCA, False):
            self._init_sca_scanners()

        # LLM analysis logic should be in scan_directory, not here
        # Remove the following block:
        # if self.config.get(CONFIG_RUN_LLM, False) and self.llm_analyzer:
        #     logger.info("Performing LLM analysis on findings...")
        #     try:
        #         llm_output = self.llm_analyzer.analyze_vulnerabilities([]) # Called with [] here!
        #         self.config["llm_analysis"] = llm_output
        #         logger.info("LLM analysis completed.")
        #     except Exception as e:
        #         logger.error(f"Error during LLM analysis call: {e}", exc_info=True)
        #         self.config["errors"] = [{"tool": "llm_analyzer", "message": str(e)}]
        # elif self.llm_analyzer:
        #      logger.info("No vulnerabilities found, skipping LLM analysis.")

    def _is_file_supported_and_not_excluded(self, file_path: str, root: str) -> bool:
        """Check if file should be scanned based on extension and exclusion rules."""
        filename = os.path.basename(file_path)
        rel_path = os.path.relpath(file_path, root)

        # Check excluded directories (using startswith for efficiency)
        excluded_dirs = self.config.get(CONFIG_EXCLUDED_DIRS, DEFAULT_EXCLUDED_DIRS)
        if any(
            rel_path.startswith(ex_dir + os.sep) or rel_path == ex_dir
            for ex_dir in excluded_dirs
        ):
            # logger.debug(f"Excluding file due to directory rule: {file_path}")
            return False

        # Check excluded file patterns (using fnmatch for globbing)
        excluded_files = self.config.get(CONFIG_EXCLUDED_FILES, DEFAULT_EXCLUDED_FILES)
        if any(fnmatch.fnmatch(filename, pattern) for pattern in excluded_files):
            # logger.debug(f"Excluding file due to file pattern: {file_path}")
            return False

        # Check supported extensions
        supported_extensions = self.config.get(
            CONFIG_SUPPORTED_EXTENSIONS, DEFAULT_SUPPORTED_EXTENSIONS
        )
        ext = os.path.splitext(filename)[1].lower()
        is_supported = ext in supported_extensions
        # if not is_supported:
        # logger.debug(f"Excluding file due to unsupported extension: {file_path}")
        return is_supported

    def scan_directory(
        self, directory: str, repo_name: Optional[str] = None
    ) -> Dict[str, Any]:
        """Scan a local directory, collecting files based on configuration."""
        scan_start_time = time.time()
        logger.info(f"Starting directory scan for: {directory}")
        abs_directory = os.path.abspath(directory)

        if not os.path.isdir(abs_directory):
            logger.error(f"Invalid directory provided: {abs_directory}")
            return {
                "error": "Invalid directory",
                "duration_seconds": time.time() - scan_start_time,
            }

        # Collect files respecting exclusions
        files_to_scan: List[str] = []
        excluded_dirs = self.config.get(CONFIG_EXCLUDED_DIRS, DEFAULT_EXCLUDED_DIRS)
        logger.debug(f"Using excluded directories: {excluded_dirs}")
        logger.debug(
            f"Using excluded file patterns: {self.config.get(CONFIG_EXCLUDED_FILES, DEFAULT_EXCLUDED_FILES)}"
        )
        logger.debug(
            f"Using supported extensions: {self.config.get(CONFIG_SUPPORTED_EXTENSIONS, DEFAULT_SUPPORTED_EXTENSIONS)}"
        )

        for root, dirs, filenames in os.walk(abs_directory, topdown=True):
            # Filter excluded directories in-place using slice assignment (correct way for topdown=True)
            dirs[:] = [d for d in dirs if d not in excluded_dirs]

            for filename in filenames:
                full_path = os.path.join(root, filename)
                # Check exclusions based on full path relative to the *original* directory scan root
                if self._is_file_supported_and_not_excluded(full_path, abs_directory):
                    files_to_scan.append(full_path)

        file_collection_duration = time.time() - scan_start_time
        logger.info(
            f"Found {len(files_to_scan)} files to scan in {file_collection_duration:.2f} seconds."
        )

        if not files_to_scan:
            logger.warning(
                f"No supported, non-excluded files found to scan in {abs_directory}"
            )
            return {
                "scan_id": None,
                "vulnerabilities": [],
                "statistics": {"files_scanned": 0},
                "duration_seconds": file_collection_duration,
            }

        # Perform scan using the core logic
        # Pass the absolute directory as the project root
        scan_results = self._scan_files(
            files_to_scan, repo_name=repo_name, project_root=abs_directory
        )

        # --- Step: LLM Analysis (if enabled and results exist) ---
        scan_results["llm_analysis"] = {}  # Ensure key exists
        if self.llm_analyzer and scan_results.get("vulnerabilities"):
            logger.info("Performing LLM analysis on findings...")
            try:
                llm_output = self.llm_analyzer.analyze_vulnerabilities(
                    scan_results["vulnerabilities"]
                )
                scan_results["llm_analysis"] = llm_output
                logger.info("LLM analysis completed.")
            except Exception as e:
                error_msg = f"Error during LLM analysis call: {e}"
                logger.error(error_msg, exc_info=True)
                # Ensure errors key exists and append
                if "errors" not in scan_results:
                    scan_results["errors"] = []
                scan_results["errors"].append(
                    {"tool": "llm_analyzer", "message": error_msg}
                )
        elif self.llm_analyzer:
            logger.info("No vulnerabilities found by scanners, skipping LLM analysis.")

        total_duration = time.time() - scan_start_time
        scan_results["duration_seconds"] = round(total_duration, 2)
        # Ensure statistics key exists before adding to it
        if "statistics" not in scan_results:
            scan_results["statistics"] = {}
        scan_results["statistics"]["files_analyzed"] = len(files_to_scan)
        logger.info(f"Directory scan completed in {total_duration:.2f} seconds.")
        return scan_results

    # --- Placeholder for PR Scanning --- (Refine similarly)
    # ...

    def _determine_project_root(
        self, files_to_scan: List[str], provided_root: Optional[str]
    ) -> Optional[str]:
        """Determines the most appropriate project root."""
        if provided_root and os.path.isdir(provided_root):
            logger.debug(f"Using provided project root: {provided_root}")
            return os.path.abspath(provided_root)

        if not files_to_scan:
            return None

        # Find the longest common directory path for the scanned files
        try:
            # Ensure all paths are absolute for commonpath
            abs_files = [os.path.abspath(f) for f in files_to_scan]
            common_dir = os.path.commonpath(abs_files)
            # If the common path is a file itself, use its directory
            if os.path.isfile(common_dir):
                common_dir = os.path.dirname(common_dir)
            logger.info(f"Determined project root via common path: {common_dir}")
            return common_dir
        except ValueError:
            # This can happen if files are on different drives (Windows)
            # Fallback to the directory of the first file as a best guess
            first_file_dir = os.path.dirname(os.path.abspath(files_to_scan[0]))
            logger.warning(
                f"Could not find common path (possible different drives), using directory of first file: {first_file_dir}"
            )
            return first_file_dir
        except Exception as e:
            logger.error(f"Error determining project root: {e}", exc_info=True)
            return None

    def _scan_files(
        self,
        files_to_scan: List[str],
        repo_name: Optional[str] = None,
        pr_number: Optional[int] = None,
        project_root: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Core scanning logic for a list of files within a project context."""
        core_scan_start_time = time.time()
        logger.info(f"Starting core scan phase for {len(files_to_scan)} files.")

        # --- Determine Project Root ---
        effective_project_root = self._determine_project_root(
            files_to_scan, project_root
        )
        if not effective_project_root:
            logger.error("Could not determine a valid project root. Aborting scan.")
            return {
                "error": "Invalid project root",
                "scan_id": None,
                "vulnerabilities": [],
                "statistics": {},
            }

        # --- Database Scan Record (Placeholder) ---
        # scan_id = self._create_scan_record(repo_name, pr_number, effective_project_root)
        scan_id = int(time.time())  # Use timestamp as dummy ID for now

        # --- Tech Stack Detection ---
        detected_tech: Set[str] = set()
        semgrep_configs: List[str] = []
        if self.tech_detector:
            try:
                detected_tech = self.tech_detector.detect(effective_project_root)
                semgrep_configs = list(
                    set(
                        TECH_TO_SEMGREP_CONFIG.get(tech, "")
                        for tech in detected_tech
                        if TECH_TO_SEMGREP_CONFIG.get(tech)
                    )
                )
                logger.info(f"Detected tech stack: {detected_tech}")
                logger.info(f"Using Semgrep framework configs: {semgrep_configs}")
            except Exception as e:
                logger.error(f"Technology detection failed: {e}", exc_info=True)
        else:
            logger.warning(
                "TechDetector not initialized, skipping stack-specific configurations."
            )

        # --- Parsing & Call Graph (Conditional) ---
        asts: Dict[str, Any] = {}
        call_graph = None
        run_ast = self.config.get(CONFIG_RUN_AST_PARSING, False)
        run_cg = self.config.get(CONFIG_RUN_CALL_GRAPH, False)
        run_llm = self.config.get(CONFIG_RUN_LLM, False)

        if (run_ast or run_llm) and self.ast_generator:
            logger.info("Parsing files into ASTs...")
            parsing_start = time.time()
            # Optimize: Only parse files relevant to supported languages by the parser
            parsable_files = [
                f for f in files_to_scan if self.ast_generator.supports_file(f)
            ]
            asts = self.ast_generator.parse_files(
                parsable_files
            )  # Assuming parse_files method
            logger.info(
                f"Generated ASTs for {len(asts)} files in {time.time() - parsing_start:.2f}s."
            )
        elif run_ast or run_llm:
            logger.warning("AST parsing requested but ASTGenerator not initialized.")

        if (run_cg or run_llm) and self.call_graph_generator and asts:
            logger.info("Building call graph...")
            cg_start = time.time()
            call_graph = self.call_graph_generator.build_from_asts(asts)
            nodes = call_graph.number_of_nodes() if call_graph else 0
            logger.info(
                f"Built call graph ({nodes} nodes) in {time.time() - cg_start:.2f}s."
            )
        elif run_cg or run_llm:
            logger.warning(
                "Call graph requested but CallGraphGenerator or ASTs not available."
            )

        # --- Static Scanning ---
        tech_vulns: List[Dict[str, Any]] = []
        if self.bandit_scanner or self.semgrep_scanner:  # Add ESLint etc. here
            logger.info("Running static scanners...")
            static_scan_start = time.time()
            tech_vulns = self._run_static_scanners(files_to_scan, semgrep_configs)
            logger.info(
                f"Static scanners finished in {time.time() - static_scan_start:.2f}s, found {len(tech_vulns)} potential issues."
            )
        else:
            logger.warning("No static scanners seem to be initialized.")

        # --- SCA Scanning (Placeholder) ---
        dep_vulns: List[Dict[str, Any]] = []
        if self.config.get(CONFIG_RUN_SCA, False):
            logger.info("Running SCA scanners...")
            sca_start = time.time()
            # dep_vulns = self._run_sca(effective_project_root)
            logger.info(
                f"SCA scanning finished in {time.time() - sca_start:.2f}s, found {len(dep_vulns)} potential issues."
            )

        # --- LLM Analysis (Placeholder) ---
        logic_vulns: List[Dict[str, Any]] = []
        if run_llm and asts and call_graph:  # Need ASTs and Call Graph
            logger.info("Running LLM analysis...")
            llm_start = time.time()
            # logic_vulns = self._run_llm_analysis(asts, call_graph)
            logger.info(
                f"LLM analysis finished in {time.time() - llm_start:.2f}s, found {len(logic_vulns)} potential issues."
            )
        elif run_llm:
            logger.warning(
                "LLM analysis requested but prerequisites (ASTs, Call Graph, LLM Analyzer) not met."
            )

        # --- Combine & Deduplicate Vulnerabilities ---
        all_vulnerabilities = self._deduplicate_vulnerabilities(
            tech_vulns + dep_vulns + logic_vulns
        )

        # --- Store Results (Placeholder) ---
        # if self.config.get('enable_database', False):
        # logger.info(f"Storing {len(all_vulnerabilities)} total findings for scan ID {scan_id}...")
        # store_scan_results(scan_id, all_vulnerabilities)

        # --- Patch Generation (Placeholder) ---
        patches = {}
        if self.config.get(CONFIG_AUTO_GENERATE_PATCHES, False):
            logger.info("Generating patches...")
            # patches = self._generate_patches(all_vulnerabilities, asts)
            logger.info(f"Generated patches for {len(patches)} files.")

        # --- Submit Fix PR (Placeholder) ---
        if (
            self.config.get(CONFIG_AUTO_SUBMIT_FIXES, False)
            and repo_name
            and pr_number
            and patches
        ):
            logger.info(f"Submitting fix PR for {repo_name} PR #{pr_number}...")
            # self._submit_fix_pr(repo_name, pr_number, patches, scan_id)

        # --- Prepare Final Output ---
        core_scan_duration = time.time() - core_scan_start_time
        stats = self._calculate_statistics(all_vulnerabilities, core_scan_duration)

        logger.info(f"Core scan phase finished in {core_scan_duration:.2f} seconds.")
        return {
            "scan_id": scan_id,
            "project_root": effective_project_root,
            "vulnerabilities": all_vulnerabilities,
            "statistics": stats,
            # Duration added in scan_directory
        }

    def _run_static_scanners(
        self, files_to_scan: List[str], semgrep_framework_configs: List[str]
    ) -> List[Dict[str, Any]]:
        """Run configured static scanners, handling errors individually."""
        vulnerabilities: List[Dict[str, Any]] = []

        python_files = [f for f in files_to_scan if f.endswith(".py")]
        # More robust JS/TS file filtering using ESLintScanner's supported extensions
        js_extensions = (
            getattr(self.eslint_scanner, "extensions", DEFAULT_JS_EXTENSIONS)
            if self.eslint_scanner
            else DEFAULT_JS_EXTENSIONS
        )
        js_files = [
            f
            for f in files_to_scan
            if any(f.lower().endswith(ext) for ext in js_extensions)
        ]

        # Run Bandit
        if python_files and self.bandit_scanner:
            logger.debug(f"Running Bandit on {len(python_files)} Python files...")
            try:
                bandit_results = self.bandit_scanner.scan_files(python_files)
                logger.debug(f"Bandit returned {len(bandit_results)} results.")
                vulnerabilities.extend(bandit_results)
            except Exception as e:
                logger.error(f"Error running Bandit scanner: {e}", exc_info=True)
        elif python_files:
            logger.warning("Python files found but BanditScanner not initialized.")

        # Run Semgrep
        if files_to_scan and self.semgrep_scanner:
            logger.debug(
                f"Running Semgrep on {len(files_to_scan)} files with configs: {semgrep_framework_configs}..."
            )
            try:
                semgrep_results = self.semgrep_scanner.scan_files(
                    files_to_scan, framework_configs=semgrep_framework_configs
                )
                logger.debug(f"Semgrep returned {len(semgrep_results)} results.")
                vulnerabilities.extend(semgrep_results)
            except Exception as e:
                logger.error(f"Error running Semgrep scanner: {e}", exc_info=True)
        elif files_to_scan:
            logger.warning("Files found but SemgrepScanner not initialized.")

        # Run ESLint
        if js_files and self.eslint_scanner:
            logger.debug(f"Running ESLint on {len(js_files)} JS/TS files...")
            try:
                eslint_results = self.eslint_scanner.scan_files(js_files)
                logger.debug(f"ESLint returned {len(eslint_results)} results.")
                vulnerabilities.extend(eslint_results)
            except Exception as e:
                logger.error(f"Error running ESLint scanner: {e}", exc_info=True)
        elif js_files:
            logger.warning("JS/TS files found but ESLintScanner not initialized.")

        return vulnerabilities

    def _deduplicate_vulnerabilities(
        self, vulnerabilities: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Deduplicates vulnerabilities based on configured level."""
        level = self.config.get(CONFIG_DEDUPLICATION_LEVEL, DEFAULT_DEDUPLICATION_LEVEL)
        deduped_vulns: Dict[Tuple, Dict[str, Any]] = {}

        for vuln in vulnerabilities:
            # Normalize file path slightly (e.g., case, slashes)
            file_norm = os.path.normcase(os.path.normpath(vuln.get("file", "")))
            line = vuln.get("line", 0)
            vuln_type = vuln.get("type", "UNKNOWN")
            scanner = vuln.get("scanner", "UNKNOWN")

            # Key components based on level
            if level == "strict":  # File, Line, Type, Scanner
                key = (file_norm, line, vuln_type, scanner)
            elif level == "moderate":  # File, Line, Type (Default)
                key = (file_norm, line, vuln_type)
            else:  # File, Line
                key = (file_norm, line)

            if key not in deduped_vulns:
                deduped_vulns[key] = vuln
            else:
                # Prioritization logic (optional):
                # Keep the one with higher severity? From a preferred scanner?
                # For now, just keep the first one encountered.
                pass
                # logger.debug(f"Duplicate finding ignored: {vuln}")

        final_list = list(deduped_vulns.values())
        logger.info(
            f"Deduplicated {len(vulnerabilities)} findings down to {len(final_list)}."
        )
        return final_list

    def _normalize_severity(self, severity: Optional[str]) -> str:
        """Normalizes severity strings from different scanners."""
        if not severity:
            return "UNKNOWN"
        # More robust mapping using config/defaults
        raw_upper = str(severity).upper()
        return SEVERITY_MAP.get(raw_upper, "UNKNOWN")

    def _calculate_statistics(
        self, vulnerabilities: List[Dict[str, Any]], duration: float
    ) -> Dict[str, Any]:
        """Calculates summary statistics for the scan results."""
        stats: Dict[str, Any] = {
            "total_findings": len(vulnerabilities),
            "duration_seconds": round(duration, 2),
            "by_severity": {level: 0 for level in SEVERITY_LEVELS},
            "by_type": {},
            "by_scanner": {},
            # files_analyzed added later
        }

        for vuln in vulnerabilities:
            # Count Severity
            norm_severity = self._normalize_severity(vuln.get("severity"))
            if norm_severity in stats["by_severity"]:
                stats["by_severity"][norm_severity] += 1
            else:
                stats["by_severity"][
                    "UNKNOWN"
                ] += 1  # Should not happen if UNKNOWN is in levels

            # Count Type
            vuln_type = vuln.get("type", "UNKNOWN")
            stats["by_type"][vuln_type] = stats["by_type"].get(vuln_type, 0) + 1

            # Count Scanner
            scanner = vuln.get("scanner", "UNKNOWN")
            stats["by_scanner"][scanner] = stats["by_scanner"].get(scanner, 0) + 1

        return stats

    # --- Placeholder Methods (Keep as is for now) ---
    # ... _download_files, _create_scan_record, _run_sca, _run_llm_analysis
    # ... _generate_patches, _submit_fix_pr

    def _init_sca_scanners(self):
        """Initializes SCA scanners based on configuration."""
        # Implementation of _init_sca_scanners method
        pass


# Example Usage (Remove or move to a separate test/cli script later)
# if __name__ == '__main__': ...
