# run_scanner_test.py
import sys
import os
import json
import logging

# Add backend to path to allow imports
# Assumes the script is run from /app where backend/ exists
sys.path.insert(0, '/app')

from backend.scanner.scanners.semgrep_scanner import SemgrepScanner

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')

if __name__ == "__main__":
    # Explicitly target the directory where the vulnerable app was copied
    target_dir = "/app/target"
    logging.info(f"Target directory for scanner: {os.path.abspath(target_dir)}")

    # Get all python files in the target directory recursively
    file_paths = []
    for root, _, files in os.walk(target_dir):
        for file in files:
            if file.endswith('.py'):
                file_paths.append(os.path.join(root, file))

    if not file_paths:
        logging.error("No Python files found in target directory.")
        sys.exit(1)

    logging.info(f"Found {len(file_paths)} Python files to scan.")

    # Instantiate and run the scanner from our codebase
    scanner = SemgrepScanner()
    # Pass the relative paths within the target dir
    # The scanner itself runs `semgrep` which handles paths correctly internally
    # The custom scanner part needs the path relative to where it runs (WORKIDIR /target)
    results = scanner.scan_files(file_paths=file_paths)

    # Print the results as JSON for clarity
    print("\n--- SCANNER RESULTS (JSON) ---")
    print(json.dumps(results, indent=2))
    print("\n--- END SCANNER RESULTS ---") 