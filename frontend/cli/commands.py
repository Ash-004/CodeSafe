"""
Command-line interface commands for SecureCode.
"""

import click
import os
import tempfile
import shutil
import subprocess
import logging
import json
import sys

# --- Configure root logger *before* importing other modules --- 
# This ensures all modules inherit the desired logging level
log_level = logging.DEBUG # Set desired level here (DEBUG, INFO, WARNING)
log_format = '%(asctime)s - %(levelname)s - [%(name)s] - %(message)s'
logging.basicConfig(level=log_level, format=log_format, force=True) # Use force=True to override existing handlers
logger = logging.getLogger(__name__) # Get logger for this module
logger.info(f"Root logger configured with level: {logging.getLevelName(log_level)}")
# --- End logger config ---

# Adjust import path to reach backend (assuming CLI runs from root or similar)
# This might need adjustment based on how the package is installed/run
# backend_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../backend'))
# if backend_path not in sys.path:
#     sys.path.insert(0, backend_path)

# Import assuming backend is a top-level package
from backend.core.scan_manager import ScanManager
from backend.config import load_config 

# Configure logging for CLI
# logging.basicConfig(level=logging.DEBUG, format='%(asctime)s - %(levelname)s - [%(name)s] - %(message)s') # Moved above
# logger = logging.getLogger(__name__) # Moved above

@click.group()
def cli():
    """SecureCode AI Security Scanner CLI."""
    pass

@cli.command('scan-url')
@click.argument('repo_url', type=str)
@click.option('--output-file', '-o', type=click.Path(), default=None, help='Save scan results to a JSON file.')
@click.option('--config-file', '-c', type=click.Path(exists=True), default=None, help='Path to a custom configuration file.')
def scan_url(repo_url, output_file, config_file):
    """Scans a Git repository by cloning it from a URL."""
    logger.info(f"Starting scan for repository URL: {repo_url}")
    temp_dir = None
    try:
        # 1. Create a temporary directory
        temp_dir = tempfile.mkdtemp(prefix="securecode_scan_")
        logger.info(f"Created temporary directory: {temp_dir}")

        # 2. Clone the repository
        logger.info(f"Cloning {repo_url} into {temp_dir}...")
        try:
            # Use check=True to raise CalledProcessError on failure
            subprocess.run(['git', 'clone', '--depth', '1', repo_url, temp_dir], 
                           check=True, capture_output=True, text=True)
            logger.info("Repository cloned successfully.")
        except FileNotFoundError:
             logger.error("Error: 'git' command not found. Make sure Git is installed and in your PATH.")
             click.echo("Error: 'git' command not found. Make sure Git is installed and in your PATH.", err=True)
             return # Exit if git is not found
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to clone repository: {e}")
            logger.error(f"Git stderr: {e.stderr}")
            click.echo(f"Error cloning repository: {e.stderr or e}", err=True)
            return # Exit if cloning fails

        # 3. Load Configuration 
        # TODO: Implement proper config loading from file/env
        config = load_config(config_path=config_file) # Pass config file path if provided
        # Example: Force LLM analysis if desired via CLI flag (add later)
        # if enable_llm_flag:
        #    config['RUN_LLM_ANALYSIS'] = True

        # 4. Initialize ScanManager
        logger.info("Initializing ScanManager...")
        # Ensure backend modules can be found - adjust sys.path if needed based on execution context
        try:
             manager = ScanManager(config=config)
        except Exception as e:
             logger.error(f"Failed to initialize ScanManager: {e}", exc_info=True)
             click.echo(f"Error initializing scanner components: {e}", err=True)
             return
             
        # 5. Run the scan on the temporary directory
        logger.info(f"Starting scan on directory: {temp_dir}")
        click.echo(f"Scanning {repo_url}...")
        scan_results = manager.scan_directory(temp_dir)
        logger.info("Scan completed.")

        # 6. Output results
        click.echo("--- Scan Results ---")
        # Basic JSON output for now
        results_json = json.dumps(scan_results, indent=2)
        click.echo(results_json)

        if output_file:
            try:
                with open(output_file, 'w') as f:
                    f.write(results_json)
                logger.info(f"Results saved to {output_file}")
                click.echo(f"\nResults also saved to: {output_file}")
            except IOError as e:
                logger.error(f"Failed to write output file {output_file}: {e}")
                click.echo(f"\nError saving results to {output_file}: {e}", err=True)

    except Exception as e:
        # Catch any unexpected errors during the process
        logger.error(f"An unexpected error occurred during scan-url: {e}", exc_info=True)
        click.echo(f"An unexpected error occurred: {e}", err=True)

    finally:
        # 7. Clean up the temporary directory
        if temp_dir and os.path.exists(temp_dir):
            try:
                shutil.rmtree(temp_dir)
                logger.info(f"Cleaned up temporary directory: {temp_dir}")
            except Exception as e:
                logger.error(f"Failed to remove temporary directory {temp_dir}: {e}")
                click.echo(f"Warning: Failed to clean up temporary directory {temp_dir}", err=True)


# --- Placeholder for other potential commands ---
# @cli.command('scan-pr')
# @click.argument('repo_name')
# @click.argument('pr_number', type=int)
# def scan_pr(repo_name, pr_number):
#     """Scans a specific GitHub Pull Request."""
#     # Implementation using PRScanner
#     click.echo(f"Scanning PR {repo_name}#{pr_number}...")

if __name__ == '__main__':
    cli() 