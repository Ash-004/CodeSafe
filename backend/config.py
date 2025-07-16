"""
Configuration loading module for SecureCode.

Handles loading settings from files (e.g., .securecode.yaml), environment variables,
and command-line arguments.
"""

import os
import logging
from dotenv import load_dotenv

# import yaml # Add if using YAML config files

# Load environment variables from .env file
load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), "..", ".env"))

logger = logging.getLogger(__name__)

# Default configuration values
DEFAULT_CONFIG = {
    "scanner_timeout_seconds": 300,
    "excluded_dirs": [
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
    ],
    "excluded_files": [],
    "supported_extensions": [".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"],
    "run_ast_parsing": False,
    "run_call_graph": False,
    "run_sca_scans": False,  # Default SCA to off
    "run_llm_analysis": False,  # Default LLM to off
    "auto_generate_patches": False,
    "auto_submit_fixes": False,
    "deduplication_level": "moderate",
    # --- LLM Specific Config ---
    "LLM_CONFIG": {
        "llm_api_key": os.environ.get(
            "SECURECODE_LLM_API_KEY"
        ),  # Example: Load from env var
        "llm_model": os.environ.get("SECURECODE_LLM_MODEL", "default-model-name"),
        # Add other LLM params like endpoint, temperature, etc.
    },
    # --- GitHub Specific Config ---
    "GITHUB_CONFIG": {
        "github_token": os.environ.get("SECURECODE_GITHUB_TOKEN"),
        "github_app_id": os.environ.get("SECURECODE_GITHUB_APP_ID"),
        "github_private_key_path": os.environ.get("SECURECODE_GITHUB_PRIVATE_KEY_PATH"),
    },
    # --- Google Cloud Config ---
    "GOOGLE_CLOUD_CONFIG": {
        "project_id": os.environ.get("GOOGLE_CLOUD_PROJECT_ID"),
        "credentials_file": os.environ.get("GOOGLE_CLOUD_CREDENTIALS_FILE"),
        "location": os.environ.get("GOOGLE_CLOUD_LOCATION", "us-east4"),
    },
    # Add database config, etc.
}


def load_config(config_path: str = None) -> dict:
    """
    Loads configuration settings.

    Placeholder implementation: Returns default config merged with
    any relevant environment variables found in defaults.

    TODO: Implement loading from file (e.g., YAML) and merging strategies.

    Args:
        config_path (str, optional): Path to a configuration file. Defaults to None.

    Returns:
        dict: The loaded configuration dictionary.
    """
    logger.info("Loading configuration (placeholder implementation)...")

    # Start with defaults
    config = DEFAULT_CONFIG.copy()

    # --- Placeholder for loading from file (e.g., YAML) ---
    # if config_path and os.path.exists(config_path):
    #     try:
    #         with open(config_path, 'r') as f:
    #             file_config = yaml.safe_load(f)
    #         if file_config:
    #             # Implement merge strategy (e.g., deep merge)
    #             config.update(file_config) # Simple overwrite for now
    #             logger.info(f"Loaded config from {config_path}")
    #     except Exception as e:
    #         logger.error(f"Error loading config file {config_path}: {e}", exc_info=True)

    # --- Placeholder for merging environment variables ---
    # (Already handled partially in DEFAULT_CONFIG for specific keys)
    # Could add more general logic here if needed.

    # --- Placeholder for merging command-line arguments ---
    # (Requires integrating with an argument parser like argparse)

    logger.debug(
        f"Final configuration loaded: {config}"
    )  # Be careful logging sensitive keys
    return config


# Example usage:
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    # Set dummy env vars for testing
    os.environ["SECURECODE_LLM_API_KEY"] = "env_dummy_llm_key"
    os.environ["SECURECODE_GITHUB_TOKEN"] = "env_dummy_gh_token"

    loaded_conf = load_config()
    print("\nLoaded Configuration:")
    import json

    print(json.dumps(loaded_conf, indent=2))

    # Clean up dummy env vars
    del os.environ["SECURECODE_LLM_API_KEY"]
    del os.environ["SECURECODE_GITHUB_TOKEN"]
