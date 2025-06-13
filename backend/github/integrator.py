"""
Module for interacting with the GitHub API.

Handles fetching repository data, PR details, posting comments,
creating check runs, etc.
"""

import logging
import os
import requests  # Or use a dedicated library like PyGithub
from typing import List, Dict, Optional, Any

# Placeholder for potential GitHub library import
# from github import Github, Auth

logger = logging.getLogger(__name__)

# --- Configuration Constants --- (Should match keys in config.py GITHUB_CONFIG)
CONFIG_KEY_TOKEN = "github_token"
CONFIG_KEY_APP_ID = "github_app_id"
CONFIG_KEY_PRIVATE_KEY_PATH = "github_private_key_path"
CONFIG_KEY_BASE_URL = "github_base_url"  # For GitHub Enterprise


class GitHubAPIError(Exception):
    """Custom exception for GitHub API related errors."""

    pass


class GitHubIntegrator:
    """
    Provides methods to interact with the GitHub API for code scanning workflows.
    Supports authentication via Personal Access Token (PAT) or GitHub App.
    """

    def __init__(self, config: Dict[str, Any]):
        """
        Initializes the GitHubIntegrator with authentication details.

        Args:
            config (Dict[str, Any]): Configuration dictionary containing GitHub
                                      credentials (token or app details) and optionally
                                      base_url for GHE.

        Raises:
            ValueError: If required configuration for authentication is missing.
        """
        self.config = config
        self.base_url = self.config.get(CONFIG_KEY_BASE_URL, "https://api.github.com")
        self.session = (
            requests.Session()
        )  # Use a session for potential connection reuse
        self.auth_header = None

        self._authenticate()

    def _authenticate(self):
        """Sets up authentication headers based on provided config."""
        token = self.config.get(CONFIG_KEY_TOKEN)
        app_id = self.config.get(CONFIG_KEY_APP_ID)
        private_key_path = self.config.get(CONFIG_KEY_PRIVATE_KEY_PATH)

        if token:
            logger.info("Authenticating GitHubIntegrator using Personal Access Token.")
            self.auth_header = {"Authorization": f"Bearer {token}"}
            # Placeholder: If using PyGithub
            # self.auth = Auth.Token(token)
            # self.gh = Github(auth=self.auth, base_url=self.base_url)
        elif app_id and private_key_path:
            logger.info(
                f"Authenticating GitHubIntegrator using GitHub App (ID: {app_id})."
            )
            # Placeholder: GitHub App authentication is more complex
            # Requires generating a JWT, exchanging it for an installation access token.
            # This usually involves libraries like PyJWT and requests.
            # For now, we'll raise NotImplementedError

            # Example using PyGithub (simplified):
            # try:
            #     with open(private_key_path, 'r') as key_file:
            #         private_key = key_file.read()
            #     self.auth = Auth.AppAuth(app_id, private_key)
            #     # Need installation ID to get installation client
            #     # installation_id = self._get_installation_id(repo_owner, repo_name)
            #     # self.gh = self.auth.get_installation(installation_id).get_github_obj()
            # except Exception as e:
            #     logger.error(f"Failed GitHub App authentication setup: {e}", exc_info=True)
            #     raise ValueError(f"Invalid GitHub App configuration: {e}")
            raise NotImplementedError(
                "GitHub App authentication not yet implemented in placeholder."
            )
        else:
            logger.error(
                "GitHub authentication failed: No token or App details provided."
            )
            raise ValueError("Missing GitHub credentials in configuration.")

        self.session.headers.update(
            {
                "Accept": "application/vnd.github.v3+json",
                **self.auth_header,  # Add Authorization if available
            }
        )
        logger.info("GitHubIntegrator authentication configured.")

    def _request(self, method: str, endpoint: str, **kwargs) -> requests.Response:
        """Helper method to make requests to the GitHub API."""
        url = f"{self.base_url}{endpoint}"
        try:
            response = self.session.request(method, url, **kwargs)
            response.raise_for_status()  # Raise HTTPError for bad responses (4xx or 5xx)
            return response
        except requests.exceptions.RequestException as e:
            logger.error(
                f"GitHub API request failed ({method} {url}): {e}", exc_info=True
            )
            raise GitHubAPIError(f"Request failed: {e}") from e
        except Exception as e:
            # Catch potential non-request errors during processing
            logger.error(
                f"Unexpected error during GitHub API call ({method} {url}): {e}",
                exc_info=True,
            )
            raise GitHubAPIError(f"Unexpected error: {e}") from e

    # --- PR Data Methods ---

    def get_pr_files(
        self, repo_owner: str, repo_name: str, pr_number: int
    ) -> List[Dict[str, Any]]:
        """
        Gets the list of files changed in a specific pull request.

        Args:
            repo_owner (str): Owner of the repository (user or organization).
            repo_name (str): Name of the repository.
            pr_number (int): Number of the pull request.

        Returns:
            List[Dict[str, Any]]: A list of file objects as returned by the GitHub API
                                  (includes filename, status, blob_url, raw_url, etc.).

        Raises:
            GitHubAPIError: If the API request fails.
        """
        logger.info(f"Fetching files for PR #{pr_number} in {repo_owner}/{repo_name}")
        endpoint = f"/repos/{repo_owner}/{repo_name}/pulls/{pr_number}/files"
        files = []
        page = 1
        per_page = 100  # Max allowed by GitHub API

        # Handle pagination
        while True:
            params = {"page": page, "per_page": per_page}
            try:
                response = self._request("GET", endpoint, params=params)
                page_files = response.json()
                if not page_files:
                    break  # No more files
                files.extend(page_files)
                logger.debug(
                    f"Fetched page {page} ({len(page_files)} files) for PR #{pr_number}"
                )
                if len(page_files) < per_page:
                    break  # Last page
                page += 1
            except GitHubAPIError as e:
                logger.error(
                    f"Failed to fetch page {page} of files for PR #{pr_number}: {e}"
                )
                raise  # Re-raise after logging

        logger.info(f"Successfully fetched {len(files)} files for PR #{pr_number}")
        # TODO: Filter files based on status (added, modified)? Optional.
        return files

    def download_file_content(self, raw_url: str) -> str:
        """
        Downloads the content of a file using its raw URL.

        Args:
            raw_url (str): The raw URL of the file content (from get_pr_files response).

        Returns:
            str: The decoded content of the file.

        Raises:
            GitHubAPIError: If the download request fails.
        """
        logger.debug(f"Downloading file content from: {raw_url}")
        try:
            # Use a separate request without the base_url logic, as raw_url is absolute
            response = self.session.get(raw_url, headers=self.session.headers)
            response.raise_for_status()
            # Assuming text content, decode appropriately
            # GitHub typically uses UTF-8
            content = response.content.decode("utf-8")
            logger.debug(f"Successfully downloaded content from: {raw_url}")
            return content
        except requests.exceptions.RequestException as e:
            logger.error(f"Failed to download file from {raw_url}: {e}", exc_info=True)
            raise GitHubAPIError(f"Failed to download {raw_url}: {e}") from e

    # --- Commenting Methods ---

    def post_comment(
        self, repo_owner: str, repo_name: str, issue_number: int, comment_body: str
    ) -> Dict[str, Any]:
        """
        Posts a comment to a GitHub issue or pull request.

        Args:
            repo_owner (str): Repository owner.
            repo_name (str): Repository name.
            issue_number (int): Issue or PR number.
            comment_body (str): The markdown content of the comment.

        Returns:
            Dict[str, Any]: The API response for the created comment.

        Raises:
            GitHubAPIError: If the API request fails.
        """
        logger.info(
            f"Posting comment to {repo_owner}/{repo_name} issue/PR #{issue_number}"
        )
        endpoint = f"/repos/{repo_owner}/{repo_name}/issues/{issue_number}/comments"
        payload = {"body": comment_body}
        try:
            response = self._request("POST", endpoint, json=payload)
            logger.info(f"Successfully posted comment to issue/PR #{issue_number}")
            return response.json()
        except GitHubAPIError as e:
            logger.error(f"Failed to post comment to issue/PR #{issue_number}: {e}")
            raise

    # --- Check Run Methods (Placeholders) ---

    def create_check_run(
        self, repo_owner: str, repo_name: str, check_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Creates a new check run.
        https://docs.github.com/en/rest/checks/runs#create-a-check-run

        Args:
            repo_owner (str): Repository owner.
            repo_name (str): Repository name.
            check_data (Dict[str, Any]): Dictionary containing check run parameters
                                         (name, head_sha, status, output, etc.).

        Returns:
            Dict[str, Any]: API response for the created check run.

        Raises:
            GitHubAPIError: If the API request fails.
        """
        logger.info(
            f"Creating check run '{check_data.get('name', 'N/A')}' for {repo_owner}/{repo_name}"
        )
        endpoint = f"/repos/{repo_owner}/{repo_name}/check-runs"

        # Basic validation
        if not check_data.get("name") or not check_data.get("head_sha"):
            raise ValueError("Check run requires at least 'name' and 'head_sha'")

        try:
            response = self._request("POST", endpoint, json=check_data)
            logger.info(f"Successfully created check run '{check_data.get('name')}'")
            return response.json()
        except GitHubAPIError as e:
            logger.error(f"Failed to create check run '{check_data.get('name')}': {e}")
            raise

    def update_check_run(
        self,
        repo_owner: str,
        repo_name: str,
        check_run_id: int,
        update_data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Updates an existing check run.
        https://docs.github.com/en/rest/checks/runs#update-a-check-run

        Args:
            repo_owner (str): Repository owner.
            repo_name (str): Repository name.
            check_run_id (int): The ID of the check run to update.
            update_data (Dict[str, Any]): Dictionary containing parameters to update
                                         (status, conclusion, output, etc.).

        Returns:
            Dict[str, Any]: API response for the updated check run.

        Raises:
            GitHubAPIError: If the API request fails.
        """
        logger.info(
            f"Updating check run ID {check_run_id} for {repo_owner}/{repo_name}"
        )
        endpoint = f"/repos/{repo_owner}/{repo_name}/check-runs/{check_run_id}"
        try:
            response = self._request("PATCH", endpoint, json=update_data)
            logger.info(f"Successfully updated check run ID {check_run_id}")
            return response.json()
        except GitHubAPIError as e:
            logger.error(f"Failed to update check run ID {check_run_id}: {e}")
            raise


# Example Usage (for demonstration)
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    # Load token from environment variable (replace with your actual token for testing)
    # IMPORTANT: Never commit tokens directly into code!
    token = os.environ.get("SECURECODE_TEST_GITHUB_TOKEN")
    repo_owner = "octocat"  # Example owner
    repo_name = "Spoon-Knife"  # Example repo
    pr_number = 1  # Example PR (might not exist or be accessible)

    if not token:
        print("Set SECURECODE_TEST_GITHUB_TOKEN environment variable to run example.")
    else:
        config = {"github_token": token}
        try:
            integrator = GitHubIntegrator(config=config)
            print("\n--- Testing get_pr_files ---")
            try:
                files = integrator.get_pr_files(repo_owner, repo_name, pr_number)
                print(f"Found {len(files)} files in PR #{pr_number}.")
                if files:
                    print(
                        f"First file: {files[0].get('filename')}, Status: {files[0].get('status')}"
                    )
                    raw_url = files[0].get("raw_url")
                    if raw_url:
                        print("\n--- Testing download_file_content ---")
                        try:
                            content = integrator.download_file_content(raw_url)
                            print(
                                f"Downloaded content (first 100 chars):\n{content[:100]}..."
                            )
                        except GitHubAPIError as e:
                            print(f"Error downloading file: {e}")

                # Example: Create a check run (requires a valid commit SHA)
                # print("\n--- Testing create_check_run (requires valid SHA) ---")
                # head_sha = "YOUR_COMMIT_SHA" # Replace with a real SHA from the repo/PR
                # check_data = {
                #     "name": "SecureCode Test Check",
                #     "head_sha": head_sha,
                #     "status": "in_progress"
                # }
                # try:
                #      created_check = integrator.create_check_run(repo_owner, repo_name, check_data)
                #      print(f"Created check run ID: {created_check.get('id')}")
                #      # Example: Update check run
                #      # update_data = { "status": "completed", "conclusion": "success", "output": { "title": "Scan OK", "summary": "No issues found." } }
                #      # integrator.update_check_run(repo_owner, repo_name, created_check.get('id'), update_data)
                # except GitHubAPIError as e:
                #      print(f"Error creating/updating check run: {e}")
                # except ValueError as e:
                #      print(f"Value error for check run: {e}")

            except GitHubAPIError as e:
                print(f"Error getting PR files: {e}")
            except IndexError:
                print(f"PR #{pr_number} likely has no files or is inaccessible.")

        except ValueError as e:
            print(f"Configuration error: {e}")
        except Exception as e:
            print(f"An unexpected error occurred: {e}")
