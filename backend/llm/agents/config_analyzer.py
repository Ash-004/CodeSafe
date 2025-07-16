import logging
from typing import Dict, Any, Optional, List
from backend.llm.agents.base import BaseAgent
from backend.llm.agents.knowledge_repository import KnowledgeRepository
import json
import datetime

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class ConfigAnalyzerAgent(BaseAgent):
    """
    Agent responsible for analyzing application configurations for security vulnerabilities.
    Focuses on identifying misconfigurations and insecure default settings.
    """

    def __init__(self, 
                 llm_client=None,
                 knowledge_repository: Optional[KnowledgeRepository] = None,
                 temperature: float = 0.1, # Low temperature for factual, precise analysis
                 max_tokens: int = 65535,
                 project_root: Optional[str] = None):
        """
        Initialize the configuration analyzer agent.
        
        Args:
            llm_client: LLM client for generating analysis
            knowledge_repository: Repository to store and retrieve knowledge
            temperature: Temperature setting for LLM generation (low for factual analysis)
            max_tokens: Maximum tokens for LLM generation
            project_root: Root directory of the project being analyzed
        """
        super().__init__(llm_client=llm_client, temperature=temperature, max_tokens=max_tokens)
        self.knowledge_repository = knowledge_repository
        self.project_root = project_root
        
        system_prompt = """
        You are the Configuration Analysis Agent. You are a specialist in auditing
        application configurations for security best practices.

        Your primary focus is on identifying common but critical misconfigurations, such as:
        - Debug mode enabled in production.
        - Hardcoded secret keys, API keys, or passwords.
        - Insecure default settings.
        - Weak session cookie configurations.
        - Missing or insecurely configured security middleware (e.g., CSRF, HSTS).
        - Improperly configured Cross-Origin Resource Sharing (CORS).

        When you analyze a configuration file snippet:
        1.  Methodically check for a predefined list of common misconfigurations.
        2.  Explain *why* a particular setting is a vulnerability.
        3.  Provide the recommended secure setting.
        
        Your analysis must be factual, precise, and based on established security principles.
        """
        self.system_prompt = system_prompt
        
        self.add_tool({
            "name": "check_django_settings",
            "description": "Analyzes a snippet of a Django settings.py file for common security misconfigurations.",
            "parameters": {
                "settings_snippet": "The code snippet from the settings.py file to analyze."
            },
            "function": self._check_django_settings
        })
        
        # Add more tools for different frameworks/config types
        self.add_tool({
            "name": "check_flask_config",
            "description": "Analyzes Flask configuration for security issues.",
            "parameters": {
                "config_snippet": "The Flask configuration code snippet to analyze."
            },
            "function": self._check_flask_config
        })
        
        self.add_tool({
            "name": "check_dotenv_file",
            "description": "Analyzes .env files for security issues.",
            "parameters": {
                "env_content": "The content of the .env file to analyze."
            },
            "function": self._check_dotenv_file
        })

    def _check_django_settings(self, settings_snippet: str) -> Dict[str, Any]:
        """
        Analyze Django settings for security misconfigurations.
        
        Args:
            settings_snippet: Code snippet from Django settings.py
            
        Returns:
            Dictionary with analysis results
        """
        if not self.llm_client:
            return {"status": "error", "message": "LLM client is not available."}
            
        prompt = f"""
        Analyze the following Django settings snippet for security misconfigurations.
        Check for issues like DEBUG=True, hardcoded SECRET_KEY, insecure session settings,
        and missing security middleware.

        Settings Snippet:
        ```python
        {settings_snippet}
        ```

        List any security issues you find. For each issue, provide the setting, the problem,
        and the recommended fix. If no issues are found, state that clearly.
        """
        
        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": prompt}
        ]
        
        try:
            response = self._call_llm(messages)
            response_text = getattr(response, "text", "")
            
            # Parse the response to extract issues
            issues = self._parse_config_issues(response_text)
            
            return {
                "status": "success",
                "config_type": "django",
                "issues": issues,
                "raw_analysis": response_text
            }
            
        except Exception as e:
            logger.error(f"Error checking Django settings: {e}")
            return {"status": "error", "message": str(e)}
    
    def _check_flask_config(self, config_snippet: str) -> Dict[str, Any]:
        """
        Analyze Flask configuration for security misconfigurations.
        
        Args:
            config_snippet: Flask configuration code snippet
            
        Returns:
            Dictionary with analysis results
        """
        if not self.llm_client:
            return {"status": "error", "message": "LLM client is not available."}
            
        prompt = f"""
        Analyze the following Flask configuration snippet for security misconfigurations.
        Check for issues like DEBUG=True, hardcoded SECRET_KEY, insecure session settings,
        and missing security headers.

        Config Snippet:
        ```python
        {config_snippet}
        ```

        List any security issues you find. For each issue, provide the setting, the problem,
        and the recommended fix. If no issues are found, state that clearly.
        """
        
        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": prompt}
        ]
        
        try:
            response = self._call_llm(messages)
            response_text = getattr(response, "text", "")
            
            # Parse the response to extract issues
            issues = self._parse_config_issues(response_text)
            
            return {
                "status": "success",
                "config_type": "flask",
                "issues": issues,
                "raw_analysis": response_text
            }
            
        except Exception as e:
            logger.error(f"Error checking Flask configuration: {e}")
            return {"status": "error", "message": str(e)}
    
    def _check_dotenv_file(self, env_content: str) -> Dict[str, Any]:
        """
        Analyze .env file for security issues like hardcoded secrets.
        
        Args:
            env_content: Content of the .env file
            
        Returns:
            Dictionary with analysis results
        """
        if not self.llm_client:
            return {"status": "error", "message": "LLM client is not available."}
            
        prompt = f"""
        Analyze the following .env file content for security issues.
        Check for hardcoded API keys, passwords, tokens, and other sensitive information.

        .env Content:
        ```
        {env_content}
        ```

        List any security issues you find. For each issue, provide the variable name, the problem,
        and the recommended approach. If no issues are found, state that clearly.
        """
        
        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": prompt}
        ]
        
        try:
            response = self._call_llm(messages)
            response_text = getattr(response, "text", "")
            
            # Parse the response to extract issues
            issues = self._parse_config_issues(response_text)
            
            return {
                "status": "success",
                "config_type": "dotenv",
                "issues": issues,
                "raw_analysis": response_text
            }
            
        except Exception as e:
            logger.error(f"Error checking .env file: {e}")
            return {"status": "error", "message": str(e)}
    
    def _parse_config_issues(self, analysis_text: str) -> List[Dict[str, str]]:
        """
        Parse the LLM response to extract configuration issues.
        
        Args:
            analysis_text: Raw analysis text from LLM
            
        Returns:
            List of issues with setting, problem, and recommendation
        """
        issues = []
        
        # Simple parsing logic - in a real system, you might want more robust parsing
        if "no issues" in analysis_text.lower() or "no security issues" in analysis_text.lower():
            return []
            
        # Try to extract issues based on common patterns
        lines = analysis_text.split('\n')
        current_issue = {}
        
        for line in lines:
            line = line.strip()
            
            # Skip empty lines
            if not line:
                continue
                
            # Look for new issue markers (numbered or bullet points)
            if line.startswith(('1.', '2.', '3.', '4.', '5.', '- ', '* ', 'Issue')):
                # Save previous issue if it exists
                if current_issue and 'setting' in current_issue and 'problem' in current_issue:
                    issues.append(current_issue)
                
                # Start new issue
                current_issue = {'setting': line}
                
            # Try to identify problem and recommendation sections
            elif 'problem' in line.lower() or 'issue' in line.lower():
                current_issue['problem'] = line
            elif 'recommend' in line.lower() or 'fix' in line.lower() or 'solution' in line.lower():
                current_issue['recommendation'] = line
            # Append to the last field if it's a continuation
            elif current_issue:
                last_key = list(current_issue.keys())[-1]
                current_issue[last_key] += " " + line
        
        # Add the last issue if it exists
        if current_issue and 'setting' in current_issue and 'problem' in current_issue:
            issues.append(current_issue)
            
        # If we couldn't parse structured issues but there's analysis text, create a single issue
        if not issues and analysis_text.strip():
            issues.append({
                "setting": "Configuration",
                "problem": "Potential security issues found",
                "recommendation": analysis_text
            })
            
        return issues

    def analyze(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        The main analysis method for the Config Analyzer Agent.
        
        Args:
            input_data: Dictionary containing configuration data and type
            
        Returns:
            Dictionary with analysis results
        """
        config_type = input_data.get("config_type", "unknown")
        
        if config_type == "django":
            settings_snippet = input_data.get("config_snippet")
            if not settings_snippet:
                return {"status": "error", "message": "Missing Django settings snippet."}
            return self._check_django_settings(settings_snippet)
            
        elif config_type == "flask":
            config_snippet = input_data.get("config_snippet")
            if not config_snippet:
                return {"status": "error", "message": "Missing Flask configuration snippet."}
            return self._check_flask_config(config_snippet)
            
        elif config_type == "dotenv":
            env_content = input_data.get("config_snippet")
            if not env_content:
                return {"status": "error", "message": "Missing .env file content."}
            return self._check_dotenv_file(env_content)
            
        else:
            # Generic configuration analysis
            config_snippet = input_data.get("config_snippet")
            if not config_snippet:
                return {"status": "error", "message": "Missing configuration snippet."}
                
            # Use Django settings analyzer as a fallback
            return self._check_django_settings(config_snippet)

    async def analyze_async(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Asynchronous version of analyze method for enhanced performance.
        
        Args:
            input_data: Dictionary containing configuration data and type
            
        Returns:
            Dictionary with analysis results
        """
        config_type = input_data.get("config_type", "unknown")
        
        if config_type == "django":
            settings_snippet = input_data.get("config_snippet")
            if not settings_snippet:
                return {"status": "error", "message": "Missing Django settings snippet."}
            return await self._check_django_settings_async(settings_snippet)
            
        elif config_type == "flask":
            config_snippet = input_data.get("config_snippet")
            if not config_snippet:
                return {"status": "error", "message": "Missing Flask configuration snippet."}
            return await self._check_flask_config_async(config_snippet)
            
        elif config_type == "dotenv":
            env_content = input_data.get("config_snippet")
            if not env_content:
                return {"status": "error", "message": "Missing .env file content."}
            return await self._check_dotenv_file_async(env_content)
            
        else:
            # Generic configuration analysis
            config_snippet = input_data.get("config_snippet")
            if not config_snippet:
                return {"status": "error", "message": "Missing configuration snippet."}
                
            # Use Django settings analyzer as a fallback
            return await self._check_django_settings_async(config_snippet)

    async def _check_django_settings_async(self, settings_snippet: str) -> Dict[str, Any]:
        """
        Asynchronous version of Django settings analysis for enhanced performance.
        """
        prompt = f"""
        Analyze the following Django settings.py snippet for security misconfigurations:

        {settings_snippet}

        Check for these common Django security issues:
        1. DEBUG = True in production
        2. SECRET_KEY hardcoded or using default value
        3. ALLOWED_HOSTS = [] or ['*'] 
        4. Missing security middleware in MIDDLEWARE
        5. Insecure database configurations
        6. Missing or weak session cookie settings
        7. Improper CORS configuration
        8. Missing CSRF protection
        9. Insecure file upload settings
        10. Missing security headers

        For each issue found, provide:
        - The problematic setting
        - Why it's a security issue
        - The recommended secure configuration

        Format as JSON with this structure:
        {{
            "issues": [
                {{
                    "type": "issue_type",
                    "severity": "HIGH/MEDIUM/LOW", 
                    "setting": "problematic_setting",
                    "description": "why_its_insecure",
                    "recommendation": "secure_configuration"
                }}
            ],
            "summary": "overall_assessment"
        }}
        """
        
        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": prompt}
        ]
        
        try:
            response = await self.async_call_llm(messages, response_format={"type": "json_object"})
            response_text = response.text if hasattr(response, 'text') else str(response)
            
            try:
                result = json.loads(response_text)
                return {
                    "status": "success",
                    "config_type": "django",
                    "analysis": result,
                    "timestamp": datetime.datetime.now().isoformat()
                }
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse async Django settings JSON: {e}")
                # Fallback to sync method
                return self._check_django_settings(settings_snippet)
                
        except Exception as e:
            logger.error(f"Error checking Django settings async: {e}")
            # Fallback to sync method
            return self._check_django_settings(settings_snippet)

    async def _check_flask_config_async(self, config_snippet: str) -> Dict[str, Any]:
        """
        Asynchronous version of Flask configuration analysis for enhanced performance.
        """
        prompt = f"""
        Analyze the following Flask configuration snippet for security misconfigurations:

        {config_snippet}

        Check for these common Flask security issues:
        1. DEBUG = True in production
        2. SECRET_KEY hardcoded or using default value
        3. Missing CSRF protection
        4. Insecure session cookie settings
        5. Missing security headers
        6. Improper CORS configuration
        7. Insecure file upload settings
        8. Missing authentication/authorization
        9. Weak database configurations
        10. Missing input validation

        For each issue found, provide:
        - The problematic setting
        - Why it's a security issue
        - The recommended secure configuration

        Format as JSON with this structure:
        {{
            "issues": [
                {{
                    "type": "issue_type",
                    "severity": "HIGH/MEDIUM/LOW",
                    "setting": "problematic_setting", 
                    "description": "why_its_insecure",
                    "recommendation": "secure_configuration"
                }}
            ],
            "summary": "overall_assessment"
        }}
        """
        
        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": prompt}
        ]
        
        try:
            response = await self.async_call_llm(messages, response_format={"type": "json_object"})
            response_text = response.text if hasattr(response, 'text') else str(response)
            
            try:
                result = json.loads(response_text)
                return {
                    "status": "success",
                    "config_type": "flask",
                    "analysis": result,
                    "timestamp": datetime.datetime.now().isoformat()
                }
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse async Flask config JSON: {e}")
                # Fallback to sync method
                return self._check_flask_config(config_snippet)
                
        except Exception as e:
            logger.error(f"Error checking Flask config async: {e}")
            # Fallback to sync method
            return self._check_flask_config(config_snippet)

    async def _check_dotenv_file_async(self, env_content: str) -> Dict[str, Any]:
        """
        Asynchronous version of .env file analysis for enhanced performance.
        """
        prompt = f"""
        Analyze the following .env file content for security issues:

        {env_content}

        Check for these common .env file security issues:
        1. Hardcoded passwords or API keys
        2. Default or weak secret keys
        3. Database credentials exposed
        4. Debug mode enabled in production
        5. Insecure URLs or endpoints
        6. Missing encryption keys
        7. Weak authentication tokens
        8. Exposed third-party service credentials
        9. Production vs development environment mixing
        10. Insufficient access controls

        For each issue found, provide:
        - The problematic variable
        - Why it's a security issue
        - The recommended secure approach

        Format as JSON with this structure:
        {{
            "issues": [
                {{
                    "type": "issue_type",
                    "severity": "HIGH/MEDIUM/LOW",
                    "variable": "problematic_variable",
                    "description": "why_its_insecure", 
                    "recommendation": "secure_approach"
                }}
            ],
            "summary": "overall_assessment"
        }}
        """
        
        messages = [
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": prompt}
        ]
        
        try:
            response = await self.async_call_llm(messages, response_format={"type": "json_object"})
            response_text = response.text if hasattr(response, 'text') else str(response)
            
            try:
                result = json.loads(response_text)
                return {
                    "status": "success",
                    "config_type": "dotenv",
                    "analysis": result,
                    "timestamp": datetime.datetime.now().isoformat()
                }
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse async .env analysis JSON: {e}")
                # Fallback to sync method
                return self._check_dotenv_file(env_content)
                
        except Exception as e:
            logger.error(f"Error checking .env file async: {e}")
            # Fallback to sync method
            return self._check_dotenv_file(env_content)

def create_config_analyzer(llm_client=None, knowledge_repository=None, project_root=None):
    """
    Create a configuration analyzer agent.
    
    Args:
        llm_client: LLM client for agent reasoning
        knowledge_repository: Shared knowledge repository
        project_root: Root directory of the project
        
    Returns:
        ConfigAnalyzerAgent instance
    """
    return ConfigAnalyzerAgent(
        llm_client=llm_client,
        knowledge_repository=knowledge_repository,
        project_root=project_root
    )