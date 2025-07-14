import json
import logging
import re
from typing import Any, Dict, List, Optional, Union

logger = logging.getLogger(__name__)

def parse_json_safely(json_str: str) -> Optional[Dict[str, Any]]:
    """
    Safely parses a JSON string, attempting to fix common issues if direct parsing fails.
    
    Args:
        json_str: The JSON string to parse.
        
    Returns:
        A dictionary representing the JSON object if parsing is successful, None otherwise.
    """
    if not json_str:
        logger.warning("Empty JSON string provided")
        return None
        
    # Try parsing the JSON string directly
    try:
        return json.loads(json_str)
    except json.JSONDecodeError as e:
        logger.warning(f"JSON parsing failed: {e}. Attempting to fix...")
        
    # Try to fix common JSON issues
    fixed_json = _fix_json_string(json_str)
    
    # Try parsing the fixed JSON
    try:
        return json.loads(fixed_json)
    except json.JSONDecodeError as e:
        logger.error(f"Failed to parse JSON even after fixing: {e}")
        return None

def _fix_json_string(json_str: str) -> str:
    """
    Attempts to fix common JSON string formatting errors.
    
    Args:
        json_str: The potentially malformed JSON string.
        
    Returns:
        A cleaned JSON string.
    """
    # Remove any markdown code block markers
    json_str = re.sub(r'```json\s*', '', json_str)
    json_str = re.sub(r'```\s*$', '', json_str)
    
    # Fix unquoted keys
    json_str = re.sub(r'(\s*?)(\w+)(\s*?):', r'\1"\2"\3:', json_str)
    
    # Fix single quotes to double quotes (but not inside already double-quoted strings)
    in_string = False
    result = []
    i = 0
    while i < len(json_str):
        if json_str[i] == '"':
            in_string = not in_string
            result.append(json_str[i])
        elif json_str[i] == "'" and not in_string:
            result.append('"')
        else:
            result.append(json_str[i])
        i += 1
    json_str = ''.join(result)
    
    # Fix trailing commas in arrays and objects
    json_str = re.sub(r',(\s*?)}', r'\1}', json_str)
    json_str = re.sub(r',(\s*?)]', r'\1]', json_str)
    
    # Add missing quotes around string values
    json_str = re.sub(r':\s*([^{\[\d"\'\s][^,}\]\s]*)', r': "\1"', json_str)
    
    return json_str

def extract_json_from_text(text: str) -> Optional[Union[Dict[str, Any], List[Any]]]:
    """
    Extracts a JSON object or array from a given text. It tries several methods:
    1. Direct JSON parsing of the entire text.
    2. Parsing JSON arrays enclosed in square brackets.
    3. Parsing JSON objects enclosed in curly braces.
    4. Parsing JSON from markdown code blocks (```json ... ```).
    5. Attempting to fix common JSON errors before parsing.
    6. Last resort extraction of potential JSON structures.
    
    Args:
        text: The input text possibly containing JSON.
        
    Returns:
        The parsed JSON object/array, or None if no valid JSON is found.
    """
    if not text:
        logger.warning("Empty text provided to extract_json_from_text")
        return None
        
    # First try: direct JSON parsing of the entire text
    try:
        parsed = json.loads(text)
        if isinstance(parsed, (dict, list)):
            return parsed
    except json.JSONDecodeError:
        pass
    
    # Look for JSON arrays between square brackets
    json_array_match = re.search(r'(\[[\s\S]*?\])', text)
    if json_array_match:
        json_str = json_array_match.group(1)
        try:
            return json.loads(json_str)
        except json.JSONDecodeError as e:
            logger.debug(f"Failed to parse JSON array: {e}")
            # If direct parsing fails, try to fix and parse
            fixed_json = _fix_json_string(json_str)
            try:
                return json.loads(fixed_json)
            except json.JSONDecodeError as e:
                logger.warning(f"Failed to parse JSON array even after fixing: {e}")
    
    # Look for JSON objects between curly braces
    json_obj_match = re.search(r'({[\s\S]*?})', text)
    if json_obj_match:
        json_str = json_obj_match.group(1)
        result = parse_json_safely(json_str)
        if result:
            return result
    
    # If no JSON found directly, try to find it between markdown code blocks
    json_match = re.search(r'```(?:json)?\s*([\s\S]*?)\s*```', text)
    if json_match:
        json_str = json_match.group(1).strip()
        
        # Try direct parsing first
        try:
            parsed = json.loads(json_str)
            if isinstance(parsed, (dict, list)):
                return parsed
        except json.JSONDecodeError:
            # If direct parsing fails, try to fix and parse
            fixed_json = _fix_json_string(json_str)
            try:
                parsed = json.loads(fixed_json)
                if isinstance(parsed, (dict, list)):
                    return parsed
            except json.JSONDecodeError as e:
                logger.warning(f"Failed to parse JSON from code block even after fixing: {e}")
                # Last resort: try parse_json_safely
                return parse_json_safely(json_str)
    
    # Last attempt: try to find any valid JSON-like structure in the text
    try:
        # Clean the text: remove markdown, etc.
        cleaned_text = re.sub(r'```.*?```', '', text, flags=re.DOTALL)
        cleaned_text = re.sub(r'`.*?`', '', cleaned_text)
        
        # Try to find a JSON array or object
        array_match = re.search(r'\[(.*?)\]', cleaned_text, re.DOTALL)
        if array_match:
            try:
                fixed_json = _fix_json_string(array_match.group(0))
                return json.loads(fixed_json)
            except json.JSONDecodeError:
                pass
                
        object_match = re.search(r'{(.*?)}', cleaned_text, re.DOTALL)
        if object_match:
            try:
                fixed_json = _fix_json_string(object_match.group(0))
                return json.loads(fixed_json)
            except json.JSONDecodeError:
                pass
    except Exception as e:
        logger.warning(f"Error during last-resort JSON extraction: {e}")
    
    logger.warning("No JSON object or array found in the text")
    return []  # Return empty list instead of None for patch recommendations

def merge_json_objects(obj1: Dict[str, Any], obj2: Dict[str, Any]) -> Dict[str, Any]:
    """
    Recursively merges two JSON objects. If a key exists in both and the values
    are dictionaries, it merges them recursively. Otherwise, the value from obj2
    overwrites the value from obj1.
    
    Args:
        obj1: The first JSON object.
        obj2: The second JSON object.
        
    Returns:
        The merged JSON object.
    """
    result = obj1.copy()
    
    for key, value in obj2.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            # Recursively merge nested dictionaries
            result[key] = merge_json_objects(result[key], value)
        else:
            # Override or add the value from obj2
            result[key] = value
    
    return result

def format_json_for_prompt(json_obj: Union[Dict[str, Any], List[Any]], indent: int = 2) -> str:
    """
    Formats a Python dictionary or list into a JSON string for use in prompts.
    
    Args:
        json_obj: The Python object to format.
        indent: The indentation level for the JSON string.
        
    Returns:
        A JSON string representation of the object.
    """
    return json.dumps(json_obj, indent=indent)

def format_vulnerability_for_patch_generation(vulnerability_report: Dict[str, Any]) -> Dict[str, Any]:
    """
    Formats a vulnerability report into a structure suitable for patch generation.
    Extracts key information like vulnerability type, severity, and specific patch recommendations.
    
    Args:
        vulnerability_report: The original vulnerability report dictionary.
        
    Returns:
        A formatted report dictionary ready for patch generation.
    """
    # Extract basic information
    formatted_report = {
        "vulnerability_type": vulnerability_report.get("vulnerability_type", "UNKNOWN"),
        "severity": vulnerability_report.get("severity", "MEDIUM"),
        "confidence": vulnerability_report.get("confidence", 0.5),
        "patch_locations": []
    }
    
    # Extract title and description
    if "title" in vulnerability_report:
        formatted_report["title"] = vulnerability_report["title"]
    
    if "description" in vulnerability_report:
        formatted_report["description"] = vulnerability_report["description"]
    
    # Extract patch recommendations
    patch_recommendations = []
    
    # Check for patch recommendations in the main report
    if "patch_recommendations" in vulnerability_report:
        patch_recommendations.extend(vulnerability_report["patch_recommendations"])
    
    # Check for patch recommendations in the report field
    if "report" in vulnerability_report and isinstance(vulnerability_report["report"], dict):
        report = vulnerability_report["report"]
        
        # Check for patch recommendations directly in the report
        if "patch_recommendations" in report:
            patch_recommendations.extend(report["patch_recommendations"])
        
        # Check for specific fixes in the remediation section
        if "remediation" in report and isinstance(report["remediation"], dict):
            remediation = report["remediation"]
            if "specific_fixes" in remediation:
                for fix in remediation["specific_fixes"]:
                    # Convert specific_fixes to patch_recommendations format
                    patch = {
                        "file_path": fix.get("location", "").split(":")[0] if ":" in fix.get("location", "") else "",
                        "line_number": int(fix.get("location", "").split(":")[1]) if ":" in fix.get("location", "") else 0,
                        "old_code": fix.get("old_code", ""),
                        "new_code": fix.get("new_code", ""),
                        "explanation": fix.get("explanation", "")
                    }
                    patch_recommendations.append(patch)
    
    # Add patch locations to the formatted report
    formatted_report["patch_locations"] = patch_recommendations
    
    # Extract vulnerable functions and paths
    if "vulnerable_functions" in vulnerability_report:
        formatted_report["vulnerable_functions"] = vulnerability_report["vulnerable_functions"]
    
    if "vulnerable_paths" in vulnerability_report:
        formatted_report["vulnerable_paths"] = vulnerability_report["vulnerable_paths"]
    
    # Extract code snippets
    if "code_snippet" in vulnerability_report:
        formatted_report["code_snippet"] = vulnerability_report["code_snippet"]
    elif "report" in vulnerability_report and isinstance(vulnerability_report["report"], dict):
        report = vulnerability_report["report"]
        if "vulnerability_details" in report and isinstance(report["vulnerability_details"], dict):
            details = report["vulnerability_details"]
            if "code_snippets" in details:
                formatted_report["code_snippets"] = details["code_snippets"]
    
    return formatted_report

def generate_code_patches(llm_client, formatted_reports: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Generates code patches for a list of vulnerabilities using an LLM.
    
    Args:
        llm_client: The LLM client to use for generation.
        formatted_reports: A list of formatted vulnerability reports.
        
    Returns:
        A dictionary containing the generated patches.
    """
    all_patches = []
    
    for report in formatted_reports:
        # Extract information from the report
        vulnerability_type = report.get("vulnerability_type", "UNKNOWN")
        title = report.get("title", "Untitled Vulnerability")
        description = report.get("description", "No description provided")
        
        # Get patch locations from the report
        patch_locations = report.get("patch_locations", [])
        
        # If we have specific patch locations, use them
        if patch_locations:
            for location in patch_locations:
                # Create a prompt for the LLM
                prompt = f"""
                You are a security expert tasked with generating a code patch for a {vulnerability_type} vulnerability.
                
                Vulnerability:
                - Title: {title}
                - Description: {description}
                
                The vulnerable code is located in: {location.get('file_path', 'Unknown file')}
                Line number: {location.get('line_number', 'Unknown')}
                
                Vulnerable code:
                ```
                {location.get('old_code', 'No code provided')}
                ```
                
                A suggested fix is:
                ```
                {location.get('new_code', 'No suggestion provided')}
                ```
                
                Explanation of the fix: {location.get('explanation', 'No explanation provided')}
                
                Please generate a final code patch that fixes this vulnerability. Your patch should:
                1. Be minimal and focused on fixing only the vulnerability
                2. Maintain the original code's functionality
                3. Follow best security practices
                4. Be compatible with the existing codebase
                
                Format your response as a JSON object with the following structure:
                {{
                  "file_path": "path/to/file.py",
                  "line_number": 42,
                  "old_code": "vulnerable code with sufficient context",
                  "new_code": "fixed code with the same context",
                  "explanation": "Explanation of the fix"
                }}
                """
                
                # Generate the patch using the LLM
                response = llm_client.generate_content([{"role": "user", "content": prompt}])
                
                # Safely parse the JSON response
                patch_json = extract_json_from_text(response.text)
                
                if patch_json and isinstance(patch_json, dict):
                    # Ensure required fields are present
                    if all(key in patch_json for key in ["file_path", "line_number", "old_code", "new_code", "explanation"]):
                        all_patches.append(patch_json)
                    else:
                        logger.warning(f"Generated patch is missing required fields: {patch_json}")
                else:
                    logger.warning(f"Failed to parse generated patch as JSON: {response.text}")
        
        # If no specific patch locations were provided, try to generate patches based on vulnerability type and code snippet
        else:
            code_snippet = report.get("code_snippet", "")
            if code_snippet:
                prompt = f"""
                You are a security expert tasked with generating a code patch for a {vulnerability_type} vulnerability.
                
                Vulnerability:
                - Title: {title}
                - Description: {description}
                
                Code snippet:
                ```
                {code_snippet}
                ```
                
                Please generate a code patch that fixes this vulnerability. Your patch should:
                1. Be minimal and focused on fixing only the vulnerability
                2. Maintain the original code's functionality
                3. Follow best security practices
                4. Be compatible with the existing codebase
                
                Format your response as a JSON object with the following structure:
                {{
                  "file_path": "path/to/file.py",
                  "line_number": 42,
                  "old_code": "vulnerable code with sufficient context",
                  "new_code": "fixed code with the same context",
                  "explanation": "Explanation of the fix"
                }}
                """
                
                # Generate the patch using the LLM
                response = llm_client.generate_content([{"role": "user", "content": prompt}])
                
                # Safely parse the JSON response
                patch_json = extract_json_from_text(response.text)
                
                if patch_json and isinstance(patch_json, dict):
                    # Ensure required fields are present
                    if all(key in patch_json for key in ["file_path", "line_number", "old_code", "new_code", "explanation"]):
                        all_patches.append(patch_json)
                    else:
                        logger.warning(f"Generated patch is missing required fields: {patch_json}")
                else:
                    logger.warning(f"Failed to parse generated patch as JSON: {response.text}")
    
    return {"generated_patches": all_patches} 