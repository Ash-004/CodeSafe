"""
JSON parsing utilities for robust handling of LLM responses.

This module provides utilities to parse JSON responses from LLMs that may
contain invalid JSON syntax, code blocks, or other formatting issues.
"""

import json
import re
import ast
import logging
from typing import Any, Optional

try:
    import json5
except ImportError:
    json5 = None

logger = logging.getLogger(__name__)


def robust_json_parse(raw_text: str) -> Optional[Any]:
    """
    Attempt to parse raw_text into JSON using multiple fallback strategies.

    1. Clean obvious issues via clean_json_response
    2. json.loads (strict JSON)
    3. json5.loads if available (JSON5 is a superset of JSON)
    4. ast.literal_eval after minor fixes – can sometimes parse Python-style dicts
    5. Second json.loads attempt after stripping trailing commas

    Args:
        raw_text: Raw text response from the model

    Returns:
        Parsed object if successful, otherwise None
    """
    if not raw_text:
        logger.warning("[JSON-PARSE] Empty input text")
        return None

    logger.warning(f"[JSON-PARSE] Starting parse of text length: {len(raw_text)}")
    logger.warning(f"[JSON-PARSE] Input preview: {raw_text[:200]}...")

    cleaned = clean_json_response(raw_text)
    logger.warning(f"[JSON-PARSE] Cleaned text length: {len(cleaned)}")
    logger.warning(f"[JSON-PARSE] Cleaned preview: {cleaned[:200]}...")

    # 1. Strict JSON first
    try:
        result = json.loads(cleaned)
        logger.warning("[JSON-PARSE] SUCCESS: json.loads worked")
        return result
    except json.JSONDecodeError as err:
        logger.warning(f"[JSON-PARSE] json.loads failed: {err}")

    # 2. json5 – far more forgiving (comments, trailing commas, single quotes)
    if json5 is not None:
        try:
            result = json5.loads(cleaned)
            logger.warning("[JSON-PARSE] SUCCESS: json5.loads worked")
            return result
        except Exception as err:
            logger.warning(f"[JSON-PARSE] json5 failed: {err}")
    else:
        logger.warning("[JSON-PARSE] json5 not available")

    # 3. literal_eval as last resort (handles Python dict syntax)
    try:
        result = ast.literal_eval(cleaned)
        logger.warning("[JSON-PARSE] SUCCESS: literal_eval worked")
        return result
    except Exception as err:
        logger.warning(f"[JSON-PARSE] literal_eval failed: {err}")

    # 4. Strip trailing commas and retry strict JSON
    cleaned_no_trailing_commas = re.sub(r",\s*([}\]])", r"\1", cleaned)
    try:
        result = json.loads(cleaned_no_trailing_commas)
        logger.warning("[JSON-PARSE] SUCCESS: json.loads (no trailing commas) worked")
        return result
    except Exception as err:
        logger.warning(f"[JSON-PARSE] json.loads (no trailing commas) failed: {err}")

    # Parsing failed
    logger.warning("[JSON-PARSE] FAILED: All parsing methods failed")
    return None


def clean_json_response(text: str) -> str:
    """
    Clean and format JSON response text to ensure it's valid JSON.
    
    Args:
        text: Raw text response from the model
        
    Returns:
        Cleaned JSON text
    """
    if not text:
        return "{}"
    
    # FIX: Remove double curly braces that LLMs sometimes add
    text = text.strip()
    if text.startswith('{{') and text.endswith('}}'):
        text = text[1:-1]  # Remove outer braces, keeping inner ones
    
    # Try to extract JSON from code blocks first - improved regex
    json_match = re.search(r'```(?:json|python|js|javascript)?\s*([\s\S]*?)\s*```', text, re.DOTALL)
    if json_match:
        text = json_match.group(1).strip()
    
    # If text starts with ```json but no closing ```, extract everything after
    if text.strip().startswith('```json'):
        text = re.sub(r'^```json\s*', '', text.strip(), flags=re.MULTILINE)
    
    # If it doesn't look like JSON, try to find JSON object in the text
    if not text.strip().startswith(('{', '[')):
        json_obj_match = re.search(r'({[\s\S]*})', text)
        if json_obj_match:
            text = json_obj_match.group(1)
    
    # Basic cleanup - be conservative to avoid breaking valid JSON
    # Fix trailing commas in objects and arrays
    text = re.sub(r',\s*}', '}', text)
    text = re.sub(r',\s*]', ']', text)
    
    # Fix unescaped quotes in strings (but be very careful)
    text = fix_unescaped_quotes(text)
    
    # Fix missing braces
    text = fix_missing_braces(text)
    
    # Fix newlines in strings
    text = fix_newlines_in_strings(text)
    
    # Fix extra commas
    text = re.sub(r',\s*,', ',', text)
    
    # Replace Python literals with JSON equivalents - be precise
    text = re.sub(r'\bTrue\b', 'true', text)
    text = re.sub(r'\bFalse\b', 'false', text)
    text = re.sub(r'\bNone\b', 'null', text)
    
    # Fix JavaScript-style comments
    text = re.sub(r'//.*?\n', '\n', text)  # Remove single-line comments
    text = re.sub(r'/\*[\s\S]*?\*/', '', text)  # Remove multi-line comments
    
    return text


def fix_unescaped_quotes(text: str) -> str:
    """Fix unescaped quotes within string values."""
    result = ""
    in_string = False
    escape_next = False
    i = 0
    
    while i < len(text):
        char = text[i]
        
        if char == '"' and not escape_next:
            in_string = not in_string
            result += char
        elif char == '\\':
            result += char
            escape_next = True
            i += 1
            if i < len(text):
                result += text[i]
            escape_next = False
        elif in_string and char == '"' and not escape_next:
            # Unescaped quote inside a string - escape it
            result += '\\'
            result += char
        else:
            result += char
            escape_next = False
            
        i += 1
        
    return result


def fix_missing_braces(text: str) -> str:
    """Fix missing braces in JSON."""
    # Count opening and closing braces
    open_braces = text.count('{')
    close_braces = text.count('}')
    
    # Add missing closing braces
    if open_braces > close_braces:
        text += '}' * (open_braces - close_braces)
    # Add missing opening braces at the beginning
    elif close_braces > open_braces:
        text = '{' * (close_braces - open_braces) + text
        
    # Same for brackets
    open_brackets = text.count('[')
    close_brackets = text.count(']')
    
    if open_brackets > close_brackets:
        text += ']' * (open_brackets - close_brackets)
    elif close_brackets > open_brackets:
        text = '[' * (close_brackets - open_brackets) + text
        
    return text


def fix_newlines_in_strings(text: str) -> str:
    """Fix newlines in JSON string values."""
    result = ""
    in_string = False
    escape_next = False
    i = 0
    
    while i < len(text):
        char = text[i]
        
        if char == '"' and not escape_next:
            in_string = not in_string
            result += char
        elif char == '\\':
            result += char
            escape_next = True
        elif in_string and char in ['\n', '\r']:
            # Replace newlines in strings with \\n
            result += '\\n'
        else:
            result += char
            escape_next = False
            
        i += 1
        
    return result


def safe_json_parse(text: str, fallback_value: Any = None) -> Any:
    """
    Safely parse JSON with a fallback value.
    
    Args:
        text: Text to parse
        fallback_value: Value to return if parsing fails
        
    Returns:
        Parsed JSON or fallback value
    """
    try:
        result = robust_json_parse(text)
        if result is not None:
            return result
        return fallback_value
    except Exception as e:
        logger.warning(f"JSON parsing failed: {e}")
        return fallback_value
