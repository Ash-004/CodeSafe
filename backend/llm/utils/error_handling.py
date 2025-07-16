"""
Error handling utilities for LLM responses.

This module provides utilities to handle various types of errors that can occur
when processing LLM responses, particularly from Vertex AI.
"""

import logging
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


def safe_get_response_text(response: Any) -> Optional[str]:
    """
    Safely extract text from an LLM response object.
    
    Args:
        response: Response object from LLM
        
    Returns:
        Text content if available, None otherwise
    """
    try:
        if hasattr(response, 'text'):
            return response.text
    except ValueError as e:
        # This happens when Vertex AI safety filters block the response
        if "Cannot get the response text" in str(e) or "safety filters" in str(e).lower():
            logger.warning("Response blocked by safety filters")
            return None
        logger.warning(f"ValueError getting response text: {e}")
        return None
    except Exception as e:
        logger.warning(f"Error getting response text: {e}")
        return None
    
    # Try alternative access methods
    try:
        if hasattr(response, 'candidates') and response.candidates:
            candidate = response.candidates[0]
            if hasattr(candidate, 'content') and candidate.content:
                if hasattr(candidate.content, 'parts') and candidate.content.parts:
                    if candidate.content.parts and hasattr(candidate.content.parts[0], 'text'):
                        return candidate.content.parts[0].text
    except Exception as e:
        logger.warning(f"Error accessing response via candidates: {e}")
    
    return None


def create_fallback_response(error_type: str = "unknown", 
                           error_message: str = "Unknown error") -> Dict[str, Any]:
    """
    Create a fallback response when LLM calls fail.
    
    Args:
        error_type: Type of error that occurred
        error_message: Error message
        
    Returns:
        Fallback response dictionary
    """
    fallback_responses = {
        "safety_filter": {
            "is_vulnerable": False,
            "vulnerability_type": "unknown",
            "severity": "LOW",
            "confidence": 0.0,
            "description": "Analysis blocked by safety filters",
            "reasoning": "Content was blocked due to safety filter restrictions"
        },
        "json_parse": {
            "is_vulnerable": False,
            "vulnerability_type": "parse_error",
            "severity": "LOW",
            "confidence": 0.0,
            "description": "Failed to parse LLM response",
            "reasoning": "Could not parse the response from the language model"
        },
        "response_error": {
            "is_vulnerable": False,
            "vulnerability_type": "response_error",
            "severity": "LOW",
            "confidence": 0.0,
            "description": "Error accessing LLM response",
            "reasoning": "Could not access the response from the language model"
        },
        "unknown": {
            "is_vulnerable": False,
            "vulnerability_type": "unknown",
            "severity": "LOW",
            "confidence": 0.0,
            "description": "Unknown error during analysis",
            "reasoning": "An unknown error occurred during vulnerability analysis"
        }
    }
    
    response = fallback_responses.get(error_type, fallback_responses["unknown"]).copy()
    response["error_message"] = error_message
    return response


def handle_llm_response_error(response: Any, error: Exception) -> Dict[str, Any]:
    """
    Handle errors when processing LLM responses.
    
    Args:
        response: LLM response object (may be None)
        error: Exception that occurred
        
    Returns:
        Appropriate fallback response
    """
    error_msg = str(error).lower()
    
    if "cannot get the response text" in error_msg or "safety filter" in error_msg:
        logger.warning("Response blocked by safety filters")
        return create_fallback_response("safety_filter", str(error))
    elif "json" in error_msg or "parse" in error_msg:
        logger.warning("JSON parsing error")
        return create_fallback_response("json_parse", str(error))
    elif response is None:
        logger.warning("No response received")
        return create_fallback_response("response_error", "No response received")
    else:
        logger.warning(f"Unknown error: {error}")
        return create_fallback_response("unknown", str(error))


def robust_llm_call(llm_client, messages, **kwargs) -> tuple[Optional[str], Optional[Exception]]:
    """
    Make a robust LLM call with comprehensive error handling.
    
    Args:
        llm_client: LLM client instance
        messages: Messages to send
        **kwargs: Additional arguments for the LLM call
        
    Returns:
        Tuple of (response_text, error). One will be None.
    """
    try:
        if hasattr(llm_client, 'generate'):
            response = llm_client.generate(messages, **kwargs)
        elif hasattr(llm_client, 'generate_text'):
            # Convert messages to text if needed
            if isinstance(messages, list) and len(messages) > 0:
                if isinstance(messages[0], dict) and 'content' in messages[0]:
                    text = messages[0]['content']
                else:
                    text = str(messages[0])
            else:
                text = str(messages)
            response = llm_client.generate_text(text, **kwargs)
        else:
            return None, Exception("LLM client does not have generate or generate_text method")
        
        # Try to extract text safely
        response_text = safe_get_response_text(response)
        if response_text is None:
            return None, Exception("Could not extract text from response")
        
        return response_text, None
        
    except Exception as e:
        return None, e
