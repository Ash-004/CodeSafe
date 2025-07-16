#!/usr/bin/env python3
"""
Django Callgraph Analysis Script

This script analyzes the Django callgraph using the multi-agent vulnerability detection system.
"""

import os
import sys
import json
import logging
import argparse
import asyncio
from pathlib import Path
from typing import Dict, List, Any, Optional
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# Add the project root to the Python path
sys.path.append(os.path.abspath(os.path.dirname(__file__)))

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('django_callgraph_analysis.log', mode='w')  # Write to log file
    ]
)
logger = logging.getLogger(__name__)

# Import after logging configuration
from backend.llm.agents.agent_manager import AgentManager
from backend.llm.agents.callgraph_client import CallGraphClient
from backend.llm.vertex_client import VertexAIClient

def load_callgraph(file_path: str) -> Dict[str, Any]:
    """
    Load callgraph from a JSON file.
    
    Args:
        file_path: Path to the callgraph JSON file
        
    Returns:
        Callgraph data
    """
    try:
        with open(file_path, 'r') as f:
            callgraph = json.load(f)
        logger.info(f"Loaded callgraph from {file_path}")
        return callgraph
    except Exception as e:
        logger.error(f"Failed to load callgraph: {e}")
        raise

def analyze_callgraph(callgraph: Dict[str, Any], max_flows: Optional[int] = None) -> List[Dict[str, Any]]:
    """
    Analyze the callgraph to identify and analyze taint flows.
    """
    logger.info("Analyzing callgraph...")
    
    # Initialize the LLM client with environment credentials
    try:
        project_id = os.environ.get("GOOGLE_CLOUD_PROJECT_ID", "your-project-id")
        location = os.environ.get("GOOGLE_CLOUD_LOCATION", "us-east4")
        credentials_file = os.environ.get("GOOGLE_CLOUD_CREDENTIALS_FILE")
        
        llm_client = VertexAIClient(
            project_id=project_id,
            location=location,
            model_name="gemini-2.5-flash",
            credentials_file=credentials_file
        )
    except Exception as e:
        logger.error(f"Failed to initialize Vertex AI client: {e}")
        return []

    # Initialize the callgraph client
    callgraph_client = CallGraphClient(callgraph_data=callgraph)
    
    # Initialize agent manager
    agent_manager = AgentManager(llm_client=llm_client, callgraph_client=callgraph_client)
    
    # Get taint flows from the callgraph
    taint_flows = callgraph_client.get_taint_flows()
    
    if max_flows is not None:
        taint_flows = taint_flows[:max_flows]
    
    # Analyze taint flows
    logger.info(f"Starting analysis of all {len(taint_flows)} taint flows...")
    try:
        # Run analysis to obtain individual hypotheses (as dictionaries)
        agent_manager.analyze_taint_flows(taint_flows)
        logger.info("Taint flow analysis completed successfully")
        
        # Get hypotheses from knowledge repository
        all_hypotheses = agent_manager.knowledge_repository.get_all_hypotheses()
        logger.info(f"Retrieved {len(all_hypotheses)} hypotheses from knowledge repository")
        
        # Run specialized agent analysis tasks on the generated hypotheses
        if all_hypotheses:
            logger.info(f"Running specialized agent analysis on {len(all_hypotheses)} hypotheses...")
            agent_manager._run_analysis_tasks(all_hypotheses)
            
            # Validate vulnerabilities using exploit simulator and MCTS
            logger.info(f"Validating {len(all_hypotheses)} vulnerabilities...")
            agent_manager._validate_vulnerabilities(all_hypotheses)
        else:
            logger.warning("No hypotheses found in knowledge repository - skipping agent orchestration")
    except Exception as e:
        logger.error(f"Error during analysis workflow: {e}", exc_info=True)
    
    # Build a richer results structure with an overall summary
    summary = agent_manager.knowledge_repository.get_summary()
    all_hypotheses = agent_manager.knowledge_repository.get_all_hypotheses()
    results = {
        "hypotheses": all_hypotheses,
        "summary": summary,
    }

    # Save results to file in a consistent location (project root)
    output_path = Path(__file__).resolve().parent / 'django_analysis_results.json'
    with open(output_path, 'w') as f:
        json.dump(results, f, indent=2)
    logger.info(f"Analysis results saved to {output_path}")

    return results

def main():
    """Main function to run the analysis."""
    parser = argparse.ArgumentParser(description="Analyze a Django callgraph for vulnerabilities.")
    parser.add_argument('--callgraph', required=True, help='Path to callgraph JSON file')
    parser.add_argument('--max-flows', type=int, help='Maximum number of taint flows to analyze')
    parser.add_argument('--project-id', default=os.environ.get("GOOGLE_CLOUD_PROJECT_ID", "your-project-id"), help='Google Cloud project ID')
    parser.add_argument('--location', default=os.environ.get("GOOGLE_CLOUD_LOCATION", "us-east4"), help='Google Cloud location for Vertex AI')
    parser.add_argument('--model-name', default="gemini-2.5-flash", help='Model name for Vertex AI')
    parser.add_argument("--credentials-file", type=str, default=os.environ.get("GOOGLE_CLOUD_CREDENTIALS_FILE"), help="Path to Google Cloud credentials file")
    
    args = parser.parse_args()
    
    # Load the callgraph data
    try:
        with open(args.callgraph, 'r') as f:
            callgraph_data = json.load(f)
        logger.info(f"Loaded callgraph from {args.callgraph}")
    except Exception as e:
        logger.error(f"Failed to load callgraph file: {e}")
        return

    # Initialize Vertex AI client with environment credentials
    vertex_ai_client = VertexAIClient(
        project_id=args.project_id,
        location=args.location, 
        model_name=args.model_name,
        credentials_file=args.credentials_file
    )

    # Initialize the callgraph client
    callgraph_client = CallGraphClient(callgraph_data=callgraph_data)
    
    # Initialize agent manager
    agent_manager = AgentManager(llm_client=vertex_ai_client, callgraph_client=callgraph_client)
    
    # Get taint flows from the callgraph
    taint_flows = callgraph_client.get_taint_flows()
    
    if args.max_flows is not None:
        taint_flows = taint_flows[:args.max_flows]

    # Analyze the taint flows with async optimization for better performance
    logger.info(f"Starting analysis of all {len(taint_flows)} taint flows...")
    
    # Check if async analysis is available and should be used
    use_async = len(taint_flows) > 3  # Use async for more than 3 flows for better performance
    
    if use_async:
        try:
            # Use async analysis for better performance with multiple flows
            logger.info("Using async analysis for enhanced performance")
            hypotheses = asyncio.run(agent_manager.analyze_taint_flows_async(taint_flows))
        except Exception as e:
            logger.warning(f"Async analysis failed, falling back to sync: {e}")
            hypotheses = agent_manager.analyze_taint_flows(taint_flows)
    else:
        # Use sync analysis for small numbers of flows
        hypotheses = agent_manager.analyze_taint_flows(taint_flows)

    # Build richer results structure with overall summary
    summary = agent_manager.knowledge_repository.get_summary()
    results = {
        "hypotheses": hypotheses,
        "summary": summary,
    }

    # Save results to file in a consistent location (project root)
    output_path = Path(__file__).resolve().parent / 'django_analysis_results.json'
    with open(output_path, 'w') as f:
        json.dump(results, f, indent=2)

    logger.info(f"Analysis results saved to {output_path}")

if __name__ == "__main__":
    main() 