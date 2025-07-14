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
    
    # Initialize the LLM client
    try:
        # The new gcloud account and project details
        project_id = "qwiklabs-gcp-01-29ad244c7a8e"
        location = "us-west4"
        
        # Initialize without the hardcoded credentials file
        llm_client = VertexAIClient(
            project_id=project_id,
            location=location,
            model_name="gemini-2.5-flash"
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
    # Run analysis to obtain individual hypotheses (as dictionaries)
    hypotheses = agent_manager.analyze_taint_flows(taint_flows)

    # Build a richer results structure with an overall summary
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

    return results

def main():
    """Main function to run the analysis."""
    parser = argparse.ArgumentParser(description="Analyze a Django callgraph for vulnerabilities.")
    parser.add_argument('--callgraph', required=True, help='Path to callgraph JSON file')
    parser.add_argument('--max-flows', type=int, help='Maximum number of taint flows to analyze')
    parser.add_argument('--project-id', default="qwiklabs-gcp-00-7fa6831ff65d", help='Google Cloud project ID')
    parser.add_argument('--location', default="us-east4", help='Google Cloud location for Vertex AI')
    parser.add_argument('--model-name', default="gemini-2.5-flash", help='Model name for Vertex AI')
    parser.add_argument("--credentials-file", type=str, default=None, help="Path to Google Cloud credentials file")
    
    args = parser.parse_args()
    
    # Load the callgraph data
    try:
        with open(args.callgraph, 'r') as f:
            callgraph_data = json.load(f)
        logger.info(f"Loaded callgraph from {args.callgraph}")
    except Exception as e:
        logger.error(f"Failed to load callgraph file: {e}")
        return

    # Initialize Vertex AI client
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

    # Analyze the taint flows
    logger.info(f"Starting analysis of all {len(taint_flows)} taint flows...")
    # Run analysis to obtain individual hypotheses (as dictionaries)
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