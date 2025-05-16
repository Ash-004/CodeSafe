#!/usr/bin/env python
"""
Example showing how to integrate the LLM analyzer with CodeSafe's scanning system.
"""

import os
import logging
import json
from dotenv import load_dotenv

# CodeSafe imports (would be your actual imports)
from ..scanners.scanner_registry import ScannerRegistry
from ..scanners.sast_scanner import SASTScanner
from ..core.scan_result import ScanResult
from ..core.vulnerability import Vulnerability

# LLM analyzer imports
from .llm_analyzer import LLMAnalyzer
from .models import LLMModel

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("llm_integration")

# Load environment variables
load_dotenv()

def create_llm_analyzer():
    """Create and configure an LLM analyzer instance."""
    # Get configuration from environment variables
    api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("ANTHROPIC_API_KEY")
    model_name = os.environ.get("LLM_MODEL")
    
    if not api_key:
        logger.warning("No LLM API key found. LLM analysis will be disabled.")
        return None
    
    # Create the analyzer
    analyzer = LLMAnalyzer(config={
        "llm_model": model_name,
        "llm_api_key": api_key
    })
    
    logger.info(f"LLM analyzer initialized with model: {model_name or 'default'}")
    return analyzer

def integrate_with_scanner_registry():
    """Example of integrating LLM analyzer with the scanner registry."""
    # Initialize the LLM analyzer
    llm_analyzer = create_llm_analyzer()
    
    # Get the scanner registry (this would be your actual registry)
    registry = ScannerRegistry()
    
    # Add a post-processing hook for SAST scanner
    def llm_post_process_hook(scan_result: ScanResult) -> ScanResult:
        """Post-process SAST scan results with LLM analysis."""
        if not llm_analyzer:
            logger.info("Skipping LLM analysis: No analyzer available")
            return scan_result
        
        # Extract technical findings for LLM analysis
        technical_findings = []
        for vuln in scan_result.vulnerabilities:
            technical_findings.append({
                'type': vuln.type,
                'file': vuln.file_path,
                'line': vuln.line_number,
                'severity': vuln.severity,
                'message': vuln.description
            })
        
        # Skip if no findings
        if not technical_findings:
            logger.info("No technical findings to analyze with LLM")
            return scan_result
        
        # Analyze with LLM
        logger.info(f"Analyzing {len(technical_findings)} findings with LLM")
        llm_analysis = llm_analyzer.analyze_vulnerabilities(technical_findings)
        
        # Enhance scan results with LLM insights
        scan_result.metadata['llm_analysis'] = llm_analysis
        
        # Update vulnerabilities with LLM insights
        for vuln in scan_result.vulnerabilities:
            # Find matching insight
            for insight in llm_analysis.get('insights', []):
                if (vuln.file_path == insight.get('file') and 
                    vuln.line_number == insight.get('line') and
                    vuln.type == insight.get('type')):
                    
                    # Add LLM insights to vulnerability
                    vuln.metadata['llm_true_positive'] = insight.get('llm_true_positive')
                    vuln.metadata['llm_exploitability'] = insight.get('llm_exploitability')
                    vuln.metadata['llm_business_impact'] = insight.get('llm_business_impact')
                    vuln.metadata['llm_priority'] = insight.get('llm_priority')
                    vuln.metadata['llm_recommendation'] = insight.get('llm_recommendation')
                    
                    # Update description if LLM provides better context
                    if insight.get('llm_business_impact'):
                        vuln.business_impact = insight.get('llm_business_impact')
                    
                    break
        
        # Add LLM summary to scan result
        scan_result.summary += "\n\n## LLM Analysis\n" + llm_analysis.get('summary', '')
        
        return scan_result
    
    # Register the post-processing hook with the SAST scanner
    sast_scanner = registry.get_scanner("sast")
    if sast_scanner:
        sast_scanner.register_post_process_hook(llm_post_process_hook)
        logger.info("Registered LLM post-processing hook with SAST scanner")
    
    return registry

def scan_with_llm_analysis(project_dir: str):
    """
    Example of scanning a project with LLM-enhanced analysis.
    
    Args:
        project_dir: Path to the project directory to scan
    """
    # Initialize the LLM analyzer
    llm_analyzer = create_llm_analyzer()
    if not llm_analyzer:
        logger.error("LLM analyzer initialization failed")
        return
    
    # Initialize a SAST scanner (this would be your actual scanner)
    sast_scanner = SASTScanner()
    
    # Run the SAST scan
    logger.info(f"Running SAST scan on {project_dir}")
    sast_result = sast_scanner.scan(project_dir)
    
    # Extract technical vulnerabilities
    technical_vulns = []
    for vuln in sast_result.vulnerabilities:
        technical_vulns.append({
            'type': vuln.type,
            'file': vuln.file_path,
            'line': vuln.line_number,
            'severity': vuln.severity,
            'message': vuln.description
        })
    
    # Run LLM analysis on technical findings
    if technical_vulns:
        logger.info(f"Analyzing {len(technical_vulns)} technical findings with LLM")
        llm_analysis = llm_analyzer.analyze_vulnerabilities(technical_vulns)
        
        # Log results
        logger.info(f"LLM Analysis completed: {len(llm_analysis.get('insights', []))} insights generated")
        logger.info(f"Summary: {llm_analysis.get('summary', '')[:200]}...")
        
        # Update scan result with LLM insights
        sast_result.metadata['llm_analysis'] = llm_analysis
    else:
        logger.info("No technical findings to analyze with LLM")
    
    # Scan for business logic vulnerabilities using LLM
    logger.info("Scanning for business logic vulnerabilities with LLM")
    business_logic_vulns = scan_for_business_logic_vulnerabilities(project_dir, llm_analyzer)
    
    # Add business logic findings to scan results
    for vuln in business_logic_vulns:
        sast_result.add_vulnerability(vuln)
    
    logger.info(f"Found {len(business_logic_vulns)} business logic vulnerabilities")
    
    return sast_result

def scan_for_business_logic_vulnerabilities(project_dir: str, llm_analyzer: LLMAnalyzer):
    """
    Scan for business logic vulnerabilities using LLM.
    
    Args:
        project_dir: Path to the project directory
        llm_analyzer: The LLM analyzer instance
        
    Returns:
        List of Vulnerability objects for business logic issues
    """
    business_logic_vulns = []
    
    # Get list of relevant files (this would be your actual logic)
    # For this example, we'll just scan a few Python files
    import glob
    python_files = glob.glob(f"{project_dir}/**/*.py", recursive=True)
    
    for file_path in python_files[:5]:  # Limit to 5 files for this example
        try:
            # Read file content
            with open(file_path, 'r', encoding='utf-8') as f:
                file_content = f.read()
            
            # Skip empty or very small files
            if len(file_content.strip()) < 50:
                continue
            
            # Analyze file for vulnerabilities
            logger.info(f"Analyzing file for business logic issues: {file_path}")
            findings = llm_analyzer.analyze_file(file_path, file_content)
            
            # Convert findings to Vulnerability objects
            for finding in findings:
                # Create vulnerability object (this would be your actual Vulnerability class)
                vuln = Vulnerability(
                    type=finding.get('type', 'Business Logic Issue'),
                    severity=finding.get('severity', 'MEDIUM'),
                    file_path=file_path,
                    line_number=finding.get('line', 1),
                    description=finding.get('attack_scenario', 'No description'),
                    confidence=finding.get('confidence', 0.5)
                )
                
                # Add any extra details to metadata
                vuln.metadata['llm_generated'] = True
                vuln.metadata['exploitable'] = finding.get('exploitable', False)
                
                business_logic_vulns.append(vuln)
            
        except Exception as e:
            logger.error(f"Error analyzing {file_path}: {e}")
    
    return business_logic_vulns

if __name__ == "__main__":
    # Example usage
    project_dir = os.environ.get("PROJECT_DIR", ".")
    scan_result = scan_with_llm_analysis(project_dir)
    
    # Print summary
    if scan_result:
        print(f"\nFound {len(scan_result.vulnerabilities)} vulnerabilities:")
        print(f"  Technical: {sum(1 for v in scan_result.vulnerabilities if not v.metadata.get('llm_generated', False))}")
        print(f"  Business Logic: {sum(1 for v in scan_result.vulnerabilities if v.metadata.get('llm_generated', True))}")
        print(f"\nSummary:\n{scan_result.summary}")
    
    # Or alternatively use the integrated registry approach
    registry = integrate_with_scanner_registry()
    # Then use the registry for scanning as you normally would 