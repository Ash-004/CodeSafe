"""
OWASP Scanner Module

This module implements a scanner for OWASP Testing Guide test cases.
It integrates with the existing scanner framework to provide OWASP-based security testing.
"""

import os
import json
import logging
from typing import Dict, List, Any, Optional, Union, Tuple
from pathlib import Path

from backend.llm.owasp import OWASPManager, setup_owasp_manager
from backend.llm.prompts.owasp_prompts import generate_owasp_analysis_prompt

logger = logging.getLogger(__name__)

try:
    # Import LLM analyzer if available
    from backend.llm.llm_analyzer import LLMAnalyzer
except ImportError:
    logger.warning("LLMAnalyzer not available, using minimal implementation")
    # Minimal implementation for when LLMAnalyzer is not available
    class LLMAnalyzer:
        def analyze(self, *args, **kwargs):
            return {"error": "LLMAnalyzer not available"}


class OWASPScanner:
    """Scanner for OWASP Testing Guide test cases."""
    
    def __init__(self, data_dir: str, llm_analyzer: Optional[LLMAnalyzer] = None):
        """
        Initialize the OWASP scanner.
        
        Args:
            data_dir: Base directory for OWASP data
            llm_analyzer: LLM analyzer instance (optional)
        """
        self.data_dir = Path(data_dir)
        self.owasp_manager = setup_owasp_manager(str(self.data_dir))
        
        if not self.owasp_manager:
            raise RuntimeError("Failed to initialize OWASP manager")
            
        self.llm_analyzer = llm_analyzer or LLMAnalyzer()
        
        # Test case priorities by risk level
        self.risk_priorities = {
            "high": 0,
            "medium": 1,
            "low": 2,
            "unknown": 3
        }
    
    def get_test_cases_by_category(self, category: str) -> List[Dict[str, Any]]:
        """
        Get test cases for a specific category.
        
        Args:
            category: OWASP category (e.g., AUTHN, AUTHZ, INPVAL)
            
        Returns:
            List of test cases
        """
        if not self.owasp_manager:
            return []
            
        return self.owasp_manager.get_test_cases_by_category(category)
    
    def get_test_cases_by_vulnerability(self, vulnerability_type: str, k: int = 5) -> List[Dict[str, Any]]:
        """
        Get test cases for a specific vulnerability type.
        
        Args:
            vulnerability_type: Type of vulnerability
            k: Number of results to return
            
        Returns:
            List of test cases
        """
        if not self.owasp_manager or not self.owasp_manager.query_engine:
            return []
            
        return self.owasp_manager.query_engine.query_by_vulnerability_type(vulnerability_type, k)
    
    def analyze_code_with_test_case(self, code: str, test_id: str, context: str = "") -> Dict[str, Any]:
        """
        Analyze code with a specific OWASP test case.
        
        Args:
            code: Code to analyze
            test_id: OWASP test ID
            context: Additional context information
            
        Returns:
            Analysis results
        """
        if not self.owasp_manager:
            return {"error": "OWASP manager not initialized"}
            
        # Get the test case
        test_case = self.owasp_manager.get_test_case(test_id)
        if not test_case:
            return {"error": f"Test case not found: {test_id}"}
            
        # Get related test cases
        related_test_cases = []
        if self.owasp_manager.query_engine:
            related_test_cases = self.owasp_manager.query_engine.get_related_test_cases(test_id, k=2)
            
        # Combine test cases
        test_cases = [test_case] + related_test_cases
            
        # Generate prompt
        prompt = generate_owasp_analysis_prompt(
            code=code,
            context=context,
            test_cases=test_cases,
            vulnerability_type=test_case.get("category", "")
        )
        
        # Analyze with LLM
        analysis_result = self.llm_analyzer.analyze(prompt)
        
        # Add metadata
        analysis_result["test_id"] = test_id
        analysis_result["test_title"] = test_case.get("title", "")
        analysis_result["test_category"] = test_case.get("category", "")
        analysis_result["test_risk_level"] = test_case.get("risk_level", "unknown")
        
        return analysis_result
    
    def analyze_code_by_category(self, code: str, category: str, context: str = "") -> List[Dict[str, Any]]:
        """
        Analyze code for vulnerabilities in a specific category.
        
        Args:
            code: Code to analyze
            category: OWASP category
            context: Additional context information
            
        Returns:
            List of analysis results
        """
        # Get test cases for the category
        test_cases = self.get_test_cases_by_category(category)
        if not test_cases:
            return [{"error": f"No test cases found for category: {category}"}]
            
        # Sort test cases by risk level (high to low)
        test_cases.sort(key=lambda tc: self.risk_priorities.get(tc.get("risk_level", "unknown"), 3))
        
        # Limit to top 3 test cases to avoid excessive API calls
        top_test_cases = test_cases[:3]
        
        results = []
        for tc in top_test_cases:
            test_id = tc.get("test_id")
            if test_id:
                result = self.analyze_code_with_test_case(code, test_id, context)
                results.append(result)
                
        return results
    
    def analyze_code_by_vulnerability(self, code: str, vulnerability_type: str, context: str = "") -> List[Dict[str, Any]]:
        """
        Analyze code for a specific vulnerability type.
        
        Args:
            code: Code to analyze
            vulnerability_type: Type of vulnerability
            context: Additional context information
            
        Returns:
            List of analysis results
        """
        # Get test cases for the vulnerability type
        test_cases = self.get_test_cases_by_vulnerability(vulnerability_type)
        if not test_cases:
            return [{"error": f"No test cases found for vulnerability type: {vulnerability_type}"}]
            
        # Sort test cases by relevance score
        test_cases.sort(key=lambda tc: tc.get("relevance_score", 0), reverse=True)
        
        # Limit to top 3 test cases
        top_test_cases = test_cases[:3]
        
        results = []
        for tc in top_test_cases:
            test_id = tc.get("test_id")
            if test_id:
                result = self.analyze_code_with_test_case(code, test_id, context)
                results.append(result)
                
        return results
    
    def generate_testing_checklist(self, category: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Generate a testing checklist based on OWASP test cases.
        
        Args:
            category: Optional category to filter by
            
        Returns:
            List of test cases formatted as checklist items
        """
        if not self.owasp_manager:
            return []
            
        return self.owasp_manager.generate_testing_checklist(category)
    
    def scan_file(self, file_path: str, categories: Optional[List[str]] = None) -> Dict[str, Any]:
        """
        Scan a file for OWASP vulnerabilities.
        
        Args:
            file_path: Path to the file to scan
            categories: Optional list of categories to scan for
            
        Returns:
            Scan results
        """
        try:
            # Read the file
            with open(file_path, 'r', encoding='utf-8') as f:
                code = f.read()
                
            # Get file context
            file_name = os.path.basename(file_path)
            file_ext = os.path.splitext(file_name)[1]
            context = f"File: {file_name}\nType: {file_ext}"
            
            results = []
            
            # If categories specified, scan for each category
            if categories:
                for category in categories:
                    category_results = self.analyze_code_by_category(code, category, context)
                    results.extend(category_results)
            else:
                # Determine categories based on file extension
                if file_ext in ['.php', '.py', '.rb', '.js', '.ts']:
                    # For server-side code, focus on injection and authentication
                    categories = ['INPVAL', 'AUTHN', 'AUTHZ']
                elif file_ext in ['.html', '.jsx', '.tsx', '.vue']:
                    # For client-side code, focus on XSS and CSRF
                    categories = ['INPVAL', 'SESS']
                elif file_ext in ['.xml', '.json', '.yaml', '.conf']:
                    # For configuration files, focus on security configuration
                    categories = ['CONFIG']
                else:
                    # Default categories
                    categories = ['INPVAL', 'AUTHN']
                    
                # Scan for determined categories
                for category in categories:
                    category_results = self.analyze_code_by_category(code, category, context)
                    results.extend(category_results)
            
            # Aggregate findings
            all_findings = []
            for result in results:
                findings = result.get("findings", [])
                all_findings.extend(findings)
                
            # Deduplicate findings
            unique_findings = []
            seen_titles = set()
            
            for finding in all_findings:
                title = finding.get("title", "")
                if title and title not in seen_titles:
                    seen_titles.add(title)
                    unique_findings.append(finding)
            
            return {
                "file": file_path,
                "findings": unique_findings,
                "summary": f"Found {len(unique_findings)} unique vulnerabilities in {file_path}"
            }
            
        except Exception as e:
            logger.error(f"Error scanning file {file_path}: {e}")
            return {
                "file": file_path,
                "error": str(e),
                "findings": []
            }
    
    def scan_files(self, file_paths: List[str], categories: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """
        Scan multiple files for OWASP vulnerabilities.
        
        Args:
            file_paths: List of file paths to scan
            categories: Optional list of categories to scan for
            
        Returns:
            List of scan results
        """
        results = []
        
        for file_path in file_paths:
            result = self.scan_file(file_path, categories)
            results.append(result)
            
        return results
    
    def close(self):
        """Close resources."""
        if self.owasp_manager:
            self.owasp_manager.close()


# Factory function to create OWASP scanner
def create_owasp_scanner(data_dir: str, llm_analyzer: Optional[LLMAnalyzer] = None) -> OWASPScanner:
    """
    Create an OWASP scanner.
    
    Args:
        data_dir: Base directory for OWASP data
        llm_analyzer: LLM analyzer instance (optional)
        
    Returns:
        OWASPScanner instance
    """
    return OWASPScanner(data_dir, llm_analyzer)


if __name__ == "__main__":
    import sys
    import argparse
    
    # Configure logging
    logging.basicConfig(level=logging.INFO)
    
    parser = argparse.ArgumentParser(description="OWASP Scanner")
    parser.add_argument("--data-dir", required=True, help="Base directory for OWASP data")
    parser.add_argument("--file", help="File to scan")
    parser.add_argument("--category", help="OWASP category to scan for")
    parser.add_argument("--vulnerability", help="Vulnerability type to scan for")
    parser.add_argument("--checklist", action="store_true", help="Generate testing checklist")
    
    args = parser.parse_args()
    
    try:
        scanner = create_owasp_scanner(args.data_dir)
        
        if args.checklist:
            # Generate testing checklist
            checklist = scanner.generate_testing_checklist(args.category)
            print(f"Generated checklist with {len(checklist)} items:")
            for i, item in enumerate(checklist):
                print(f"{i+1}. {item.get('test_id')}: {item.get('title')}")
                print(f"   Category: {item.get('category')}")
                print(f"   Risk Level: {item.get('risk_level')}")
                print()
                
        elif args.file and args.vulnerability:
            # Scan file for specific vulnerability
            with open(args.file, 'r', encoding='utf-8') as f:
                code = f.read()
                
            results = scanner.analyze_code_by_vulnerability(code, args.vulnerability)
            print(json.dumps(results, indent=2))
            
        elif args.file and args.category:
            # Scan file for specific category
            with open(args.file, 'r', encoding='utf-8') as f:
                code = f.read()
                
            results = scanner.analyze_code_by_category(code, args.category)
            print(json.dumps(results, indent=2))
            
        elif args.file:
            # Scan file with default settings
            result = scanner.scan_file(args.file)
            print(json.dumps(result, indent=2))
            
        else:
            print("No action specified. Use --file, --checklist, or --help for usage information.")
            
        scanner.close()
        
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)
