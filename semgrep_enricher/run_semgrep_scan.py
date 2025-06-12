#!/usr/bin/env python3
import subprocess
import json
import os
import sys

def run_semgrep_scan(target_dir, output_file):
    """
    Run semgrep scan on the target directory and save the results to a file
    """
    print(f"Scanning {target_dir} with semgrep...")
    
    try:
        # Find all Python files in the target directory
        find_cmd = f"find {target_dir} -name '*.py'"
        find_result = subprocess.run(find_cmd, shell=True, capture_output=True, text=True)
        
        if find_result.returncode != 0:
            print(f"Error finding Python files: {find_result.stderr}")
            return False
            
        python_files = find_result.stdout.strip().split('\n')
        if not python_files or python_files[0] == '':
            print("No Python files found to scan")
            return False
            
        print(f"Found {len(python_files)} Python files to scan")
        
        # Run semgrep on the Python files
        semgrep_cmd = ["semgrep", "scan", "--json", "--config", "r/all", "--metrics", "off"] + python_files
        semgrep_result = subprocess.run(semgrep_cmd, capture_output=True, text=True)
        
        if semgrep_result.returncode not in [0, 1]:  # semgrep returns 1 if findings are found
            print(f"Error running semgrep: {semgrep_result.stderr}")
            return False
        
        # Parse the JSON output
        try:
            semgrep_output = json.loads(semgrep_result.stdout)
        except json.JSONDecodeError:
            print(f"Error parsing semgrep output: {semgrep_result.stdout[:200]}...")
            return False
        
        # Save the results to a file
        with open(output_file, 'w') as f:
            json.dump(semgrep_output, f, indent=2)
            
        print(f"Semgrep scan completed. Found {len(semgrep_output.get('results', []))} findings.")
        print(f"Results saved to {output_file}")
        return True
        
    except Exception as e:
        print(f"Error running semgrep scan: {e}")
        return False

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python run_semgrep_scan.py <target_directory> <output_file>")
        sys.exit(1)
        
    target_dir = sys.argv[1]
    output_file = sys.argv[2]
    
    if not os.path.isdir(target_dir):
        print(f"Error: {target_dir} is not a directory")
        sys.exit(1)
        
    success = run_semgrep_scan(target_dir, output_file)
    sys.exit(0 if success else 1) 