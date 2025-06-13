# Django Vulnerability Analysis with Callgraph

This project demonstrates how to use callgraph analysis to identify and fix security vulnerabilities in a Django application.

## Components

1. **Callgraph Generator** (`backend/parser/callgraph.py`): 
   - A comprehensive tool that analyzes Python code to generate a callgraph
   - Detects function definitions, class hierarchies, and call relationships
   - Provides special handling for Django-specific features

2. **Enhanced Analysis Script** (`analyze_vulnerable_app.py`):
   - Uses the callgraph generator to analyze a Django application
   - Supplements the automated analysis with manual pattern detection for Django URLs and templates
   - Generates a JSON representation of the application's structure
   - Identifies relationships between views, templates, and models

3. **Security Analyzer** (`security_analysis.py`):
   - Scans the callgraph for common security vulnerabilities
   - Uses pattern matching and contextual analysis to find issues
   - Generates a detailed security report with severity ratings

4. **Patch Generator** (`generate_patches.py`):
   - Creates fixes for identified vulnerabilities
   - Generates a unified diff file with all required changes
   - Can apply patches directly to the codebase

## Enhanced Callgraph Analysis

The standard callgraph analysis is enhanced with manual pattern detection to find more Django-specific relationships:

1. **URL Pattern Detection**: 
   - Parses Django URL patterns from urls.py files
   - Matches URL patterns to view functions
   - Creates URL route nodes and links

2. **Template Detection**:
   - Finds all template files in the application
   - Identifies render() calls in view functions
   - Creates template nodes and links

3. **Graph Enhancement**:
   - Combines automated and manual analysis results
   - Resolves function names to fully qualified names
   - Creates additional nodes and links for URLs and templates

This enhanced approach significantly improves the completeness of the callgraph, capturing more of the application's structure and relationships.

## Vulnerabilities Detected

The security analyzer successfully identified the following vulnerabilities in the vulnerable-django-app:

### Critical Severity
1. **Command Injection** in `testconn` function:
   - User input is directly concatenated to a powershell command
   - Fixed by using argument lists and input sanitization

2. **SQL Injection** in `userlookup` function:
   - User input is concatenated into a raw SQL query
   - Fixed by using Django's ORM with parameterized queries

3. **Path Traversal / Arbitrary File Execution** in `filerunner` function:
   - User can specify any file path to be executed
   - Fixed by validating file paths and restricting to a specific directory

### High Severity
1. **Cross-Site Scripting (XSS)** in `guestbook` function:
   - User input is stored and displayed without sanitization
   - Fixed by escaping user input with Django's escape function

2. **Path Traversal** in `filerunner` function:
   - User input is used in file operations without validation
   - Fixed by validating file paths and using absolute paths

### Medium Severity
1. **CSRF** in `changepass` function:
   - Password change functionality lacks CSRF protection
   - Fixed by adding the csrf_protect decorator

## How to Use

1. **Generate enhanced callgraph for a Django application**:
   ```bash
   python analyze_vulnerable_app.py
   ```

2. **Analyze the callgraph for security vulnerabilities**:
   ```bash
   python security_analysis.py vulnerable_django_callgraph.json security_report.json
   ```

3. **Generate patches for the vulnerabilities**:
   ```bash
   python generate_patches.py security_report.json --output vulnerability_fixes.diff
   ```

4. **Apply the patches** (optional):
   ```bash
   python generate_patches.py security_report.json --apply
   ```

## Benefits of Enhanced Callgraph Analysis for Security

1. **Comprehensive View**: Provides a complete picture of the application structure
2. **Context Awareness**: Understands relationships between components
3. **Framework-Specific Analysis**: Tailors analysis to Django's patterns and conventions
4. **URL Route Coverage**: Identifies all URL routes and their associated views
5. **Template Relationship Mapping**: Tracks which templates are rendered by which views
6. **Automated Remediation**: Generates appropriate fixes for each vulnerability type
7. **Low False Positives**: Uses code context to reduce false alarms

## Future Improvements

1. Add support for more frameworks (Flask, FastAPI, etc.)
2. Integrate with LLM analysis for more sophisticated vulnerability detection
3. Implement dataflow analysis to track user input through the application
4. Add automated test generation to verify fixes
5. Create a web interface for visualization and interactive analysis
6. Improve URL pattern detection for more complex routing configurations
7. Add template content analysis to detect client-side vulnerabilities 