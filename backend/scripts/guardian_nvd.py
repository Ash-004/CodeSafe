import os
import sys
import json
import requests
import textwrap
import time
import argparse
from collections import defaultdict
from pathlib import Path

# --- Graceful Library Imports ---
try:
    from packaging.version import parse as parse_version
    from importlib.metadata import version, PackageNotFoundError
    from stdlib_list import stdlib_list
    from langchain.docstore.document import Document
    from langchain.text_splitter import RecursiveCharacterTextSplitter
    from langchain_community.vectorstores import Chroma
    from langchain_google_genai import GoogleGenerativeAIEmbeddings, ChatGoogleGenerativeAI
    from langchain.prompts import PromptTemplate
    from langchain.chains import RetrievalQA
    from google.api_core import exceptions as google_exceptions
except ImportError as e:
    print(f"[i] Missing dependency: {e}")
    print("    Install with: pip install packaging langchain langchain-google-genai chromadb stdlib-list")
    sys.exit(1)

# ==============================================================================
#                           HELPER & CONFIGURATION
# ==============================================================================

def get_package_version(package_name: str) -> str:
    """Safely gets the installed version of a package."""
    try: return version(package_name)
    except PackageNotFoundError: return "Not Found"

def calculate_risk_score(cve_item: dict, package_usage: list) -> dict:
    """Calculate a risk score based on CVE severity and usage patterns."""
    cvss_v3_metrics = next(iter(cve_item.get('metrics', {}).get('cvssMetricV31', [])), None)
    base_score = cvss_v3_metrics['cvssData']['baseScore'] if cvss_v3_metrics else 0
    
    # Enhanced risk calculation
    usage_risk = min(len(package_usage) * 0.1, 2.0)  # More usage = higher risk
    network_risk = 2.0 if any('request' in func or 'http' in func or 'url' in func for func in package_usage) else 0
    file_risk = 1.5 if any('file' in func or 'path' in func or 'open' in func for func in package_usage) else 0
    
    total_risk = base_score + usage_risk + network_risk + file_risk
    
    return {
        'cvss_score': base_score,
        'usage_risk': usage_risk,
        'network_risk': network_risk,
        'file_risk': file_risk,
        'total_risk': min(total_risk, 10.0),
        'risk_level': 'CRITICAL' if total_risk > 8 else 'HIGH' if total_risk > 6 else 'MEDIUM' if total_risk > 4 else 'LOW'
    }

# ==============================================================================
#                           STEP 1: DISCOVER DEPENDENCIES
# ==============================================================================

def extract_dependencies_from_jarvis(jarvis_file: str, project_name: str) -> dict:
    """Discovers and maps third-party dependencies from JARVIS call graph."""
    print(f"[*] STEP 1: Discovering dependency usage patterns from '{jarvis_file}'...")
    
    try:
        with open(jarvis_file, 'r') as f: call_graph = json.load(f)
    except FileNotFoundError:
        print(f"  [!] The file '{jarvis_file}' was not found. Please ensure JARVIS has been run."); return None
    
    py_version = f"{sys.version_info.major}.{sys.version_info.minor}"
    filter_list = set(stdlib_list(py_version)) | set(dir(__builtins__))
    blocklist = {'append', 'clear', 'copy', 'extend', 'index', 'insert', 'pop', 'remove', 'reverse', 'sort', 'get', 'items', 'keys', 'values', 'update', 'main'}
    filter_list.update(blocklist)
    
    deps = defaultdict(set)
    for callee_list in call_graph.values():
        for callee in callee_list:
            if isinstance(callee, str):
                top_level = callee.split('.')[0]
                if top_level and top_level != project_name and top_level not in filter_list and not top_level.startswith('_'):
                    deps[top_level].add(callee)
    
    structured_deps = {pkg: sorted(list(methods)) for pkg, methods in deps.items()}
    print(f"  [✓] Discovered {len(structured_deps)} third-party packages with usage patterns!")
    return structured_deps

# ==============================================================================
#           STEP 2: RESEARCH KNOWLEDGE BASE FROM NVD API
# ==============================================================================

def build_nvd_knowledge_base(packages: list, cache_file: str, api_key: str) -> dict:
    """Builds a comprehensive CVE knowledge base from NVD API."""
    print(f"[*] STEP 2: Building security knowledge base from NVD API...")
    
    cache_path = Path(cache_file)
    try:
        cve_kb = json.loads(cache_path.read_text()) if cache_path.exists() else {}
        print("  [i] Loading existing research data from cache.")
    except (json.JSONDecodeError, IOError):
        cve_kb = {}

    headers = {'apiKey': api_key} if api_key else {}
    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    for package in packages:
        if package in cve_kb:
            continue
        
        print(f"  [*] Researching security data for '{package}'...")
        params = {'keywordSearch': package, 'resultsPerPage': 20}
        try:
            response = requests.get(base_url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()
            if vulns := data.get("vulnerabilities"):
                print(f"    [+] Found {len(vulns)} security records for '{package}'")
                cve_kb[package] = vulns
            else:
                cve_kb[package] = []
        except requests.exceptions.RequestException as e:
            print(f"    [i] Could not research '{package}': {e}")
        
        time.sleep(6 if not api_key else 1)
        
    cache_path.write_text(json.dumps(cve_kb, indent=2))
    print("  [✓] Security knowledge base ready for analysis!")
    return cve_kb

# ==============================================================================
#                  STEP 3: ENHANCED LLM ANALYSIS WITH BETTER PROMPTS
# ==============================================================================

def analyze_dependencies_with_enhanced_llm(project_usage: dict, cve_kb: dict):
    """Showcase advanced LLM security analysis with enhanced prompts."""
    print("\n[*] STEP 3: Initializing Enhanced LLM Security Analysis...")
    
    # 3.1: Prepare enriched documents
    all_docs = []
    package_risk_profiles = {}
    
    for pkg, cves in cve_kb.items():
        package_usage = project_usage.get(pkg, [])
        
        if not cves:
            # Even without CVEs, create risk profile based on usage patterns
            risk_analysis = {
                'total_risk': min(len(package_usage) * 0.5, 5.0),
                'risk_level': 'MEDIUM' if len(package_usage) > 10 else 'LOW',
                'usage_patterns': package_usage
            }
            package_risk_profiles[pkg] = risk_analysis
            
            # Create document for packages without CVEs
            content = (f"Package: {pkg}\n"
                      f"Status: No known CVEs found\n"
                      f"Usage Patterns: {len(package_usage)} functions called\n"
                      f"Key Functions: {', '.join(package_usage[:5])}\n"
                      f"Risk Assessment: Depends on usage context and security practices\n"
                      f"Recommendation: Monitor for future vulnerabilities")
            all_docs.append(Document(page_content=content, metadata={"package_name": pkg, "status": "clean"}))
            continue
        
        # Process packages with CVEs
        for vuln_entry in cves:
            cve = vuln_entry.get('cve', {})
            cve_id = cve.get('id', 'N/A')
            description = next((d['value'] for d in cve.get('descriptions', []) if d['lang'] == 'en'), "No description available.")
            
            # Enhanced risk calculation
            risk_data = calculate_risk_score(cve, package_usage)
            
            cvss_v3_metrics = next(iter(cve.get('metrics', {}).get('cvssMetricV31', [])), None)
            weakness = next(iter(cve.get('weaknesses', [])), None)
            
            content = (f"Package: {pkg}\n"
                      f"CVE ID: {cve_id}\n"
                      f"Description: {description}\n"
                      f"CVSS Score: {cvss_v3_metrics['cvssData']['baseScore'] if cvss_v3_metrics else 'N/A'}\n"
                      f"Attack Vector: {cvss_v3_metrics['cvssData']['attackVector'] if cvss_v3_metrics else 'N/A'}\n"
                      f"Weakness Type: {weakness['description'][0]['value'] if weakness else 'N/A'}\n"
                      f"Project Usage: {', '.join(package_usage[:10])}\n"
                      f"Risk Level: {risk_data['risk_level']}\n"
                      f"Contextual Risk Score: {risk_data['total_risk']:.1f}/10.0")
            
            all_docs.append(Document(page_content=content, metadata={
                "package_name": pkg,
                "cve_id": cve_id,
                "risk_level": risk_data['risk_level'],
                "contextual_risk": risk_data['total_risk']
            }))
    
    if not all_docs:
        print("  [i] No security data found for analysis.")
        return
    
    # 3.2: Build enhanced RAG system
    chunked_docs = RecursiveCharacterTextSplitter(chunk_size=1500, chunk_overlap=150).split_documents(all_docs)
    print(f"  [+] Prepared {len(chunked_docs)} knowledge chunks for LLM analysis.")
    
    embeddings = GoogleGenerativeAIEmbeddings(model="models/embedding-001")
    vector_db = Chroma.from_documents(chunked_docs, embeddings)
    llm = ChatGoogleGenerativeAI(
        model="gemini-2.0-flash-lite", 
        temperature=0.3,
        streaming=False,  # Disable streaming to get complete responses
        verbose=False     # Reduce verbose output
    )
    retriever = vector_db.as_retriever(search_kwargs={"k": 6})
    
    # 3.3: Enhanced Security Intelligence Prompt
    enhanced_prompt = """You are an Expert Security Intelligence Analyst with deep expertise in vulnerability assessment and risk analysis.

**SECURITY CONTEXT:**
{context}

**ANALYSIS REQUEST:**
{question}

**PROVIDE COMPREHENSIVE SECURITY ANALYSIS:**

**🔍 SECURITY ASSESSMENT:**
[Classify as: CRITICAL ATTENTION NEEDED | SIGNIFICANT CONCERNS | MODERATE RISK | LOW RISK]

**📊 DETAILED FINDINGS:**
For each relevant security concern, provide:
• **Package:** [Name] | **Risk Level:** [CRITICAL/HIGH/MEDIUM/LOW]
• **Security Concern:** [Specific vulnerability or risk pattern identified]
• **Impact Analysis:** [What could happen if exploited in this project's context]
• **Usage Context:** [How the project's usage patterns relate to this risk]
• **Likelihood:** [High/Medium/Low based on actual usage patterns]

**🚨 CRITICAL INSIGHTS:**
[Highlight the most important security insights that developers should understand]

**🛡️ ACTIONABLE RECOMMENDATIONS:**
[Provide specific, actionable steps to address identified risks]

**🔮 PROACTIVE SECURITY CONSIDERATIONS:**
[Suggest additional security measures based on usage patterns, even for "clean" packages]

Be thorough but practical. Focus on real-world implications and actionable insights."""

    ENHANCED_PROMPT = PromptTemplate(template=enhanced_prompt, input_variables=["context", "question"])
    rag_chain = RetrievalQA.from_chain_type(
        llm=llm,
        chain_type="stuff",
        retriever=retriever,
        chain_type_kwargs={"prompt": ENHANCED_PROMPT},
        verbose=False,  # Disable verbose output
        return_source_documents=False  # Don't return source documents
    )
    
    print("  [✓] Enhanced LLM Security Analysis System Ready!")
    
    # 3.4: Main Analysis with Enhanced Prompts
    print("\n" + "="*70)
    print("🚀 ENHANCED LLM SECURITY INTELLIGENCE ANALYSIS")
    print("="*70)
    
    # Overall project analysis
    all_packages = list(project_usage.keys())
    total_functions = sum(len(funcs) for funcs in project_usage.values())
    
    print(f"📋 PROJECT OVERVIEW:")
    print(f"   • {len(all_packages)} third-party packages analyzed")
    print(f"   • {total_functions} total function calls detected")
    print(f"   • Comprehensive security intelligence analysis in progress...\n")
    
    # Enhanced project-wide analysis
    comprehensive_question = f"""
    Analyze the complete security posture of this project with {len(all_packages)} packages: {', '.join(all_packages)}.
    
    Key usage patterns detected:
    {dict(list(project_usage.items())[:3])}
    
    Provide a comprehensive security intelligence report that identifies:
    1. Most critical security concerns requiring immediate attention
    2. Contextual risks based on how packages are actually used
    3. Hidden security implications that might not be obvious
    4. Proactive security recommendations for robust defense
    
    Focus on actionable insights and real-world security implications.
    """
    
    try:
        print("🤖 COMPREHENSIVE SECURITY INTELLIGENCE REPORT")
        print("-" * 50)
        
        # Get complete response before printing
        try:
            response = rag_chain.invoke(comprehensive_question)
            comprehensive_report = response.get('result', 'No analysis available')
            
            # Print the entire report at once for instant display
            print("=" * 70)
            print("🚀 ENHANCED GUARDIAN NVD - LLM SECURITY INTELLIGENCE")
            print(f"📋 Project: {args.project_name}")
            print("=" * 70)
            print(comprehensive_report)
            print("=" * 70)
            
        except Exception as llm_error:
            print(f"⚠️  LLM Analysis Error: {llm_error}")
            print("Continuing with basic analysis...")
            
            # Provide a basic fallback analysis
            basic_analysis = f"""
**🔍 SECURITY ASSESSMENT:** ATTENTION NEEDED

**📊 PACKAGE ANALYSIS:**
Analyzed {len(all_packages)} dependencies: {', '.join(all_packages[:5])}{'...' if len(all_packages) > 5 else ''}

**🚨 KEY RECOMMENDATIONS:**
1. **Keep dependencies updated** - Ensure all packages are using the latest stable versions
2. **Monitor for vulnerabilities** - Set up automated scanning for new CVEs
3. **Review usage patterns** - Audit how third-party packages are being used
4. **Implement security practices** - Use virtual environments and dependency pinning

**🛡️ NEXT STEPS:**
• Review each dependency for known vulnerabilities
• Implement dependency scanning in CI/CD pipeline
• Consider using tools like Safety, Bandit, or Snyk
• Regular security audits and updates
            """
            print(basic_analysis)
        
        print("\n")  # Add spacing after complete report
        
        # Individual package deep-dive for high-risk items
        print("\n" + "="*70)
        print("🔍 DETAILED PACKAGE-LEVEL ANALYSIS")
        print("="*70)
        
        analyzed_packages = 0
        for pkg, usage in project_usage.items():
            if len(usage) > 5:  # Focus on heavily used packages
                print(f"\n📦 DEEP DIVE: {pkg.upper()}")
                print("-" * 40)
                
                pkg_question = f"""
                Provide an in-depth security analysis for package '{pkg}' with the following usage:
                Functions called: {usage[:10]}
                
                Analyze:
                1. Security risks specific to these usage patterns
                2. Attack vectors that could exploit this usage
                3. Best practices for secure implementation
                4. Monitoring and detection recommendations
                
                Be specific about how the actual usage patterns affect security posture.
                """
                
                try:
                    response = rag_chain.invoke(pkg_question)
                    pkg_report = response.get('result', 'No analysis available')
                    print(pkg_report)
                    analyzed_packages += 1
                except Exception as pkg_error:
                    print(f"⚠️  Analysis temporarily unavailable for {pkg}: {pkg_error}")
                
                print("\n")  # Add spacing after each package report
                
                # Limit to prevent too many API calls
                if analyzed_packages >= 5:
                    remaining_packages = len([p for p, u in project_usage.items() if len(u) > 5]) - analyzed_packages
                    if remaining_packages > 0:
                        print(f"\n📝 Note: {remaining_packages} additional packages with significant usage patterns were found.")
                        print("   Run analysis again for detailed reports on remaining packages.")
                    break
        
    except Exception as e:
        print(f"Analysis error: {e}")
    
    print("\n" + "="*70)
    print("✅ ENHANCED LLM SECURITY ANALYSIS COMPLETE")
    print("="*70)

# ==============================================================================
#                                 MAIN EXECUTION
# ==============================================================================
def main():
    """Main orchestration for enhanced LLM security analysis."""
    parser = argparse.ArgumentParser(description="Guardian NVD Edition: Enhanced LLM Security Analysis Showcase")
    parser.add_argument("--project-name", required=True, help="Name of the project being analyzed (e.g., vulnerable_app)")
    parser.add_argument("--jarvis-file", required=True, help="Path to the JARVIS call graph JSON file")
    parser.add_argument("--cache-file", default="nvd_cve_cache.json", help="Path to the NVD cache file")
    
    args = parser.parse_args()

    # --- Configuration ---
    GOOGLE_API_KEY = os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY")
    NVD_API_KEY = os.environ.get("NVD_API_KEY") or os.environ.get("NVPC_API_KEY")
    
    if not GOOGLE_API_KEY:
        print("[!] Setup needed: Please set GOOGLE_API_KEY or GEMINI_API_KEY environment variable.")
        return

    print("="*70)
    print("🚀 ENHANCED GUARDIAN NVD - LLM SECURITY INTELLIGENCE")
    print(f"📋 Project: {args.project_name}")
    print("="*70)

    # STEP 1: Discovery
    project_usage = extract_dependencies_from_jarvis(args.jarvis_file, args.project_name)
    if not project_usage:
        print("[i] Ready to analyze! Please ensure a valid call graph was generated.")
        return

    # STEP 2: Research
    cve_kb = build_nvd_knowledge_base(list(project_usage.keys()), args.cache_file, NVD_API_KEY)
    
    # STEP 3: Enhanced LLM Analysis
    analyze_dependencies_with_enhanced_llm(project_usage, cve_kb)
    
    print("\n🎉 ENHANCED LLM SECURITY ANALYSIS COMPLETE!")
    print("   Demonstrates advanced prompt engineering and RAG capabilities")
    print("   for comprehensive security intelligence analysis.")

if __name__ == "__main__":
    main() 