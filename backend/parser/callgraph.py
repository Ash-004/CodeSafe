# --- Imports ---
import os
import ast
import json
import logging
import re
import shutil
import tempfile
import time
import asyncio
from functools import wraps
from typing import Dict, List, Set, Optional, Any, Union, Tuple

# Third-party imports (ensure these are installed: 'GitPython', 'fastapi', 'pydantic', 'google-generativeai')
from git import Repo
from fastapi import HTTPException
from pydantic import AnyUrl, BaseModel, Field

# --- Logging Configuration ---
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


# --- Pydantic Models for Settings (emulating the original setup) ---
class Settings(BaseModel):
    GEMINI_API_KEY: Optional[str] = Field(None, env="GEMINI_API_KEY")

# Instantiate settings - in a real app, this would come from a config file or environment
settings = Settings(GEMINI_API_KEY=os.environ.get("GEMINI_API_KEY"))

# --- Rate Limiting Decorator ---
def rate_limited(max_per_minute: int):
    """
    Decorator to rate-limit an async function.
    """
    if max_per_minute <= 0:
        actual_min_interval = 60.0
        logger.warning(f"rate_limited: max_per_minute was {max_per_minute}, defaulting to 1 call per minute.")
    else:
        actual_min_interval = 60.0 / max_per_minute
    
    last_called = 0

    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            nonlocal last_called
            
            elapsed = time.time() - last_called
            if elapsed < actual_min_interval:
                wait_time = actual_min_interval - elapsed
                logger.debug(f"Rate limiting active for {func.__name__}: waiting for {wait_time:.2f}s.")
                await asyncio.sleep(wait_time)
            
            last_called = time.time()
            return await func(*args, **kwargs)
        return wrapper
    return decorator


# --- Helper Classes for Code Analysis ---

class Scope:
    """Represents a lexical scope (module, class, function)."""
    def __init__(self, parent: Optional["Scope"] = None, name: str = "unknown", scope_type: str = "module"):
        self.parent = parent
        self.name = name
        self.scope_type = scope_type
        self.children: List[Scope] = []
        # Stores variables defined in this scope
        self.variables: Dict[str, str] = {}  # name -> type_hint as string

    def add_variable(self, name: str, type_hint: str):
        self.variables[name] = type_hint

    def find_variable_type(self, name: str) -> Optional[str]:
        """Looks up a variable's type in the current scope and its parents."""
        if name in self.variables:
            return self.variables[name]
        if self.parent:
            return self.parent.find_variable_type(name)
        return None

    def get_full_context(self) -> str:
        """Returns the fully qualified name of the current scope."""
        if self.parent and self.parent.scope_type != 'module':
            return f"{self.parent.get_full_context()}.{self.name}"
        return self.name

class ScopeManager:
    """Manages the scope stack during AST traversal."""
    def __init__(self):
        self.scope_stack: List[Scope] = []

    def enter_scope(self, name: str, scope_type: str):
        parent = self.scope_stack[-1] if self.scope_stack else None
        new_scope = Scope(parent, name, scope_type)
        self.scope_stack.append(new_scope)
        return new_scope

    def exit_scope(self):
        if self.scope_stack:
            self.scope_stack.pop()

    @property
    def current_scope(self) -> Optional[Scope]:
        return self.scope_stack[-1] if self.scope_stack else None

    def process_node(self, node: ast.AST):
        """A simple processor to find variable assignments."""
        if not self.current_scope:
            return
        
        # Simple type inference for assignments
        if isinstance(node, ast.Assign):
            value_type = "Any"
            if isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name):
                # This is an instantiation, e.g., `my_var = MyClass()`
                value_type = node.value.func.id
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.current_scope.add_variable(target.id, value_type)


class Definition:
    """Base class for a code definition (function or class)."""
    def __init__(self, name: str, fqn: str, node: ast.AST, file_path: str, module_name: str, docstring: str, source_code: str):
        self.name = name
        self.fqn = fqn  # Fully qualified name
        self.node = node
        self.file_path = file_path
        self.module_name = module_name
        self.docstring = docstring
        self.source_code = source_code

class FunctionDefinition(Definition):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.type = 'function' if not isinstance(self.node, ast.AsyncFunctionDef) else 'async_function'
        self.complexity = self._calculate_complexity(self.node)
        self.lineno = self.node.lineno

    def _calculate_complexity(self, node: ast.AST) -> int:
        complexity = 1
        for subnode in ast.walk(node):
            if isinstance(subnode, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.With, ast.AsyncWith)):
                complexity += 1
            elif isinstance(subnode, ast.BoolOp):
                complexity += len(subnode.values) - 1
            elif isinstance(subnode, ast.Try):
                complexity += len(subnode.handlers)
        return complexity

class ClassDefinition(Definition):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.type = 'class'
        self.methods: List[str] = []
        self.base_classes: List[str] = [
            ast.unparse(base) for base in self.node.bases
        ]
        self.lineno = self.node.lineno

class DefinitionManager:
    """Stores all found definitions (functions, classes) for easy lookup."""
    def __init__(self):
        self.functions: Dict[str, FunctionDefinition] = {}
        self.classes: Dict[str, ClassDefinition] = {}
        self.imports: Dict[str, Dict[str, str]] = {}  # module_name -> {alias: full_import_path}

    def add_function(self, func_def: FunctionDefinition):
        self.functions[func_def.fqn] = func_def

    def add_class(self, class_def: ClassDefinition):
        self.classes[class_def.fqn] = class_def

    def get_definition(self, fqn: str) -> Optional[Union[FunctionDefinition, ClassDefinition]]:
        return self.functions.get(fqn) or self.classes.get(fqn)


# --- The Main Callgraph Generator ---

class ComprehensiveCallgraphGenerator:
    """
    A comprehensive callgraph generator that performs multi-pass analysis
    for maximum accuracy and context awareness.
    """

    def __init__(self):
        self.repo_path: Optional[str] = None
        self.tmp_dir: Optional[str] = None
        self.cleanup_needed: bool = False

        # Analysis results
        self.nodes: List[Dict] = []
        self.links: List[Dict] = []
        self.definition_manager = DefinitionManager()
        self.scope_manager = ScopeManager()
        self.detected_framework: str = "generic"
        self.status_log: List[str] = []

        # Gemini LLM for enrichment
        self.model = None
        if settings.GEMINI_API_KEY:
            try:
                import google.generativeai as genai
                genai.configure(api_key=settings.GEMINI_API_KEY)
                self.model = genai.GenerativeModel("gemini-1.5-flash-latest")
                logger.info("Gemini model initialized successfully.")
            except ImportError:
                logger.warning("google.generativeai not installed. LLM features will be disabled.")
            except Exception as e:
                logger.error(f"Failed to initialize Gemini model: {e}")

    def is_valid_url(self, url: str) -> bool:
        """Checks if a string is a valid Git repository URL."""
        # A simple but effective check for common Git URL patterns
        return url.startswith(("http://", "https://", "git@", "ssh://")) and ".git" in url

    async def _clone_repository(self, repo_url: Union[str, AnyUrl], timeout: int) -> str:
        """Clones a git repository into a temporary directory."""
        repo_url_str = str(repo_url)
        self.status_log.append(f"Cloning repository: {repo_url_str}")
        
        safe_repo_name = "".join(c for c in os.path.basename(repo_url_str).replace('.git', '') if c.isalnum() or c in ('_', '-'))
        temp_dir = tempfile.mkdtemp(prefix=f"graphix_{safe_repo_name}_")
        
        try:
            logger.info(f"Cloning {repo_url_str} to {temp_dir}...")
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(
                None,
                lambda: Repo.clone_from(repo_url_str, temp_dir, depth=1, env={"GIT_TERMINAL_PROMPT": "0"})
            )
            logger.info("Repository cloned successfully.")
            self.status_log.append("Clone successful.")
            return temp_dir
        except Exception as e:
            self.status_log.append(f"Error cloning repository: {e}")
            logger.error(f"Failed to clone repository: {e}")
            await self._cleanup() # Clean up the partially created directory
            raise HTTPException(status_code=400, detail=f"Failed to clone repository: {e}")

    async def _cleanup(self):
        """Removes the temporary directory if it was created."""
        if self.tmp_dir and os.path.exists(self.tmp_dir):
            logger.info(f"Cleaning up temporary directory: {self.tmp_dir}")
            try:
                # Use shutil.rmtree with error handling, especially for Windows permission issues
                shutil.rmtree(self.tmp_dir, ignore_errors=True)
            except Exception as e:
                logger.error(f"Error during cleanup of {self.tmp_dir}: {e}")
            self.tmp_dir = None
            self.cleanup_needed = False

    def _get_python_files(self) -> List[str]:
        """Walks the repository and returns a list of all Python files."""
        python_files = []
        for root, dirs, files in os.walk(self.repo_path):
            dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ('venv', 'env', 'node_modules', '__pycache__')]
            for file in files:
                if file.endswith(".py"):
                    python_files.append(os.path.join(root, file))
        return python_files

    # --- Pass 1: Definition Gathering ---

    def _initial_static_analysis_pass(self, python_files: List[str]):
        """
        First pass: Analyzes all files to build a complete map of definitions
        (classes, functions, imports) before attempting to resolve calls.
        """
        self.status_log.append("Starting Pass 1: Gathering all code definitions.")
        for file_path in python_files:
            try:
                self._analyze_file_for_definitions(file_path)
            except Exception as e:
                logger.warning(f"Could not analyze definitions in {file_path}: {e}")
        self.status_log.append(f"Pass 1 Complete: Found {len(self.definition_manager.functions)} functions and {len(self.definition_manager.classes)} classes.")

    def _analyze_file_for_definitions(self, file_path: str):
        """Parses a single file to find all definitions."""
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()
            tree = ast.parse(content, filename=file_path)
        except (SyntaxError, UnicodeDecodeError, OSError) as e:
            logger.error(f"Skipping file {file_path} due to parsing error: {e}")
            return

        rel_path = os.path.relpath(file_path, self.repo_path)
        module_name = rel_path.replace(".py", "").replace(os.sep, ".")
        if module_name.endswith(".__init__"):
            module_name = module_name.rsplit(".__init__", 1)[0]
        
        self.definition_manager.imports[module_name] = {}
        self.scope_manager.enter_scope(module_name, 'module')
        
        # Inner function to traverse AST
        def traverse(node, current_context: str):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.definition_manager.imports[module_name][alias.asname or alias.name] = alias.name
            
            elif isinstance(node, ast.ImportFrom):
                base_import = node.module or ''
                for alias in node.names:
                    full_path = f"{base_import}.{alias.name}"
                    self.definition_manager.imports[module_name][alias.asname or alias.name] = full_path

            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fqn = f"{current_context}.{node.name}"
                source_code = ast.get_source_segment(content, node) or ""
                docstring = ast.get_docstring(node) or ""
                func_def = FunctionDefinition(node.name, fqn, node, file_path, module_name, docstring, source_code)
                self.definition_manager.add_function(func_def)
                if current_context in self.definition_manager.classes:
                    self.definition_manager.classes[current_context].methods.append(fqn)
                
                self.scope_manager.enter_scope(node.name, 'function')
                for child in node.body: traverse(child, fqn)
                self.scope_manager.exit_scope()

            elif isinstance(node, ast.ClassDef):
                fqn = f"{current_context}.{node.name}"
                source_code = ast.get_source_segment(content, node) or ""
                docstring = ast.get_docstring(node) or ""
                class_def = ClassDefinition(node.name, fqn, node, file_path, module_name, docstring, source_code)
                self.definition_manager.add_class(class_def)
                
                self.scope_manager.enter_scope(node.name, 'class')
                for child in node.body: traverse(child, fqn)
                self.scope_manager.exit_scope()

            else: # Recursively traverse other nodes
                for child in ast.iter_child_nodes(node):
                    traverse(child, current_context)
        
        traverse(tree, module_name)
        self.scope_manager.exit_scope()

    # --- Pass 2: Graph Construction ---

    def _build_graph_from_definitions(self):
        """
        Second pass: Iterates through all found definitions to build the
        nodes and links of the callgraph.
        """
        self.status_log.append("Starting Pass 2: Building graph from definitions.")
        
        # Create all nodes first
        for fqn, c_def in self.definition_manager.classes.items():
            self._add_node(fqn, 'class', c_def)
        for fqn, f_def in self.definition_manager.functions.items():
            self._add_node(fqn, 'function', f_def)

        # Create links
        for fqn, c_def in self.definition_manager.classes.items():
            # Inheritance links
            for base_name in c_def.base_classes:
                # Naive resolution for now, needs improvement
                for fqn_other, c_def_other in self.definition_manager.classes.items():
                    if fqn_other.endswith(base_name):
                        self._add_link(fqn, fqn_other, 'inheritance')
                        break
        
        for fqn, f_def in self.definition_manager.functions.items():
            self._find_and_resolve_calls(f_def)
        
        self.status_log.append(f"Pass 2 Complete: Created {len(self.nodes)} nodes and {len(self.links)} links so far.")
    
    def _find_and_resolve_calls(self, func_def: FunctionDefinition):
        """Finds all calls within a function and creates links."""
        caller_fqn = func_def.fqn
        
        for node in ast.walk(func_def.node):
            if not isinstance(node, ast.Call):
                continue

            # This is a highly simplified resolver. A real-world one would be much more complex.
            # It would track variable types and scopes much more deeply.
            callee_name = ast.unparse(node.func)
            
            # 1. Direct function call in the same module?
            potential_target_fqn = f"{func_def.module_name}.{callee_name}"
            if potential_target_fqn in self.definition_manager.functions:
                self._add_link(caller_fqn, potential_target_fqn, "direct_call")
                continue
            
            # 2. Method call on an object (`var.method()`)
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                var_name = node.func.value.id
                method_name = node.func.attr
                
                # Check for `self`
                if var_name == 'self':
                    # Find the class this function belongs to
                    class_fqn = '.'.join(caller_fqn.split('.')[:-1])
                    if class_fqn in self.definition_manager.classes:
                        target_method_fqn = f"{class_fqn}.{method_name}"
                        if target_method_fqn in self.definition_manager.functions:
                            self._add_link(caller_fqn, target_method_fqn, "direct_call")

            # 3. Handle framework specifics (Django example)
            if self.detected_framework == 'django':
                if callee_name == 'render':
                    if len(node.args) > 1 and isinstance(node.args[1], ast.Str):
                        template_name = node.args[1].s
                        template_node_id = f"template:{template_name}"
                        if not any(n['id'] == template_node_id for n in self.nodes):
                            self._add_node(template_node_id, 'template', None)
                        self._add_link(caller_fqn, template_node_id, 'renders')

    def _add_node(self, fqn: str, node_type: str, definition: Optional[Union[ClassDefinition, FunctionDefinition]]):
        """Adds a node to the graph if it doesn't already exist."""
        if any(n['id'] == fqn for n in self.nodes):
            return

        node_data = {
            "id": fqn,
            "label": fqn.split('.')[-1],
            "type": node_type,
            "group": hash(fqn.split('.')[0]) % 10,  # Group by module
            "metadata": {},
        }
        
        if definition:
            node_data.update({
                "file_path": definition.file_path,
                "lineno": definition.lineno,
                "source_code": definition.source_code,
            })
            node_data["metadata"].update({
                "docstring": definition.docstring,
            })
            if isinstance(definition, FunctionDefinition):
                node_data["complexity"] = definition.complexity
        
        self.nodes.append(node_data)
        
    def _add_link(self, source_fqn: str, target_fqn: str, link_type: str):
        """Adds a link to the graph if it doesn't already exist."""
        link_key = (source_fqn, target_fqn, link_type)
        if any(
            (l['source'], l['target'], l['type']) == link_key
            for l in self.links
        ):
            return
            
        # Ensure nodes exist before adding a link
        if not any(n['id'] == source_fqn for n in self.nodes) or \
           not any(n['id'] == target_fqn for n in self.nodes):
            logger.warning(f"Skipping link with missing node: {source_fqn} -> {target_fqn}")
            return

        self.links.append({
            "source": source_fqn,
            "target": target_fqn,
            "type": link_type,
            "value": 1,  # For physics-based layouts
        })

    # --- Framework Enhancements ---

    def _detect_framework(self, python_files: List[str]):
        """Detects the primary framework used in the repository."""
        counts = {"django": 0, "flask": 0, "fastapi": 0}
        for file_path in python_files:
            if 'settings.py' in file_path or 'urls.py' in file_path:
                counts['django'] += 5
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    content = f.read(2048) # Read first 2KB
                if 'from django' in content or 'import django' in content:
                    counts['django'] += 1
                if 'from flask' in content or 'import flask' in content:
                    counts['flask'] += 1
                if 'from fastapi' in content or 'import fastapi' in content:
                    counts['fastapi'] += 1
            except:
                continue

        if max(counts.values()) > 2:
            self.detected_framework = max(counts, key=counts.get)
        else:
            self.detected_framework = "generic"
        self.status_log.append(f"Detected framework: {self.detected_framework.capitalize()}")

    def _apply_django_enhancements(self):
        """Adds Django-specific nodes and links to the graph."""
        if self.detected_framework != 'django':
            return
        
        self.status_log.append("Applying Django-specific enhancements.")
        # Link URLs to Views
        url_files = [f for f in self._get_python_files() if 'urls.py' in f]
        for url_file in url_files:
            try:
                content = open(url_file, 'r', encoding='utf-8').read()
                tree = ast.parse(content)
                for node in ast.walk(tree):
                    # Find path(...) calls
                    if isinstance(node, ast.Call) and ast.unparse(node.func) in ['path', 're_path']:
                        if len(node.args) > 1:
                            view_node = node.args[1]
                            view_name = ast.unparse(view_node)
                            
                            # Find the FQN of the view function/class
                            for fqn in self.definition_manager.functions.keys():
                                if fqn.endswith(view_name):
                                    url_pattern = ast.unparse(node.args[0])
                                    self._add_link(f"django_url:{url_pattern}", fqn, "url_route")
                                    break
            except Exception as e:
                logger.warning(f"Could not parse Django URL file {url_file}: {e}")

    # --- LLM Enrichment ---
    @rate_limited(max_per_minute=30)
    async def _enrich_node_with_llm(self, node: Dict):
        """Uses Gemini to generate a summary and suggestion for a node."""
        if not self.model:
            return

        fqn = node['id']
        source_code = node.get('source_code', '')
        if not source_code or len(source_code) < 20:
            return

        prompt = f"""
        Analyze the following Python {'function' if node['type'] == 'function' else 'class'} named `{fqn}`.

        Code:
        ```python
        {source_code}
        ```

        Provide a concise, one-sentence summary of its primary purpose.
        Then, provide one key suggestion for improvement, refactoring, or a potential bug. If no obvious suggestion, state 'Code appears clean'.
        
        Format your response as a JSON object with two keys: "purpose" and "suggestion".
        Example: {{"purpose": "...", "suggestion": "..."}}
        """
        try:
            logger.info(f"Enriching node {fqn} with LLM.")
            response = await self.model.generate_content_async(prompt)
            # Find the JSON part of the response
            json_match = re.search(r'\{.*\}', response.text, re.DOTALL)
            if json_match:
                data = json.loads(json_match.group(0))
                node['metadata']['llm_purpose'] = data.get('purpose', 'N/A')
                node['metadata']['llm_suggestion'] = data.get('suggestion', 'N/A')
        except Exception as e:
            logger.error(f"LLM enrichment for {fqn} failed: {e}")
            node['metadata']['llm_error'] = str(e)


    # --- Main Public Method ---

    async def analyze_repository(
        self,
        repo_path_or_url: Union[str, AnyUrl],
        timeout: int = 600,
        enrich_with_llm: bool = False,
        perform_cleanup: bool = True,
    ) -> Dict:
        """
        Analyzes a software repository to generate a comprehensive callgraph.

        Args:
            repo_path_or_url: The local path or remote URL of the repository.
            timeout: Maximum time in seconds for the analysis.
            enrich_with_llm: Whether to use an LLM to enrich nodes with summaries.
            perform_cleanup: Whether to remove the cloned repo after analysis.

        Returns:
            A dictionary containing the callgraph nodes, links, and metadata.
        """
        start_time = time.time()
        
        try:
            # 1. Setup Repository
            if self.is_valid_url(str(repo_path_or_url)):
                self.tmp_dir = await self._clone_repository(repo_path_or_url, timeout)
                self.repo_path = self.tmp_dir
                self.cleanup_needed = True
            elif os.path.isdir(repo_path_or_url):
                self.repo_path = os.path.abspath(str(repo_path_or_url))
                self.cleanup_needed = False
                self.status_log.append(f"Using local directory: {self.repo_path}")
            else:
                raise ValueError(f"Invalid repository URL or path: {repo_path_or_url}")

            # 2. Get all Python files
            python_files = self._get_python_files()
            if not python_files:
                return {"nodes": [], "links": [], "metadata": {"error": "No Python files found."}}
            self.status_log.append(f"Found {len(python_files)} Python files to analyze.")

            # 3. Detect Framework
            self._detect_framework(python_files)

            # 4. Pass 1: Gather all definitions
            self._initial_static_analysis_pass(python_files)

            # 5. Pass 2: Build the graph structure
            self._build_graph_from_definitions()

            # 6. Apply Framework-Specific Enhancements
            self._apply_django_enhancements()

            # 7. (Optional) LLM Enrichment
            if enrich_with_llm and self.model:
                self.status_log.append("Starting LLM enrichment...")
                tasks = [self._enrich_node_with_llm(node) for node in self.nodes if node.get('type') in ['function', 'class']]
                await asyncio.gather(*tasks)
                self.status_log.append("LLM enrichment complete.")

            # 8. Finalize and return
            analysis_time = time.time() - start_time
            metadata = {
                "framework_analyzed_as": self.detected_framework,
                "files_analyzed": len(python_files),
                "analysis_time_seconds": round(analysis_time, 2),
                "llm_enriched": enrich_with_llm and bool(self.model),
                "status_log": self.status_log
            }
            return {"nodes": self.nodes, "links": self.links, "metadata": metadata}

        except Exception as e:
            logger.error(f"An error occurred during analysis: {e}", exc_info=True)
            return {"nodes": [], "links": [], "metadata": {"error": str(e), "status_log": self.status_log}}

        finally:
            if perform_cleanup and self.cleanup_needed:
                await self._cleanup()


async def main():
    """Example usage of the generator."""
    # To test this, set your GEMINI_API_KEY environment variable
    # and provide a URL to a public Python repository.
    # For example: repo_url = "https://github.com/django/django.git" (this is very large, choose a smaller one)
    repo_url = "https://github.com/realpython/django-bloggy.git"
    
    if not settings.GEMINI_API_KEY:
        print("WARNING: GEMINI_API_KEY environment variable not set. LLM enrichment will be disabled.")

    generator = ComprehensiveCallgraphGenerator()
    print(f"Analyzing repository: {repo_url}...")
    
    graph_data = await generator.analyze_repository(repo_url, enrich_with_llm=True)

    if graph_data and "nodes" in graph_data:
        print(f"\n--- Analysis Complete ---")
        print(f"Framework: {graph_data['metadata'].get('framework_analyzed_as')}")
        print(f"Nodes found: {len(graph_data['nodes'])}")
        print(f"Links found: {len(graph_data['links'])}")
        print(f"Analysis time: {graph_data['metadata'].get('analysis_time_seconds')}s")

        # Save to file
        output_file = "callgraph_output.json"
        with open(output_file, "w") as f:
            json.dump(graph_data, f, indent=2)
        print(f"\nGraph data saved to {output_file}")
        
        # Print a sample of enriched nodes
        enriched_nodes = [n for n in graph_data['nodes'] if 'llm_purpose' in n['metadata']]
        if enriched_nodes:
            print("\n--- Sample of LLM-Enriched Nodes ---")
            for node in enriched_nodes[:3]:
                print(f"Node: {node['id']}")
                print(f"  Purpose: {node['metadata']['llm_purpose']}")
                print(f"  Suggestion: {node['metadata']['llm_suggestion']}")
    else:
        print("Analysis failed or returned no data.")
        print(f"Metadata: {graph_data.get('metadata')}")


if __name__ == "__main__":
    asyncio.run(main())