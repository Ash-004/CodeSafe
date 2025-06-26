import logging
from typing import Dict, Any, Optional
import os

logger = logging.getLogger(__name__)

class SymbolResolver:
    """
    Resolves symbol names to their qualified names (qnames) within a project.
    """

    def __init__(self, symbols: Dict[str, Any], imports: Dict[str, Any]):
        """
        Initializes the SymbolResolver.

        Args:
            symbols: A dictionary mapping qnames to symbol information.
            imports: A dictionary mapping file paths to their import maps.
        """
        self.symbols = symbols
        self.imports = imports
        # Expanded list of Python builtins
        self.builtins = set([
            'print', 'len', 'range', 'open', 'str', 'int', 'float', 'list', 'dict', 'set',
            'tuple', 'bool', 'bytes', 'bytearray', 'memoryview', 'complex', 'frozenset',
            'property', 'classmethod', 'staticmethod', 'super', 'type', 'object', 'enumerate',
            'zip', 'filter', 'map', 'sorted', 'reversed', 'sum', 'min', 'max', 'all', 'any',
            'abs', 'divmod', 'pow', 'round', 'hash', 'id', 'isinstance', 'issubclass',
            'iter', 'next', 'repr', 'format', 'dir', 'vars', 'globals', 'locals'
        ])
        
        # Common library modules and their common attributes
        self.common_libraries = {
            'os': ['path', 'environ', 'system', 'popen', 'getcwd', 'chdir', 'mkdir', 'makedirs', 'remove', 'rename'],
            'sys': ['argv', 'path', 'modules', 'exit', 'stdin', 'stdout', 'stderr'],
            'django': ['shortcuts', 'http', 'urls', 'views', 'contrib', 'core', 'conf', 'db', 'models'],
            'django.shortcuts': ['render', 'redirect', 'get_object_or_404'],
            'django.http': ['HttpResponse', 'HttpResponseRedirect', 'JsonResponse'],
            'django.urls': ['path', 'include', 'reverse'],
            'django.contrib.auth': ['authenticate', 'login', 'logout', 'forms', 'views'],
            'django.core.management': ['execute_from_command_line'],
            'django.db': ['models', 'connection', 'transaction'],
            'django.db.models': ['Model', 'CharField', 'TextField', 'IntegerField', 'DateField', 'ForeignKey'],
            'subprocess': ['call', 'check_call', 'check_output', 'run', 'Popen'],
            'datetime': ['datetime', 'date', 'time', 'timedelta'],
            'json': ['loads', 'dumps', 'load', 'dump'],
            'requests': ['get', 'post', 'put', 'delete', 'request'],
            'urllib': ['request', 'parse', 'error'],
            'configparser': ['ConfigParser'],
            'html': ['escape', 'unescape'],
            'time': ['sleep', 'time', 'strftime', 'strptime'],
            'random': ['random', 'randint', 'choice', 'choices', 'shuffle'],
            'math': ['sqrt', 'sin', 'cos', 'tan', 'pi', 'floor', 'ceil'],
            're': ['match', 'search', 'findall', 'sub', 'compile'],
        }

    def resolve(self, name: str, file_path: str, scope: str) -> Optional[str]:
        """
        Resolve a symbol name to its fully qualified name.

        Args:
            name: The symbol name to resolve.
            file_path: The path of the file where the symbol is being used.
            scope: The current scope (e.g., a function or class qname).

        Returns:
            The qualified name (qname) of the symbol, or None if not found.
        """
        logger.debug(f"Resolving '{name}' in file '{file_path}' within scope '{scope}'")
        
        # Handle attribute access (e.g., request.GET, os.path.join)
        if '.' in name:
            parts = name.split('.')
            base_name = parts[0]
            attrs = parts[1:]
            
            # First resolve the base name
            base_qname = self.resolve(base_name, file_path, scope)
            if base_qname:
                # If the base is resolved, construct the full qualified name
                return f"{base_qname}.{'.'.join(attrs)}"
            
            # Check if it's a common library with known attributes
            if base_name in self.common_libraries:
                if len(attrs) == 1 and attrs[0] in self.common_libraries[base_name]:
                    return f"{base_name}.{attrs[0]}"
                return f"{base_name}.{'.'.join(attrs)}"

        # 1. Resolve in local scope
        if scope:
            # Check direct members of the current scope
            if f"{scope}.{name}" in self.symbols:
                return f"{scope}.{name}"
            
            # Check parent scopes by walking up the scope hierarchy
            current_scope = scope
            while '.' in current_scope:
                parent_scope = current_scope.rsplit('.', 1)[0]
                if f"{parent_scope}.{name}" in self.symbols:
                    return f"{parent_scope}.{name}"
                current_scope = parent_scope

        # 2. Resolve in current file (as a global symbol)
        # The qname for a global symbol in a file is file.symbol
        module_qname_prefix = file_path.replace('.py', '').replace(os.path.sep, '.')
        potential_qname = f"{module_qname_prefix}.{name}"
        if potential_qname in self.symbols:
            return potential_qname

        # 3. Resolve using imports
        file_imports = self.imports.get(file_path, {})
        if name in file_imports:
            return file_imports[name] # The import map should store the qname

        # 4. Resolve as a builtin
        if name in self.builtins:
            return f"builtin.{name}"
            
        # 5. Check if it's a common library module
        if name in self.common_libraries:
            return name
            
        # 6. Handle special cases for Django models and views
        if name.endswith('objects') and name[:-7] in self.symbols:
            # This is likely a Django model's objects manager
            return f"{name}.manager"
            
        if name.endswith('View') and scope and 'views' in scope:
            # This is likely a Django class-based view
            return f"{scope}.{name}"
            
        logger.debug(f"Could not resolve '{name}' in {file_path}")
        return None 