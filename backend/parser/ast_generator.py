import os
import logging
from typing import Dict, Any, Optional
from tree_sitter import Parser, Language
import tree_sitter_python as tspython
import tree_sitter_javascript as tsjavascript 


logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

class ASTGenerator:    

    _instance = None
    _initialized = False

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super(ASTGenerator, cls).__new__(cls)
        return cls._instance
    
    def __init__(self):        

        if self._initialized:
            return
        
        try:
            self.python_language = Language(tspython.language())
            self.python_parser = Parser(self.python_language)
            logging.info("Python parser initialized successfully.")
        except Exception as e:
            logging.error(f"Failed to initialize Python parser: {e}")
            raise RuntimeError(f"Failed to initialize Python parser: {e}")
            
        try:
            self.javascript_language = Language(tsjavascript.language()) 
            self.javascript_parser = Parser(self.javascript_language)
            logging.info("JavaScript parser initialized successfully.")
        except Exception as e:
            logging.error(f"Failed to initialize JavaScript parser: {e}")
            try:
                import tree_sitter_javascript
            except ImportError:
                logging.error("Missing package: pip install tree-sitter-javascript")
            raise RuntimeError(f"Failed to initialize JavaScript parser: {e}")

        
        self._initialized = True
        
        logging.info("ASTGenerator initialized successfully (Python & JS)")
    def parse_file(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Parse a Python or JavaScript file and return its AST."""
        if not os.path.exists(file_path):
            logging.warning(f"File not found: {file_path}")
            return None
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
        except Exception as e:
            logging.error(f"Error reading file {file_path}: {e}")
            return None
        file_ext = os.path.splitext(file_path)[1].lower()
        parser = None
        language_name = None
        if file_ext == '.py':
            parser = self.python_parser
            language_name = 'python'
        elif file_ext in ['.js', '.jsx']:
            parser = self.javascript_parser
            language_name = 'javascript'
        else:
            logging.warning(f"Unsupported file type: {file_ext} for file {file_path}")
            return None
             
        
        try:
            if not parser:
                logging.error(f"{language_name.capitalize()} parser not initialized.")
                return None
                
            tree = parser.parse(content)
            return {
                'path': file_path,
                'language': language_name,
                'ast': tree,
                'content': content
            }
        except Exception as e:
            logging.error(f"Error parsing file {file_path} with {language_name} parser: {e}")
            return None 