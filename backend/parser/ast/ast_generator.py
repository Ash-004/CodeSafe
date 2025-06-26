import os
import logging
from typing import Dict, Any, Optional
from tree_sitter import Parser, Language, Node

# Configure logging
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# Initialize languages dictionary
LANGUAGES = {}

try:
    # Try to load languages directly from their respective packages
    try:
        import tree_sitter_python
        LANGUAGES['python'] = Language(tree_sitter_python.language())
        logger.info("Successfully loaded Python language")
    except Exception as e:
        logger.error(f"Failed to load Python language: {e}")
    
    try:
        import tree_sitter_javascript
        LANGUAGES['javascript'] = Language(tree_sitter_javascript.language())
        logger.info("Successfully loaded JavaScript language")
    except Exception as e:
        logger.error(f"Failed to load JavaScript language: {e}")
    
    if LANGUAGES:
        logger.info(f"Successfully loaded {len(LANGUAGES)} languages")
    else:
        logger.error("No languages could be loaded")
        
except Exception as e:
    logger.error(f"Failed to load languages: {e}")

class ASTGenerator:
    """
    Singleton class to manage tree-sitter parsers and generate ASTs.
    """
    _instance = None

    def __new__(cls):
        if not LANGUAGES:
            logger.error("Cannot create ASTGenerator, no languages loaded.")
            return None
        if cls._instance is None:
            cls._instance = super(ASTGenerator, cls).__new__(cls)
            cls._instance.parsers = {}
            for lang, lang_obj in LANGUAGES.items():
                # Create parser and set the language property
                parser = Parser()
                parser.language = lang_obj
                cls._instance.parsers[lang] = parser
            logger.info("ASTGenerator initialized with parsers for: %s", ", ".join(LANGUAGES.keys()))
        return cls._instance

    def get_parser(self, language: str) -> Optional[Parser]:
        """
        Get the parser for a specific language.
        """
        return self.parsers.get(language)

    def parse_file(self, file_path: str, language: str) -> Optional[Dict[str, Any]]:
        """
        Parse a file and return its AST and content.
        Handles syntax errors by logging them and returning a partial AST.
        Returns None if the language is not supported or the file cannot be read.
        """
        parser = self.get_parser(language)
        if not parser:
            logger.warning("No parser available for language: %s", language)
            return None

        try:
            with open(file_path, 'rb') as f:
                content = f.read()
                tree = parser.parse(content)
                
                if tree.root_node.has_error:
                    logger.warning("File %s contains syntax errors.", file_path)
                    self._log_syntax_errors(tree.root_node, file_path)
                
                return {
                    "ast": tree,
                    "content": content,
                    "file_path": file_path
                }
        except FileNotFoundError:
            logger.error("File not found: %s", file_path)
            return None
        except Exception as e:
            logger.error("Error parsing file %s: %s", file_path, e)
            return None

    def parse_file_content(self, file_path: str, content: bytes, language: str) -> Optional[Dict[str, Any]]:
        """
        Parses file content and returns its AST.
        This is an alternative to parse_file to avoid re-reading the file.
        """
        parser = self.get_parser(language)
        if not parser:
            logger.warning("No parser available for language: %s", language)
            return None

        try:
            tree = parser.parse(content)

            if tree.root_node.has_error:
                logger.warning("File %s contains syntax errors.", file_path)
                self._log_syntax_errors(tree.root_node, file_path)

            return {
                "ast": tree,
                "content": content,
                "file_path": file_path
            }
        except Exception as e:
            logger.error("Error parsing content for file %s: %s", file_path, e)
            return None

    def _log_syntax_errors(self, node: Node, file_path: str):
        """
        Recursively find and log ERROR nodes in the AST.
        """
        if node.is_missing:
            logger.warning(
                "  - Missing token at %s:%d:%d",
                file_path,
                node.start_point[0] + 1,
                node.start_point[1] + 1,
            )
        elif node.type == 'ERROR':
            start_line, start_col = node.start_point
            end_line, end_col = node.end_point
            logger.warning(
                "  - Syntax error at %s:%d:%d - %d:%d",
                file_path,
                start_line + 1,
                start_col + 1,
                end_line + 1,
                end_col + 1,
            )
        
        for child in node.children:
            self._log_syntax_errors(child, file_path)

def is_language_supported(language: str) -> bool:
    """Check if a language is supported."""
    return language in LANGUAGES

def get_language_for_file(file_path: str) -> Optional[str]:
    """
    Determine the language for a file based on its extension.
    """
    extension_map = {
        '.py': 'python',
        '.js': 'javascript'
        # Add other extensions here
    }
    
    _, ext = os.path.splitext(file_path)
    return extension_map.get(ext)


if __name__ == '__main__':
    # This main block is for demonstration and testing purposes.
    
    if not LANGUAGES:
        logger.error("Skipping __main__ example because languages are not loaded.")
    else:
        # Example usage
        generator = ASTGenerator()
        if not generator:
            logger.error("Failed to create ASTGenerator instance.")
        else:
            # Example for a Python file with a syntax error
            python_file_with_error = 'example_error.py'
            with open(python_file_with_error, 'w') as f:
                f.write("def hello()\n    print('Hello, world!')\n") # Missing colon
                
            lang = get_language_for_file(python_file_with_error)
            if lang and is_language_supported(lang):
                parsed_data = generator.parse_file(python_file_with_error, lang)
                if parsed_data:
                    root_node = parsed_data["ast"].root_node
                    print(f"AST for {python_file_with_error}:\n{root_node.sexp()}")
                    
            # Clean up test files
            os.remove(python_file_with_error)
