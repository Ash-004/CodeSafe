import os
import logging
from typing import Dict, Any, Optional
from tree_sitter import Parser, Language
import tree_sitter_python as tspython

try:
    import tree_sitter_javascript as tsjavascript
except ImportError:
    tsjavascript = None

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s"
)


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

        self.python_parser = None
        self.javascript_parser = None

        try:
            PY_LANGUAGE = Language(tspython.language())
            self.python_parser = Parser(PY_LANGUAGE)
            logging.info("Successfully initialized Python parser.")
        except Exception as e:
            logging.error(f"Failed to initialize Python parser: {e}")
            self.python_parser = None

        if tsjavascript:
            try:
                JS_LANGUAGE = Language(tsjavascript.language())
                self.javascript_parser = Parser(JS_LANGUAGE)
                logging.info("Successfully initialized JavaScript parser.")
            except Exception as e:
                logging.error(f"Failed to initialize JavaScript parser: {e}")
                self.javascript_parser = None
        else:
            logging.warning(
                "tree-sitter-javascript not found. JavaScript parsing will be skipped."
            )

        self._initialized = True

    def parse_file(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Parse a Python or JavaScript file and return its AST."""
        if not os.path.exists(file_path):
            logging.warning(f"File not found: {file_path}")
            return None

        file_ext = os.path.splitext(file_path)[1].lower()
        parser = None
        language_name = None

        if file_ext == ".py":
            if self.python_parser:
                parser = self.python_parser
                language_name = "python"
            else:
                logging.error("Python parser not initialized, cannot parse .py file.")
                return None
        elif file_ext in [".js", ".jsx"]:
            if self.javascript_parser:
                parser = self.javascript_parser
                language_name = "javascript"
            else:
                logging.debug(
                    "JavaScript parser not initialized, skipping .js/.jsx file."
                )
                return None
        else:
            logging.debug(f"Unsupported file type '{file_ext}' for file {file_path}")
            return None

        try:
            with open(file_path, "rb") as f:
                content = f.read()

            tree = parser.parse(content)

            logging.info(f"Successfully parsed {file_path}")
            return {
                "path": file_path,
                "language": language_name,
                "content": content,
                "ast": tree,
            }
        except Exception as e:
            logging.error(f"Error parsing file {file_path}: {e}")
            return None
