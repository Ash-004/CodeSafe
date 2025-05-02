from abc import ABC, abstractmethod
from typing import List, Dict, Any

class StaticScanner(ABC):
    """Base class for static code scanners."""
    
    @abstractmethod
    def scan_file(self, file_path: str) -> List[Dict[str, Any]]:
        """Scan a single file for vulnerabilities."""
        pass
    
    @abstractmethod
    def scan_files(self, file_paths: List[str]) -> List[Dict[str, Any]]:
        """Scan multiple files for vulnerabilities."""
        pass 