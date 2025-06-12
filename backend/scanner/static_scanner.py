from typing import List, Dict, Any

class StaticScanner:
    """Base class for static code scanners."""
    
    def scan_file(self, file_path: str, **kwargs) -> List[Dict[str, Any]]:
        """Scan a single file for vulnerabilities.
        
        Args:
            file_path: Path to the file to scan
            **kwargs: Additional scanner-specific arguments
            
        Returns:
            List of findings, each as a dictionary
        """
        raise NotImplementedError("Subclasses must implement scan_file")
    
    def scan_files(self, file_paths: List[str], **kwargs) -> List[Dict[str, Any]]:
        """Scan multiple files for vulnerabilities.
        
        Args:
            file_paths: List of paths to scan
            **kwargs: Additional scanner-specific arguments
            
        Returns:
            List of findings, each as a dictionary
        """
        raise NotImplementedError("Subclasses must implement scan_files") 