import os
from typing import List, Set

class FileOps:
    """Utility for file system operations."""

    def __init__(self, ignore_dirs: List[str] = None):
        self.ignore_dirs: Set[str] = set(ignore_dirs or [
            '.git', 
            '__pycache__', 
            '.venv', 
            'venv', 
            '.pytest_cache', 
            '.idea', 
            '.vscode'
        ])

    def find_python_files(self, root_dir: str) -> List[str]:
        """
        Recursively finds all Python files in the given directory, 
        respecting the ignore list.

        Args:
            root_dir: The starting directory for search.

        Returns:
            A list of absolute paths to Python files.
        """
        python_files = []
        for root, dirs, files in os.walk(root_dir):
            # Modify dirs in-place to tell os.walk to skip ignored directories
            dirs[:] = [d for d in dirs if d not in self.ignore_dirs and not d.startswith('.')]
            
            for file in files:
                if file.endswith('.py'):
                    full_path = os.path.join(root, file)
                    python_files.append(os.path.abspath(full_path))
                    
        return python_files
