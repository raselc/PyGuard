from abc import ABC, abstractmethod
from typing import List
from core.model import UnifiedFinding

class BaseScanner(ABC):
    """Abstract Base Class for all scanner plugins."""

    def __init__(self, name: str):
        self.name = name

    @abstractmethod
    def scan(self, target: str, is_directory: bool = False) -> List[UnifiedFinding]:
        """
        Analyzes the target.
        
        Args:
            target: File path or Directory path.
            is_directory: Boolean indicating if target is a directory.
            
        Returns:
            A list of UnifiedFinding instances.
        """
        pass

    @abstractmethod
    def get_name(self) -> str:
        """Returns the name of the scanner."""
        pass
