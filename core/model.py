from dataclasses import dataclass, asdict, field
from typing import Optional, Dict, Any
import uuid

@dataclass
class Verification:
    """Represents the LLM's verification results."""
    status: str  # 'confirmed', 'false_positive', or 'failed_to_verify'
    llm_score: float
    reasoning: str
    llm_mitigation: str

@dataclass
class UnifiedFinding:
    """The standardized data model for every vulnerability found by PyGuard."""
    file_path: str
    line_number: int
    vulnerability_type: str
    raw_message: str
    context_snippet: str
    base_cvss: float
    source: str  # 'ruff', 'ddf', or 'osv'
    scanner_mitigation: str
    verification: Optional[Verification] = None
    id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def to_dict(self) -> Dict[str, Any]:
        """Converts the dataclass to a dictionary for JSON serialization."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'UnifiedFinding':
        """Creates a UnifiedFinding instance from a dictionary."""
        if 'verification' in data and data['verification'] is not None:
            data['verification'] = Verification(**data['verification'])
        return cls(**data)
