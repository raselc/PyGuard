from typing import List
from core.model import UnifiedFinding

class Scorer:
    """
    Handles the reconciliation of multiple security scores.
    """

    @staticmethod
    def calculate_final_score(finding: UnifiedFinding) -> float:
        """
        Calculates the final 'Secure Score' for a finding.
        
        Logic: If the LLM has verified the finding, use the higher 
        of the scanner's base score and the LLM's score.
        """
        base_score = finding.base_cvss
        
        if finding.verification and hasattr(finding.verification, 'llm_score'):
             # If verification exists, we take the maximum of the two (Security First)
             return max(base_score, finding.verification.llm_score)
        
        # If no verification, default to base score
        return base_score

    @staticmethod
    def calculate_overall_average(findings: List[UnifiedFinding]) -> float:
        """Calculates the average security score across all findings."""
        if not findings:
            return 0.0
        
        total_score = sum(Scorer.calculate_final_score(f) for f in findings)
        return round(total_score / len(findings), 2)
