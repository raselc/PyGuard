from typing import List
from core.model import UnifiedFinding
from core.scoring import Scorer

class SummaryGenerator:
    """Generates a human-readable summary of scan results."""

    @staticmethod
    def generate_text_summary(findings: List[UnifiedFinding]) -> str:
        """Generates a text-based summary."""
        if not findings:
            return "No vulnerabilities found."

        return f"Scan complete. {len(findings)} findings identified."

    @staticmethod
    def get_stats(findings: List[UnifiedFinding]) -> dict:
        """Calculates statistics for the report."""
        true_positives = 0
        false_positives = 0
        total_score = 0.0
        
        for f in findings:
            if f.verification:
                if f.verification.status == "confirmed":
                    true_positives += 1
                elif f.verification.status == "false_positive":
                    false_positives += 1
            
            total_score += Scorer.calculate_final_score(f)
            
        avg_score = round(total_score / len(findings), 2) if findings else 0.0
        
        return {
            "total_findings": len(findings),
            "true_positives": true_positives,
            "false_positives": false_positives,
            "avg_security_score": avg_score
        }
