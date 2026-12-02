import subprocess
import json
import os
import sys
from typing import List, Dict, Any
from core.model import UnifiedFinding
from scanners.base_scanner import BaseScanner

class RuffPlugin(BaseScanner):
    """Plugin for running Ruff linting via subprocess."""

    def __init__(self):
        super().__init__(name="Ruff")

    def get_name(self) -> str:
        return self.name

    def scan(self, target: str, is_directory: bool = False) -> List[UnifiedFinding]:
        """
        Runs ruff check on the target and converts findings to UnifiedFinding.
        """
        findings = []
        if is_directory:
            # For simplicity, in this implementation, Ruff will run on the whole directory
            # through the orchestrator's file loop, but we provide this for completeness.
            return []
            
        try:
            result = subprocess.run(
                [sys.executable, "-m", "ruff", "check", str(target), "--output-format", "json", "--select", "S,E,F"],
                capture_output=True,
                text=True,
                encoding='utf-8'
            )

            if result.stdout.strip():
                ruff_results = json.loads(result.stdout)
                for issue in ruff_results:
                    findings.append(self._map_to_unified(issue))
            
            if not result.stdout.strip() and result.stderr.strip():
                print(f"[!] Ruff error for {target}: {result.stderr.strip()}")
                
        except FileNotFoundError:
            print(f"[!] Error: 'ruff' module not found in this environment.")
        except json.JSONDecodeError:
            if result.stderr.strip():
                print(f"[!] Ruff JSON Error: {result.stderr.strip()}")
        except Exception as e:
            print(f"[!] An error occurred while running Ruff on {target}: {e}")

        return findings

    def _map_to_unified(self, issue: Dict[str, Any]) -> UnifiedFinding:
        """Maps Ruff JSON issue to UnifiedFinding."""
        location = issue.get("location", {})
        file_path = issue.get("filename") or issue.get("file") or issue.get("path") or "Unknown File"
        line_number = issue.get("line") or location.get("row", 0)

        return UnifiedFinding(
            source="ruff",
            file_path=str(file_path),
            line_number=line_number,
            vulnerability_type="Linting/Security Issue",
            raw_message=issue.get("message", ""),
            context_snippet="Check file at line " + str(line_number),
            base_cvss=1.0, 
            scanner_mitigation=issue.get("fix", {}).get("message", "Check Ruff documentation.") if issue.get("fix") else "Review the code for security best practices.",
        )
