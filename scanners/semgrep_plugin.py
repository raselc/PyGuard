import subprocess
import json
import os
from typing import List, Dict, Any
from core.model import UnifiedFinding
from scanners.base_scanner import BaseScanner

class SemgrepPlugin(BaseScanner):
    """Plugin for running Semgrep via subprocess."""

    def __init__(self):
        super().__init__(name="Semgrep")

    def get_name(self) -> str:
        return self.name

    def scan(self, target: str, is_directory: bool = False) -> List[UnifiedFinding]:
        """
        Runs Semgrep on the target using standard rules.
        """
        findings = []
        
        # Semgrep command: semgrep scan --json
        command = ["semgrep", "scan", "--json"]
        command.append(target)

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding='utf-8'
            )

            # Semgrep returns non-zero exit codes when it finds issues, 
            # so we only check for errors in stderr or if command itself fails.
            if result.stdout.strip():
                semgrep_results = json.loads(result.stdout)
                for issue in semgrep_results.get("results", []):
                    findings.append(self._map_to_unified(issue))

        except FileNotFoundError:
            raise RuntimeError(
                "Fatal Error: 'semgrep' command not found. "
                "Please install it via 'pip install semgrep' before running PyGuard."
            )
        except json.JSONDecodeError:
            pass
        except Exception as e:
            print(f"[!] An error occurred while running Semgrep on {target}: {e}")

        return findings

    def _map_to_unified(self, issue: Dict[str, Any]) -> UnifiedFinding:
        """Maps Semgrep issue to UnifiedFinding schema."""
        # Semgrep JSON structure: 
        # issue -> path
        # issue -> start -> line
        # issue -> extra -> message
        # issue -> check_id
        
        path = issue.get("path", "unknown")
        line = issue.get("start", {}).get("line", 1)
        
        return UnifiedFinding(
            file_path=path,
            line_number=line,
            vulnerability_type=issue.get("check_id", "unknown_semgrep"),
            raw_message=issue.get("extra", {}).get("message", "No message provided"),
            context_snippet="", 
            base_cvss=0.0,
            source="semgrep",
            scanner_mitigation="Check Semgrep documentation for rule-specific mitigation.",
        )
