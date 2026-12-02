import subprocess
import json
import os
import sys
from typing import List, Dict, Any
from core.model import UnifiedFinding
from scanners.base_scanner import BaseScanner

class DDFPlugin(BaseScanner):
    """Plugin for running Deeper-Data-Flow via subprocess."""

    def __init__(self):
        super().__init__(name="Deeper-Data-Flow")

    def get_name(self) -> str:
        return self.name

    def scan(self, target: str, is_directory: bool = False) -> List[UnifiedFinding]:
        """
        Runs Deeper-Data-Flow on the target.
        """
        findings = []
        if is_directory:
            return []

        try:
            # We assume the user has 'ddf' installed and available in PATH
            # Command: ddf scan <file> --format json
            result = subprocess.run(
                ["ddf", "scan", str(target), "--format", "json"],
                capture_output=True,
                text=True,
                encoding='utf-8'
            )

            if result.stdout.strip():
                ddf_results = json.loads(result.stdout)
                for issue in ddf_results:
                    findings.append(self._map_to_unified(issue))
            elif result.stderr.strip():
                # Often ddf prints errors to stderr but still works, or just empty
                pass

        except FileNotFoundError:
            # If ddf is not found, we skip silently for now
            pass
        except json.JSONDecodeError:
            pass
        except Exception as e:
            print(f"[!] An error occurred while running DDF on {target}: {e}")

        return findings

    def _map_to_unified(self, issue: Dict[str, Any]) -> UnifiedFinding:
        return UnifiedFinding(
            file_path=issue.get("file", "unknown"),
            line_number=issue.get("line", 1),
            vulnerability_type=issue.get("type", "ddf_issue"),
            raw_message=issue.get("message", "DDF issue found"),
            context_snippet="",
            base_cvss=0.0,
            source="ddf",
            scanner_mitigation="DDF analysis complete."
        )
