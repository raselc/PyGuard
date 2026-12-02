import os
from typing import List, Dict, Any
import osv_scan
from core.model import UnifiedFinding
from scanners.base_scanner import BaseScanner

class OSVSCAPlugin(BaseScanner):
    """Plugin for Software Composition Analysis (SCA) using osv-scan."""

    def __init__(self):
        super().__init__(name="OSV-SCA")

    def get_name(self) -> str:
        return self.name

    def scan(self, target: str, is_directory: bool = False) -> List[UnifiedFinding]:
        """
        Analyzes dependencies in the target directory using osv-scan.
        
        Args:
            target: The target directory or file.
            is_directory: Boolean indicating if target is a directory.
            
        Returns:
            A list of UnifiedFinding instances.
        """
        findings = []
        
        # We need to scan the manifest files specifically, not just the directory
        manifest_files = self._find_manifest_files(target)
        
        if not manifest_files:
            print(f"    [!] No dependency manifest files found in {target}")
            return []

        for manifest_path in manifest_files:
            try:
                # Scan the specific manifest file
                result = osv_scan.scan(manifest_path)
                
                # Map the results
                severity_map = {
                    "CRITICAL": "CRITICAL",
                    "HIGH": "HIGH",
                    "MEDIUM": "MEDIUM",
                    "LOW": "LOW"
                }

                for sev_name, attr_name in severity_map.items():
                    severity_findings = getattr(result, attr_name.lower(), [])
                    for finding in severity_findings:
                        findings.append(self._map_to_unified(finding, sev_name))
            
            except Exception as e:
                print(f"    [!] Error scanning {manifest_path}: {e}")
                
        return findings

    def _find_manifest_files(self, target: str) -> List[str]:
        """Finds known dependency manifest files in the target path."""
        manifest_names = ["requirements.txt", "pyproject.toml", "setup.py", "Pipfile", "package.json"]
        found_files = []
        
        # If target is a file, just return it
        if not os.path.isdir(target):
            if os.path.exists(target):
                return [target]
            return []

        # If it's a directory, look for manifest files inside it
        for name in manifest_names:
            path = os.path.join(target, name)
            if os.path.exists(path):
                found_files.append(path)
                
        return found_files

    def _map_to_unified(self, finding: Any, severity: str) -> UnifiedFinding:
        """Maps osv-scan finding object to UnifiedFinding."""
        pkg_name = getattr(finding, 'package', 'Unknown Package')
        version = getattr(finding, 'version', 'Unknown Version')
        
        fix_info = "No fix available."
        if hasattr(finding, 'fix_versions') and finding.fix_versions:
            fix_info = f"Upgrade to {finding.fix_versions[0]}"

        return UnifiedFinding(
            source="osv-sca",
            file_path=f"dependency:{pkg_name}",
            line_number=0,
            vulnerability_type=f"SCA: {pkg_name} ({version}) - {severity}",
            raw_message=f"OSV Vulnerability found in {pkg_name}",
            context_snippet=f"Package: {pkg_name}, Version: {version}, Severity: {severity}",
            base_cvss=self._severity_to_cvss(severity),
            scanner_mitigation=fix_info
        )

    def _severity_to_cvss(self, severity: str) -> float:
        """Maps severity string to a base CVSS score."""
        mapping = {
            "CRITICAL": 9.5,
            "HIGH": 7.5,
            "MEDIUM": 5.0,
            "LOW": 2.5,
            "UNKNOWN": 0.0
        }
        return mapping.get(severity.upper(), 0.0)
