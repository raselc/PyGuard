from typing import List, Dict, Any, Optional
from core.model import UnifiedFinding, Verification
from scanners.base_scanner import BaseScanner
from utils.file_ops import FileOps
from llm.client import LLMClient
from llm.prompt_templates import VERIFICATION_SYSTEM_PROMPT
from utils.context import get_code_context
import os

class Orchestrator:
    """
    The core engine that orchestrates the scanning, SCA, and verification workflow.
    """

    def __init__(self, root_dir: str, scanners: List[BaseScanner], llm_client: Optional[LLMClient] = None):
        self.root_dir = os.path.abspath(root_dir)
        self.scanners = scanners
        self.file_ops = FileOps()
        self.llm_client = llm_client
        self.findings: List[UnifiedFinding] = []

    def run_scan(self) -> List[UnifiedFinding]:
        """
        Executes the full scanning lifecycle.
        """
        print(f"[*] Starting scan in: {self.root_dir}")
        
        # 1. Run SCA (Once per project)
        print("[*] Running SCA (Dependency Analysis)...")
        for scanner in self.scanners:
            if "SCA" in scanner.get_name():
                project_findings = scanner.scan(self.root_dir, is_directory=True)
                self.findings.extend(project_findings)
                if project_findings:
                    print(f"    [+] Found {len(project_findings)} SCA vulnerabilities.")
                else:
                    print(f"    [-] No SCA vulnerabilities found.")

        # 2. Discover Python files
        files = self.file_ops.find_python_files(self.root_dir)
        print(f"[*] Found {len(files)} Python files.")

        # 3. Run SAST (Scanner-by-scanner for summary reporting)
        print("[*] Running SAST (Static Analysis)...")
        for scanner in self.scanners:
            if "SCA" not in scanner.get_name():
                scanner_findings_count = 0
                print(f"[*] Running {scanner.get_name()}...")
                for file_path in files:
                    file_findings = scanner.scan(file_path, is_directory=False)
                    self.findings.extend(file_findings)
                    scanner_findings_count += len(file_findings)
                
                if scanner_findings_count > 0:
                    print(f"    [+] Found {scanner_findings_count} vulnerabilities.")
                else:
                    print(f"    [-] No vulnerabilities found.")

        # 4. LLM Verification
        if self.llm_client:
            self._verify_findings()
        else:
            print("[!] No LLM Client provided. Skipping verification phase.")

        return self.findings

    def _verify_findings(self):
        """Orchestrates the LLM verification for each finding."""
        if not self.findings:
            print("[*] No findings found to verify.")
            return

        print(f"[*] Verifying {len(self.findings)} findings with LLM...")
        
        for finding in self.findings:
            # 1. Extract Context
            context = get_code_context(finding.file_path, finding.line_number)
            
            # 2. Construct User Prompt
            user_prompt = (
                f"Vulnerability Found:\n"
                f"Type: {finding.vulnerability_type}\n"
                f"Message: {finding.raw_message}\n\n"
                f"Code Context:\n```python\n{context}\n```\n\n"
                f"Please analyze this code and determine if this is a real vulnerability."
            )
            
            # 3. Call LLM
            verification_result = self.llm_client.verify_finding(
                system_prompt=VERIFICATION_SYSTEM_PROMPT,
                user_prompt=user_prompt
            )
            
            # 4. Map response to the finding
            if isinstance(verification_result, dict):
                verdict = verification_result.get("verdict", "failed_to_verify")
                status = "confirmed" if verdict == "True Positive" else ("false_positive" if verdict == "False Positive" else "failed_to_verify")
                
                finding.verification = Verification(
                    status=status,
                    llm_score=float(verification_result.get("score", 0.0)),
                    reasoning=verification_result.get("reasoning", "No reasoning provided."),
                    llm_mitigation=verification_result.get("mitigation", "No mitigation provided.")
                )
            else:
                finding.verification = None

        print("[*] LLM Verification complete.")

    def get_summary(self) -> Dict[str, Any]:
        """Returns basic statistics about the scan."""
        return {
            "total_files_scanned": len(self.file_ops.find_python_files(self.root_dir)),
            "total_findings": len(self.findings),
            "findings": self.findings
        }
