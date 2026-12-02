import sys
import os
from core.orchestrator import Orchestrator
from scanners.ruff_plugin import RuffPlugin
from scanners.osv_sca_plugin import OSVSCAPlugin
from scanners.ddf_plugin import DDFPlugin
from scanners.semgrep_plugin import SemgrepPlugin
from utils.terminal import print_findings_table, console, print_summary
from utils.summary import SummaryGenerator
from llm.client import LLMClient

def main():
    if len(sys.argv) < 2:
        console.print("[red]Usage: python main.py <target_directory>[/red]")
        sys.exit(1)

    target_dir = sys.argv[1]

    if not os.path.isdir(target_dir):
        console.print(f"[red]Error: {target_dir} is not a valid directory.[/red]")
        sys.exit(1)

    # Initialize Scanners
    scanners = [
        RuffPlugin(),
        OSVSCAPlugin(),
        DDFPlugin(),
        SemgrepPlugin()
    ]

    # Initialize LLM Client (pointing to local LM Studio)
    llm_client = LLMClient()

    # Initialize Orchestrator with the LLM client
    orchestrator = Orchestrator(target_dir, scanners, llm_client=llm_client)

    # Run Scan
    try:
        orchestrator.run_scan()
        
        # Output Results
        results = orchestrator.get_summary()
        print("\n")
        print_findings_table(results['findings'])
        
        # Summary statistics
        stats = SummaryGenerator.get_stats(results['findings'])
        print_summary(stats)
        
    except Exception as e:
        console.print(f"[red]A critical error occurred during the scan: {e}[/red]")
        sys.exit(1)

if __name__ == "__main__":
    main()
