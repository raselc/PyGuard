from rich.console import Console
from rich.table import Table
from typing import List
import os
from core.model import UnifiedFinding
from utils.summary import SummaryGenerator

console = Console()

def print_findings_table(findings: List[UnifiedFinding]):
    """Prints a beautiful table of findings using Rich."""
    if not findings:
        console.print("[yellow]No findings found![/yellow]")
        return

    table = Table(title="🔍 PyGuard Scan Results", header_style="bold cyan")

    table.add_column("File", style="cyan")
    table.add_column("Line", style="magenta")
    table.add_column("Type", style="green")
    #table.add_column("Base Score", style="yellow")
    table.add_column("Verified Score", style="red")
    table.add_column("Reasoning", style="white")
    table.add_column("Scanner Mitigation", style="blue")
    table.add_column("LLM Mitigation", style="dim")

    for f in findings:
        # Get only filename and immediate parent for brevity
        parts = f.file_path.split(os.sep)
        display_path = os.path.join(parts[-2], parts[-1]) if len(parts) > 1 else parts[-1]

        if f.verification:
            verified_score = str(f.verification.llm_score)
            reasoning = f.verification.reasoning
            llm_mitigation = f.verification.llm_mitigation
        else:
            verified_score = "N/A"
            reasoning = "Waiting for LLM..."
            llm_mitigation = "N/A"

        table.add_row(
            display_path,
            str(f.line_number),
            f.vulnerability_type,
            str(f.base_cvss),
            str(verified_score),
            reasoning[:50] + "..." if len(reasoning) > 50 else reasoning,
            f.scanner_mitigation,
            llm_mitigation
        )
    
    console.print(table)

def print_summary(stats: dict):
    """Prints a formatted summary block."""
    console.print("\n[bold green]📊 Scan Summary[/bold green]")
    console.print(f"Total Findings:      {stats['total_findings']}")
    console.print(f"True Positives:      {stats['true_positives']}")
    console.print(f"False Positives:     {stats['false_positives']}")
    console.print(f"Average Security Score: [bold red]{stats['avg_security_score']}[/bold red]")
    console.print("=" * 40)
