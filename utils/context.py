import ast
import os
from typing import Optional

def get_code_context(file_path: str, line_number: int, context_window: int = 50) -> str:
    """
    Extracts the relevant code context around a specific line.
    Attempts to find the entire function containing the line.
    If no function is found, it returns surrounding lines.

    Args:
        file_path: Path to the file.
        line_number: The line number where the issue was found.
        context_window: Number of lines to include before and after the target line.

    Returns:
        A string containing the code snippet.
    """
    if not os.path.exists(file_path):
        return "File not found."

    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            lines = f.readlines()
    except Exception as e:
        return f"Error reading file: {e}"

    # 1. Try to find the function/method context using AST
    try:
        tree = ast.parse("".join(lines))
        target_node = None
        
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Check if line_number is within the node's range
                # Note: node.lineno is 1-indexed
                if node.lineno <= line_number <= (getattr(node, 'end_lineno', node.lineno) + 1):
                    target_node = node
                    break
        
        if target_node:
            start = max(0, target_node.lineno - 1)
            end = min(len(lines), target_node.end_lineno if hasattr(target_node, 'end_lineno') else len(lines))
            return "".join(lines[start:end])

    except Exception:
        # Fallback to line-based context if AST parsing fails
        pass

    # 2. Fallback: Get surrounding lines
    start = max(0, line_number - context_window)
    end = min(len(lines), line_number + context_window)
    
    return "".join(lines[start:end])
