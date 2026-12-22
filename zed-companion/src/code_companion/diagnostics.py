import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Optional, List, Dict, Any

from code_companion.config import resolve_safe_path, get_workspace_root


def get_diagnostics(file_path: Optional[str] = None) -> str:
    """
    Run fast static analysis and lint diagnostics using Ruff.
    Returns pinpointed error coordinates and snippet context for each issue.
    Allows LLMs to see and fix faults in 1 hop without reading entire files.
    """
    root = get_workspace_root()
    ruff_bin = shutil.which("ruff") or "/home/rajashekharsunkara/.local/bin/ruff"

    if not Path(ruff_bin).exists() and not shutil.which("ruff"):
        return "Notice: 'ruff' linter is not installed on this system. Cannot run automated diagnostics."

    cmd = [str(ruff_bin), "check", "--output-format=json"]
    if file_path:
        target = resolve_safe_path(file_path)
        if not target.exists():
            return f"Error: Target '{file_path}' does not exist."
        cmd.append(str(target))
    else:
        cmd.append(str(root))

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            text=True,
            capture_output=True,
            timeout=15
        )
        stdout = proc.stdout.strip()
        if not stdout:
            if proc.returncode == 0:
                return "All clear: No lint or syntax issues found in workspace."
            return f"Diagnostic Notice (Exit Code {proc.returncode}):\n{proc.stderr.strip()}"

        try:
            issues: List[Dict[str, Any]] = json.loads(stdout)
        except json.JSONDecodeError:
            return f"Raw Diagnostics Output:\n{stdout}"

        if not issues:
            return "All clear: No lint or syntax issues found."

        report = [f"Found {len(issues)} issue(s):"]

        for idx, item in enumerate(issues, start=1):
            raw_file = item.get("filename", "")
            try:
                rel_file = Path(raw_file).relative_to(root)
            except Exception:
                rel_file = raw_file

            row = item.get("location", {}).get("row", 0)
            col = item.get("location", {}).get("column", 0)
            code = item.get("code", "ERROR")
            message = item.get("message", "Unknown issue")

            header = f"\n[{idx}] {rel_file}:{row}:{col} - {code}: {message}"
            report.append(header)

            # Enrich with a snippet preview if file is accessible
            file_path_obj = Path(raw_file)
            if file_path_obj.is_file():
                try:
                    lines = file_path_obj.read_text(encoding="utf-8", errors="replace").splitlines()
                    start_ctx = max(1, row - 2)
                    end_ctx = min(len(lines), row + 2)
                    pad = len(str(end_ctx))

                    snippet_lines = []
                    for line_idx in range(start_ctx, end_ctx + 1):
                        prefix = ">>>" if line_idx == row else "   "
                        snippet_lines.append(f"{prefix} {line_idx:>{pad}}: {lines[line_idx - 1]}")
                        if line_idx == row and col > 0:
                            pointer = " " * (pad + 5 + col - 1) + "^"
                            snippet_lines.append(pointer)
                    report.append("\n".join(snippet_lines))
                except Exception:
                    pass

        return "\n".join(report)

    except subprocess.TimeoutExpired:
        return "Error: Diagnostic process timed out after 15 seconds."
    except Exception as e:
        return f"Diagnostic execution error: {str(e)}"


def diagnose_test_failure(test_path: str = "") -> str:
    """
    Run pytest with concise failure output.
    Filters out passing test noise and extracts failing assertions, line numbers,
    and offending code context to minimize token usage.
    """
    root = get_workspace_root()
    pytest_bin = shutil.which("pytest") or "pytest"

    cmd = [pytest_bin, "-q", "--tb=short", "--no-header"]
    if test_path:
        target = resolve_safe_path(test_path)
        cmd.append(str(target))

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            text=True,
            capture_output=True,
            timeout=30
        )

        if proc.returncode == 0:
            return f"Success: All tests passed!\n{proc.stdout.strip()}"

        raw_output = proc.stdout + "\n" + proc.stderr
        lines = raw_output.splitlines()

        # Parse failures section
        failure_blocks: List[str] = []
        capture = False
        current_block: List[str] = []

        for line in lines:
            if "=== FAILURES ===" in line or "=== ERRORS ===" in line:
                capture = True
                continue
            if capture and line.startswith("===") and "failed" in line:
                if current_block:
                    failure_blocks.append("\n".join(current_block))
                break

            if capture:
                if line.startswith("___"):  # New test failure header
                    if current_block:
                        failure_blocks.append("\n".join(current_block))
                        current_block = []
                current_block.append(line)

        if current_block:
            failure_blocks.append("\n".join(current_block))

        if not failure_blocks:
            # Fallback to compact tail if parsing fails
            return f"Pytest Failed (Exit code {proc.returncode}):\n" + "\n".join(lines[-25:])

        summary = [f"Pytest Detected {len(failure_blocks)} Failure(s):"]
        for idx, block in enumerate(failure_blocks, start=1):
            summary.append(f"\n--- Failure #{idx} ---\n{block.strip()}")

        return "\n".join(summary)

    except subprocess.TimeoutExpired:
        return "Error: Pytest timed out after 30 seconds."
    except Exception as e:
        return f"Test diagnosis error: {str(e)}"


def inspect_traceback(traceback_text: str) -> str:
    """
    Analyze a Python traceback to find the exact fault line in the workspace.
    Loads surrounding code context and suggests the file and line range to edit.
    """
    root = get_workspace_root()

    # Match: File "path", line X, in func
    pattern = re.compile(r'File "([^"]+)", line (\d+), in (\w+)')
    matches = pattern.findall(traceback_text)

    if not matches:
        return "Notice: No Python stack frames (File \"...\", line ...) identified in provided traceback."

    # Search in reverse to find the innermost frame belonging to workspace
    found_frame = None
    for file_str, line_str, func_name in reversed(matches):
        p = Path(file_str).resolve()
        try:
            if p.is_relative_to(root) and p.is_file():
                found_frame = (p, int(line_str), func_name)
                break
        except Exception:
            continue

    if not found_frame:
        # Fallback: check if the filename exists relatively in root
        for file_str, line_str, func_name in reversed(matches):
            candidate = (root / file_str).resolve()
            if candidate.is_file():
                found_frame = (candidate, int(line_str), func_name)
                break

    if not found_frame:
        return "Traceback matched frames, but none resolve inside the current workspace."

    target_file, line_num, func = found_frame
    rel_path = target_file.relative_to(root)

    try:
        content = target_file.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()
        start = max(1, line_num - 4)
        end = min(len(lines), line_num + 4)
        pad = len(str(end))

        snippet = []
        for i in range(start, end + 1):
            prefix = ">>>" if i == line_num else "   "
            snippet.append(f"{prefix} {i:>{pad}}: {lines[i - 1]}")

        diagnosis = [
            f"=== Fault Pinpointed in Workspace ===",
            f"File: {rel_path}",
            f"Function: {func}",
            f"Line: {line_num}",
            f"\nCode Context (Lines {start}-{end}):",
            "\n".join(snippet),
            f"\nRecommended action: Call view_file(file_path='{rel_path}', start_line={start}, end_line={end}) "
            f"or replace_content / replace_lines to fix."
        ]
        return "\n".join(diagnosis)

    except Exception as e:
        return f"Error loading source snippet for fault at {rel_path}:{line_num}: {str(e)}"
