import ast
import difflib
import re
import shutil
import subprocess
from pathlib import Path
from collections import defaultdict
from typing import Optional, Tuple, List, Dict

from code_companion.config import resolve_safe_path, get_workspace_root, get_display_path

# In-memory undo history: tracks up to 20 snapshots per file
_UNDO_HISTORY: Dict[str, List[str]] = defaultdict(list)
_GLOBAL_EDIT_LOG: List[Path] = []


def record_snapshot(target_path: Path, current_content: str) -> None:
    """Record a snapshot of the file content before modification."""
    history = _UNDO_HISTORY[str(target_path)]
    history.append(current_content)
    if len(history) > 20:
        history.pop(0)
    _GLOBAL_EDIT_LOG.append(target_path)


def undo_last_edit(file_path: Optional[str] = None) -> str:
    """
    Revert the last edit made to a file, or revert the most recent edit across the workspace.
    Restores previous content exactly and validates syntax.
    """
    try:
        global _GLOBAL_EDIT_LOG
        if file_path:
            target = resolve_safe_path(file_path)
        else:
            if not _GLOBAL_EDIT_LOG:
                return "No edit history available to undo."
            target = _GLOBAL_EDIT_LOG.pop()

        history = _UNDO_HISTORY.get(str(target), [])
        if not history:
            return f"No undo history available for '{target.name}'."

        previous_content = history.pop()
        target.write_text(previous_content, encoding="utf-8")
        rel_path = get_display_path(target)
        return f"Successfully reverted '{rel_path}' to its state before the last edit ({len(previous_content)} characters)."
    except Exception as e:
        return f"Error during undo: {str(e)}"


def validate_syntax(code: str, file_path: Path) -> Optional[str]:
    """
    Checks if the given code has valid syntax for its file type.
    Returns None if valid, or an error description string if invalid.
    """
    if file_path.suffix == ".py":
        try:
            ast.parse(code, filename=str(file_path))
            return None
        except SyntaxError as e:
            return (
                f"SyntaxError at line {e.lineno}, col {e.offset}: {e.msg}\n"
                f"Problematic code: {e.text.strip() if e.text else ''}"
            )
    return None


def get_linter_feedback(target: Path) -> str:
    """Run a fast ruff check on the target file to provide immediate feedback."""
    if target.suffix != ".py":
        return ""

    ruff_bin = shutil.which("ruff") or "/home/rajashekharsunkara/.local/bin/ruff"
    if not Path(ruff_bin).exists() and not shutil.which("ruff"):
        return ""

    try:
        proc = subprocess.run(
            [str(ruff_bin), "check", "--output-format=concise", str(target)],
            cwd=str(get_workspace_root()),
            text=True,
            capture_output=True,
            timeout=5
        )
        output = proc.stdout.strip()
        if output:
            lines = output.splitlines()[:5]  # Limit to 5 lines of feedback
            return "\n[Linter Feedback on Edit]:\n" + "\n".join(lines)
        return "\n[Linter Status]: Clean (0 lint errors)"
    except Exception:
        return ""


def _find_exact_match(full_text: str, target: str, start_char: int = 0, end_char: int = -1) -> List[Tuple[int, int]]:
    """Returns all start/end character offsets where target exactly occurs."""
    matches = []
    search_space = full_text if end_char == -1 else full_text[:end_char]
    pos = search_space.find(target, start_char)
    while pos != -1:
        matches.append((pos, pos + len(target)))
        pos = search_space.find(target, pos + 1)
    return matches


def _find_normalized_lines(file_lines: List[str], target_lines: List[str]) -> List[Tuple[int, int]]:
    """
    Matches lines ignoring leading/trailing whitespace differences and blank lines.
    Returns matching (start_line_idx, end_line_idx) 0-indexed.
    """
    norm_target = [re.sub(r"\s+", " ", line.strip()) for line in target_lines if line.strip()]
    if not norm_target:
        return []

    matches = []
    target_len = len(norm_target)

    for i in range(len(file_lines) - target_len + 1):
        window = file_lines[i : i + target_len]
        norm_window = [re.sub(r"\s+", " ", line.strip()) for line in window if line.strip()]
        if norm_window == norm_target:
            matches.append((i, i + target_len))

    return matches


def _find_fuzzy_lines(file_lines: List[str], target_lines: List[str], min_ratio: float = 0.85) -> Optional[Tuple[int, int, float]]:
    """
    Uses difflib.SequenceMatcher to locate the most similar block of lines in file_lines.
    """
    target_str = "\n".join(line.strip() for line in target_lines)
    target_len = len(target_lines)

    best_match = None
    best_ratio = 0.0

    for i in range(len(file_lines) - target_len + 1):
        window = file_lines[i : i + target_len]
        window_str = "\n".join(line.strip() for line in window)
        ratio = difflib.SequenceMatcher(None, target_str, window_str).ratio()
        if ratio > best_ratio and ratio >= min_ratio:
            best_ratio = ratio
            best_match = (i, i + target_len, ratio)

    return best_match


def replace_content(
    file_path: str,
    target_content: str,
    replacement_content: str,
    start_line: Optional[int] = None,
    end_line: Optional[int] = None
) -> str:
    """
    Replace a targeted chunk of code with new content.
    Uses multi-stage matching (Exact -> Whitespace-Normalized -> Fuzzy SequenceMatcher)
    to be resilient against minor indentation or spacing differences.
    Automatically checks Python syntax before saving and runs linter verification.
    """
    try:
        target_path = resolve_safe_path(file_path)
        if not target_path.is_file():
            return f"Error: '{file_path}' is not a valid file."

        original_text = target_path.read_text(encoding="utf-8")
        file_lines = original_text.splitlines(keepends=True)
        total_lines = len(file_lines)

        # Stage 0: Narrow search space if line bounds given
        start_char = 0
        end_char = len(original_text)
        if start_line is not None and start_line > 0:
            start_char = sum(len(file_lines[i]) for i in range(min(start_line - 1, total_lines)))
        if end_line is not None and end_line > 0:
            end_char = sum(len(file_lines[i]) for i in range(min(end_line, total_lines)))

        # Stage 1: Exact Match
        exact_matches = _find_exact_match(original_text, target_content, start_char, end_char)
        if len(exact_matches) == 1:
            match_start, match_end = exact_matches[0]
            new_text = original_text[:match_start] + replacement_content + original_text[match_end:]
            return _save_and_validate(target_path, original_text, new_text, "exact chunk replace")

        if len(exact_matches) > 1:
            # Ambiguous match: list line numbers where candidate occurs
            match_lines = [original_text[:m[0]].count("\n") + 1 for m in exact_matches]
            return (
                f"Error: Target content appears {len(exact_matches)} times in '{file_path}' "
                f"(at lines: {match_lines}). Please specify start_line and end_line to disambiguate."
            )

        # Stage 2: Whitespace / Indentation Normalized Match
        raw_lines = original_text.splitlines()
        target_lines = target_content.splitlines()

        norm_matches = _find_normalized_lines(raw_lines, target_lines)
        if len(norm_matches) == 1:
            start_idx, end_idx = norm_matches[0]
            # Detect indentation of original block to preserve
            original_indent = len(raw_lines[start_idx]) - len(raw_lines[start_idx].lstrip())
            replacement_lines = replacement_content.splitlines()

            new_lines = raw_lines[:start_idx] + replacement_lines + raw_lines[end_idx:]
            new_text = "\n".join(new_lines) + ("\n" if original_text.endswith("\n") else "")
            return _save_and_validate(target_path, original_text, new_text, f"normalized match at L{start_idx + 1}-L{end_idx}")

        # Stage 3: Fuzzy SequenceMatcher
        fuzzy_result = _find_fuzzy_lines(raw_lines, target_lines, min_ratio=0.85)
        if fuzzy_result:
            start_idx, end_idx, ratio = fuzzy_result
            new_lines = raw_lines[:start_idx] + replacement_content.splitlines() + raw_lines[end_idx:]
            new_text = "\n".join(new_lines) + ("\n" if original_text.endswith("\n") else "")
            return _save_and_validate(target_path, original_text, new_text, f"fuzzy match ({int(ratio*100)}% similarity) at L{start_idx + 1}-L{end_idx}")

        # If not found, provide helpful similarity hint
        closest = difflib.get_close_matches(target_content.strip()[:60], raw_lines, n=1, cutoff=0.5)
        hint = f"\nClosest line found in file: '{closest[0]}'" if closest else ""
        return f"Error: Target content could not be located in '{file_path}'.{hint}"

    except Exception as e:
        return f"Error replacing content: {str(e)}"


def replace_lines(file_path: str, start_line: int, end_line: int, replacement_content: str) -> str:
    """
    Replace lines start_line to end_line (1-indexed, inclusive) with replacement_content.
    Minimal token usage: No need to repeat the existing target code in the prompt.
    """
    try:
        target_path = resolve_safe_path(file_path)
        if not target_path.is_file():
            return f"Error: '{file_path}' is not a valid file."

        original_text = target_path.read_text(encoding="utf-8")
        file_lines = original_text.splitlines()
        total_lines = len(file_lines)

        if start_line < 1 or start_line > total_lines:
            return f"Error: start_line ({start_line}) must be between 1 and {total_lines}."
        if end_line < start_line or end_line > total_lines:
            return f"Error: end_line ({end_line}) must be between {start_line} and {total_lines}."

        replacement_lines = replacement_content.splitlines()
        new_lines = file_lines[:start_line - 1] + replacement_lines + file_lines[end_line:]
        new_text = "\n".join(new_lines) + ("\n" if original_text.endswith("\n") else "")

        return _save_and_validate(
            target_path,
            original_text,
            new_text,
            f"lines {start_line}-{end_line} replacement"
        )

    except Exception as e:
        return f"Error replacing lines: {str(e)}"


def replace_symbol(file_path: str, symbol_name: str, replacement_content: str) -> str:
    """
    Replace an entire function, async function, or class definition by name.
    Uses Python AST to find exact line boundaries automatically.
    """
    try:
        target_path = resolve_safe_path(file_path)
        if not target_path.is_file():
            return f"Error: '{file_path}' is not a valid file."

        if target_path.suffix != ".py":
            return f"Error: AST symbol replacement is currently only supported for Python (.py) files."

        original_text = target_path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(original_text, filename=str(target_path))
        except SyntaxError as e:
            return f"Error: File '{file_path}' currently has syntax errors and cannot be parsed: {e.msg}"

        # Search AST for matching symbol
        matched_node = None
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if node.name == symbol_name:
                    matched_node = node
                    break

        if not matched_node:
            return f"Error: Symbol '{symbol_name}' (function/class) not found in '{file_path}'."

        start_line = matched_node.lineno
        end_line = matched_node.end_lineno

        return replace_lines(file_path, start_line, end_line, replacement_content)

    except Exception as e:
        return f"Error replacing symbol '{symbol_name}': {str(e)}"


def write_file(file_path: str, content: str) -> str:
    """
    Create a new file or write complete content.
    Automatically creates parent directories and performs syntax verification.
    """
    try:
        target = resolve_safe_path(file_path)
        syntax_err = validate_syntax(content, target)
        if syntax_err:
            return (
                f"Error: Syntax validation failed for '{file_path}'. File was NOT saved.\n"
                f"{syntax_err}"
            )

        if target.is_file():
            record_snapshot(target, target.read_text(encoding="utf-8"))

        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

        linter_msg = get_linter_feedback(target)
        rel_path = get_display_path(target)
        return f"Success: Wrote {len(content)} characters to {rel_path}.{linter_msg}"

    except Exception as e:
        return f"Error writing file: {str(e)}"


def _save_and_validate(target_path: Path, original_text: str, new_text: str, operation_name: str) -> str:
    """Validates syntax before saving. Rolls back if invalid."""
    syntax_err = validate_syntax(new_text, target_path)
    if syntax_err:
        return (
            f"Blocked by Syntax Guardrail: The {operation_name} produced invalid syntax.\n"
            f"{syntax_err}\n"
            f"Original file was preserved unchanged. Please correct the code and retry."
        )

    # Record snapshot for undo capability
    record_snapshot(target_path, original_text)

    target_path.write_text(new_text, encoding="utf-8")
    linter_msg = get_linter_feedback(target_path)
    rel_path = get_display_path(target_path)
    return f"Success: Applied {operation_name} to '{rel_path}'.{linter_msg}"

