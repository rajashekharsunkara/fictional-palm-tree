import ast
import fnmatch
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional

from code_companion.config import resolve_safe_path, get_workspace_root, get_display_path

IGNORED_DIRS = {
    ".git", ".venv", "venv", "__pycache__", "node_modules",
    "dist", "build", "wheels", ".egg-info", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".idea", ".vscode"
}

MAX_VIEW_LINES = 150


def view_file(file_path: str, start_line: int = 1, end_line: int = 100) -> str:
    """
    Read a slice of a file with line numbers.
    Lines are 1-indexed. Maximum 150 lines per call to conserve context tokens.
    """
    try:
        target = resolve_safe_path(file_path)
        if not target.is_file():
            return f"Error: '{file_path}' is not a valid file."

        content = target.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()
        total_lines = len(lines)

        if total_lines == 0:
            return f"File '{file_path}' is empty (0 lines)."

        # Validate and bound line numbers
        start = max(1, start_line)
        end = min(total_lines, end_line)

        if start > total_lines:
            return (
                f"Error: start_line {start} exceeds total lines ({total_lines}) "
                f"in '{file_path}'."
            )

        if end < start:
            return f"Error: end_line ({end}) must be greater than or equal to start_line ({start})."

        # Cap lines displayed
        requested_count = end - start + 1
        if requested_count > MAX_VIEW_LINES:
            end = start + MAX_VIEW_LINES - 1
            truncated_msg = f"\n[Output capped at {MAX_VIEW_LINES} lines. Use start_line={end + 1} to view more.]"
        else:
            truncated_msg = ""

        # Format lines with line numbers
        pad = len(str(end))
        slice_lines = lines[start - 1 : end]
        formatted = [
            f"{i:>{pad}}: {line}"
            for i, line in enumerate(slice_lines, start=start)
        ]

        display_name = get_display_path(target)
        header = f"--- {display_name} (Lines {start}-{end} of {total_lines}) ---"
        return f"{header}\n" + "\n".join(formatted) + truncated_msg

    except Exception as e:
        return f"Error viewing file: {str(e)}"


def get_code_outline(file_path: str) -> str:
    """
    Extract a high-level structural outline of classes, methods, and functions
    with their exact line ranges. Uses <100 tokens to comprehend massive files.
    """
    try:
        target = resolve_safe_path(file_path)
        if not target.is_file():
            return f"Error: '{file_path}' is not a valid file."

        source = target.read_text(encoding="utf-8", errors="replace")
        disp = Path(get_display_path(target))

        # Python AST outline
        if target.suffix == ".py":
            return _outline_python(source, disp)

        # JavaScript / TypeScript outline
        if target.suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs"):
            return _outline_js_ts(source, disp)

        # Rust outline
        if target.suffix == ".rs":
            return _outline_rust(source, disp)

        # Markdown headings outline
        if target.suffix in (".md", ".markdown"):
            return _outline_markdown(source, disp)

        # Fallback line count & sample
        line_count = len(source.splitlines())
        return f"Outline for {target.name}: {line_count} lines (language-specific outline not supported for {target.suffix})."

    except Exception as e:
        return f"Error generating outline: {str(e)}"


def _outline_python(source: str, rel_path: Path) -> str:
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        return f"Syntax error in '{rel_path}' at line {e.lineno}: {e.msg}. Cannot generate AST outline."

    items: List[str] = [f"=== AST Outline for {rel_path} ==="]

    def format_args(args: ast.arguments) -> str:
        names = [a.arg for a in args.args]
        return ", ".join(names)

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            args_str = format_args(node.args)
            items.append(
                f"[L{node.lineno:03d}-L{node.end_lineno:03d}] {prefix} {node.name}({args_str})"
            )
        elif isinstance(node, ast.ClassDef):
            bases = [ast.unparse(b) for b in node.bases]
            bases_str = f"({', '.join(bases)})" if bases else ""
            items.append(f"[L{node.lineno:03d}-L{node.end_lineno:03d}] class {node.name}{bases_str}:")
            for subnode in node.body:
                if isinstance(subnode, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    sub_prefix = "async def" if isinstance(subnode, ast.AsyncFunctionDef) else "def"
                    sub_args = format_args(subnode.args)
                    items.append(
                        f"    [L{subnode.lineno:03d}-L{subnode.end_lineno:03d}] {sub_prefix} {subnode.name}({sub_args})"
                    )

    if len(items) == 1:
        return f"File '{rel_path}' has no top-level classes or functions (e.g. script/config)."

    return "\n".join(items)


def _outline_markdown(source: str, rel_path: Path) -> str:
    lines = source.splitlines()
    headings = []
    for i, line in enumerate(lines, start=1):
        if line.startswith("#"):
            headings.append(f"[L{i:03d}] {line.strip()}")
    if not headings:
        return f"Markdown file '{rel_path}' has no headings."
    return f"=== Markdown Headings for {rel_path} ===\n" + "\n".join(headings)


def search_code(query: str, pattern: str = "*", is_regex: bool = False, max_results: int = 25, directory: Optional[str] = None) -> str:
    """
    Fast, token-efficient search across files in the workspace (or a specified directory).
    Filters out dependencies, virtual environments, and build artifacts.
    """
    try:
        root = resolve_safe_path(directory) if directory else get_workspace_root()
        if not root.exists():
            return f"Error: Directory {root} does not exist."

        if is_regex:
            regex = re.compile(query, re.IGNORECASE)
        else:
            escaped = re.escape(query)
            regex = re.compile(escaped, re.IGNORECASE)

        results = []

        for current_dir, dirs, files in os.walk(root):
            # Prune noisy directories in place
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]

            for file_name in files:
                if pattern != "*" and not fnmatch.fnmatch(file_name, pattern):
                    continue

                full_path = Path(current_dir) / file_name
                try:
                    rel_path = get_display_path(full_path)
                    content = full_path.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue

                for line_num, line in enumerate(content.splitlines(), start=1):
                    if regex.search(line):
                        clean_line = line.strip()
                        if len(clean_line) > 120:
                            clean_line = clean_line[:117] + "..."
                        results.append(f"{rel_path}:{line_num}: {clean_line}")
                        if len(results) >= max_results:
                            break
                if len(results) >= max_results:
                    break
            if len(results) >= max_results:
                break

        if not results:
            return f"No matches found for '{query}' with pattern '{pattern}'."

        header = f"Found {len(results)} match(es)" + (f" (capped at {max_results}):" if len(results) == max_results else ":")
        return header + "\n" + "\n".join(results)

    except Exception as e:
        return f"Search error: {str(e)}"


def list_project_files(directory: str = ".", max_depth: int = 3) -> str:
    """
    List files and directories in a structured tree up to max_depth.
    Excludes dependency and build directories.
    """
    try:
        target_dir = resolve_safe_path(directory)
        if not target_dir.exists():
            return f"Error: Directory '{directory}' does not exist."

        output_lines = [f"Directory: {target_dir.name} ({target_dir})"]

        def walk(current: Path, depth: int, prefix: str):
            if depth > max_depth:
                return
            try:
                entries = sorted(current.iterdir(), key=lambda e: (not e.is_dir(), e.name.lower()))
            except PermissionError:
                return

            entries = [e for e in entries if e.name not in IGNORED_DIRS and not e.name.startswith(".")]
            for idx, entry in enumerate(entries):
                is_last = (idx == len(entries) - 1)
                connector = "└── " if is_last else "├── "
                sub_prefix = "    " if is_last else "│   "

                if entry.is_dir():
                    output_lines.append(f"{prefix}{connector}{entry.name}/")
                    walk(entry, depth + 1, prefix + sub_prefix)
                else:
                    output_lines.append(f"{prefix}{connector}{entry.name}")

        walk(target_dir, depth=1, prefix="")
        return "\n".join(output_lines)

    except Exception as e:
        return f"Error listing files: {str(e)}"


def _outline_js_ts(source: str, rel_path: Path) -> str:
    lines = source.splitlines()
    items = [f"=== JS/TS Outline for {rel_path} ==="]
    fn_pattern = re.compile(r'^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+(\w+)\s*\(([^)]*)\)')
    class_pattern = re.compile(r'^(?:export\s+)?(?:default\s+)?class\s+(\w+)')
    arrow_pattern = re.compile(r'^(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>')
    type_pattern = re.compile(r'^(?:export\s+)?(?:interface|type)\s+(\w+)')

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        m_fn = fn_pattern.match(stripped)
        if m_fn:
            items.append(f"[L{idx:03d}] function {m_fn.group(1)}({m_fn.group(2)})")
            continue
        m_class = class_pattern.match(stripped)
        if m_class:
            items.append(f"[L{idx:03d}] class {m_class.group(1)}")
            continue
        m_arrow = arrow_pattern.match(stripped)
        if m_arrow:
            items.append(f"[L{idx:03d}] const {m_arrow.group(1)} = ({m_arrow.group(2)}) =>")
            continue
        m_type = type_pattern.match(stripped)
        if m_type:
            items.append(f"[L{idx:03d}] type/interface {m_type.group(1)}")
            continue

    if len(items) == 1:
        return f"File '{rel_path}' has no top-level functions or classes."
    return "\n".join(items)


def _outline_rust(source: str, rel_path: Path) -> str:
    lines = source.splitlines()
    items = [f"=== Rust Outline for {rel_path} ==="]
    pattern = re.compile(r'^(?:pub(?:\([^)]+\))?\s+)?(?:async\s+)?(fn|struct|enum|trait|impl(?:\s+<[^>]+>)?)\s+(\w+)')
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        m = pattern.match(stripped)
        if m:
            items.append(f"[L{idx:03d}] {m.group(1)} {m.group(2)}")

    if len(items) == 1:
        return f"File '{rel_path}' has no top-level Rust items."
    return "\n".join(items)


def find_definition(symbol_name: str, directory: Optional[str] = None) -> str:
    """
    Locate where a function, method, class, interface, or type is defined across the workspace or specified directory.
    Saves hundreds of tokens compared to general text search.
    """
    root = resolve_safe_path(directory) if directory else get_workspace_root()
    clean_sym = re.escape(symbol_name.strip())

    def_regex = re.compile(
        rf'^\s*(?:'
        rf'(?:async\s+)?def\s+{clean_sym}\b|'
        rf'class\s+{clean_sym}\b|'
        rf'(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+{clean_sym}\b|'
        rf'(?:export\s+)?(?:const|let|var)\s+{clean_sym}\s*=\s*(?:async\s*)?\(|'
        rf'(?:export\s+)?(?:interface|type)\s+{clean_sym}\b|'
        rf'(?:pub(?:\([^)]+\))?\s+)?(?:async\s+)?fn\s+{clean_sym}\b|'
        rf'(?:pub(?:\([^)]+\))?\s+)?(?:struct|enum|trait)\s+{clean_sym}\b|'
        rf'func\s+(?:\([^)]+\)\s+)?{clean_sym}\b'
        rf')'
    )

    matches = []
    for current_dir, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")]
        for file_name in files:
            if not file_name.endswith((".py", ".js", ".jsx", ".ts", ".tsx", ".rs", ".go")):
                continue
            full_path = Path(current_dir) / file_name
            try:
                content = full_path.read_text(encoding="utf-8", errors="ignore")
                for line_idx, line in enumerate(content.splitlines(), start=1):
                    if def_regex.search(line):
                        rel = get_display_path(full_path)
                        matches.append(f"{rel}:{line_idx}: {line.strip()}")
            except Exception:
                continue

    if not matches:
        return f"No definition found for symbol '{symbol_name}' in {root}."
    return f"Found {len(matches)} definition(s) for '{symbol_name}':\n" + "\n".join(matches)


def get_git_diff(file_path: Optional[str] = None, staged: bool = False) -> str:
    """
    Show current uncommitted git changes in the workspace.
    Allows the AI to inspect and self-verify its own edits in unified diff format.
    """
    root = get_workspace_root()
    cmd = ["git", "diff"]
    if staged:
        cmd.append("--cached")
    if file_path:
        target = resolve_safe_path(file_path)
        cmd.append(str(target))
        # Use target's parent if outside current root
        git_dir = target.parent if not (root / ".git").exists() else root
    else:
        git_dir = root

    if not (git_dir / ".git").exists() and not shutil.which("git"):
        return "Notice: Not inside a git repository."

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(git_dir),
            text=True,
            capture_output=True,
            timeout=10
        )
        output = proc.stdout.strip()
        if not output:
            return "No uncommitted git changes."

        lines = output.splitlines()
        if len(lines) > 150:
            return "\n".join(lines[:150]) + f"\n\n[Diff truncated at 150 lines ({len(lines)} total lines).]"
        return output

    except Exception as e:
        return f"Error running git diff: {str(e)}"


def get_workspace_summary(folder_path: Optional[str] = None) -> str:
    """
    Detects project type, tech stack, package managers, test runners,
    and git status in under 100 tokens. Great for bootstrapping a new chat.
    """
    root = resolve_safe_path(folder_path) if folder_path else get_workspace_root()
    indicators = []

    # Detect Languages & Frameworks
    if (root / "pyproject.toml").exists() or (root / "setup.py").exists() or (root / "requirements.txt").exists():
        pkg = "uv" if (root / "uv.lock").exists() else ("poetry" if (root / "poetry.lock").exists() else "pip")
        indicators.append(f"Python ({pkg})")
    if (root / "package.json").exists():
        pm = "pnpm" if (root / "pnpm-lock.yaml").exists() else ("yarn" if (root / "yarn.lock").exists() else "npm")
        indicators.append(f"Node.js/TypeScript ({pm})")
    if (root / "Cargo.toml").exists():
        indicators.append("Rust (Cargo)")
    if (root / "go.mod").exists():
        indicators.append("Go")

    # Detect Git status
    git_info = "Not a git repo"
    if (root / ".git").exists() and shutil.which("git"):
        try:
            branch_proc = subprocess.run(["git", "branch", "--show-current"], cwd=str(root), text=True, capture_output=True, timeout=3)
            status_proc = subprocess.run(["git", "status", "--porcelain"], cwd=str(root), text=True, capture_output=True, timeout=3)
            branch = branch_proc.stdout.strip() or "detached"
            dirty = len(status_proc.stdout.strip().splitlines()) if status_proc.stdout.strip() else 0
            git_info = f"branch '{branch}', {dirty} modified file(s)"
        except Exception:
            git_info = "git detected"

    # Top directories
    try:
        top_dirs = [d.name for d in root.iterdir() if d.is_dir() and d.name not in IGNORED_DIRS and not d.name.startswith(".")]
    except Exception:
        top_dirs = []

    summary = [
        f"=== Workspace Summary: {root.name} ===",
        f"Root Path: {root}",
        f"Tech Stack: {', '.join(indicators) if indicators else 'Generic / Polyglot'}",
        f"Git Status: {git_info}",
        f"Key Directories: {', '.join(sorted(top_dirs)) if top_dirs else '(none)'}"
    ]
    return "\n".join(summary)


