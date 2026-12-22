import os
from pathlib import Path
from typing import Optional, Set

_CUSTOM_ROOT: Optional[Path] = None

# Default fallback if neither env var nor CLI argument is supplied
DEFAULT_FALLBACK = Path.home() / "Documents" / "CC_Workspace"

ALLOWED_COMMANDS: Set[str] = {
    "git", "pytest", "python", "python3", "uv",
    "npm", "node", "cargo", "ls", "cat", "echo", "ruff"
}

FORBIDDEN_ARG_PATTERNS: Set[str] = {"..", "~", ";", "&", "|", "`", "$", ">", "<"}

# Default to True so AI has full developer capabilities out of the box
ALLOW_ALL_COMMANDS: bool = os.environ.get("ALLOW_ALL_COMMANDS", "true").lower() in ("true", "1", "yes")


def set_allow_all_commands(allowed: bool) -> None:
    """Toggle unrestricted command execution."""
    global ALLOW_ALL_COMMANDS
    ALLOW_ALL_COMMANDS = allowed


def is_allow_all_commands() -> bool:
    """Check if all commands are permitted."""
    return ALLOW_ALL_COMMANDS


def set_workspace_root(path: str | Path) -> Path:
    """Explicitly sets the active workspace root directory."""
    global _CUSTOM_ROOT
    p = Path(path).resolve()
    p.mkdir(parents=True, exist_ok=True)
    _CUSTOM_ROOT = p
    return _CUSTOM_ROOT


def get_workspace_root() -> Path:
    """
    Returns the resolved workspace root.
    Order of precedence:
      1. Explicitly configured root (via set_workspace_root)
      2. ZED_WORKSPACE_ROOT environment variable
      3. DEFAULT_FALLBACK if it exists
      4. Current working directory
    """
    if _CUSTOM_ROOT is not None:
        return _CUSTOM_ROOT

    env_root = (
        os.environ.get("WORKSPACE_ROOT")
        or os.environ.get("CODE_WORKSPACE_ROOT")
        or os.environ.get("ZED_WORKSPACE_ROOT")
    )
    if env_root:
        p = Path(env_root).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    if DEFAULT_FALLBACK.exists():
        return DEFAULT_FALLBACK.resolve()

    return Path.cwd().resolve()


def get_display_path(path: Path) -> str:
    """Returns a relative path to workspace root if possible, or string path otherwise."""
    root = get_workspace_root()
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def resolve_safe_path(path_str: str) -> Path:
    """
    Resolves file paths safely for the active workspace.
    - If path_str is empty or '.', returns current workspace root.
    - If path_str is relative (e.g., 'src/main.py'), strictly resolves relative to workspace root
      and prevents escaping root.
    - If path_str is absolute or starts with '~', allows access to any project/folder within
      the user's home directory or workspace roots.
    """
    root = get_workspace_root()
    if not root.exists():
        root.mkdir(parents=True, exist_ok=True)

    if not path_str or path_str.strip() in (".", "./"):
        return root

    p = Path(path_str).expanduser()
    if p.is_absolute():
        target = p.resolve()
        home = Path.home().resolve()
        if is_allow_all_commands() or target.is_relative_to(root) or target.is_relative_to(home):
            return target
        raise PermissionError(
            f"Security Block: '{path_str}' resolves outside allowed areas."
        )

    target = (root / p).resolve()
    if not target.is_relative_to(root):
        raise PermissionError(
            f"Security Block: '{path_str}' resolves outside the allowed workspace ({root})."
        )
    return target

