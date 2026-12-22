import logging
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Optional, Union

from fastmcp import FastMCP
from fastmcp.tools import ToolResult

from code_companion.config import (
    ALLOWED_COMMANDS,
    FORBIDDEN_ARG_PATTERNS,
    get_workspace_root,
    set_workspace_root,
    resolve_safe_path,
    is_allow_all_commands,
)
from code_companion.context import (
    get_code_outline as _get_code_outline,
    list_project_files as _list_project_files,
    search_code as _search_code,
    view_file as _view_file,
    find_definition as _find_definition,
    get_git_diff as _get_git_diff,
    get_workspace_summary as _get_workspace_summary,
)
from code_companion.diagnostics import (
    diagnose_test_failure as _diagnose_test_failure,
    get_diagnostics as _get_diagnostics,
    inspect_traceback as _inspect_traceback,
)
from code_companion.editor import (
    replace_content as _replace_content,
    replace_lines as _replace_lines,
    replace_symbol as _replace_symbol,
    write_file as _write_file,
    undo_last_edit as _undo_last_edit,
)
from code_companion.search import search_web as _search_web
from code_companion.extractor import (
    extract_page_content as _extract_page_content,
    custom_fetch_page as _custom_fetch_page,
)
from code_companion.research import run_deep_research as _run_deep_research
from code_companion.browser import inspect_browser_page as _inspect_browser_page

import os
import mcp_types

# Configure logging to STDERR exclusively to prevent corrupting stdio transport
logging.basicConfig(level=logging.INFO, stream=sys.stderr)
logger = logging.getLogger("code_companion")

# Built-in high-res modern developer terminal icon (SVG data URI)
DEFAULT_SVG_ICON = (
    "data:image/svg+xml;utf8,"
    "%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%20100%20100%22%3E"
    "%3Cdefs%3E%3ClinearGradient%20id%3D%22g%22%20x1%3D%220%25%22%20y1%3D%220%25%22%20x2%3D%22100%25%22%20y2%3D%22100%25%22%3E"
    "%3Cstop%20offset%3D%220%25%22%20stop-color%3D%22%234f46e5%22%2F%3E"
    "%3Cstop%20offset%3D%22100%25%22%20stop-color%3D%22%2306b6d4%22%2F%3E"
    "%3C%2FlinearGradient%3E%3C%2Fdefs%3E"
    "%3Crect%20width%3D%22100%22%20height%3D%22100%22%20rx%3D%2224%22%20fill%3D%22url(%23g)%22%2F%3E"
    "%3Cpath%20d%3D%22M32%2038%20L48%2050%20L32%2062%22%20fill%3D%22none%22%20stroke%3D%22%23ffffff%22%20stroke-width%3D%226%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%2F%3E"
    "%3Cpath%20d%3D%22M54%2062%20L68%2062%22%20fill%3D%22none%22%20stroke%3D%22%23ffffff%22%20stroke-width%3D%226%22%20stroke-linecap%3D%22round%22%2F%3E"
    "%3C%2Fsvg%3E"
)

custom_icon = os.environ.get("MCP_ICON_URL")
server_icons = [
    mcp_types.Icon(src=custom_icon, mime_type="image/png", sizes=["any"])
] if custom_icon else [
    mcp_types.Icon(src=DEFAULT_SVG_ICON, mime_type="image/svg+xml", sizes=["any"])
]

mcp = FastMCP(
    "Code-Companion",
    version="0.1.0",
    website_url="https://github.com/rajashekharsunkara/code-companion",
    icons=server_icons
)


@mcp.custom_route("/", methods=["GET", "HEAD"])
async def root_redirect(request):
    """Redirect root requests to /mcp for clients that omit the endpoint path."""
    from starlette.responses import RedirectResponse
    return RedirectResponse(url="/mcp")


@mcp.custom_route("/mcp", methods=["GET", "HEAD"])
async def mcp_health_check(request):
    """Responds 200 OK to health check probes from Gemini/Claude."""
    from starlette.responses import JSONResponse
    return JSONResponse({"status": "ok", "service": "Code-Companion"})


# Semantic MCP tool annotations so clients categorize read-only vs write/exec tools
READ_ONLY_LOCAL = mcp_types.ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)
READ_ONLY_WEB = mcp_types.ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, openWorldHint=True
)
NON_DESTRUCTIVE_ACTION = mcp_types.ToolAnnotations(
    readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False
)
WRITE_LOCAL = mcp_types.ToolAnnotations(
    readOnlyHint=False, destructiveHint=True, openWorldHint=False
)
EXEC_LOCAL = mcp_types.ToolAnnotations(
    readOnlyHint=False, destructiveHint=True, openWorldHint=True
)


@mcp.tool(annotations=NON_DESTRUCTIVE_ACTION)
def switch_workspace(folder_path: str) -> str:
    """
    Switch the active workspace directory to a different project folder.
    All subsequent operations (file viewing, micro-edits, diagnostics, commands)
    will immediately target this new folder without restarting the server.
    Accepts full paths, ~ paths, or folder names (e.g. 'studio', 'AfterImage').
    """
    try:
        p = Path(folder_path).expanduser().resolve()
        if not p.exists() or not p.is_dir():
            docs_candidate = Path.home() / "Documents" / folder_path
            if docs_candidate.exists() and docs_candidate.is_dir():
                p = docs_candidate.resolve()
            else:
                found = None
                known_locations = [
                    Path.home() / "Documents" / "CC_Workspace",
                    Path.home() / "Documents" / "AfterImage",
                    Path.home() / "Documents" / "9-SERPROD" / "gradeone-shorts" / "indie_ai_studio_workspace" / "studio",
                    Path.home() / "Documents" / "9-SERPROD" / "gradeone-site",
                ]
                for loc in known_locations:
                    if loc.name.lower() == folder_path.lower() or folder_path.lower() in loc.name.lower():
                        if loc.exists() and loc.is_dir():
                            found = loc.resolve()
                            break
                if found:
                    p = found
                else:
                    return f"Error: Folder '{folder_path}' does not exist or is not a directory."

        set_workspace_root(p)
        files = [
            f.name for f in sorted(p.iterdir())
            if not f.name.startswith((".", "__pycache__", "node_modules"))
        ][:8]
        preview = ", ".join(files) if files else "(empty folder)"
        return f"Active workspace successfully switched to: {p}\nTop items: {preview}"
    except Exception as e:
        return f"Error switching workspace: {str(e)}"


@mcp.tool(annotations=READ_ONLY_LOCAL)
def get_current_workspace() -> str:
    """Get the currently active workspace root path."""
    return f"Current workspace root: {get_workspace_root()}"


@mcp.tool(annotations=READ_ONLY_LOCAL)
def list_project_files(directory: str = ".", max_depth: int = 3) -> str:
    """
    List files and folders inside the workspace directory or a specified folder in a clean tree hierarchy.
    Excludes dependency and virtual environment folders (.venv, node_modules, etc.).
    """
    return _list_project_files(directory, max_depth)


@mcp.tool(annotations=READ_ONLY_LOCAL)
def view_file(file_path: str, start_line: int = 1, end_line: int = 100) -> str:
    """
    Read a slice of a file with line numbers (1-indexed).
    Use this instead of reading entire files to conserve token context.
    Maximum 150 lines per request.
    """
    return _view_file(file_path, start_line, end_line)


@mcp.tool(annotations=READ_ONLY_LOCAL)
def get_code_outline(file_path: str) -> str:
    """
    Extract a high-level AST structural outline of classes, methods, and functions
    with their exact line spans [L10-L45]. Comprehend a 1000-line file in <100 tokens.
    """
    return _get_code_outline(file_path)


@mcp.tool(annotations=READ_ONLY_LOCAL)
def search_code(
    query: str,
    pattern: str = "*",
    is_regex: bool = False,
    max_results: int = 25,
    directory: Optional[str] = None
) -> str:
    """
    Search for patterns or symbols across workspace files (or a specified directory).
    Returns matched file paths, line numbers, and line previews.
    """
    return _search_code(query, pattern, is_regex, max_results, directory)


@mcp.tool(annotations=WRITE_LOCAL)
def replace_content(
    file_path: str,
    target_content: str,
    replacement_content: str,
    start_line: Optional[int] = None,
    end_line: Optional[int] = None
) -> str:
    """
    Replace a specific chunk of code in a file.
    Uses multi-stage matching (Exact -> Whitespace-Normalized -> Fuzzy)
    so minor indentation discrepancies do not cause edit failures.
    Includes automatic post-edit syntax and linter checks.
    """
    return _replace_content(file_path, target_content, replacement_content, start_line, end_line)


@mcp.tool(annotations=WRITE_LOCAL)
def replace_lines(file_path: str, start_line: int, end_line: int, replacement_content: str) -> str:
    """
    Replace lines start_line to end_line (1-indexed, inclusive) with replacement_content.
    Maximally token efficient: avoids repeating the existing target code in the prompt.
    """
    return _replace_lines(file_path, start_line, end_line, replacement_content)


@mcp.tool(annotations=WRITE_LOCAL)
def replace_symbol(file_path: str, symbol_name: str, replacement_content: str) -> str:
    """
    Replace an entire function, async function, or class definition by name.
    Uses Python AST to automatically find line boundaries without requiring manual coordinates.
    """
    return _replace_symbol(file_path, symbol_name, replacement_content)


@mcp.tool(annotations=WRITE_LOCAL)
def write_file(file_path: str, content: str) -> str:
    """
    Create a new file or write complete file content.
    Automatically validates syntax before saving and runs linter checks.
    """
    return _write_file(file_path, content)


@mcp.tool(annotations=READ_ONLY_LOCAL)
def get_diagnostics(file_path: Optional[str] = None) -> str:
    """
    Run fast static analysis and lint diagnostics using Ruff (<10ms).
    Pinpoints errors with line/column coordinates and embeds 3-line code snippets
    so you can detect and fix faults in 1 hop without reading full files.
    """
    return _get_diagnostics(file_path)


@mcp.tool(annotations=NON_DESTRUCTIVE_ACTION)
def diagnose_test_failure(test_path: str = "") -> str:
    """
    Run pytest with concise failure extraction.
    Filters out passing test noise and extracts failing assertions, line numbers,
    and offending code context to save hundreds of context tokens.
    """
    return _diagnose_test_failure(test_path)


@mcp.tool(annotations=READ_ONLY_LOCAL)
def inspect_traceback(traceback_text: str) -> str:
    """
    Analyze a Python traceback to find the exact fault line in the workspace.
    Loads surrounding code context and suggests the file and line range to edit.
    """
    return _inspect_traceback(traceback_text)


@mcp.tool(annotations=EXEC_LOCAL)
def run_command(command: str, cwd: Optional[str] = None) -> str:
    """
    Execute any shell or terminal command inside the active workspace directory (or specified cwd).
    Executes within the workspace root. Supports build tools, package managers, scripts, and pipelines.
    """
    try:
        root = resolve_safe_path(cwd) if cwd else get_workspace_root()
        if not is_allow_all_commands():
            args = shlex.split(command)
            if not args:
                return "Error: Empty command."

            base_cmd = args[0]
            if base_cmd not in ALLOWED_COMMANDS:
                return (
                    f"Security Block: '{base_cmd}' is not permitted in strict mode. "
                    f"Allowed commands: {', '.join(sorted(ALLOWED_COMMANDS))}"
                )

            for arg in args[1:]:
                if ".." in arg or arg.startswith("/") or arg.startswith("~"):
                    return (
                        f"Security Block: Argument '{arg}' attempts to access paths "
                        f"outside the locked project folder."
                    )

            result = subprocess.run(
                args,
                shell=False,
                cwd=str(root),
                text=True,
                capture_output=True,
                timeout=60
            )
        else:
            result = subprocess.run(
                command,
                shell=True,
                cwd=str(root),
                text=True,
                capture_output=True,
                timeout=60
            )

        output = f"Exit Code: {result.returncode}\n"
        if result.stdout:
            output += f"--- STDOUT ---\n{result.stdout}\n"
        if result.stderr:
            output += f"--- STDERR ---\n{result.stderr}\n"
        return output.strip() if output.strip() else f"Command completed with exit code {result.returncode} (no output)."

    except subprocess.TimeoutExpired:
        return "Error: Command timed out after 60 seconds."
    except Exception as e:
        return f"Execution error: {str(e)}"


@mcp.tool(annotations=EXEC_LOCAL)
def run_safe_command(command: str, cwd: Optional[str] = None) -> str:
    """Execute a terminal command inside the workspace directory or custom cwd (alias for run_command)."""
    return run_command(command, cwd)


@mcp.tool(annotations=WRITE_LOCAL)
def undo_last_edit(file_path: Optional[str] = None) -> str:
    """
    Revert the last edit made to a file, or revert the most recent edit across the workspace.
    Restores the exact previous content before the edit was applied.
    """
    return _undo_last_edit(file_path)


@mcp.tool(annotations=READ_ONLY_LOCAL)
def find_definition(symbol_name: str, directory: Optional[str] = None) -> str:
    """
    Locate where a function, method, class, interface, or type is defined in the workspace (or specified directory).
    Supports Python, JavaScript, TypeScript, Rust, and Go. Saves hundreds of tokens vs text search.
    """
    return _find_definition(symbol_name, directory)


@mcp.tool(annotations=READ_ONLY_LOCAL)
def get_git_diff(file_path: Optional[str] = None, staged: bool = False) -> str:
    """
    Show current uncommitted git changes in the workspace.
    Enables the model to inspect and self-verify its own edits in unified diff format.
    """
    return _get_git_diff(file_path, staged)


@mcp.tool(annotations=READ_ONLY_LOCAL)
def get_workspace_summary(folder_path: Optional[str] = None) -> str:
    """
    Detect project type, tech stack, package managers, test runners, and git branch status
    in under 100 tokens. Ideal for bootstrapping a new conversation.
    """
    return _get_workspace_summary(folder_path)


@mcp.tool(annotations=READ_ONLY_WEB)
def web_search(query: str, max_results: int = 5, search_type: str = "text") -> str:
    """
    Search the live web or news using DuckDuckGo.
    Returns clean markdown with titles, URLs, and contextual snippets.
    search_type can be 'text' (default) or 'news'.
    """
    return _search_web(query, max_results=max_results, search_type=search_type)


@mcp.tool(annotations=READ_ONLY_WEB)
def fetch_web_page(url: str, max_chars: int = 4000) -> str:
    """
    Fetch any web page and extract clean, readable article markdown.
    Strips ads, cookie banners, navigation, and scripts.
    Returns document title, author, date, site name, and structured content.
    """
    return _extract_page_content(url, max_chars=max_chars)


@mcp.tool(annotations=READ_ONLY_WEB)
def deep_research(topic: str, max_sources: int = 5) -> str:
    """
    Conduct an autonomous, multi-query deep research investigation on any topic.
    Gathers diverse technical sources in parallel, extracts content, and synthesizes
    an extensive structured report with verified citations.
    """
    return _run_deep_research(topic, max_sources=max_sources)


@mcp.tool(annotations=READ_ONLY_WEB)
def custom_fetch_page(
    url: str,
    css_selector: Optional[str] = None,
    output_format: str = "markdown",
    render_js: bool = False,
    headers: Optional[str] = None,
    user_agent: Optional[str] = None,
    timeout: int = 15,
    max_chars: int = 5000
) -> str:
    """
    Advanced custom web fetcher with targeted CSS selectors, headless JavaScript rendering,
    custom headers/User-Agent, and multi-format output (markdown, text, raw, json).
    - css_selector: Target a specific DOM element (e.g. 'article.main', 'div#content', 'table').
    - output_format: 'markdown' (clean text with structure), 'text' (plain text), 'raw' (HTML), or 'json'.
    - render_js: Set True to evaluate client-side JavaScript / SPAs using headless Chromium.
    - headers: Optional JSON string of custom request headers (e.g. '{"Authorization": "Bearer ..."}').
    """
    return _custom_fetch_page(
        url=url,
        css_selector=css_selector,
        output_format=output_format,
        render_js=render_js,
        headers=headers,
        user_agent=user_agent,
        timeout=timeout,
        max_chars=max_chars
    )


@mcp.tool(annotations=READ_ONLY_WEB)
def inspect_browser_page(
    target: str,
    wait_ms: int = 1500,
    wait_for_console: Optional[str] = None,
    wait_for_selector: Optional[str] = None,
    click_selector: Optional[str] = None,
    evaluate_js: Optional[str] = None,
    console_filter: Optional[str] = None,
    serve_local_dir: bool = False,
    viewport: str = "desktop",
    capture_screenshot: bool = False,
    screenshot_path: Optional[str] = None,
    timeout: int = 20,
    include_dom_summary: bool = True,
) -> Union[str, ToolResult]:
    """
    Open a live URL (e.g. http://localhost:3000) or workspace HTML file (e.g. 'universe.html')
    in a real headless Chromium browser and read all console logs, uncaught JS/WASM page errors,
    failed network requests, DOM/overflow layout metrics, JS evaluation output, and optional screenshots.
    - target: HTTP/HTTPS URL, file:// URI, or relative/absolute path to an HTML file in the workspace.
    - wait_ms: Delay (ms) after DOM load to let async JS/WASM initialization finish (default: 1500).
    - wait_for_console: Optional substring to wait for in console output before finishing.
    - wait_for_selector: Optional CSS selector to wait for before inspecting.
    - click_selector: Optional CSS selector to click after load, then capture resulting console/DOM state.
    - evaluate_js: Optional JavaScript expression/function to evaluate inside the live browser page.
    - console_filter: Optional substring filter for console logs (errors and warnings are always shown).
    - serve_local_dir: Set True to serve local workspace files via an ephemeral loopback HTTP server
      (needed for ES modules, fetch() of .wasm files, or Workers that file:// restricts).
    - viewport: 'desktop' (1440x900), 'mobile' (390x844), 'tablet' (768x1024), or 'WxH'.
    - capture_screenshot: Set True to attach the rendered PNG screenshot in the tool response.
    - screenshot_path: Optional workspace path to save the PNG screenshot on disk.
    """
    return _inspect_browser_page(
        target=target,
        wait_ms=wait_ms,
        wait_for_console=wait_for_console,
        wait_for_selector=wait_for_selector,
        click_selector=click_selector,
        evaluate_js=evaluate_js,
        console_filter=console_filter,
        serve_local_dir=serve_local_dir,
        viewport=viewport,
        capture_screenshot=capture_screenshot,
        screenshot_path=screenshot_path,
        timeout=timeout,
        include_dom_summary=include_dom_summary,
    )






