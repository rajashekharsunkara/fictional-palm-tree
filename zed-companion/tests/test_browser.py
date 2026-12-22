import anyio
import pytest
from fastmcp.tools import ToolResult

from code_companion.browser import (
    _parse_viewport,
    _resolve_browser_target,
    inspect_browser_page,
)
from code_companion.config import (
    get_workspace_root,
    is_allow_all_commands,
    set_allow_all_commands,
    set_workspace_root,
)
from code_companion.server import mcp


@pytest.fixture
def temp_workspace(tmp_path):
    old_root = get_workspace_root()
    set_workspace_root(tmp_path)
    yield tmp_path
    set_workspace_root(old_root)


def test_resolve_browser_target_variants(temp_workspace):
    html_file = temp_workspace / "app.html"
    html_file.write_text("<h1>Hello</h1>", encoding="utf-8")

    kind, uri, path = _resolve_browser_target("app.html")
    assert kind == "file"
    assert uri == html_file.resolve().as_uri()
    assert path == html_file.resolve()

    kind_file_uri, uri2, path2 = _resolve_browser_target(html_file.as_uri())
    assert kind_file_uri == "file"
    assert path2 == html_file.resolve()

    kind_local, url_local, p_local = _resolve_browser_target("localhost:4321/test")
    assert kind_local == "url"
    assert url_local == "http://localhost:4321/test"
    assert p_local is None

    kind_http, url_http, _ = _resolve_browser_target("https://example.com")
    assert kind_http == "url"
    assert url_http == "https://example.com"

    with pytest.raises(ValueError):
        _resolve_browser_target("   ")

    with pytest.raises(FileNotFoundError):
        _resolve_browser_target("nonexistent.html")

    old_allow = is_allow_all_commands()
    try:
        set_allow_all_commands(False)
        with pytest.raises(PermissionError):
            _resolve_browser_target("/etc/passwd")
    finally:
        set_allow_all_commands(old_allow)


def test_parse_viewport():
    assert _parse_viewport("desktop") == ({"width": 1440, "height": 900}, False)
    assert _parse_viewport("mobile") == ({"width": 390, "height": 844}, True)
    assert _parse_viewport("tablet") == ({"width": 768, "height": 1024}, True)
    assert _parse_viewport("1280x720") == ({"width": 1280, "height": 720}, False)


def test_inspect_browser_page_console_errors_click_eval(temp_workspace):
    html = temp_workspace / "demo.html"
    html.write_text(
        """<!doctype html>
<html>
<head><title>Demo Check</title></head>
<body>
  <button id="btn" onclick="console.log('[btn] clicked'); window.clicked = true;">Go</button>
  <script>
    setTimeout(() => {
      console.log('[self-check] loaded and passed');
      console.warn('[self-check] sample warning');
    }, 80);
    setTimeout(() => {
      throw new Error('boom-async');
    }, 100);
  </script>
</body>
</html>""",
        encoding="utf-8",
    )

    report = inspect_browser_page(
        target="demo.html",
        wait_ms=1500,
        wait_for_console="[self-check] loaded and passed",
        click_selector="#btn",
        evaluate_js="() => ({ title: document.title, clicked: !!window.clicked })",
    )

    assert isinstance(report, str)
    assert "MATCHED" in report
    assert "[self-check] loaded and passed" in report
    assert "[self-check] sample warning" in report
    assert "[btn] clicked" in report
    assert "boom-async" in report
    assert '"clicked": true' in report
    assert "errors=0, warnings=1" in report
    assert "Uncaught PageErrors=1" in report


def test_inspect_browser_page_ephemeral_http_and_screenshot(temp_workspace):
    (temp_workspace / "mod.mjs").write_text(
        "export function msg() { return '[es-module] ok'; }\n",
        encoding="utf-8",
    )
    (temp_workspace / "module.html").write_text(
        """<!doctype html>
<html>
<head><title>Module Test</title></head>
<body>
  <div id="status">Loading</div>
  <script type="module">
    import { msg } from './mod.mjs';
    console.log(msg());
    document.getElementById('status').textContent = 'Ready';
  </script>
</body>
</html>""",
        encoding="utf-8",
    )

    shot_rel = "shots/out.png"
    res = inspect_browser_page(
        target="module.html",
        serve_local_dir=True,
        wait_for_console="[es-module] ok",
        capture_screenshot=True,
        screenshot_path=shot_rel,
        viewport="mobile",
    )

    assert isinstance(res, ToolResult)
    assert len(res.content) == 2
    text_block = res.content[0].text
    img_block = res.content[1]
    assert "Ephemeral Local HTTP Server" in text_block
    assert "390x844" in text_block
    assert "[es-module] ok" in text_block
    assert "Ready" in text_block
    assert img_block.mime_type == "image/png"
    assert (temp_workspace / shot_rel).is_file()
    assert (temp_workspace / shot_rel).read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


def test_browser_tool_registered_in_mcp():
    async def _check():
        tools_list = await mcp.list_tools()
        return {tool.name: tool for tool in tools_list}

    tools = anyio.run(_check)
    assert "inspect_browser_page" in tools
    mcp_tool = tools["inspect_browser_page"].to_mcp_tool()
    assert mcp_tool.annotations is not None
    assert mcp_tool.annotations.read_only_hint is True
    assert mcp_tool.annotations.destructive_hint is False


def test_all_mcp_tools_have_semantic_annotations():
    async def _check():
        tools_list = await mcp.list_tools()
        return {tool.name: tool.to_mcp_tool() for tool in tools_list}

    tools = anyio.run(_check)
    expected_readonly = {
        "get_current_workspace",
        "list_project_files",
        "view_file",
        "get_code_outline",
        "search_code",
        "find_definition",
        "get_git_diff",
        "get_workspace_summary",
        "get_diagnostics",
        "inspect_traceback",
        "web_search",
        "fetch_web_page",
        "deep_research",
        "custom_fetch_page",
        "inspect_browser_page",
    }
    expected_non_destructive = {"switch_workspace", "diagnose_test_failure"}
    expected_destructive = {
        "replace_content",
        "replace_lines",
        "replace_symbol",
        "write_file",
        "undo_last_edit",
        "run_command",
        "run_safe_command",
    }

    assert set(tools.keys()) == expected_readonly | expected_non_destructive | expected_destructive

    for name, mcp_tool in tools.items():
        ann = mcp_tool.annotations
        assert ann is not None, f"Missing annotations on tool: {name}"
        if name in expected_readonly:
            assert ann.read_only_hint is True, f"{name} should be read_only_hint=True"
            assert ann.destructive_hint is False, f"{name} should be destructive_hint=False"
        elif name in expected_non_destructive:
            assert ann.read_only_hint is False, f"{name} should be read_only_hint=False"
            assert ann.destructive_hint is False, f"{name} should be destructive_hint=False"
        else:
            assert ann.read_only_hint is False, f"{name} should be read_only_hint=False"
            assert ann.destructive_hint is True, f"{name} should be destructive_hint=True"
