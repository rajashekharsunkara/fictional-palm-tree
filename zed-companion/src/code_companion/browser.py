from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
from pathlib import Path
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple, Union
import urllib.parse

from fastmcp.tools import ToolResult
from fastmcp.utilities.types import Image
from mcp.types import TextContent

from code_companion.config import get_workspace_root, resolve_safe_path

logger = logging.getLogger("code_companion.browser")

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

MAX_CONSOLE_CAPTURE = 200
MAX_LOG_LINE_CHARS = 500
_BARE_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(/.*)?$")


class _SilentStaticHandler(SimpleHTTPRequestHandler):
    """Quiet static file handler with proper WASM and ES-module MIME types."""

    extensions_map = {
        **SimpleHTTPRequestHandler.extensions_map,
        ".wasm": "application/wasm",
        ".js": "application/javascript",
        ".mjs": "application/javascript",
        ".css": "text/css",
        ".json": "application/json",
        ".svg": "image/svg+xml",
    }

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def _resolve_browser_target(target: str) -> Tuple[str, str, Optional[Path]]:
    """
    Resolve a browser target into ('url'|'file', uri_or_url, local_path_or_none).
    Validates local file paths through resolve_safe_path.
    """
    clean = target.strip()
    if not clean:
        raise ValueError("Target URL or file path cannot be empty.")

    if clean.startswith(("http://", "https://")):
        return "url", clean, None

    if clean.startswith(("localhost:", "127.0.0.1:", "[::1]:")) or clean in ("localhost", "127.0.0.1"):
        return "url", f"http://{clean}", None

    if clean.startswith("file://"):
        parsed = urllib.parse.urlparse(clean)
        raw_path = urllib.parse.unquote(parsed.path)
        local_path = resolve_safe_path(raw_path)
        if not local_path.is_file():
            raise FileNotFoundError(f"Local file does not exist: '{raw_path}'")
        return "file", local_path.as_uri(), local_path

    # Treat relative or filesystem paths via workspace sandbox first
    local_candidate = resolve_safe_path(clean)
    if local_candidate.is_file():
        return "file", local_candidate.as_uri(), local_candidate

    # Only fall back to https:// for clear bare hostnames (avoid masking missing .html files)
    if (
        not clean.startswith((".", "/", "~"))
        and not clean.lower().endswith((".html", ".htm", ".xhtml", ".svg"))
        and _BARE_DOMAIN_RE.match(clean)
    ):
        return "url", f"https://{clean}", None

    raise FileNotFoundError(f"Local file does not exist: '{clean}'")


def _parse_viewport(viewport: str) -> Tuple[Dict[str, int], bool]:
    """Parse viewport preset or WxH string into Playwright viewport dict and is_mobile flag."""
    v = (viewport or "desktop").strip().lower()
    if v == "mobile":
        return {"width": 390, "height": 844}, True
    if v == "tablet":
        return {"width": 768, "height": 1024}, True
    if "x" in v:
        parts = v.split("x", 1)
        if parts[0].isdigit() and parts[1].isdigit():
            w = max(320, min(int(parts[0]), 3840))
            h = max(240, min(int(parts[1]), 2160))
            return {"width": w, "height": h}, w < 640
    return {"width": 1440, "height": 900}, False


def _start_ephemeral_http_server(local_file: Path) -> Tuple[ThreadingHTTPServer, threading.Thread, str]:
    """Serve workspace or parent directory on an ephemeral loopback port for CORS/WASM testing."""
    ws_root = get_workspace_root()
    if local_file.is_relative_to(ws_root):
        serve_root = ws_root
        rel_path = local_file.relative_to(ws_root).as_posix()
    else:
        serve_root = local_file.parent
        rel_path = local_file.name

    handler = partial(_SilentStaticHandler, directory=str(serve_root))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    encoded_rel = urllib.parse.quote(rel_path)
    return server, thread, f"http://127.0.0.1:{port}/{encoded_rel}"


def _truncate_text(text: str, limit: int = MAX_LOG_LINE_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"... [+{len(text) - limit} chars]"


def _run_browser_wait(
    page: Any,
    console_entries: List[Dict[str, Any]],
    page_errors: List[str],
    wait_ms: int,
    wait_for_console: Optional[str],
    wait_for_selector: Optional[str],
    timeout_ms: int,
) -> Dict[str, Any]:
    """Wait for selector, console substring, or fixed settle delay without losing captured logs."""
    wait_info: Dict[str, Any] = {"selector_warning": None, "console_matched": None}

    if wait_for_selector:
        try:
            page.wait_for_selector(wait_for_selector, timeout=timeout_ms)
        except Exception as exc:
            wait_info["selector_warning"] = f"Selector '{wait_for_selector}' did not appear within {timeout_ms}ms: {exc}"

    if wait_for_console:
        needle = wait_for_console.lower()
        deadline = time.monotonic() + (max(wait_ms, timeout_ms) / 1000.0)
        matched = False
        while time.monotonic() < deadline:
            if any(needle in e["text"].lower() for e in console_entries) or any(
                needle in err.lower() for err in page_errors
            ):
                matched = True
                break
            page.wait_for_timeout(50)
        wait_info["console_matched"] = matched
        if matched:
            page.wait_for_timeout(200)
        return wait_info

    clamped_wait = max(0, min(wait_ms, 15000))
    if clamped_wait > 0:
        page.wait_for_timeout(clamped_wait)
    return wait_info


def _collect_dom_summary(page: Any) -> Dict[str, Any]:
    """Extract concise DOM, overflow, canvas, and broken-image health metrics."""
    try:
        return page.evaluate(
            """() => {
                const doc = document.documentElement;
                const bodyText = document.body ? (document.body.innerText || '') : '';
                const canvases = Array.from(document.querySelectorAll('canvas')).slice(0, 5).map(c => ({
                    id: c.id || null,
                    width: c.width,
                    height: c.height,
                    clientWidth: c.clientWidth,
                    clientHeight: c.clientHeight,
                }));
                const brokenImages = Array.from(document.querySelectorAll('img'))
                    .filter(i => i.complete && i.naturalWidth === 0)
                    .slice(0, 5)
                    .map(i => i.getAttribute('src') || '(no src)');
                return {
                    title: document.title || '',
                    readyState: document.readyState,
                    scrollWidth: doc ? doc.scrollWidth : 0,
                    clientWidth: doc ? doc.clientWidth : 0,
                    scrollHeight: doc ? doc.scrollHeight : 0,
                    clientHeight: doc ? doc.clientHeight : 0,
                    horizontalOverflow: doc ? (doc.scrollWidth > doc.clientWidth) : false,
                    canvasCount: document.querySelectorAll('canvas').length,
                    canvases,
                    brokenImages,
                    bodyTextSnippet: bodyText.replace(/\\s+/g, ' ').trim().slice(0, 600),
                };
            }"""
        )
    except Exception as exc:
        return {"error": str(exc)}


def _format_browser_report(
    display_target: str,
    navigated_url: str,
    mode_label: str,
    main_status: Optional[int],
    viewport_dims: Dict[str, int],
    console_entries: List[Dict[str, Any]],
    dropped_console_count: int,
    console_filter: Optional[str],
    wait_for_console: Optional[str],
    wait_info: Dict[str, Any],
    page_errors: List[str],
    failed_requests: List[str],
    http_errors: List[str],
    click_result: Optional[str],
    eval_result: Optional[str],
    dom_summary: Optional[Dict[str, Any]],
    saved_screenshot: Optional[Path],
) -> str:
    """Format captured browser telemetry into a concise, high-signal report."""
    console_err_count = sum(1 for e in console_entries if e["type"] in ("error", "assert"))
    console_warn_count = sum(1 for e in console_entries if e["type"] == "warning")

    lines = [
        f"### Browser Inspection: `{display_target}`",
        (
            f"- **Mode**: {mode_label} | **Viewport**: {viewport_dims['width']}x{viewport_dims['height']} | "
            f"**HTTP Status**: {main_status if main_status is not None else 'N/A (file/inline)'}"
        ),
        f"- **URL**: `{navigated_url}`",
        (
            f"- **Health Summary**: Console={len(console_entries) + dropped_console_count} "
            f"(errors={console_err_count}, warnings={console_warn_count}) | "
            f"Uncaught PageErrors={len(page_errors)} | Failed Requests={len(failed_requests)} | "
            f"HTTP>=400={len(http_errors)}"
        ),
    ]

    if wait_for_console:
        status_txt = "MATCHED" if wait_info.get("console_matched") else "NOT MATCHED before timeout"
        lines.append(f"- **Wait for Console (`{wait_for_console}`)**: **{status_txt}**")
    if wait_info.get("selector_warning"):
        lines.append(f"- **Selector Warning**: {wait_info['selector_warning']}")
    if saved_screenshot:
        lines.append(f"- **Screenshot Saved**: `{saved_screenshot}`")

    # Console logs section
    filt = console_filter.lower() if console_filter else None
    displayed_logs = [
        e for e in console_entries
        if not filt or e["type"] in ("error", "warning", "assert") or filt in e["text"].lower()
    ]

    lines.append("\n#### Console Output")
    if not displayed_logs:
        lines.append("*(No console messages captured)*")
    else:
        for e in displayed_logs:
            loc = f" ({e['location']})" if e.get("location") else ""
            lines.append(f"- `[+{e['ms']}ms]` **[{e['type']}]** {e['text']}{loc}")
        if dropped_console_count > 0:
            lines.append(f"- *[... {dropped_console_count} additional console messages omitted (cap={MAX_CONSOLE_CAPTURE})]*")

    if page_errors:
        lines.append("\n#### Uncaught Page Errors")
        for err in page_errors[:25]:
            lines.append(f"- `{_truncate_text(err, 800)}`")

    if failed_requests or http_errors:
        lines.append("\n#### Network / HTTP Errors")
        for req in failed_requests[:25]:
            lines.append(f"- Failed: {req}")
        for h_err in http_errors[:25]:
            lines.append(f"- HTTP Error: {h_err}")

    if click_result is not None:
        lines.append(f"\n#### Click Action\n{click_result}")

    if eval_result is not None:
        lines.append(f"\n#### JavaScript Evaluation\n```json\n{eval_result}\n```")

    if dom_summary is not None:
        lines.append("\n#### DOM & Layout Check")
        if "error" in dom_summary:
            lines.append(f"- DOM evaluation error: {dom_summary['error']}")
        else:
            overflow = "YES (horizontal scroll detected)" if dom_summary.get("horizontalOverflow") else "No"
            lines.append(
                f"- **Title**: {dom_summary.get('title') or '(empty)'} | "
                f"**ReadyState**: {dom_summary.get('readyState')}"
            )
            lines.append(
                f"- **Dimensions**: {dom_summary.get('scrollWidth')}x{dom_summary.get('scrollHeight')} "
                f"(client {dom_summary.get('clientWidth')}x{dom_summary.get('clientHeight')}) | "
                f"**Horizontal Overflow**: {overflow}"
            )
            if dom_summary.get("canvasCount"):
                lines.append(f"- **Canvases ({dom_summary['canvasCount']})**: `{json.dumps(dom_summary['canvases'])}`")
            if dom_summary.get("brokenImages"):
                lines.append(f"- **Broken Images**: `{json.dumps(dom_summary['brokenImages'])}`")
            snippet = dom_summary.get("bodyTextSnippet")
            if snippet:
                lines.append(f"- **Visible Text Preview**: {snippet}")

    return "\n".join(lines)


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
    Open a URL or local HTML file in headless Chromium and capture live console logs,
    uncaught JS/WASM errors, network failures, DOM layout metrics, JS eval results,
    and optional screenshots.
    """
    try:
        kind, resolved_uri, local_path = _resolve_browser_target(target)
    except Exception as exc:
        return f"Error resolving target '{target}': {exc}"

    viewport_dims, is_mobile = _parse_viewport(viewport)
    clamped_timeout = max(2, min(timeout, 60))
    timeout_ms = clamped_timeout * 1000

    local_srv: Optional[ThreadingHTTPServer] = None
    nav_url = resolved_uri
    mode_label = "Live URL"

    if kind == "file" and local_path is not None:
        if serve_local_dir:
            local_srv, _, nav_url = _start_ephemeral_http_server(local_path)
            mode_label = "Ephemeral Local HTTP Server"
        else:
            mode_label = "Local file:// URI"

    console_entries: List[Dict[str, Any]] = []
    dropped_console_count = 0
    page_errors: List[str] = []
    failed_requests: List[str] = []
    http_errors: List[str] = []
    start_time = time.monotonic()

    def _on_console(msg: Any) -> None:
        nonlocal dropped_console_count
        if len(console_entries) >= MAX_CONSOLE_CAPTURE:
            dropped_console_count += 1
            return
        loc = msg.location or {}
        loc_url = loc.get("url", "")
        loc_str = ""
        if loc_url:
            short_name = loc_url.rsplit("/", 1)[-1] or loc_url
            loc_str = f"{short_name}:{loc.get('lineNumber', 0)}"
        console_entries.append({
            "ms": int((time.monotonic() - start_time) * 1000),
            "type": msg.type,
            "text": _truncate_text(msg.text),
            "location": loc_str,
        })

    def _on_pageerror(err: Any) -> None:
        page_errors.append(str(err))

    def _on_requestfailed(req: Any) -> None:
        failure = req.failure or "unknown error"
        failed_requests.append(f"{req.method} {req.url} [{req.resource_type}] -> {failure}")

    def _on_response(resp: Any) -> None:
        if resp.status >= 400:
            http_errors.append(f"{resp.status} {resp.url} [{resp.request.resource_type}]")

    main_status: Optional[int] = None
    click_result: Optional[str] = None
    eval_result: Optional[str] = None
    dom_summary: Optional[Dict[str, Any]] = None
    wait_info: Dict[str, Any] = {"selector_warning": None, "console_matched": None}
    png_bytes: Optional[bytes] = None
    saved_screenshot: Optional[Path] = None

    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=["--proxy-bypass-list=<-loopback>,localhost,127.0.0.1"],
            )
            try:
                context = browser.new_context(
                    viewport=viewport_dims,
                    is_mobile=is_mobile,
                    has_touch=is_mobile,
                    user_agent=DEFAULT_USER_AGENT,
                )
                page = context.new_page()
                page.on("console", _on_console)
                page.on("pageerror", _on_pageerror)
                page.on("requestfailed", _on_requestfailed)
                page.on("response", _on_response)

                resp = page.goto(nav_url, wait_until="domcontentloaded", timeout=timeout_ms)
                if resp is not None and not nav_url.startswith("file://"):
                    main_status = resp.status

                wait_info = _run_browser_wait(
                    page=page,
                    console_entries=console_entries,
                    page_errors=page_errors,
                    wait_ms=wait_ms,
                    wait_for_console=wait_for_console,
                    wait_for_selector=wait_for_selector,
                    timeout_ms=timeout_ms,
                )

                if click_selector:
                    try:
                        page.locator(click_selector).first.click(timeout=5000)
                        page.wait_for_timeout(500)
                        click_result = f"Clicked `{click_selector}` successfully."
                    except Exception as exc:
                        click_result = f"Failed clicking `{click_selector}`: {exc}"

                if evaluate_js:
                    try:
                        raw_eval = page.evaluate(evaluate_js)
                        eval_result = _truncate_text(json.dumps(raw_eval, indent=2, default=str), 3000)
                    except Exception as exc:
                        eval_result = json.dumps({"evaluation_error": str(exc)}, indent=2)

                if include_dom_summary:
                    dom_summary = _collect_dom_summary(page)

                if capture_screenshot or screenshot_path:
                    png_bytes = page.screenshot(full_page=False)
                    if screenshot_path:
                        out_path = resolve_safe_path(screenshot_path)
                        out_path.parent.mkdir(parents=True, exist_ok=True)
                        out_path.write_bytes(png_bytes)
                        saved_screenshot = out_path
            finally:
                browser.close()
    except Exception as exc:
        logger.error("Browser inspection failed for '%s': %s", target, exc)
        return f"Error during browser inspection for '{target}': {exc}"
    finally:
        if local_srv is not None:
            local_srv.shutdown()
            local_srv.server_close()

    report = _format_browser_report(
        display_target=target,
        navigated_url=nav_url,
        mode_label=mode_label,
        main_status=main_status,
        viewport_dims=viewport_dims,
        console_entries=console_entries,
        dropped_console_count=dropped_console_count,
        console_filter=console_filter,
        wait_for_console=wait_for_console,
        wait_info=wait_info,
        page_errors=page_errors,
        failed_requests=failed_requests,
        http_errors=http_errors,
        click_result=click_result,
        eval_result=eval_result,
        dom_summary=dom_summary,
        saved_screenshot=saved_screenshot,
    )

    if capture_screenshot and png_bytes is not None:
        img = Image(data=png_bytes, format="png").to_image_content()
        return ToolResult(content=[TextContent(type="text", text=report), img])

    return report
