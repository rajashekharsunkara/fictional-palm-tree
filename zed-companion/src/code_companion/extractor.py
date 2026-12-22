import json
import logging
import urllib.parse
import urllib.request
from typing import Optional, Dict, Any, Union

import trafilatura
from bs4 import BeautifulSoup

logger = logging.getLogger("code_companion.extractor")

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)


def extract_page_content(
    url: str,
    max_chars: int = 4000,
    include_links: bool = True
) -> str:
    """
    Fetch a web page and extract its core readable content as clean Markdown.
    Strips ads, navigation bars, headers, footers, and cookie banners.
    Preserves text hierarchy, code blocks, lists, and tables.
    """
    clean_url = url.strip()
    if not clean_url:
        return "Error: Empty URL provided."

    parsed = urllib.parse.urlparse(clean_url)
    if not parsed.scheme or parsed.scheme not in ("http", "https"):
        clean_url = f"https://{clean_url}"

    try:
        html_content = trafilatura.fetch_url(clean_url)
        if not html_content:
            return f"Error: Could not retrieve content from '{clean_url}'. The site may be unreachable or returned an empty response."

        meta = trafilatura.extract_metadata(html_content)
        title = meta.title if meta and meta.title else parsed.netloc
        author = meta.author if meta and meta.author else None
        date = meta.date if meta and meta.date else None
        sitename = meta.sitename if meta and meta.sitename else parsed.netloc

        markdown_body = trafilatura.extract(
            html_content,
            output_format="markdown",
            include_links=include_links,
            include_images=False,
            include_tables=True,
            favor_recall=True
        )

        if not markdown_body or len(markdown_body.strip()) < 50:
            return (
                f"### {title}\n"
                f"**Source**: [{sitename}]({clean_url})\n\n"
                f"*Notice: This page contains minimal server-rendered text (it may be a client-rendered Single-Page App or require interactive JavaScript to render its content). Use custom_fetch_page with render_js=True to evaluate client-side scripts.*\n\n"
                f"{markdown_body or '(No main text extracted)'}"
            )

        total_len = len(markdown_body)
        truncated_notice = ""
        if total_len > max_chars:
            markdown_body = markdown_body[:max_chars].rsplit("\n", 1)[0]
            truncated_notice = f"\n\n*[Content truncated to {max_chars} chars. Original: {total_len} chars]*"

        header_lines = [f"### [{title}]({clean_url})"]
        meta_items = [f"Site: {sitename}"]
        if author:
            meta_items.append(f"Author: {author}")
        if date:
            meta_items.append(f"Date: {date}")
        header_lines.append(f"*{' | '.join(meta_items)}*\n")

        return "\n".join(header_lines) + markdown_body + truncated_notice

    except Exception as e:
        logger.error(f"Failed to extract content from '{clean_url}': {e}")
        return f"Error extracting content from '{clean_url}': {str(e)}"


def _fetch_with_playwright(
    url: str,
    headers: Dict[str, str],
    user_agent: str,
    timeout: int
) -> str:
    """Render dynamic JavaScript/SPA pages using Playwright headless Chromium."""
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            context = browser.new_context(
                user_agent=user_agent,
                extra_http_headers=headers
            )
            page = context.new_page()
            page.goto(url, wait_until="domcontentloaded", timeout=timeout * 1000)
            # Give short breather for client hydration
            page.wait_for_timeout(1000)
            return page.content()
        finally:
            browser.close()


def custom_fetch_page(
    url: str,
    css_selector: Optional[str] = None,
    output_format: str = "markdown",
    render_js: bool = False,
    headers: Optional[Union[Dict[str, str], str]] = None,
    user_agent: Optional[str] = None,
    timeout: int = 15,
    max_chars: int = 5000
) -> str:
    """
    Advanced custom web fetcher with targeted CSS selectors, headless JS rendering,
    custom headers, and multi-format outputs (markdown, text, raw, json).
    """
    clean_url = url.strip()
    if not clean_url:
        return "Error: Empty URL provided."

    parsed = urllib.parse.urlparse(clean_url)
    if not parsed.scheme or parsed.scheme not in ("http", "https"):
        clean_url = f"https://{clean_url}"

    # Parse headers if passed as JSON string
    req_headers: Dict[str, str] = {
        "User-Agent": user_agent or DEFAULT_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if headers:
        if isinstance(headers, str):
            try:
                parsed_headers = json.loads(headers)
                if isinstance(parsed_headers, dict):
                    req_headers.update({str(k): str(v) for k, v in parsed_headers.items()})
            except Exception as e:
                logger.warning(f"Could not parse custom headers JSON: {e}")
        elif isinstance(headers, dict):
            req_headers.update({str(k): str(v) for k, v in headers.items()})

    # Fetch HTML or raw content
    html_content: str = ""
    is_json_response: bool = False
    json_data: Any = None

    if render_js:
        try:
            html_content = _fetch_with_playwright(
                clean_url,
                headers=req_headers,
                user_agent=req_headers.get("User-Agent", DEFAULT_USER_AGENT),
                timeout=timeout
            )
        except Exception as e:
            logger.warning(f"Playwright JS render failed, falling back to HTTP: {e}")
            render_js = False

    if not render_js:
        try:
            req = urllib.request.Request(clean_url, headers=req_headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw_bytes = resp.read()
                content_type = resp.headers.get("Content-Type", "").lower()
                get_charset = getattr(resp.headers, "get_content_charset", None)
                charset = (get_charset() if callable(get_charset) else "utf-8") or "utf-8"
                decoded = raw_bytes.decode(charset, errors="replace")

                if "application/json" in content_type:
                    is_json_response = True
                    try:
                        json_data = json.loads(decoded)
                    except Exception:
                        pass
                html_content = decoded
        except Exception as e:
            logger.error(f"HTTP fetch failed for '{clean_url}': {e}")
            return f"Error fetching '{clean_url}': {str(e)}"

    # If endpoint returned JSON and user requested JSON or default
    if is_json_response and json_data is not None:
        formatted_json = json.dumps(json_data, indent=2)
        if len(formatted_json) > max_chars:
            return formatted_json[:max_chars] + f"\n\n*[JSON truncated to {max_chars} chars]*"
        return formatted_json

    # Parse with BeautifulSoup for selector filtering or formatting
    soup = BeautifulSoup(html_content, "html.parser")
    selector_notice = ""

    if css_selector:
        selected_elements = soup.select(css_selector)
        if selected_elements:
            html_content = "\n".join(str(el) for el in selected_elements)
            selector_notice = f"*[Filtered by CSS selector: `{css_selector}` ({len(selected_elements)} element(s) matched)]*\n\n"
        else:
            selector_notice = f"*[Warning: CSS selector `{css_selector}` did not match any elements. Displaying full page.]*\n\n"

    fmt = output_format.lower().strip()

    # Format: RAW
    if fmt == "raw":
        result = selector_notice + html_content
        if len(result) > max_chars:
            return result[:max_chars] + f"\n\n*[Raw HTML truncated to {max_chars} chars]*"
        return result

    # Format: TEXT
    if fmt == "text":
        plain_text = soup.get_text(separator="\n", strip=True) if not css_selector else BeautifulSoup(html_content, "html.parser").get_text(separator="\n", strip=True)
        result = selector_notice + plain_text
        if len(result) > max_chars:
            return result[:max_chars] + f"\n\n*[Text truncated to {max_chars} chars]*"
        return result

    # Format: JSON (Structured extraction of headings, links, text)
    if fmt == "json":
        title = soup.title.string.strip() if soup.title and soup.title.string else parsed.netloc
        headings = [h.get_text(strip=True) for h in soup.find_all(["h1", "h2", "h3"])][:15]
        links = [{"text": a.get_text(strip=True), "href": a.get("href")} for a in soup.find_all("a", href=True) if a.get_text(strip=True)][:20]
        structured = {
            "url": clean_url,
            "title": title,
            "headings": headings,
            "sample_links": links,
            "text_snippet": soup.get_text(separator=" ", strip=True)[:1000]
        }
        return json.dumps(structured, indent=2)

    # Default Format: MARKDOWN
    markdown_body = trafilatura.extract(
        html_content,
        output_format="markdown",
        include_links=True,
        include_images=False,
        include_tables=True,
        favor_recall=True
    )

    # If trafilatura produced empty output for targeted selector snippet, fallback to soup text
    if not markdown_body or len(markdown_body.strip()) < 30:
        cleaned_soup = BeautifulSoup(html_content, "html.parser")
        for tag in cleaned_soup(["script", "style", "svg"]):
            tag.decompose()
        markdown_body = cleaned_soup.get_text(separator="\n", strip=True)

    result = selector_notice + markdown_body
    if len(result) > max_chars:
        result = result[:max_chars].rsplit("\n", 1)[0] + f"\n\n*[Content truncated to {max_chars} chars]*"

    title = soup.title.string.strip() if soup.title and soup.title.string else parsed.netloc
    header = f"### [{title}]({clean_url})\n*Mode: {'Headless JS' if render_js else 'Fast HTTP'} | Format: {fmt}*\n\n"
    return header + result
