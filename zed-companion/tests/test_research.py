import pytest
from unittest.mock import patch, MagicMock

from code_companion.search import search_raw, search_web
from code_companion.extractor import extract_page_content
from code_companion.research import run_deep_research, _generate_subqueries
from code_companion.server import mcp


def test_search_empty_query():
    assert search_raw("") == []
    assert "No results found" in search_web("")


def test_search_formatting():
    mock_results = [
        {"title": "Test Title 1", "href": "https://example.com/1", "body": "Snippet 1"},
        {"title": "Test Title 2", "href": "https://example.com/2", "body": "Snippet 2"},
    ]

    with patch("code_companion.search.DDGS") as mock_ddgs:
        instance = MagicMock()
        instance.__enter__.return_value = instance
        instance.text.return_value = mock_results
        mock_ddgs.return_value = instance

        results = search_raw("python", max_results=2)
        assert len(results) == 2
        assert results[0]["title"] == "Test Title 1"
        assert results[0]["url"] == "https://example.com/1"

        md = search_web("python", max_results=2)
        assert "Test Title 1" in md
        assert "https://example.com/1" in md
        assert "Snippet 1" in md


def test_extractor_empty_url():
    res = extract_page_content("")
    assert "Error: Empty URL provided" in res


def test_extractor_with_mock_html():
    sample_html = """
    <html>
        <head><title>Python Architecture</title></head>
        <body>
            <nav><a href="/home">Home</a></nav>
            <main>
                <h1>Python Architecture Overview</h1>
                <p>Python is an interpreted, high-level language with dynamic typing.</p>
                <p>It supports multiple programming paradigms including structured and object-oriented.</p>
            </main>
            <footer>Copyright 2026</footer>
        </body>
    </html>
    """

    with patch("trafilatura.fetch_url", return_value=sample_html):
        content = extract_page_content("https://python.org/arch", max_chars=500)
        assert "Python" in content
        assert "interpreted" in content


def test_extractor_truncation():
    long_text = "Word " * 2000
    mock_html = f"<html><body><p>{long_text}</p></body></html>"

    with patch("trafilatura.fetch_url", return_value=mock_html):
        content = extract_page_content("https://example.com/long", max_chars=200)
        assert "[Content truncated to 200 chars" in content
        assert len(content) < 600  # header + truncated excerpt


def test_generate_subqueries():
    queries = _generate_subqueries("FastMCP")
    assert len(queries) == 4
    assert queries[0] == "FastMCP"
    assert any("architecture" in q for q in queries)
    assert any("updates" in q for q in queries)


def test_deep_research_assembly():
    mock_search_items = [
        {"title": "Doc 1", "url": "https://example.com/doc1", "snippet": "Snippet 1"},
        {"title": "Doc 2", "url": "https://test.org/doc2", "snippet": "Snippet 2"},
    ]

    mock_page = "# Core Topic\nDetailed content line 1\nDetailed content line 2"

    with patch("code_companion.research.search_raw", return_value=mock_search_items):
        with patch("code_companion.research.extract_page_content", return_value=mock_page):
            report = run_deep_research("Sample Topic", max_sources=2)
            assert "# Deep Research Briefing: Sample Topic" in report
            assert "Executive Summary" in report
            assert "References & Citations" in report
            assert "https://example.com/doc1" in report
            assert "https://test.org/doc2" in report


def test_custom_fetch_page_formats():
    from code_companion.extractor import custom_fetch_page

    mock_html = """
    <html>
        <head><title>Test Page</title></head>
        <body>
            <div id="content">
                <h1>Main Heading</h1>
                <p>Paragraph inside content.</p>
            </div>
            <div id="sidebar"><p>Ad text</p></div>
        </body>
    </html>
    """.encode("utf-8")

    class MockResponse:
        def __init__(self, data):
            self.data = data
            self.headers = {"Content-Type": "text/html; charset=utf-8"}
        def read(self):
            return self.data
        def __enter__(self):
            return self
        def __exit__(self, exc_type, exc_val, exc_tb):
            pass

    with patch("urllib.request.urlopen", return_value=MockResponse(mock_html)):
        # Test CSS Selector + Text format
        res_text = custom_fetch_page(
            "https://example.com/test",
            css_selector="div#content",
            output_format="text"
        )
        assert "Paragraph inside content" in res_text
        assert "Ad text" not in res_text

        # Test Raw HTML
        res_raw = custom_fetch_page(
            "https://example.com/test",
            css_selector="div#content",
            output_format="raw"
        )
        assert "<div id=\"content\">" in res_raw

        # Test JSON format
        res_json = custom_fetch_page(
            "https://example.com/test",
            output_format="json"
        )
        assert '"title": "Test Page"' in res_json


def test_mcp_tools_registered():
    import anyio

    async def _check():
        tools_list = await mcp.list_tools()
        return {tool.name for tool in tools_list}

    tools = anyio.run(_check)
    assert "web_search" in tools
    assert "fetch_web_page" in tools
    assert "deep_research" in tools
    assert "custom_fetch_page" in tools


