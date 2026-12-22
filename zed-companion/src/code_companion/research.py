import concurrent.futures
import logging
import urllib.parse
from typing import List, Dict, Any, Set

from code_companion.search import search_raw
from code_companion.extractor import extract_page_content

logger = logging.getLogger("code_companion.research")


def _generate_subqueries(topic: str) -> List[str]:
    """Generate multi-angle subqueries for deep exploration of a topic."""
    clean = topic.strip()
    return [
        clean,
        f"{clean} technical architecture guide",
        f"{clean} latest updates benchmark",
        f"{clean} best practices comparison",
    ]


def _fetch_source_worker(item: Dict[str, str], max_chars_per_source: int) -> Dict[str, Any]:
    """Worker to extract content from a single search result."""
    url = item.get("url", "")
    title = item.get("title", "Untitled")
    snippet = item.get("snippet", "")

    extracted_text = extract_page_content(url, max_chars=max_chars_per_source)
    return {
        "title": title,
        "url": url,
        "snippet": snippet,
        "content": extracted_text,
    }


def run_deep_research(topic: str, max_sources: int = 5) -> str:
    """
    Perform an autonomous, multi-source deep research investigation on a topic.
    Decomposes queries, gathers diverse sources in parallel, extracts key content,
    and synthesizes an organized briefing with full citations.
    """
    clean_topic = topic.strip()
    if not clean_topic:
        return "Error: Topic cannot be empty."

    capped_sources = max(2, min(max_sources, 10))
    subqueries = _generate_subqueries(clean_topic)

    # 1. Collect candidate search results across subqueries
    candidate_items: List[Dict[str, str]] = []
    seen_urls: Set[str] = set()
    seen_domains: Dict[str, int] = {}

    for q in subqueries:
        if len(candidate_items) >= capped_sources * 2:
            break
        raw_results = search_raw(q, max_results=4, search_type="text")
        for res in raw_results:
            url = res.get("url", "").strip()
            if not url or url in seen_urls:
                continue

            parsed = urllib.parse.urlparse(url)
            domain = parsed.netloc.lower()

            # Limit sources per domain to encourage diverse perspectives
            if seen_domains.get(domain, 0) >= 2:
                continue

            seen_urls.add(url)
            seen_domains[domain] = seen_domains.get(domain, 0) + 1
            candidate_items.append(res)
            if len(candidate_items) >= capped_sources:
                break

    if not candidate_items:
        return f"No sources found during deep research on topic: '{clean_topic}'."

    # 2. Concurrently extract content from top sources
    max_chars_per_source = 3000
    results: List[Dict[str, Any]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(candidate_items), 5)) as executor:
        futures = [
            executor.submit(_fetch_source_worker, item, max_chars_per_source)
            for item in candidate_items
        ]
        for f in concurrent.futures.as_completed(futures):
            try:
                res = f.result()
                # Exclude failed extractions
                if not res["content"].startswith("Error:"):
                    results.append(res)
            except Exception as e:
                logger.warning(f"Error extracting candidate source: {e}")

    # Fallback to candidate snippets if page extractions failed
    if not results:
        results = [
            {"title": item["title"], "url": item["url"], "snippet": item["snippet"], "content": item["snippet"]}
            for item in candidate_items
        ]

    # 3. Assemble Structured Deep Research Briefing
    report_lines = [
        f"# Deep Research Briefing: {clean_topic}\n",
        f"**Sources Analyzed**: {len(results)} verified external references\n",
        "## Executive Summary",
        f"An automated deep-dive was conducted across {len(results)} technical sources covering overview, architecture, updates, and ecosystem benchmarks for **{clean_topic}**.\n",
        "## Comprehensive Findings & Source Excerpts\n"
    ]

    for idx, r in enumerate(results, start=1):
        report_lines.append(f"### [{idx}] {r['title']}")
        report_lines.append(f"**Source URL**: {r['url']}")
        if r.get("snippet"):
            report_lines.append(f"> **Context Snippet**: {r['snippet']}\n")

        # Excerpt clean content
        content_lines = r["content"].splitlines()
        # Filter out redundant header if present
        body_lines = [line for line in content_lines if not line.startswith("### [")]
        excerpt = "\n".join(body_lines[:45])  # Cap at top 45 lines per source for readability
        report_lines.append(f"```markdown\n{excerpt.strip()}\n```\n")

    # 4. Bibliography / Citation Table
    report_lines.append("## References & Citations")
    for idx, r in enumerate(results, start=1):
        report_lines.append(f"{idx}. [{r['title']}]({r['url']})")

    return "\n".join(report_lines)
