import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger("code_companion.search")

try:
    from ddgs import DDGS
except ImportError:
    from duckduckgo_search import DDGS  # Fallback for older package naming


def search_raw(
    query: str,
    max_results: int = 5,
    search_type: str = "text"
) -> List[Dict[str, str]]:
    """
    Execute a web search query and return structured results.
    search_type can be 'text' or 'news'.
    """
    clean_query = query.strip()
    if not clean_query:
        return []

    capped_results = max(1, min(max_results, 20))
    results: List[Dict[str, str]] = []

    try:
        with DDGS() as ddgs:
            if search_type.lower() == "news":
                raw_items = ddgs.news(clean_query, max_results=capped_results)
                for item in raw_items:
                    url = item.get("url") or item.get("href") or ""
                    title = item.get("title") or "Untitled"
                    body = item.get("body") or item.get("snippet") or ""
                    date = item.get("date") or ""
                    source = item.get("source") or ""
                    results.append({
                        "title": title,
                        "url": url,
                        "snippet": body,
                        "date": date,
                        "source": source
                    })
            else:
                raw_items = ddgs.text(clean_query, max_results=capped_results)
                for item in raw_items:
                    url = item.get("href") or item.get("url") or ""
                    title = item.get("title") or "Untitled"
                    body = item.get("body") or item.get("snippet") or ""
                    results.append({
                        "title": title,
                        "url": url,
                        "snippet": body,
                        "date": "",
                        "source": ""
                    })
    except Exception as e:
        logger.error(f"Search failed for query '{clean_query}': {e}")
        return []

    return results


def search_web(
    query: str,
    max_results: int = 5,
    search_type: str = "text"
) -> str:
    """
    Perform a live web or news search and return clean, token-efficient markdown.
    """
    items = search_raw(query, max_results=max_results, search_type=search_type)
    if not items:
        return f"No results found for '{query}' (Search type: {search_type})."

    output_lines = [f"### Web Search Results for: \"{query}\" ({len(items)} found)\n"]
    for idx, item in enumerate(items, start=1):
        title = item["title"]
        url = item["url"]
        snippet = item["snippet"]
        meta_parts = []
        if item.get("source"):
            meta_parts.append(f"Source: {item['source']}")
        if item.get("date"):
            meta_parts.append(f"Date: {item['date']}")
        meta_str = f" *({', '.join(meta_parts)})*" if meta_parts else ""

        output_lines.append(f"**{idx}. [{title}]({url})**{meta_str}")
        output_lines.append(f"> {snippet}\n")

    return "\n".join(output_lines)
