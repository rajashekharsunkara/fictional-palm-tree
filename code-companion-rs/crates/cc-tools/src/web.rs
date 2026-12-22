//! Async web search (DuckDuckGo), readable content extraction, custom fetching,
//! and multi-angle deep research with caller-supplied egress/SSRF validation.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::stream::{self, StreamExt};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use reqwest::{redirect::Policy, Client};
use scraper::{ElementRef, Html, Node, Selector};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::browser::{fetch_rendered_html_with_chromium, RenderHtmlError};

pub const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const MAX_REDIRECTS: usize = 5;

/// Optional outbound URL/header validation callback supplied by `cc-cli` (wrapping
/// `cc_core::resolve_and_validate_outbound_request`).
///
/// Signature: `(url, headers, allow_localhost) -> Result<Vec<SocketAddr>, error_message>`.
/// Returning validated `SocketAddr`s enables DNS-rebinding IP pinning via `reqwest::ClientBuilder::resolve_to_addrs`
/// and Chromium `--host-resolver-rules`.
pub type UrlValidator<'a> = &'a (dyn Fn(&str, &[(String, String)], bool) -> Result<Vec<SocketAddr>, String>
         + Send
         + Sync);

/// Structured web search result entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SearchResult {
    pub title: String,
    pub url: String,
    pub snippet: String,
    pub date: String,
    pub source: String,
}

/// Options for [`custom_fetch_page`].
#[derive(Debug, Clone)]
pub struct FetchOptions {
    pub css_selector: Option<String>,
    pub output_format: String,
    pub headers: Vec<(String, String)>,
    pub user_agent: Option<String>,
    pub timeout_secs: u64,
    pub max_chars: usize,
    pub allow_localhost: bool,
    pub render_js: bool,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            css_selector: None,
            output_format: "markdown".to_string(),
            headers: Vec::new(),
            user_agent: None,
            timeout_secs: 15,
            max_chars: 5000,
            allow_localhost: false,
            render_js: false,
        }
    }
}

fn normalize_url(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty() {
        return Err("Empty URL provided.".to_string());
    }
    if clean.starts_with("http://") || clean.starts_with("https://") {
        Url::parse(clean)
            .map(|u| u.to_string())
            .map_err(|e| format!("Invalid URL '{clean}': {e}"))
    } else if clean.contains("://") {
        Err(format!("Unsupported URL scheme in '{clean}'. Only http/https are allowed."))
    } else {
        let with_scheme = format!("https://{clean}");
        Url::parse(&with_scheme)
            .map(|u| u.to_string())
            .map_err(|e| format!("Invalid URL '{clean}': {e}"))
    }
}

fn build_client(timeout_secs: u64) -> Result<Client, String> {
    Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(timeout_secs.clamp(2, 60)))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))
}

fn build_pinned_client(
    timeout_secs: u64,
    domain: &str,
    addrs: &[SocketAddr],
) -> Result<Client, String> {
    Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(timeout_secs.clamp(2, 60)))
        .resolve_to_addrs(domain, addrs)
        .build()
        .map_err(|e| format!("Failed to build pinned HTTP client: {e}"))
}

async fn fetch_url_checked(
    client: &Client,
    initial_url: &str,
    headers: &[(String, String)],
    user_agent: &str,
    timeout_secs: u64,
    allow_localhost: bool,
    validator: Option<UrlValidator<'_>>,
) -> Result<(String, String, String), String> {
    let mut current_url = initial_url.to_string();

    for hop in 0..=MAX_REDIRECTS {
        let pinned_addrs = if let Some(check) = validator {
            check(&current_url, headers, allow_localhost)?
        } else {
            Vec::new()
        };

        let hop_client = if !pinned_addrs.is_empty() {
            if let Ok(parsed) = Url::parse(&current_url) {
                if let Some(Host::Domain(domain)) = parsed.host() {
                    let host = parsed.host_str().unwrap_or(domain);
                    Some(build_pinned_client(timeout_secs, host, &pinned_addrs)?)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        let active_client = hop_client.as_ref().unwrap_or(client);

        let mut hmap = HeaderMap::new();
        if let Ok(ua) = HeaderValue::from_str(user_agent) {
            hmap.insert(reqwest::header::USER_AGENT, ua);
        }
        hmap.insert(
            reqwest::header::ACCEPT,
            HeaderValue::from_static(
                "text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8",
            ),
        );
        hmap.insert(
            reqwest::header::ACCEPT_LANGUAGE,
            HeaderValue::from_static("en-US,en;q=0.9"),
        );
        for (k, v) in headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                hmap.insert(hn, hv);
            }
        }

        let resp = active_client
            .get(&current_url)
            .headers(hmap)
            .send()
            .await
            .map_err(|e| format!("HTTP request failed for '{current_url}': {e}"))?;

        let status = resp.status();
        if status.is_redirection() {
            if hop == MAX_REDIRECTS {
                return Err(format!("Too many redirects fetching '{initial_url}'."));
            }
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "Redirect response missing Location header.".to_string())?;
            let base = Url::parse(&current_url)
                .map_err(|e| format!("Invalid base URL '{current_url}': {e}"))?;
            let next = base
                .join(loc)
                .map_err(|e| format!("Invalid redirect Location '{loc}': {e}"))?;
            current_url = next.to_string();
            continue;
        }

        if !status.is_success() {
            return Err(format!("HTTP {status} fetching '{current_url}'."));
        }

        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let body = resp
            .text()
            .await
            .map_err(|e| format!("Failed reading response body from '{current_url}': {e}"))?;
        return Ok((current_url, content_type, body));
    }

    Err(format!("Too many redirects fetching '{initial_url}'."))
}

/// Execute a DuckDuckGo web search and return structured results.
pub async fn web_search_raw(
    query: &str,
    max_results: usize,
    search_type: &str,
    validator: Option<UrlValidator<'_>>,
) -> Result<Vec<SearchResult>, String> {
    let clean_query = query.trim();
    if clean_query.is_empty() {
        return Ok(Vec::new());
    }
    let cap = max_results.clamp(1, 20);
    let client = build_client(15)?;

    let mut search_url = Url::parse("https://html.duckduckgo.com/html/")
        .map_err(|e| format!("URL build error: {e}"))?;
    {
        let mut qp = search_url.query_pairs_mut();
        qp.append_pair("q", clean_query);
        if search_type.eq_ignore_ascii_case("news") {
            qp.append_pair("iar", "news");
            qp.append_pair("ia", "news");
        }
    }

    let (_, _, html) = fetch_url_checked(
        &client,
        search_url.as_str(),
        &[],
        DEFAULT_USER_AGENT,
        15,
        false,
        validator,
    )
    .await?;

    let mut results = parse_ddg_html(&html, cap);
    if results.is_empty() {
        let mut lite_url = Url::parse("https://lite.duckduckgo.com/lite/")
            .map_err(|e| format!("URL build error: {e}"))?;
        lite_url.query_pairs_mut().append_pair("q", clean_query);
        if let Ok((_, _, lite_html)) = fetch_url_checked(
            &client,
            lite_url.as_str(),
            &[],
            DEFAULT_USER_AGENT,
            15,
            false,
            validator,
        )
        .await
        {
            results = parse_ddg_lite(&lite_html, cap);
        }
    }

    Ok(results)
}

/// Execute a DuckDuckGo search and return concise Markdown results.
pub async fn web_search(
    query: &str,
    max_results: usize,
    search_type: &str,
    validator: Option<UrlValidator<'_>>,
) -> String {
    let items = match web_search_raw(query, max_results, search_type, validator).await {
        Ok(list) => list,
        Err(err) => return format!("Error searching '{query}': {err}"),
    };
    if items.is_empty() {
        return format!("No results found for '{query}' (Search type: {search_type}).");
    }

    let mut lines = vec![format!(
        "### Web Search Results for: \"{query}\" ({} found)\n",
        items.len()
    )];
    for (idx, item) in items.iter().enumerate() {
        let mut meta = Vec::new();
        if !item.source.is_empty() {
            meta.push(format!("Source: {}", item.source));
        }
        if !item.date.is_empty() {
            meta.push(format!("Date: {}", item.date));
        }
        let meta_str = if meta.is_empty() {
            String::new()
        } else {
            format!(" *({})*", meta.join(", "))
        };
        lines.push(format!("**{}. [{}]({})**{meta_str}", idx + 1, item.title, item.url));
        lines.push(format!("> {}\n", item.snippet));
    }
    lines.join("\n")
}

/// Fetch a web page and extract its core readable content as clean Markdown.
pub async fn extract_page_content(
    url: &str,
    max_chars: usize,
    include_links: bool,
    validator: Option<UrlValidator<'_>>,
) -> String {
    let clean_url = match normalize_url(url) {
        Ok(u) => u,
        Err(e) => return format!("Error: {e}"),
    };
    let client = match build_client(15) {
        Ok(c) => c,
        Err(e) => return format!("Error: {e}"),
    };
    let (final_url, content_type, html_content) = match fetch_url_checked(
        &client,
        &clean_url,
        &[],
        DEFAULT_USER_AGENT,
        15,
        false,
        validator,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return format!("Error: {err}"),
    };

    if content_type.contains("application/json") {
        let pretty = serde_json::from_str::<serde_json::Value>(&html_content)
            .ok()
            .and_then(|v| serde_json::to_string_pretty(&v).ok())
            .unwrap_or(html_content);
        return truncate_chars(&pretty, max_chars, "JSON");
    }

    let doc = Html::parse_document(&html_content);
    let parsed = Url::parse(&final_url).ok();
    let host = parsed
        .as_ref()
        .and_then(|u| u.host_str())
        .unwrap_or("web")
        .to_string();
    let title = extract_title(&doc).unwrap_or_else(|| host.clone());
    let sitename = extract_meta(&doc, "property", "og:site_name").unwrap_or(host);
    let author = extract_meta(&doc, "name", "author");
    let date = extract_meta(&doc, "property", "article:published_time")
        .or_else(|| extract_meta(&doc, "name", "date"));

    let main_markdown = extract_readable_markdown(&doc, include_links);
    if main_markdown.trim().len() < 50 {
        let preview = if main_markdown.trim().is_empty() {
            "(No main text extracted)"
        } else {
            main_markdown.trim()
        };
        return format!(
            "### {title}\n**Source**: [{sitename}]({final_url})\n\n*Notice: This page contains minimal server-rendered text (it may be a client-rendered Single-Page App or require interactive JavaScript). Use inspect_browser_page for JS rendering.*\n\n{preview}"
        );
    }

    let body = truncate_chars(&main_markdown, max_chars, "Content");
    let mut meta_items = vec![format!("Site: {sitename}")];
    if let Some(a) = author {
        meta_items.push(format!("Author: {a}"));
    }
    if let Some(d) = date {
        meta_items.push(format!("Date: {d}"));
    }
    format!(
        "### [{title}]({final_url})\n*{}*\n\n{body}",
        meta_items.join(" | ")
    )
}

/// Fetch a web page with optional CSS selector filtering, headless Chromium JS
/// rendering, custom headers, and multi-format output (`markdown`, `text`, `raw`, `json`).
pub async fn custom_fetch_page(
    url: &str,
    options: FetchOptions,
    validator: Option<UrlValidator<'_>>,
) -> String {
    let clean_url = match normalize_url(url) {
        Ok(u) => u,
        Err(e) => return format!("Error: {e}"),
    };
    let ua = options
        .user_agent
        .as_deref()
        .unwrap_or(DEFAULT_USER_AGENT);

    let mut used_headless_js = false;
    let mut fallback_notice = String::new();

    let (final_url, content_type, body) = if options.render_js {
        match fetch_rendered_html_with_chromium(
            &clean_url,
            options.user_agent.as_deref(),
            &options.headers,
            options.css_selector.as_deref(),
            options.timeout_secs,
            options.allow_localhost,
            validator,
        )
        .await
        {
            Ok((rendered_url, rendered_html)) => {
                used_headless_js = true;
                (rendered_url, "text/html".to_string(), rendered_html)
            }
            Err(RenderHtmlError::ChromiumMissing) => {
                fallback_notice = "[warning] Headless Chromium not found; fell back to static HTTP extraction.\n\n".to_string();
                let client = match build_client(options.timeout_secs) {
                    Ok(c) => c,
                    Err(e) => return format!("Error: {e}"),
                };
                match fetch_url_checked(
                    &client,
                    &clean_url,
                    &options.headers,
                    ua,
                    options.timeout_secs,
                    options.allow_localhost,
                    validator,
                )
                .await
                {
                    Ok(res) => res,
                    Err(err) => return format!("Error fetching '{clean_url}': {err}"),
                }
            }
            Err(err) => return format!("Error fetching '{clean_url}': {err}"),
        }
    } else {
        let client = match build_client(options.timeout_secs) {
            Ok(c) => c,
            Err(e) => return format!("Error: {e}"),
        };
        match fetch_url_checked(
            &client,
            &clean_url,
            &options.headers,
            ua,
            options.timeout_secs,
            options.allow_localhost,
            validator,
        )
        .await
        {
            Ok(res) => res,
            Err(err) => return format!("Error fetching '{clean_url}': {err}"),
        }
    };

    if content_type.contains("application/json") {
        if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(&body) {
            if let Ok(pretty) = serde_json::to_string_pretty(&json_val) {
                return truncate_chars(&pretty, options.max_chars, "JSON");
            }
        }
    }

    let doc = Html::parse_document(&body);
    let mut selected_html = body.clone();
    let mut selector_notice = String::new();

    if let Some(ref sel_str) = options.css_selector {
        let trimmed = sel_str.trim();
        if !trimmed.is_empty() {
            match Selector::parse(trimmed) {
                Ok(sel) => {
                    let matched: Vec<String> = doc.select(&sel).map(|el| el.html()).collect();
                    if !matched.is_empty() {
                        selector_notice = format!(
                            "*[Filtered by CSS selector: `{trimmed}` ({} element(s) matched)]*\n\n",
                            matched.len()
                        );
                        selected_html = matched.join("\n");
                    } else {
                        selector_notice = format!(
                            "*[Warning: CSS selector `{trimmed}` did not match any elements. Displaying full page.]*\n\n"
                        );
                    }
                }
                Err(e) => {
                    selector_notice = format!(
                        "*[Warning: Invalid CSS selector `{trimmed}`: {e:?}. Displaying full page.]*\n\n"
                    );
                }
            }
        }
    }

    let fmt = options.output_format.trim().to_ascii_lowercase();
    let parsed_host = Url::parse(&final_url)
        .ok()
        .and_then(|u| u.host_str().map(|s| s.to_string()))
        .unwrap_or_else(|| "web".to_string());
    let title = extract_title(&doc).unwrap_or_else(|| parsed_host.clone());

    match fmt.as_str() {
        "raw" => truncate_chars(
            &format!("{fallback_notice}{selector_notice}{selected_html}"),
            options.max_chars,
            "Raw HTML",
        ),
        "text" => {
            let frag = Html::parse_fragment(&selected_html);
            let txt = clean_text_from_html(&frag);
            truncate_chars(
                &format!("{fallback_notice}{selector_notice}{txt}"),
                options.max_chars,
                "Text",
            )
        }
        "json" => {
            let active_doc = Html::parse_document(&selected_html);
            let headings: Vec<String> = Selector::parse("h1, h2, h3")
                .ok()
                .map(|s| {
                    active_doc
                        .select(&s)
                        .map(|el| normalize_inline_text(&el.text().collect::<String>()))
                        .filter(|t| !t.is_empty())
                        .take(15)
                        .collect()
                })
                .unwrap_or_default();
            let links: Vec<serde_json::Value> = Selector::parse("a[href]")
                .ok()
                .map(|s| {
                    active_doc
                        .select(&s)
                        .filter_map(|el| {
                            let text = normalize_inline_text(&el.text().collect::<String>());
                            let href = el.value().attr("href")?;
                            if text.is_empty() {
                                None
                            } else {
                                Some(serde_json::json!({ "text": text, "href": href }))
                            }
                        })
                        .take(20)
                        .collect()
                })
                .unwrap_or_default();
            let snippet_full = clean_text_from_html(&active_doc);
            let snippet: String = snippet_full.chars().take(1000).collect();
            let obj = serde_json::json!({
                "url": final_url,
                "title": title,
                "headings": headings,
                "sample_links": links,
                "text_snippet": snippet,
            });
            serde_json::to_string_pretty(&obj).unwrap_or_else(|_| "{}".to_string())
        }
        _ => {
            let active_doc = Html::parse_document(&selected_html);
            let md = extract_readable_markdown(&active_doc, true);
            let body_out = truncate_chars(
                &format!("{fallback_notice}{selector_notice}{md}"),
                options.max_chars,
                "Content",
            );
            let mode = if used_headless_js { "Headless JS" } else { "Fast HTTP" };
            format!("### [{title}]({final_url})\n*Mode: {mode} | Format: markdown*\n\n{body_out}")
        }
    }
}

/// Generate the 4 multi-angle subqueries for deep research.
pub fn generate_research_subqueries(topic: &str) -> Vec<String> {
    let clean = topic.trim();
    vec![
        clean.to_string(),
        format!("{clean} technical architecture guide"),
        format!("{clean} latest updates benchmark"),
        format!("{clean} best practices comparison"),
    ]
}

/// Autonomous multi-source deep research: 4 subqueries, domain-diversified candidate
/// selection (max 2 per domain), concurrent extraction, and cited markdown briefing.
pub async fn run_deep_research(
    topic: &str,
    max_sources: usize,
    validator: Option<UrlValidator<'_>>,
) -> String {
    let clean_topic = topic.trim();
    if clean_topic.is_empty() {
        return "Error: Topic cannot be empty.".to_string();
    }

    let capped = max_sources.clamp(2, 10);
    let subqueries = generate_research_subqueries(clean_topic);

    let mut candidate_items: Vec<SearchResult> = Vec::new();
    let mut seen_urls: HashSet<String> = HashSet::new();
    let mut seen_domains: HashMap<String, usize> = HashMap::new();

    for q in &subqueries {
        if candidate_items.len() >= capped {
            break;
        }
        let Ok(raw_results) = web_search_raw(q, 4, "text", validator).await else {
            continue;
        };
        for item in raw_results {
            let url = item.url.trim().to_string();
            if url.is_empty() || seen_urls.contains(&url) {
                continue;
            }
            let domain = Url::parse(&url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                .unwrap_or_default();
            let count = seen_domains.get(&domain).copied().unwrap_or(0);
            if !domain.is_empty() && count >= 2 {
                continue;
            }
            seen_urls.insert(url);
            seen_domains.insert(domain, count + 1);
            candidate_items.push(item);
            if candidate_items.len() >= capped {
                break;
            }
        }
    }

    if candidate_items.is_empty() {
        return format!("No sources found during deep research on topic: '{clean_topic}'.");
    }

    // Concurrent extraction (up to 5 in flight) while borrowing `validator`.
    let extracted: Vec<(SearchResult, String)> = stream::iter(candidate_items.iter().cloned())
        .map(|item| async move {
            let content = extract_page_content(&item.url, 3000, true, validator).await;
            (item, content)
        })
        .buffer_unordered(5)
        .collect()
        .await;

    let mut results: Vec<(SearchResult, String)> = extracted
        .into_iter()
        .filter(|(_, c)| !c.starts_with("Error:"))
        .collect();

    if results.is_empty() {
        results = candidate_items
            .into_iter()
            .map(|item| {
                let s = item.snippet.clone();
                (item, s)
            })
            .collect();
    }

    let mut lines = vec![
        format!("# Deep Research Briefing: {clean_topic}\n"),
        format!("**Sources Analyzed**: {} verified external references\n", results.len()),
        "## Executive Summary".to_string(),
        format!(
            "An automated deep-dive was conducted across {} technical sources covering overview, architecture, updates, and ecosystem benchmarks for **{clean_topic}**.\n",
            results.len()
        ),
        "## Comprehensive Findings & Source Excerpts\n".to_string(),
    ];

    for (idx, (item, content)) in results.iter().enumerate() {
        lines.push(format!("### [{}] {}", idx + 1, item.title));
        lines.push(format!("**Source URL**: {}", item.url));
        if !item.snippet.is_empty() {
            lines.push(format!("> **Context Snippet**: {}\n", item.snippet));
        }
        let body_lines: Vec<&str> = content
            .lines()
            .filter(|l| !l.starts_with("### ["))
            .take(45)
            .collect();
        lines.push(format!("```markdown\n{}\n```\n", body_lines.join("\n").trim()));
    }

    lines.push("## References & Citations".to_string());
    for (idx, (item, _)) in results.iter().enumerate() {
        lines.push(format!("{}. [{}]({})", idx + 1, item.title, item.url));
    }
    lines.join("\n")
}

/// Parse DuckDuckGo HTML search results (`html.duckduckgo.com/html/`).
pub fn parse_ddg_html(html: &str, max_results: usize) -> Vec<SearchResult> {
    let doc = Html::parse_document(html);
    let Ok(result_sel) = Selector::parse("div.result") else {
        return Vec::new();
    };
    let link_sel = Selector::parse("a.result__a").ok();
    let snippet_sel = Selector::parse(".result__snippet").ok();

    let mut out = Vec::new();
    for el in doc.select(&result_sel) {
        let Some(ref lsel) = link_sel else { break };
        let Some(a) = el.select(lsel).next() else {
            continue;
        };
        let raw_href = a.value().attr("href").unwrap_or("");
        let url = decode_ddg_redirect(raw_href);
        if url.is_empty() {
            continue;
        }
        let title = normalize_inline_text(&a.text().collect::<String>());
        let snippet = snippet_sel
            .as_ref()
            .and_then(|ss| el.select(ss).next())
            .map(|s| normalize_inline_text(&s.text().collect::<String>()))
            .unwrap_or_default();

        out.push(SearchResult {
            title: if title.is_empty() { "Untitled".to_string() } else { title },
            url,
            snippet,
            date: String::new(),
            source: String::new(),
        });
        if out.len() >= max_results {
            break;
        }
    }
    out
}

/// Parse DuckDuckGo Lite search results (`lite.duckduckgo.com/lite/`).
pub fn parse_ddg_lite(html: &str, max_results: usize) -> Vec<SearchResult> {
    let doc = Html::parse_document(html);
    let Ok(link_sel) = Selector::parse("a.result-link") else {
        return Vec::new();
    };
    let snippets: Vec<String> = Selector::parse("td.result-snippet")
        .ok()
        .map(|s| {
            doc.select(&s)
                .map(|el| normalize_inline_text(&el.text().collect::<String>()))
                .collect()
        })
        .unwrap_or_default();

    let mut out = Vec::new();
    for (idx, a) in doc.select(&link_sel).enumerate() {
        let url = decode_ddg_redirect(a.value().attr("href").unwrap_or(""));
        if url.is_empty() {
            continue;
        }
        let title = normalize_inline_text(&a.text().collect::<String>());
        out.push(SearchResult {
            title: if title.is_empty() { "Untitled".to_string() } else { title },
            url,
            snippet: snippets.get(idx).cloned().unwrap_or_default(),
            date: String::new(),
            source: String::new(),
        });
        if out.len() >= max_results {
            break;
        }
    }
    out
}

/// Unwrap DuckDuckGo `/l/?uddg=<encoded>` redirect URLs.
pub fn decode_ddg_redirect(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let normalized = if trimmed.starts_with("//") {
        format!("https:{trimmed}")
    } else if trimmed.starts_with('/') {
        format!("https://duckduckgo.com{trimmed}")
    } else {
        trimmed.to_string()
    };
    if let Ok(parsed) = Url::parse(&normalized) {
        if parsed.path().starts_with("/l/") {
            for (k, v) in parsed.query_pairs() {
                if k == "uddg" && (v.starts_with("http://") || v.starts_with("https://")) {
                    return v.to_string();
                }
            }
        }
        if parsed.scheme() == "http" || parsed.scheme() == "https" {
            return parsed.to_string();
        }
    }
    String::new()
}

fn extract_title(doc: &Html) -> Option<String> {
    let sel = Selector::parse("title").ok()?;
    let t = normalize_inline_text(&doc.select(&sel).next()?.text().collect::<String>());
    if t.is_empty() { None } else { Some(t) }
}

fn extract_meta(doc: &Html, attr: &str, value: &str) -> Option<String> {
    let sel = Selector::parse(&format!("meta[{attr}='{value}']")).ok()?;
    let content = doc.select(&sel).next()?.value().attr("content")?.trim();
    if content.is_empty() { None } else { Some(content.to_string()) }
}

fn extract_readable_markdown(doc: &Html, include_links: bool) -> String {
    let root = Selector::parse("article")
        .ok()
        .and_then(|s| doc.select(&s).next())
        .or_else(|| Selector::parse("main").ok().and_then(|s| doc.select(&s).next()))
        .or_else(|| Selector::parse("[role='main']").ok().and_then(|s| doc.select(&s).next()))
        .or_else(|| Selector::parse("body").ok().and_then(|s| doc.select(&s).next()))
        .unwrap_or_else(|| doc.root_element());

    let mut out = String::new();
    render_element_md(root, include_links, &mut out, 0);
    collapse_blank_lines(&out)
}

fn render_element_md(el: ElementRef<'_>, include_links: bool, out: &mut String, list_depth: usize) {
    let tag = el.value().name();
    if matches!(
        tag,
        "script" | "style" | "noscript" | "svg" | "iframe" | "nav" | "footer" | "aside" | "header" | "form"
    ) {
        return;
    }

    match tag {
        "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
            let level = tag[1..].parse::<usize>().unwrap_or(2);
            let txt = normalize_inline_text(&el.text().collect::<String>());
            if !txt.is_empty() {
                out.push_str(&format!("\n\n{} {txt}\n\n", "#".repeat(level)));
            }
        }
        "p" => {
            let mut inner = String::new();
            render_children_md(el, include_links, &mut inner, list_depth);
            let txt = inner.trim();
            if !txt.is_empty() {
                out.push_str(&format!("\n\n{txt}\n\n"));
            }
        }
        "pre" => {
            let code = el.text().collect::<String>();
            let trimmed = code.trim_end();
            if !trimmed.is_empty() {
                out.push_str(&format!("\n\n```\n{trimmed}\n```\n\n"));
            }
        }
        "code" => {
            let txt = el.text().collect::<String>();
            if !txt.is_empty() {
                out.push_str(&format!("`{txt}`"));
            }
        }
        "strong" | "b" => {
            let txt = el.text().collect::<String>();
            if !txt.trim().is_empty() {
                out.push_str(&format!("**{}**", txt.trim()));
            }
        }
        "em" | "i" => {
            let txt = el.text().collect::<String>();
            if !txt.trim().is_empty() {
                out.push_str(&format!("*{}*", txt.trim()));
            }
        }
        "a" => {
            let txt = normalize_inline_text(&el.text().collect::<String>());
            let href = el.value().attr("href").unwrap_or("");
            if include_links && !href.is_empty() && !href.starts_with("javascript:") && !txt.is_empty() {
                out.push_str(&format!("[{txt}]({href})"));
            } else {
                out.push_str(&txt);
            }
        }
        "br" => out.push('\n'),
        "li" => {
            let indent = "  ".repeat(list_depth.saturating_sub(1));
            let mut inner = String::new();
            render_children_md(el, include_links, &mut inner, list_depth);
            let txt = inner.trim();
            if !txt.is_empty() {
                out.push_str(&format!("\n{indent}- {txt}"));
            }
        }
        "ul" | "ol" => {
            out.push('\n');
            render_children_md(el, include_links, out, list_depth + 1);
            out.push('\n');
        }
        "blockquote" => {
            let mut inner = String::new();
            render_children_md(el, include_links, &mut inner, list_depth);
            for line in inner.trim().lines() {
                out.push_str(&format!("\n> {line}"));
            }
            out.push('\n');
        }
        "tr" => {
            let cells: Vec<String> = el
                .children()
                .filter_map(ElementRef::wrap)
                .filter(|c| matches!(c.value().name(), "td" | "th"))
                .map(|c| normalize_inline_text(&c.text().collect::<String>()))
                .collect();
            if !cells.is_empty() {
                out.push_str(&format!("\n| {} |", cells.join(" | ")));
            }
        }
        "div" | "section" | "table" | "thead" | "tbody" => {
            render_children_md(el, include_links, out, list_depth);
            out.push('\n');
        }
        _ => render_children_md(el, include_links, out, list_depth),
    }
}

fn render_children_md(el: ElementRef<'_>, include_links: bool, out: &mut String, list_depth: usize) {
    for child in el.children() {
        match child.value() {
            Node::Text(t) => {
                let s = t.text.to_string();
                let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
                if !collapsed.is_empty() {
                    if s.starts_with(char::is_whitespace) && !out.ends_with([' ', '\n', '(', '[', '*']) && !out.is_empty() {
                        out.push(' ');
                    }
                    out.push_str(&collapsed);
                    if s.ends_with(char::is_whitespace) {
                        out.push(' ');
                    }
                }
            }
            Node::Element(_) => {
                if let Some(child_el) = ElementRef::wrap(child) {
                    render_element_md(child_el, include_links, out, list_depth);
                }
            }
            _ => {}
        }
    }
}

fn clean_text_from_html(doc: &Html) -> String {
    let mut lines = Vec::new();
    for el in doc.root_element().descendants() {
        if let Node::Text(t) = el.value() {
            if let Some(parent) = el.parent().and_then(ElementRef::wrap) {
                if matches!(parent.value().name(), "script" | "style" | "noscript" | "svg") {
                    continue;
                }
            }
            let s = normalize_inline_text(&t.text);
            if !s.is_empty() {
                lines.push(s);
            }
        }
    }
    lines.join("\n")
}

fn normalize_inline_text(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn collapse_blank_lines(s: &str) -> String {
    let mut out = Vec::new();
    let mut blank_run = 0usize;
    for line in s.lines() {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !out.is_empty() {
                out.push(String::new());
            }
        } else {
            blank_run = 0;
            out.push(trimmed.to_string());
        }
    }
    out.join("\n").trim().to_string()
}

fn truncate_chars(text: &str, max_chars: usize, label: &str) -> String {
    let total = text.chars().count();
    if total <= max_chars {
        return text.to_string();
    }
    let prefix: String = text.chars().take(max_chars).collect();
    let trimmed = prefix.rsplit_once('\n').map(|(a, _)| a).unwrap_or(&prefix);
    format!("{trimmed}\n\n*[{label} truncated to {max_chars} chars. Original: {total} chars]*")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parses_ddg_html_and_decodes_redirects() {
        let html = r#"
        <html><body>
          <div class="result">
            <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Frust-lang.org%2F&rut=abc">Rust Lang</a>
            <a class="result__snippet">Systems programming language.</a>
          </div>
        </body></html>"#;
        let res = parse_ddg_html(html, 5);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].title, "Rust Lang");
        assert_eq!(res[0].url, "https://rust-lang.org/");
        assert!(res[0].snippet.contains("Systems programming"));
    }

    #[tokio::test]
    async fn custom_fetch_respects_validator_and_selectors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = "<html><head><title>Demo</title></head><body><nav>Menu</nav><main><h1>Hello</h1><p class='pick'>Picked paragraph</p></main></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let url = format!("http://127.0.0.1:{port}/index.html");

        // Blocked by validator
        let blocker = |u: &str, _h: &[(String, String)], _l: bool| -> Result<Vec<SocketAddr>, String> {
            Err(format!("blocked:{u}"))
        };
        let blocked = custom_fetch_page(&url, FetchOptions::default(), Some(&blocker)).await;
        assert!(blocked.contains("blocked:"));

        // Allowed with CSS selector
        let opts = FetchOptions {
            css_selector: Some("p.pick".to_string()),
            output_format: "text".to_string(),
            allow_localhost: true,
            ..Default::default()
        };
        let fetched = custom_fetch_page(&url, opts, None).await;
        assert!(fetched.contains("Picked paragraph"));
        assert!(!fetched.contains("Menu"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn custom_fetch_pins_dns_via_resolve_to_addrs() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = "<html><body><p>PINNED_OK</p></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let pinned_addr = SocketAddr::from(([127, 0, 0, 1], port));
        let validator = move |_u: &str, _h: &[(String, String)], _l: bool| -> Result<Vec<SocketAddr>, String> {
            Ok(vec![pinned_addr])
        };

        let opts = FetchOptions {
            output_format: "text".to_string(),
            allow_localhost: true,
            ..Default::default()
        };
        let out = custom_fetch_page(
            &format!("http://rebind-test.invalid:{port}/"),
            opts,
            Some(&validator),
        )
        .await;
        assert!(out.contains("PINNED_OK"), "expected PINNED_OK, got: {out}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn custom_fetch_render_js_populates_spa_and_blocks_ssrf_subrequest() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let body = r#"<!doctype html><html><head><title>SPA</title></head><body><main id="app">loading...</main><script>
                document.getElementById('app').textContent = 'SPA_RENDERED_OK';
                fetch('http://169.254.169.254/latest/meta-data').then(r => r.text()).then(t => {
                    document.getElementById('app').textContent += ' LEAK:' + t;
                }).catch(() => {
                    document.getElementById('app').setAttribute('data-ssrf-blocked', '1');
                });
            </script></body></html>"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break };
                        let resp_bytes = resp.clone();
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            if let Ok(n) = sock.read(&mut buf).await {
                                if n > 0 {
                                    let _ = sock.write_all(resp_bytes.as_bytes()).await;
                                    let _ = sock.shutdown().await;
                                }
                            }
                        });
                    }
                }
            }
        });

        let ssrf_blocked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ssrf_flag = ssrf_blocked.clone();
        let validator = move |u: &str, _h: &[(String, String)], _l: bool| -> Result<Vec<SocketAddr>, String> {
            if u.contains("169.254.169.254") {
                ssrf_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                return Err("metadata blocked".to_string());
            }
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
        };

        let opts = FetchOptions {
            css_selector: Some("#app".to_string()),
            output_format: "text".to_string(),
            allow_localhost: true,
            render_js: true,
            timeout_secs: 15,
            ..Default::default()
        };
        let out = custom_fetch_page(
            &format!("http://127.0.0.1:{port}/"),
            opts,
            Some(&validator),
        )
        .await;
        let _ = shutdown_tx.send(());
        let _ = server.await;
        if crate::browser::find_chromium_binary().is_some() {
            assert!(out.contains("SPA_RENDERED_OK"), "expected SPA_RENDERED_OK, got: {out}");
            assert!(!out.contains("LEAK:"), "unexpected SSRF leak: {out}");
            assert!(
                ssrf_blocked.load(std::sync::atomic::Ordering::SeqCst),
                "expected CDP Fetch validator to intercept and block 169.254.169.254"
            );
        }
    }

    #[test]
    fn generates_four_research_subqueries() {
        let sq = generate_research_subqueries("wasm runtime");
        assert_eq!(sq.len(), 4);
        assert_eq!(sq[0], "wasm runtime");
    }
}
