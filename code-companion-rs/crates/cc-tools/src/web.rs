//! Async web search (DuckDuckGo), readable content extraction, custom fetching,
//! and multi-angle deep research with caller-supplied egress/SSRF validation.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Duration;

use futures_util::stream::{self, StreamExt};
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use reqwest::{redirect::Policy, Client};
use scraper::{ElementRef, Html, Node, Selector};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::browser::{fetch_rendered_html_with_chromium, RenderHtmlError};

pub const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const MAX_REDIRECTS: usize = 5;
const DEFAULT_ACCEPT: &str =
    "text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8";
const JSON_ACCEPT: &str = "application/json, application/*+json;q=0.9";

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

fn build_client_with_timeout(timeout: Duration) -> Result<Client, String> {
    Client::builder()
        .redirect(Policy::none())
        .timeout(timeout)
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))
}

fn build_client(timeout_secs: u64) -> Result<Client, String> {
    build_client_with_timeout(Duration::from_secs(timeout_secs.clamp(2, 60)))
}

fn build_pinned_client_with_timeout(
    timeout: Duration,
    domain: &str,
    addrs: &[SocketAddr],
) -> Result<Client, String> {
    Client::builder()
        .redirect(Policy::none())
        .timeout(timeout)
        .resolve_to_addrs(domain, addrs)
        .build()
        .map_err(|e| format!("Failed to build pinned HTTP client: {e}"))
}

fn is_json_content_type(content_type: &str) -> bool {
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media_type == "application/json"
        || media_type
            .strip_prefix("application/")
            .and_then(|rest| rest.strip_suffix("+json"))
            .is_some_and(|subtype| !subtype.is_empty())
}

struct RawFetchConfig {
    timeout: Duration,
    allow_localhost: bool,
    max_bytes: Option<usize>,
    require_json: bool,
    accept: &'static str,
}

fn url_origin(url: &Url) -> Option<(String, String, Option<u16>)> {
    let host = url.host_str()?.to_ascii_lowercase();
    Some((
        url.scheme().to_ascii_lowercase(),
        host,
        url.port_or_known_default(),
    ))
}

async fn fetch_url_checked_inner(
    client: &Client,
    initial_url: &str,
    headers: &[(String, String)],
    user_agent: &str,
    cfg: RawFetchConfig,
    validator: Option<UrlValidator<'_>>,
) -> Result<(String, String, String), String> {
    let mut current_url = initial_url.to_string();
    let initial_origin = Url::parse(initial_url).ok().and_then(|u| url_origin(&u));
    let mut same_origin = true;

    for hop in 0..=MAX_REDIRECTS {
        let active_headers: &[(String, String)] = if same_origin { headers } else { &[] };
        let pinned_addrs = if let Some(check) = validator {
            check(&current_url, active_headers, cfg.allow_localhost)?
        } else {
            Vec::new()
        };

        let hop_client = if !pinned_addrs.is_empty() {
            if let Ok(parsed) = Url::parse(&current_url) {
                if let Some(Host::Domain(domain)) = parsed.host() {
                    let host = parsed.host_str().unwrap_or(domain);
                    Some(build_pinned_client_with_timeout(
                        cfg.timeout,
                        host,
                        &pinned_addrs,
                    )?)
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
        hmap.insert(reqwest::header::ACCEPT, HeaderValue::from_static(cfg.accept));
        hmap.insert(
            reqwest::header::ACCEPT_LANGUAGE,
            HeaderValue::from_static("en-US,en;q=0.9"),
        );
        for (k, v) in active_headers {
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
            if same_origin {
                let next_origin = url_origin(&next);
                if initial_origin.is_none() || next_origin != initial_origin {
                    same_origin = false;
                }
            }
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
        if cfg.require_json && !is_json_content_type(&content_type) {
            return Err(format!(
                "Unexpected Content-Type '{content_type}' fetching '{current_url}'; expected application/json or +json."
            ));
        }

        let body = if let Some(limit) = cfg.max_bytes {
            if let Some(len) = resp.content_length() {
                if len > limit as u64 {
                    return Err(format!(
                        "Response body exceeded {limit} byte limit for '{current_url}'."
                    ));
                }
            }
            let mut resp = resp;
            let mut buf = Vec::with_capacity(limit.min(8192));
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| format!("Failed reading response body from '{current_url}': {e}"))?
            {
                if chunk.len() > limit || buf.len() > limit - chunk.len() {
                    return Err(format!(
                        "Response body exceeded {limit} byte limit for '{current_url}'."
                    ));
                }
                buf.extend_from_slice(&chunk);
            }
            String::from_utf8(buf).map_err(|e| {
                format!("Response body from '{current_url}' is not valid UTF-8: {e}")
            })?
        } else {
            resp.text()
                .await
                .map_err(|e| format!("Failed reading response body from '{current_url}': {e}"))?
        };
        return Ok((current_url, content_type, body));
    }

    Err(format!("Too many redirects fetching '{initial_url}'."))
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
    fetch_url_checked_inner(
        client,
        initial_url,
        headers,
        user_agent,
        RawFetchConfig {
            timeout: Duration::from_secs(timeout_secs.clamp(2, 60)),
            allow_localhost,
            max_bytes: None,
            require_json: false,
            accept: DEFAULT_ACCEPT,
        },
        validator,
    )
    .await
}

/// Fetches a JSON document with per-hop SSRF/DNS-pinning validation, strict
/// `application/json` / `+json` `Content-Type` enforcement, timeout, and streaming byte cap.
pub async fn fetch_validated_json(
    url: &str,
    max_bytes: usize,
    timeout: Duration,
    validator: UrlValidator<'_>,
) -> Result<String, String> {
    if max_bytes == 0 {
        return Err("max_bytes must be greater than zero.".to_string());
    }
    if timeout.is_zero() {
        return Err("timeout must be greater than zero.".to_string());
    }
    if url.is_empty() || url.trim() != url || url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("Invalid URL '{url}'."));
    }
    Url::parse(url).map_err(|e| format!("Invalid URL '{url}': {e}"))?;

    let client = build_client_with_timeout(timeout)?;
    let ua = format!("code-companion/{}", env!("CARGO_PKG_VERSION"));
    let (_, _, body) = fetch_url_checked_inner(
        &client,
        url,
        &[],
        &ua,
        RawFetchConfig {
            timeout,
            allow_localhost: false,
            max_bytes: Some(max_bytes),
            require_json: true,
            accept: JSON_ACCEPT,
        },
        Some(validator),
    )
    .await?;
    Ok(body)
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

    let is_news = search_type.eq_ignore_ascii_case("news");
    let mut search_url = Url::parse("https://html.duckduckgo.com/html/")
        .map_err(|e| format!("URL build error: {e}"))?;
    {
        let mut qp = search_url.query_pairs_mut();
        qp.append_pair("q", clean_query);
        if is_news {
            qp.append_pair("iar", "news");
            qp.append_pair("ia", "news");
            qp.append_pair("df", "w");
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
        {
            let mut qp = lite_url.query_pairs_mut();
            qp.append_pair("q", clean_query);
            if is_news {
                qp.append_pair("df", "w");
            }
        }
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

/// Format search results as Markdown, explicitly flagging missing publish dates for `news`.
pub fn format_search_results(query: &str, search_type: &str, items: &[SearchResult]) -> String {
    if items.is_empty() {
        return format!("No results found for '{query}' (Search type: {search_type}).");
    }

    let is_news = search_type.eq_ignore_ascii_case("news");
    let mut lines = if is_news {
        let dated_count = items.iter().filter(|item| !item.date.is_empty()).count();
        let mut header = vec![format!(
            "### News Search Results for: \"{query}\" ({} found, filter: past week)\n",
            items.len()
        )];
        if dated_count == 0 {
            header.push(
                "> *Note: No publish dates were returned by DuckDuckGo HTML search (applied `df=w` recency filter). Results below are recent web matches without verified news timestamps; fetch a URL to inspect its publish metadata.*\n"
                    .to_string(),
            );
        } else if dated_count < items.len() {
            header.push(format!(
                "> *Note: Publish dates were available for {dated_count}/{} results (applied `df=w` recency filter).*\n",
                items.len()
            ));
        }
        header
    } else {
        vec![format!(
            "### Web Search Results for: \"{query}\" ({} found)\n",
            items.len()
        )]
    };

    for (idx, item) in items.iter().enumerate() {
        let mut meta = Vec::new();
        let source = if !item.source.is_empty() {
            item.source.clone()
        } else if is_news {
            Url::parse(&item.url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_string()))
                .unwrap_or_default()
        } else {
            String::new()
        };
        if !source.is_empty() {
            meta.push(format!("Source: {source}"));
        }
        if !item.date.is_empty() {
            meta.push(format!("Date: {}", item.date));
        } else if is_news {
            meta.push("Date: unknown".to_string());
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
    format_search_results(query, search_type, &items)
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

const DEEP_RESEARCH_PER_SOURCE_CHAR_LIMIT: usize = 550;
const DEEP_RESEARCH_MAX_TOTAL_CHARS: usize = 5500;
const DEEP_RESEARCH_MAX_BULLETS_PER_SOURCE: usize = 4;
const DEEP_RESEARCH_MAX_SINGLE_EXCERPT_CHARS: usize = 240;

fn extract_query_terms(topic: &str) -> Vec<String> {
    const STOPWORDS: &[&str] = &[
        "the", "and", "for", "with", "from", "that", "this", "what", "how", "are", "was",
        "were", "into", "about", "your", "have", "been", "will", "can", "not", "but", "use",
        "using", "guide", "latest", "overview", "best", "practices", "when", "where", "why",
    ];
    let mut terms = Vec::new();
    let mut seen = HashSet::new();
    for raw in topic.split(|c: char| !c.is_alphanumeric()) {
        let lower = raw.to_ascii_lowercase();
        if lower.len() < 2 || STOPWORDS.contains(&lower.as_str()) {
            continue;
        }
        if seen.insert(lower.clone()) {
            terms.push(lower);
        }
    }
    terms
}

fn is_boilerplate_segment(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.chars().count() < 25 {
        return true;
    }
    if trimmed.starts_with("### [")
        || trimmed.starts_with("*Site:")
        || trimmed.starts_with("**Source**:")
        || trimmed.starts_with("*[Notice:")
        || trimmed.starts_with("*[Content truncated")
        || trimmed.starts_with("```")
    {
        return true;
    }
    if trimmed.matches('|').count() >= 3 {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    const BOILERPLATE_MARKERS: &[&str] = &[
        "accept cookies",
        "cookie policy",
        "privacy policy",
        "terms of service",
        "terms of use",
        "all rights reserved",
        "copyright ©",
        "subscribe to our newsletter",
        "sign up for our",
        "log in to continue",
        "create an account",
        "skip to content",
        "skip to main content",
        "back to top",
        "follow us on",
        "share this article",
        "table of contents",
        "advertisement",
    ];
    BOILERPLATE_MARKERS.iter().any(|m| lower.contains(m))
}

fn split_into_sentences(paragraph: &str) -> Vec<String> {
    let mut sentences = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = paragraph.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        current.push(ch);
        if matches!(ch, '.' | '!' | '?') {
            let next_is_ws = chars.get(i + 1).is_some_and(|c| c.is_whitespace());
            let at_end = i + 1 == chars.len();
            if next_is_ws || at_end {
                let s = current.trim();
                if !s.is_empty() {
                    sentences.push(s.to_string());
                }
                current.clear();
            }
        }
    }
    let tail = current.trim();
    if !tail.is_empty() {
        sentences.push(tail.to_string());
    }
    sentences
}

fn truncate_excerpt_word_boundary(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let target = max_chars.saturating_sub(3);
    let prefix: String = trimmed.chars().take(target).collect();
    let cut = prefix
        .rfind(char::is_whitespace)
        .map(|idx| prefix[..idx].trim_end())
        .filter(|s| !s.is_empty())
        .unwrap_or(prefix.trim_end());
    format!("{cut}...")
}

fn score_excerpt(segment: &str, terms: &[String]) -> i32 {
    if terms.is_empty() {
        return 0;
    }
    let words: Vec<String> = segment
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let mut distinct_hits = 0i32;
    let mut total_hits = 0i32;
    for term in terms {
        let count = words.iter().filter(|w| *w == term).count() as i32;
        if count > 0 {
            distinct_hits += 1;
            total_hits += count;
        }
    }
    if distinct_hits == 0 {
        return 0;
    }
    let mut score = distinct_hits * 10 + total_hits.min(4) * 2;
    let len = segment.chars().count();
    if (55..=240).contains(&len) {
        score += 3;
    }
    if segment.chars().any(|c| c.is_ascii_digit()) {
        score += 2;
    }
    score
}

/// Extract concise, query-relevant excerpts from extracted page content,
/// skipping boilerplate nav/footer text and bounding total characters per source.
pub fn extract_relevant_excerpts(topic: &str, content: &str, max_chars: usize) -> Vec<String> {
    if max_chars < 40 {
        return Vec::new();
    }
    let terms = extract_query_terms(topic);
    let mut candidates: Vec<(usize, i32, String)> = Vec::new();
    let mut order = 0usize;

    for raw_line in content.lines() {
        let line = raw_line
            .trim()
            .trim_start_matches("- ")
            .trim_start_matches("* ")
            .trim();
        if line.is_empty() || line.starts_with('#') || is_boilerplate_segment(line) {
            continue;
        }
        let pieces = if line.chars().count() > 260 {
            split_into_sentences(line)
        } else {
            vec![line.to_string()]
        };
        for piece in pieces {
            let clean = normalize_inline_text(&piece);
            if is_boilerplate_segment(&clean) {
                continue;
            }
            let score = score_excerpt(&clean, &terms);
            candidates.push((order, score, clean));
            order += 1;
        }
    }

    if candidates.is_empty() {
        return Vec::new();
    }

    let has_positive = candidates.iter().any(|(_, score, _)| *score > 0);
    if has_positive {
        candidates.retain(|(_, score, _)| *score > 0);
    }
    candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut chosen: Vec<(usize, String)> = Vec::new();
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut used_chars = 0usize;

    for (idx, _score, text) in candidates {
        if chosen.len() >= DEEP_RESEARCH_MAX_BULLETS_PER_SOURCE {
            break;
        }
        let remaining = max_chars.saturating_sub(used_chars);
        if remaining < 40 {
            break;
        }
        let capped_len = remaining.min(DEEP_RESEARCH_MAX_SINGLE_EXCERPT_CHARS);
        let snippet = truncate_excerpt_word_boundary(&text, capped_len);
        let dedup_key: String = snippet
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_alphanumeric() || *c == ' ')
            .take(48)
            .collect();
        if !seen_keys.insert(dedup_key) {
            continue;
        }
        used_chars += snippet.chars().count() + 3; // "- " + "\n"
        chosen.push((idx, snippet));
    }

    chosen.sort_by_key(|(idx, _)| *idx);
    chosen.into_iter().map(|(_, s)| s).collect()
}

/// Format a concise, budgeted deep-research briefing using extractive excerpts per source.
pub fn format_deep_research_briefing(topic: &str, results: &[(SearchResult, String)]) -> String {
    let clean_topic = topic.trim();
    let mut refs = vec!["## References".to_string()];
    for (idx, (item, _)) in results.iter().enumerate() {
        refs.push(format!("{}. [{}]({})", idx + 1, item.title, item.url));
    }
    let refs_block = refs.join("\n");
    let refs_len = refs_block.chars().count() + 2;

    let mut lines = vec![
        format!("# Deep Research Briefing: {clean_topic}\n"),
        format!("**Sources Analyzed**: {} verified references\n", results.len()),
        "## Key Findings by Source\n".to_string(),
    ];
    let mut total_chars = lines.iter().map(|l| l.chars().count() + 1).sum::<usize>();
    let budget_for_sources = DEEP_RESEARCH_MAX_TOTAL_CHARS.saturating_sub(refs_len);
    let mut omitted_any = false;

    for (idx, (item, content)) in results.iter().enumerate() {
        let heading = format!("### [{}] {}\n{}", idx + 1, item.title, item.url);
        let heading_len = heading.chars().count() + 2;
        let remaining_total = budget_for_sources.saturating_sub(total_chars);
        if remaining_total <= heading_len + 40 {
            omitted_any = true;
            break;
        }
        let per_source_budget = DEEP_RESEARCH_PER_SOURCE_CHAR_LIMIT.min(remaining_total - heading_len);
        let mut excerpts = extract_relevant_excerpts(clean_topic, content, per_source_budget);
        if excerpts.is_empty() && !item.snippet.trim().is_empty() {
            excerpts.push(truncate_excerpt_word_boundary(
                &normalize_inline_text(&item.snippet),
                per_source_budget.min(DEEP_RESEARCH_MAX_SINGLE_EXCERPT_CHARS),
            ));
        }
        lines.push(heading);
        total_chars += heading_len;
        if excerpts.is_empty() {
            let line = "- *(No concise excerpt available)*".to_string();
            total_chars += line.chars().count() + 1;
            lines.push(line);
        } else {
            for ex in excerpts {
                let bullet = format!("- {ex}");
                total_chars += bullet.chars().count() + 1;
                lines.push(bullet);
            }
        }
        lines.push(String::new());
        total_chars += 1;
    }

    if omitted_any {
        lines.push("*(Additional source excerpts omitted to stay within context budget.)*\n".to_string());
    }
    lines.push(refs_block);
    lines.join("\n")
}

/// Autonomous multi-source deep research: 4 subqueries, domain-diversified candidate
/// selection (max 2 per domain), concurrent extraction, and concise extractive briefing.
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
            let content = extract_page_content(&item.url, 4000, false, validator).await;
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

    format_deep_research_briefing(clean_topic, &results)
}

fn extract_date_from_text(text: &str) -> Option<String> {
    static ISO_DATE_RE: OnceLock<Regex> = OnceLock::new();
    static REL_DATE_RE: OnceLock<Regex> = OnceLock::new();
    static MONTH_DATE_RE: OnceLock<Regex> = OnceLock::new();

    let iso_re = ISO_DATE_RE.get_or_init(|| {
        Regex::new(r"\b(20\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01]))\b").unwrap()
    });
    if let Some(m) = iso_re.find(text) {
        return Some(m.as_str().to_string());
    }
    let rel_re = REL_DATE_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(\d+\s+(?:minute|min|hour|hr|day|week|month|year)s?\s+ago|yesterday)\b")
            .unwrap()
    });
    if let Some(m) = rel_re.find(text) {
        return Some(m.as_str().to_string());
    }
    let month_re = MONTH_DATE_RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b((?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+20\d{2}|\d{1,2}\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+20\d{2})\b",
        )
        .unwrap()
    });
    month_re.find(text).map(|m| m.as_str().to_string())
}

/// Parse DuckDuckGo HTML search results (`html.duckduckgo.com/html/`).
pub fn parse_ddg_html(html: &str, max_results: usize) -> Vec<SearchResult> {
    let doc = Html::parse_document(html);
    let Ok(result_sel) = Selector::parse("div.result") else {
        return Vec::new();
    };
    let link_sel = Selector::parse("a.result__a").ok();
    let snippet_sel = Selector::parse(".result__snippet").ok();
    let date_sel = Selector::parse(".result__timestamp, .result__date").ok();
    let source_sel = Selector::parse(".result__source").ok();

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
        let date = date_sel
            .as_ref()
            .and_then(|ds| el.select(ds).next())
            .map(|d| normalize_inline_text(&d.text().collect::<String>()))
            .filter(|d| !d.is_empty())
            .or_else(|| extract_date_from_text(&snippet))
            .unwrap_or_default();
        let source = source_sel
            .as_ref()
            .and_then(|ss| el.select(ss).next())
            .map(|s| normalize_inline_text(&s.text().collect::<String>()))
            .unwrap_or_default();

        out.push(SearchResult {
            title: if title.is_empty() { "Untitled".to_string() } else { title },
            url,
            snippet,
            date,
            source,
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
        let snippet = snippets.get(idx).cloned().unwrap_or_default();
        let date = extract_date_from_text(&snippet).unwrap_or_default();
        out.push(SearchResult {
            title: if title.is_empty() { "Untitled".to_string() } else { title },
            url,
            snippet,
            date,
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
            push_inline_with_ws(out, &txt, "`", "`", false);
        }
        "strong" | "b" => {
            let txt = el.text().collect::<String>();
            push_inline_with_ws(out, &txt, "**", "**", true);
        }
        "em" | "i" => {
            let txt = el.text().collect::<String>();
            push_inline_with_ws(out, &txt, "*", "*", true);
        }
        "a" => {
            let raw = el.text().collect::<String>();
            let has_lead = raw.starts_with(char::is_whitespace);
            let has_trail = raw.ends_with(char::is_whitespace);
            let txt = normalize_inline_text(&raw);
            let href = el.value().attr("href").unwrap_or("");
            if !txt.is_empty() {
                if has_lead {
                    push_leading_space_if_needed(out);
                }
                if include_links && !href.is_empty() && !href.starts_with("javascript:") {
                    out.push_str(&format!("[{txt}]({href})"));
                } else {
                    out.push_str(&txt);
                }
                if has_trail {
                    out.push(' ');
                }
            } else if has_lead || has_trail {
                push_leading_space_if_needed(out);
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

fn push_leading_space_if_needed(out: &mut String) {
    if !out.is_empty() && !out.ends_with([' ', '\n', '(', '[']) {
        out.push(' ');
    }
}

fn push_inline_with_ws(
    out: &mut String,
    raw: &str,
    prefix: &str,
    suffix: &str,
    normalize_inner: bool,
) {
    let has_lead = raw.starts_with(char::is_whitespace);
    let has_trail = raw.ends_with(char::is_whitespace);
    let inner = if normalize_inner {
        normalize_inline_text(raw)
    } else {
        raw.trim().to_string()
    };
    if inner.is_empty() {
        if has_lead || has_trail {
            push_leading_space_if_needed(out);
        }
        return;
    }
    if has_lead {
        push_leading_space_if_needed(out);
    }
    out.push_str(prefix);
    out.push_str(&inner);
    out.push_str(suffix);
    if has_trail {
        out.push(' ');
    }
}

fn render_children_md(el: ElementRef<'_>, include_links: bool, out: &mut String, list_depth: usize) {
    for child in el.children() {
        match child.value() {
            Node::Text(t) => {
                let s = t.text.to_string();
                let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
                if collapsed.is_empty() {
                    if !s.is_empty() {
                        push_leading_space_if_needed(out);
                    }
                } else {
                    if s.starts_with(char::is_whitespace) {
                        push_leading_space_if_needed(out);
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

    #[test]
    fn markdown_preserves_spacing_around_inline_elements() {
        let html = r#"<main>
            <p>Clients <strong>SHOULD</strong> and <b>MUST </b>send <em>valid</em> <i>tokens </i>with <code>auth</code> and <a href="https://example.com">docs </a><span>here</span> <span>now</span>.</p>
        </main>"#;
        let doc = Html::parse_document(html);
        let md = extract_readable_markdown(&doc, true);
        assert!(md.contains("**SHOULD** and"), "got: {md}");
        assert!(md.contains("**MUST** send"), "got: {md}");
        assert!(md.contains("*valid* *tokens* with"), "got: {md}");
        assert!(md.contains("`auth` and [docs](https://example.com) here now."), "got: {md}");
    }

    #[test]
    fn news_search_parses_dates_and_labels_dateless_fallback() {
        let dated_html = r#"
        <html><body>
          <div class="result">
            <a class="result__a" href="https://news.example/rust">Rust 1.90 Released</a>
            <span class="result__timestamp">2 days ago</span>
            <span class="result__source">Example News</span>
            <a class="result__snippet">Release highlights for Rust developers.</a>
          </div>
          <div class="result">
            <a class="result__a" href="https://blog.example/post">Cargo Update</a>
            <a class="result__snippet">Published 2026-12-20 with faster resolver benchmarks.</a>
          </div>
        </body></html>"#;
        let dated = parse_ddg_html(dated_html, 5);
        assert_eq!(dated.len(), 2);
        assert_eq!(dated[0].date, "2 days ago");
        assert_eq!(dated[0].source, "Example News");
        assert_eq!(dated[1].date, "2026-12-20");

        let rendered_dated = format_search_results("rust", "news", &dated);
        assert!(rendered_dated.contains("News Search Results"), "{rendered_dated}");
        assert!(rendered_dated.contains("Date: 2 days ago"), "{rendered_dated}");
        assert!(rendered_dated.contains("Date: 2026-12-20"), "{rendered_dated}");
        assert!(!rendered_dated.contains("No publish dates were returned"), "{rendered_dated}");

        let dateless = vec![SearchResult {
            title: "Generic Guide".to_string(),
            url: "https://example.org/guide".to_string(),
            snippet: "An evergreen tutorial with no date.".to_string(),
            date: String::new(),
            source: String::new(),
        }];
        let rendered_dateless = format_search_results("rust", "news", &dateless);
        assert!(rendered_dateless.contains("No publish dates were returned"), "{rendered_dateless}");
        assert!(rendered_dateless.contains("Date: unknown"), "{rendered_dateless}");
        assert!(rendered_dateless.contains("Source: example.org"), "{rendered_dateless}");
    }

    #[test]
    fn deep_research_briefing_emits_concise_relevant_excerpts() {
        let long_noise = "Cookie policy and privacy policy notice. Accept cookies to continue reading this site. ".repeat(40);
        let relevant = "### [Wasm Guide](https://example.com/wasm)\n*Site: example.com*\n\nHome | Docs | Blog | Pricing | Contact\n\nAll rights reserved. Copyright © 2026 Example Corp.\n\nUnrelated filler paragraph discussing gardening tools and seasonal soil preparation methods.\n\nA Wasm runtime executes portable bytecode inside a memory-safe sandbox with near-native performance. Wasm runtime startup latency is often under 1 ms for cold serverless isolates.\n\n".to_string() + &long_noise;

        let mut sources = Vec::new();
        for i in 0..8 {
            sources.push((
                SearchResult {
                    title: format!("Source {i}"),
                    url: format!("https://s{i}.example/wasm"),
                    snippet: "Fallback summary.".to_string(),
                    date: String::new(),
                    source: String::new(),
                },
                relevant.clone(),
            ));
        }

        let excerpts = extract_relevant_excerpts("wasm runtime", &relevant, 550);
        assert!(!excerpts.is_empty());
        assert!(excerpts.iter().any(|e| e.contains("memory-safe sandbox")), "{excerpts:?}");
        assert!(!excerpts.iter().any(|e| e.to_ascii_lowercase().contains("cookie policy")), "{excerpts:?}");
        assert!(!excerpts.iter().any(|e| e.contains("Home | Docs")), "{excerpts:?}");
        let joined_len: usize = excerpts.iter().map(|e| e.chars().count()).sum();
        assert!(joined_len <= 550, "per-source excerpts exceeded 550 chars: {joined_len}");

        let briefing = format_deep_research_briefing("wasm runtime", &sources);
        assert!(briefing.contains("## Key Findings by Source"), "{briefing}");
        assert!(briefing.contains("## References"), "{briefing}");
        assert!(!briefing.contains("```markdown"), "should emit bullets, not raw fenced dumps: {briefing}");
        assert!(
            briefing.chars().count() <= DEEP_RESEARCH_MAX_TOTAL_CHARS + 200,
            "briefing exceeded budget: {}",
            briefing.chars().count()
        );
    }

    #[test]
    fn json_content_type_matching() {
        assert!(is_json_content_type("application/json"));
        assert!(is_json_content_type("application/json; charset=utf-8"));
        assert!(is_json_content_type(
            "APPLICATION/OAUTH-CLIENT-METADATA+JSON; charset=utf-8"
        ));
        assert!(!is_json_content_type("application/+json"));
        assert!(!is_json_content_type("text/html; charset=utf-8"));
        assert!(!is_json_content_type("text/plain"));
        assert!(!is_json_content_type(""));
    }

    #[tokio::test]
    async fn fetch_validated_json_enforces_pinning_content_type_cap_redirect_and_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break };
                        tokio::spawn(async move {
                            let mut buf = [0u8; 2048];
                            let Ok(n) = sock.read(&mut buf).await else { return };
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let path = req
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("/");
                            let resp = match path {
                                "/ok.json" => {
                                    let body = r#"{"ok":true}"#;
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    )
                                }
                                "/plus.json" => {
                                    let body = r#"{"kind":"cimd"}"#;
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/oauth-client-metadata+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    )
                                }
                                "/html" => {
                                    let body = "<html>not json</html>";
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    )
                                }
                                "/big-cl" => {
                                    let body = format!("{{\"pad\":\"{}\"}}", "x".repeat(256));
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    )
                                }
                                "/big-stream" => {
                                    let body = format!("{{\"pad\":\"{}\"}}", "y".repeat(256));
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{body}"
                                    )
                                }
                                "/redirect-ssrf" => {
                                    "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                                }
                                "/slow" => {
                                    tokio::time::sleep(Duration::from_millis(400)).await;
                                    let body = r#"{"slow":true}"#;
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    )
                                }
                                _ => {
                                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                                }
                            };
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                        });
                    }
                }
            }
        });

        let pinned_addr = SocketAddr::from(([127, 0, 0, 1], port));
        let validator =
            move |u: &str, _h: &[(String, String)], allow_local: bool| -> Result<Vec<SocketAddr>, String> {
                assert!(!allow_local, "fetch_validated_json must pass allow_localhost=false");
                if u.contains("169.254.169.254") {
                    return Err("metadata blocked".to_string());
                }
                Ok(vec![pinned_addr])
            };

        let ok = fetch_validated_json(
            &format!("http://cimd-pin.invalid:{port}/ok.json"),
            64,
            Duration::from_secs(2),
            &validator,
        )
        .await
        .unwrap();
        assert_eq!(ok, r#"{"ok":true}"#);

        let plus = fetch_validated_json(
            &format!("http://cimd-pin.invalid:{port}/plus.json"),
            64,
            Duration::from_secs(2),
            &validator,
        )
        .await
        .unwrap();
        assert_eq!(plus, r#"{"kind":"cimd"}"#);

        let bad_ct = fetch_validated_json(
            &format!("http://cimd-pin.invalid:{port}/html"),
            64,
            Duration::from_secs(2),
            &validator,
        )
        .await
        .unwrap_err();
        assert!(bad_ct.contains("Content-Type"), "got: {bad_ct}");

        let big_cl = fetch_validated_json(
            &format!("http://cimd-pin.invalid:{port}/big-cl"),
            64,
            Duration::from_secs(2),
            &validator,
        )
        .await
        .unwrap_err();
        assert!(big_cl.contains("byte limit"), "got: {big_cl}");

        let big_stream = fetch_validated_json(
            &format!("http://cimd-pin.invalid:{port}/big-stream"),
            64,
            Duration::from_secs(2),
            &validator,
        )
        .await
        .unwrap_err();
        assert!(big_stream.contains("byte limit"), "got: {big_stream}");

        let redir_err = fetch_validated_json(
            &format!("http://cimd-pin.invalid:{port}/redirect-ssrf"),
            64,
            Duration::from_secs(2),
            &validator,
        )
        .await
        .unwrap_err();
        assert!(redir_err.contains("metadata blocked"), "got: {redir_err}");

        let timeout_err = fetch_validated_json(
            &format!("http://cimd-pin.invalid:{port}/slow"),
            64,
            Duration::from_millis(80),
            &validator,
        )
        .await;
        assert!(timeout_err.is_err(), "expected timeout error");

        assert!(fetch_validated_json(
            "bare.example/client.json",
            64,
            Duration::from_secs(1),
            &validator
        )
        .await
        .is_err());
        assert!(fetch_validated_json(
            &format!("http://cimd-pin.invalid:{port}/ok.json"),
            0,
            Duration::from_secs(1),
            &validator
        )
        .await
        .is_err());

        let _ = shutdown_tx.send(());
        let _ = server.await;
    }

    #[tokio::test]
    async fn redirects_strip_caller_headers_cross_origin_and_preserve_same_origin() {
        use std::sync::{Arc, Mutex};

        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_a = listener_a.local_addr().unwrap().port();
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = listener_b.local_addr().unwrap().port();

        let seen_a: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_b: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let (tx_a, mut rx_a) = tokio::sync::oneshot::channel::<()>();
        let (tx_b, mut rx_b) = tokio::sync::oneshot::channel::<()>();

        let seen_a_srv = seen_a.clone();
        let server_a = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx_a => break,
                    accepted = listener_a.accept() => {
                        let Ok((mut sock, _)) = accepted else { break };
                        let log = seen_a_srv.clone();
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            let Ok(n) = sock.read(&mut buf).await else { return };
                            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                            let path = raw
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("/")
                                .to_string();
                            log.lock().unwrap().push((path.clone(), raw));
                            let resp = match path.as_str() {
                                "/to-b" => format!(
                                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                ),
                                "/bounce" => format!(
                                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/back-to-a\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                ),
                                "/same" => format!(
                                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_a}/step2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                ),
                                "/step2" => {
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 14\r\nConnection: close\r\n\r\nSAME_ORIGIN_OK".to_string()
                                }
                                "/final" => {
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\nConnection: close\r\n\r\nFINAL_OK".to_string()
                                }
                                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                            };
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                        });
                    }
                }
            }
        });

        let seen_b_srv = seen_b.clone();
        let server_b = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx_b => break,
                    accepted = listener_b.accept() => {
                        let Ok((mut sock, _)) = accepted else { break };
                        let log = seen_b_srv.clone();
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            let Ok(n) = sock.read(&mut buf).await else { return };
                            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                            let path = raw
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("/")
                                .to_string();
                            log.lock().unwrap().push((path.clone(), raw));
                            let resp = match path.as_str() {
                                "/dest" => {
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 15\r\nConnection: close\r\n\r\nCROSS_ORIGIN_OK".to_string()
                                }
                                "/back-to-a" => format!(
                                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_a}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                ),
                                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                            };
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                        });
                    }
                }
            }
        });

        let client = build_client(5).unwrap();
        let headers = vec![("X-Custom-Trace".to_string(), "secret-hop-0".to_string())];
        type ValidatorLog = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;
        let validator_log: ValidatorLog = Arc::new(Mutex::new(Vec::new()));
        let vlog = validator_log.clone();
        let validator =
            move |u: &str, h: &[(String, String)], _allow_local: bool| -> Result<Vec<SocketAddr>, String> {
                vlog.lock().unwrap().push((u.to_string(), h.to_vec()));
                Ok(Vec::new())
            };

        // 1. Cross-origin redirect: A receives header, B does not.
        let (_, _, body_cross) = fetch_url_checked(
            &client,
            &format!("http://127.0.0.1:{port_a}/to-b"),
            &headers,
            DEFAULT_USER_AGENT,
            5,
            true,
            Some(&validator),
        )
        .await
        .unwrap();
        assert_eq!(body_cross, "CROSS_ORIGIN_OK");

        // 2. Sticky stripping on A -> B -> A bounce.
        let (_, _, body_bounce) = fetch_url_checked(
            &client,
            &format!("http://127.0.0.1:{port_a}/bounce"),
            &headers,
            DEFAULT_USER_AGENT,
            5,
            true,
            Some(&validator),
        )
        .await
        .unwrap();
        assert_eq!(body_bounce, "FINAL_OK");

        // 3. Same-origin redirect: both hops receive header.
        let (_, _, body_same) = fetch_url_checked(
            &client,
            &format!("http://127.0.0.1:{port_a}/same"),
            &headers,
            DEFAULT_USER_AGENT,
            5,
            true,
            Some(&validator),
        )
        .await
        .unwrap();
        assert_eq!(body_same, "SAME_ORIGIN_OK");

        let _ = tx_a.send(());
        let _ = tx_b.send(());
        let _ = server_a.await;
        let _ = server_b.await;

        let reqs_a = seen_a.lock().unwrap();
        let reqs_b = seen_b.lock().unwrap();
        let has_trace = |raw: &str| raw.to_ascii_lowercase().contains("x-custom-trace: secret-hop-0");
        let raw_a = |p: &str| reqs_a.iter().find(|(path, _)| path == p).unwrap().1.as_str();
        let raw_b = |p: &str| reqs_b.iter().find(|(path, _)| path == p).unwrap().1.as_str();

        assert!(has_trace(raw_a("/to-b")), "hop 0 on server A should include header");
        assert!(
            !raw_b("/dest").to_ascii_lowercase().contains("x-custom-trace"),
            "cross-origin hop on server B must strip X-Custom-Trace: {}",
            raw_b("/dest")
        );
        assert!(has_trace(raw_a("/bounce")));
        assert!(!raw_b("/back-to-a").to_ascii_lowercase().contains("x-custom-trace"));
        assert!(
            !raw_a("/final").to_ascii_lowercase().contains("x-custom-trace"),
            "returning to origin A after a cross-origin hop must keep headers stripped: {}",
            raw_a("/final")
        );
        assert!(has_trace(raw_a("/same")));
        assert!(
            has_trace(raw_a("/step2")),
            "same-origin redirect must preserve X-Custom-Trace: {}",
            raw_a("/step2")
        );

        let vcalls = validator_log.lock().unwrap();
        let vhdrs = |suffix: &str| {
            vcalls
                .iter()
                .find(|(u, _)| u.ends_with(suffix))
                .unwrap()
                .1
                .as_slice()
        };
        assert_eq!(vhdrs("/to-b"), headers.as_slice());
        assert!(vhdrs("/dest").is_empty());
        assert_eq!(vhdrs("/bounce"), headers.as_slice());
        assert!(vhdrs("/back-to-a").is_empty());
        assert!(vhdrs("/final").is_empty());
        assert_eq!(vhdrs("/same"), headers.as_slice());
        assert_eq!(vhdrs("/step2"), headers.as_slice());
    }
}
