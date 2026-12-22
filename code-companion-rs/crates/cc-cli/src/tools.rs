use cc_core::ToolProfile;
use rmcp::handler::server::tool::schema_for_input;
use rmcp::model::{Tool, ToolAnnotations};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::cli::ToolProfileArg;

pub fn read_only_local() -> ToolAnnotations {
    ToolAnnotations::new()
        .read_only(true)
        .destructive(false)
        .idempotent(true)
        .open_world(false)
}

pub fn read_only_web() -> ToolAnnotations {
    ToolAnnotations::new()
        .read_only(true)
        .destructive(false)
        .open_world(true)
}

pub fn non_destructive_action() -> ToolAnnotations {
    ToolAnnotations::new()
        .read_only(false)
        .destructive(false)
        .idempotent(true)
        .open_world(false)
}

pub fn write_local() -> ToolAnnotations {
    ToolAnnotations::new()
        .read_only(false)
        .destructive(true)
        .open_world(false)
}

pub fn exec_local() -> ToolAnnotations {
    ToolAnnotations::new()
        .read_only(false)
        .destructive(true)
        .open_world(true)
}

pub fn tool_allowed_in_profile(name: &str, profile: ToolProfileArg) -> bool {
    ToolProfile::from(profile).allows_tool(name)
}

pub fn tool_category(name: &str) -> &'static str {
    match name {
        "replace_content" | "replace_lines" | "replace_symbol" | "write_file"
        | "undo_last_edit" => "edit",
        "get_current_workspace"
        | "list_project_files"
        | "view_file"
        | "get_code_outline"
        | "search_code"
        | "find_definition"
        | "get_git_diff"
        | "get_workspace_summary"
        | "switch_workspace" => "understand",
        "get_diagnostics"
        | "diagnose_test_failure"
        | "inspect_traceback"
        | "inspect_browser_page" => "verify",
        "run_command" | "run_safe_command" => "exec",
        "web_search" | "fetch_web_page" | "deep_research" | "custom_fetch_page" => "research",
        _ => "other",
    }
}

// --- Parameter Schemas for all 24 MCP Tools ---

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct EmptyParams {}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SwitchWorkspaceParams {
    /// Target directory path to switch the active workspace to.
    pub folder_path: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ListProjectFilesParams {
    /// Relative or allowed directory to list (default: '.').
    #[serde(default = "default_dot")]
    pub directory: String,
    /// Maximum directory recursion depth (default: 3).
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ViewFileParams {
    /// Path to the file inside the workspace.
    pub file_path: String,
    /// 1-indexed start line (default: 1).
    #[serde(default = "default_one")]
    pub start_line: usize,
    /// 1-indexed inclusive end line (default: 100; capped at 150 lines per request).
    #[serde(default = "default_hundred")]
    pub end_line: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetCodeOutlineParams {
    /// Path to the file inside the workspace.
    pub file_path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchCodeParams {
    /// Literal text or regex query to search for.
    pub query: String,
    /// File glob filter (default: '*').
    #[serde(default = "default_star")]
    pub pattern: String,
    /// Treat query as a regular expression (default: false).
    #[serde(default)]
    pub is_regex: bool,
    /// Maximum number of matches to return (default: 25).
    #[serde(default = "default_max_results")]
    pub max_results: usize,
    /// Optional subdirectory inside the workspace.
    pub directory: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReplaceContentParams {
    /// Path to the target file.
    pub file_path: String,
    /// Target snippet to replace (matched via Exact -> Normalized -> Fuzzy >= 0.85).
    pub target_content: String,
    /// Replacement content.
    pub replacement_content: String,
    /// Optional 1-indexed start line hint.
    pub start_line: Option<usize>,
    /// Optional 1-indexed inclusive end line hint.
    pub end_line: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReplaceLinesParams {
    /// Path to the target file.
    pub file_path: String,
    /// 1-indexed start line.
    pub start_line: usize,
    /// 1-indexed inclusive end line.
    pub end_line: usize,
    /// Replacement text for the selected line range.
    pub replacement_content: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReplaceSymbolParams {
    /// Path to the target file.
    pub file_path: String,
    /// Function, method, class, struct, enum, impl, or interface name.
    pub symbol_name: String,
    /// Replacement definition text.
    pub replacement_content: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WriteFileParams {
    /// Path to create or overwrite inside the workspace.
    pub file_path: String,
    /// Complete file content.
    pub content: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct GetDiagnosticsParams {
    /// Optional specific file path to diagnose.
    pub file_path: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct DiagnoseTestFailureParams {
    /// Optional test path or filter string.
    #[serde(default)]
    pub test_path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InspectTracebackParams {
    /// Python traceback or Rust panic text to locate in the workspace.
    pub traceback_text: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RunCommandParams {
    /// Command line string (parsed safely without shell=true).
    pub command: String,
    /// Optional working directory inside the workspace.
    pub cwd: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct UndoLastEditParams {
    /// Optional specific file path to undo; otherwise reverts the most recent edit.
    pub file_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindDefinitionParams {
    /// Symbol name to locate.
    pub symbol_name: String,
    /// Optional subdirectory inside the workspace.
    pub directory: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct GetGitDiffParams {
    /// Optional file path filter.
    pub file_path: Option<String>,
    /// Show staged changes (--cached) if true.
    #[serde(default)]
    pub staged: bool,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct GetWorkspaceSummaryParams {
    /// Optional folder path inside allowed workspace roots.
    pub folder_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WebSearchParams {
    /// Search query string.
    pub query: String,
    /// Maximum number of results (default: 5).
    #[serde(default = "default_five")]
    pub max_results: usize,
    /// Search type: 'text' (default) or 'news'.
    #[serde(default = "default_text_search")]
    pub search_type: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FetchWebPageParams {
    /// Public HTTP/HTTPS URL to fetch and extract.
    pub url: String,
    /// Maximum extracted characters (default: 4000).
    #[serde(default = "default_four_thousand")]
    pub max_chars: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DeepResearchParams {
    /// Research topic to investigate across multiple subqueries.
    pub topic: String,
    /// Maximum sources to synthesize (default: 5).
    #[serde(default = "default_five")]
    pub max_sources: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CustomFetchPageParams {
    /// Public HTTP/HTTPS URL to fetch.
    pub url: String,
    /// Optional CSS selector to extract specific DOM elements.
    pub css_selector: Option<String>,
    /// Output format: 'markdown', 'text', 'raw', or 'json'.
    #[serde(default = "default_markdown")]
    pub output_format: String,
    /// Render client-side JavaScript if headless browser is available.
    #[serde(default)]
    pub render_js: bool,
    /// Optional JSON object string of custom request headers (sensitive headers are blocked).
    pub headers: Option<String>,
    /// Optional User-Agent header override.
    pub user_agent: Option<String>,
    /// Request timeout in seconds (default: 15).
    #[serde(default = "default_fifteen")]
    pub timeout: u64,
    /// Maximum output characters (default: 5000).
    #[serde(default = "default_five_thousand")]
    pub max_chars: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InspectBrowserPageParams {
    /// Target URL or workspace-relative HTML file path.
    pub target: String,
    /// Delay (ms) after DOM load (default: 1500).
    #[serde(default = "default_wait_ms")]
    pub wait_ms: u64,
    /// Optional console substring to wait for.
    pub wait_for_console: Option<String>,
    /// Optional CSS selector to wait for.
    pub wait_for_selector: Option<String>,
    /// Optional CSS selector to click after load.
    pub click_selector: Option<String>,
    /// Optional JS expression to evaluate inside the page.
    pub evaluate_js: Option<String>,
    /// Optional substring filter for console logs.
    pub console_filter: Option<String>,
    /// Serve local workspace files via an ephemeral 127.0.0.1 HTTP server.
    #[serde(default)]
    pub serve_local_dir: bool,
    /// Viewport preset ('desktop', 'mobile', 'tablet', or 'WxH').
    #[serde(default = "default_desktop")]
    pub viewport: String,
    /// Attach rendered PNG screenshot in the tool response.
    #[serde(default)]
    pub capture_screenshot: bool,
    /// Optional workspace path to save the PNG screenshot on disk.
    pub screenshot_path: Option<String>,
    /// Timeout in seconds (default: 20).
    #[serde(default = "default_twenty")]
    pub timeout: u64,
    /// Include DOM/overflow layout summary (default: true).
    #[serde(default = "default_true")]
    pub include_dom_summary: bool,
}

fn default_dot() -> String {
    ".".to_string()
}
fn default_star() -> String {
    "*".to_string()
}
fn default_max_depth() -> usize {
    3
}
fn default_one() -> usize {
    1
}
fn default_five() -> usize {
    5
}
fn default_fifteen() -> u64 {
    15
}
fn default_twenty() -> u64 {
    20
}
fn default_max_results() -> usize {
    25
}
fn default_hundred() -> usize {
    100
}
fn default_wait_ms() -> u64 {
    1500
}
fn default_four_thousand() -> usize {
    4000
}
fn default_five_thousand() -> usize {
    5000
}
fn default_text_search() -> String {
    "text".to_string()
}
fn default_markdown() -> String {
    "markdown".to_string()
}
fn default_desktop() -> String {
    "desktop".to_string()
}
fn default_true() -> bool {
    true
}

fn make_tool<T: JsonSchema + 'static>(
    name: &'static str,
    description: &'static str,
    annotations: ToolAnnotations,
) -> Tool {
    let schema = schema_for_input::<T>()
        .unwrap_or_else(|e| panic!("Invalid schema for tool '{name}': {e}"));
    Tool::new(name, description, schema).with_annotations(annotations)
}

/// Returns all 24 MCP tool definitions with semantic annotations.
pub fn all_tools() -> Vec<Tool> {
    vec![
        make_tool::<SwitchWorkspaceParams>(
            "switch_workspace",
            "Switch the active workspace directory to another explicitly allowed project folder.",
            non_destructive_action(),
        ),
        make_tool::<EmptyParams>(
            "get_current_workspace",
            "Get the currently active workspace root path.",
            read_only_local(),
        ),
        make_tool::<ListProjectFilesParams>(
            "list_project_files",
            "List files and folders inside the workspace in a clean tree hierarchy.",
            read_only_local(),
        ),
        make_tool::<ViewFileParams>(
            "view_file",
            "Read a 1-indexed slice of a file with line numbers (maximum 150 lines per request).",
            read_only_local(),
        ),
        make_tool::<GetCodeOutlineParams>(
            "get_code_outline",
            "Extract a tree-sitter AST structural outline with exact [L10-L45] line spans.",
            read_only_local(),
        ),
        make_tool::<SearchCodeParams>(
            "search_code",
            "Search for literal patterns or regex across workspace files.",
            read_only_local(),
        ),
        make_tool::<ReplaceContentParams>(
            "replace_content",
            "Replace a code chunk using multi-stage matching (Exact -> Normalized -> Fuzzy) with syntax rollback.",
            write_local(),
        ),
        make_tool::<ReplaceLinesParams>(
            "replace_lines",
            "Replace 1-indexed inclusive line range [start_line..=end_line] with syntax validation.",
            write_local(),
        ),
        make_tool::<ReplaceSymbolParams>(
            "replace_symbol",
            "Replace a function, method, class, struct, enum, impl, or interface by name using tree-sitter AST.",
            write_local(),
        ),
        make_tool::<WriteFileParams>(
            "write_file",
            "Create a new file or write complete content with automatic syntax validation and checkpointing.",
            write_local(),
        ),
        make_tool::<GetDiagnosticsParams>(
            "get_diagnostics",
            "Run static analysis diagnostics (ruff / cargo check) with 3-line code snippets.",
            read_only_local(),
        ),
        make_tool::<DiagnoseTestFailureParams>(
            "diagnose_test_failure",
            "Run pytest or cargo test with concise failure extraction.",
            non_destructive_action(),
        ),
        make_tool::<InspectTracebackParams>(
            "inspect_traceback",
            "Analyze a Python traceback or Rust panic to pinpoint the innermost workspace frame.",
            read_only_local(),
        ),
        make_tool::<RunCommandParams>(
            "run_command",
            "Execute a validated command inside the workspace without shell=true and with scrubbed env.",
            exec_local(),
        ),
        make_tool::<RunCommandParams>(
            "run_safe_command",
            "Execute a validated command inside the workspace (alias for run_command).",
            exec_local(),
        ),
        make_tool::<UndoLastEditParams>(
            "undo_last_edit",
            "Revert the last edit to a file or workspace, falling back to shadow-git checkpoint restore.",
            write_local(),
        ),
        make_tool::<FindDefinitionParams>(
            "find_definition",
            "Locate where a symbol is defined across Python, JS/TS, Rust, and Go files.",
            read_only_local(),
        ),
        make_tool::<GetGitDiffParams>(
            "get_git_diff",
            "Show current uncommitted git changes in unified diff format.",
            read_only_local(),
        ),
        make_tool::<GetWorkspaceSummaryParams>(
            "get_workspace_summary",
            "Detect project type, tech stack, package managers, and git branch status.",
            read_only_local(),
        ),
        make_tool::<WebSearchParams>(
            "web_search",
            "Search the live web or news using DuckDuckGo.",
            read_only_web(),
        ),
        make_tool::<FetchWebPageParams>(
            "fetch_web_page",
            "Fetch a public web page and extract clean readable markdown (SSRF-guarded).",
            read_only_web(),
        ),
        make_tool::<DeepResearchParams>(
            "deep_research",
            "Conduct a multi-query deep research investigation with domain-diversified citations.",
            read_only_web(),
        ),
        make_tool::<CustomFetchPageParams>(
            "custom_fetch_page",
            "Fetch a public web page with CSS selector filtering, output format selection, and SSRF/header guards.",
            read_only_web(),
        ),
        make_tool::<InspectBrowserPageParams>(
            "inspect_browser_page",
            "Inspect a live URL or workspace HTML file in headless Chromium with optional ephemeral local server.",
            read_only_web(),
        ),
    ]
}

/// Returns tool definitions filtered by the active `ToolProfileArg`.
pub fn tools_for_profile(profile: ToolProfileArg) -> Vec<Tool> {
    all_tools()
        .into_iter()
        .filter(|tool| tool_allowed_in_profile(tool.name.as_ref(), profile))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_profile_counts_match_spec() {
        assert_eq!(tools_for_profile(ToolProfileArg::Minimal).len(), 10);
        assert_eq!(tools_for_profile(ToolProfileArg::Coding).len(), 19);
        assert_eq!(tools_for_profile(ToolProfileArg::Full).len(), 24);
    }

    #[test]
    fn all_tools_have_annotations_and_unique_names() {
        let tools = all_tools();
        assert_eq!(tools.len(), 24);
        let mut names = std::collections::HashSet::new();
        for tool in &tools {
            assert!(
                names.insert(tool.name.as_ref()),
                "duplicate tool: {}",
                tool.name
            );
            assert!(
                tool.annotations.is_some(),
                "missing annotations on {}",
                tool.name
            );
        }
    }
}
