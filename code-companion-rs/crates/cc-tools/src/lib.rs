//! Polyglot AST editing, context exploration, diagnostics, web research, and
//! browser inspection tools for Code Companion.
//!
//! All filesystem functions accept caller-validated `workspace_root` /
//! `target_path` arguments so the host server (`cc-cli`) can enforce `cc-core`
//! security policies at the boundary. All outbound web and browser functions
//! accept an optional [`web::UrlValidator`] callback so SSRF and egress rules
//! wrap every request and redirect hop.

pub mod ast_engine;
pub mod browser;
pub mod context;
pub mod diagnostics;
pub mod editor;
pub mod protect;
pub mod web;

pub use ast_engine::{
    detect_language, extract_symbols, find_symbol_span, format_outline, validate_syntax,
    SupportedLanguage, SymbolSpan,
};
pub use browser::{
    fetch_rendered_html_with_chromium, find_chromium_binary, inspect_browser_page,
    mime_type_for_path, resolve_browser_target, BrowserInspectionResult, BrowserOptions,
    BrowserTarget, RenderHtmlError,
};
pub use context::{
    find_definition, get_code_outline, get_git_diff, get_workspace_summary, list_project_files,
    search_code, view_file, view_file_with_meta, ViewFileOutput, IGNORED_DIRS, MAX_DIFF_LINES,
    MAX_VIEW_LINES,
};
pub use diagnostics::{
    diagnose_test_failure, diagnose_test_failure_with_env, get_diagnostics,
    get_diagnostics_with_options, inspect_traceback,
};
pub use editor::{
    find_binary_in_path, get_linter_feedback, replace_content, replace_lines, replace_symbol,
    write_file, EditOutcome, UndoHistory, UndoResult, MAX_UNDO_SNAPSHOTS,
};
pub use protect::{
    build_minimal_safe_env, is_protected_filename, is_protected_workspace_path, safe_git_command,
    PROTECTED_DIR_COMPONENTS, SAFE_GIT_CONFIG_ARGS,
};
pub use web::{
    custom_fetch_page, extract_page_content, run_deep_research, web_search, web_search_raw,
    FetchOptions, SearchResult, UrlValidator,
};

#[cfg(test)]
pub(crate) static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
