//! `cc-verify` — Verification checks pack, PR report-card formatter,
//! minimal signed agent hooks, capped-retry stop gate, and agent-config scanner.

pub mod checks;
pub mod diff;
pub mod format;
pub mod hits;
pub mod hooks;

pub use checks::{
    CheckId, CheckResult, CheckStatus, ClaimMismatch, Finding, RerunResult, Severity,
    VerificationReport, VerifierEngine, VerifyOptions,
};
pub use diff::{
    collect_git_diff, parse_unified_diff, DiffHunk, DiffLine, DiffLineKind, FileChangeKind,
    FileDiff, ParsedDiff,
};
pub use format::{format_json, format_markdown, format_report, format_text, ReportFormat};
pub use hits::{CheckHitStats, CheckHitStore};
pub use hooks::{
    evaluate_stop_gate, evaluate_stop_gate_with_options, extract_session_id_from_hook_json,
    install_hook, reset_gate_state, scan_agent_configs, uninstall_hook, AgentConfigScanReport,
    AgentKind, DiscoveredHook, GateOutcome, GateState, HookScanFinding, HookScanIssueKind,
    InstalledHookRecord, InstalledHooksManifest, StopGateDecision, DEFAULT_MAX_RETRIES,
};

use thiserror::Error;

/// Errors returned by `cc-verify` operations.
#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("git error: {0}")]
    Git(String),
    #[error("hook configuration error: {0}")]
    Hook(String),
    #[error("invalid regex: {0}")]
    Regex(#[from] regex::Error),
}

pub type Result<T> = std::result::Result<T, VerifyError>;

/// Ensure `<workspace>/.code-companion/` exists with a `.gitignore` containing `*\n`.
pub(crate) fn ensure_state_dir(workspace_root: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    let dir = workspace_root.join(".code-companion");
    std::fs::create_dir_all(&dir)?;
    let gitignore = dir.join(".gitignore");
    if !gitignore.exists() {
        std::fs::write(&gitignore, "*\n")?;
    }
    Ok(dir)
}

/// Resolve the config directory (`CODE_COMPANION_CONFIG_DIR` override or `$XDG_CONFIG_HOME/code-companion` / `$HOME/.config/code-companion`).
pub(crate) fn resolve_config_dir() -> std::path::PathBuf {
    if let Some(override_dir) = std::env::var_os("CODE_COMPANION_CONFIG_DIR") {
        if !override_dir.is_empty() {
            return std::path::PathBuf::from(override_dir);
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return std::path::PathBuf::from(xdg).join("code-companion");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return std::path::PathBuf::from(home)
                .join(".config")
                .join("code-companion");
        }
    }
    std::env::temp_dir().join("code-companion-config")
}

/// Locate a binary on `PATH`, `~/.local/bin`, or `~/.cargo/bin` (no hardcoded usernames).
pub(crate) fn find_binary(name: &str) -> Option<std::path::PathBuf> {
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    if let Some(path_var) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path_var));
    }
    if let Some(home) = std::env::var_os("HOME") {
        let home = std::path::PathBuf::from(home);
        dirs.push(home.join(".local").join("bin"));
        dirs.push(home.join(".cargo").join("bin"));
    }
    for dir in dirs {
        let candidate = dir.join(name);
        if candidate.is_file() && is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &std::path::Path) -> bool {
    path.is_file()
}
