//! Workspace containment, symlink canonicalization, protected path rules, and profile enums.

use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::binary::home_dir;
use crate::error::SecurityError;

/// Maximum symlink indirection depth when resolving dangling or chained symlinks.
const MAX_SYMLINK_HOPS: usize = 40;

/// Safe `.env.*` template filenames that are never blocked by `is_protected_path`.
pub const ALLOWED_ENV_TEMPLATES: &[&str] = &[
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
];

/// Tool names exposed under the `minimal` tool profile (11 tools).
pub const MINIMAL_TOOLS: &[&str] = &[
    "get_current_workspace",
    "list_project_files",
    "view_file",
    "get_code_outline",
    "search_code",
    "find_definition",
    "get_git_diff",
    "get_workspace_summary",
    "get_diagnostics",
    "replace_content",
    "undo_last_edit",
];

/// Tool names exposed under the `coding` tool profile (19 tools).
pub const CODING_TOOLS: &[&str] = &[
    "get_current_workspace",
    "list_project_files",
    "view_file",
    "get_code_outline",
    "search_code",
    "find_definition",
    "get_git_diff",
    "get_workspace_summary",
    "get_diagnostics",
    "replace_content",
    "switch_workspace",
    "replace_lines",
    "replace_symbol",
    "write_file",
    "undo_last_edit",
    "diagnose_test_failure",
    "inspect_traceback",
    "run_command",
    "run_safe_command",
];

/// Tool names exposed under the `full` tool profile (24 tools).
pub const FULL_TOOLS: &[&str] = &[
    "get_current_workspace",
    "list_project_files",
    "view_file",
    "get_code_outline",
    "search_code",
    "find_definition",
    "get_git_diff",
    "get_workspace_summary",
    "get_diagnostics",
    "replace_content",
    "switch_workspace",
    "replace_lines",
    "replace_symbol",
    "write_file",
    "undo_last_edit",
    "diagnose_test_failure",
    "inspect_traceback",
    "run_command",
    "run_safe_command",
    "web_search",
    "fetch_web_page",
    "deep_research",
    "custom_fetch_page",
    "inspect_browser_page",
];

/// Project permission profile controlling writes and command execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionProfile {
    /// Read-only inspection and diagnostics; no writes, no pytest, no interpreters.
    ReadOnly,
    /// Read and edit workspace files; bounded read-only checks allowed.
    Edit,
    /// Read, edit, and run bounded verification commands (`ruff`, `pytest`, read-only `git`).
    #[default]
    EditTest,
    /// Full access including interpreter commands and mutating git commands.
    Full,
}

impl PermissionProfile {
    /// Returns the canonical kebab-case string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::Edit => "edit",
            Self::EditTest => "edit-test",
            Self::Full => "full",
        }
    }

    /// Whether file reads are allowed.
    pub fn can_read(self) -> bool {
        true
    }

    /// Whether file writes/edits are allowed.
    pub fn can_write(self) -> bool {
        matches!(self, Self::Edit | Self::EditTest | Self::Full)
    }

    /// Whether test commands (e.g., `pytest`) are allowed.
    pub fn can_run_tests(self) -> bool {
        matches!(self, Self::EditTest | Self::Full)
    }

    /// Whether bounded commands are allowed at all.
    pub fn can_run_bounded_commands(self) -> bool {
        true
    }

    /// Whether interpreter and mutating git commands are allowed without extra escalation.
    pub fn can_run_interpreters(self) -> bool {
        matches!(self, Self::Full)
    }
}

impl fmt::Display for PermissionProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PermissionProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read-only" | "readonly" | "read_only" => Ok(Self::ReadOnly),
            "edit" => Ok(Self::Edit),
            "edit-test" | "edittest" | "edit_test" => Ok(Self::EditTest),
            "full" => Ok(Self::Full),
            other => Err(format!(
                "invalid permission profile '{other}'; expected one of read-only, edit, edit-test, full"
            )),
        }
    }
}

/// Tool exposure profile for slimming MCP context size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ToolProfile {
    /// Core exploration, diagnostics, `replace_content`, and `undo_last_edit` (11 tools).
    Minimal,
    /// Local coding, editing, verification, and command execution (19 tools).
    Coding,
    /// All local, web research, and browser tools (24 tools).
    #[default]
    Full,
}

impl ToolProfile {
    /// Returns the canonical kebab-case string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Coding => "coding",
            Self::Full => "full",
        }
    }

    /// Returns the slice of tool names enabled under this profile.
    pub fn allowed_tools(self) -> &'static [&'static str] {
        match self {
            Self::Minimal => MINIMAL_TOOLS,
            Self::Coding => CODING_TOOLS,
            Self::Full => FULL_TOOLS,
        }
    }

    /// Returns `true` if `tool_name` is included in this profile.
    pub fn allows_tool(self, tool_name: &str) -> bool {
        self.allowed_tools().contains(&tool_name)
    }
}

impl fmt::Display for ToolProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ToolProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "minimal" => Ok(Self::Minimal),
            "coding" => Ok(Self::Coding),
            "full" => Ok(Self::Full),
            other => Err(format!(
                "invalid tool profile '{other}'; expected one of minimal, coding, full"
            )),
        }
    }
}

/// Security policy anchored to a workspace root and optional explicit allowed roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspacePolicy {
    /// Primary canonical workspace root.
    pub workspace_root: PathBuf,
    /// Additional explicitly permitted canonical roots.
    pub allowed_roots: Vec<PathBuf>,
    /// Active permission profile.
    pub permission_profile: PermissionProfile,
    /// Active tool exposure profile.
    pub tool_profile: ToolProfile,
    /// Whether interpreter and mutating git commands are explicitly escalated.
    pub allow_interpreters: bool,
    /// Whether loopback destinations (`127.0.0.1`, `::1`, `localhost`) are allowed on egress.
    pub allow_localhost: bool,
    /// Optional domain allowlist for outbound HTTP/HTTPS requests.
    pub allowed_domains: Vec<String>,
    /// When `true`, outbound requests MUST match `allowed_domains` (if empty, all egress is blocked).
    pub strict_domains: bool,
}

impl WorkspacePolicy {
    /// Creates a new strict policy rooted at `workspace_root` with safe defaults.
    pub fn new(workspace_root: impl Into<PathBuf>) -> Result<Self, SecurityError> {
        let raw = workspace_root.into();
        let canonical = resolve_root_dir(&raw)?;
        Ok(Self {
            workspace_root: canonical,
            allowed_roots: Vec::new(),
            permission_profile: PermissionProfile::default(),
            tool_profile: ToolProfile::default(),
            allow_interpreters: false,
            allow_localhost: false,
            allowed_domains: Vec::new(),
            strict_domains: false,
        })
    }

    /// Adds explicit additional allowed roots (each canonicalized via existing ancestors).
    pub fn with_allowed_roots(
        mut self,
        roots: impl IntoIterator<Item = PathBuf>,
    ) -> Result<Self, SecurityError> {
        let mut resolved = Vec::new();
        for root in roots {
            resolved.push(resolve_root_dir(&root)?);
        }
        self.allowed_roots = resolved;
        Ok(self)
    }

    /// Sets the active permission profile.
    pub fn with_permission_profile(mut self, profile: PermissionProfile) -> Self {
        self.permission_profile = profile;
        self
    }

    /// Sets the active tool profile.
    pub fn with_tool_profile(mut self, profile: ToolProfile) -> Self {
        self.tool_profile = profile;
        self
    }

    /// Enables or disables explicit escalation for interpreter / mutating git commands.
    pub fn with_allow_interpreters(mut self, allow: bool) -> Self {
        self.allow_interpreters = allow;
        self
    }

    /// Enables or disables loopback egress (`127.0.0.1`, `::1`, `localhost`).
    pub fn with_allow_localhost(mut self, allow: bool) -> Self {
        self.allow_localhost = allow;
        self
    }

    /// Sets the optional outbound domain allowlist.
    pub fn with_allowed_domains(mut self, domains: impl IntoIterator<Item = String>) -> Self {
        self.allowed_domains = domains
            .into_iter()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        self
    }

    /// Enables or disables strict domain allowlist enforcement.
    pub fn with_strict_domains(mut self, strict: bool) -> Self {
        self.strict_domains = strict;
        self
    }

    /// Returns all allowed roots with `workspace_root` first.
    pub fn all_roots(&self) -> Vec<&Path> {
        let mut roots = Vec::with_capacity(1 + self.allowed_roots.len());
        roots.push(self.workspace_root.as_path());
        for root in &self.allowed_roots {
            roots.push(root.as_path());
        }
        roots
    }

    /// Resolves `path_str` strictly within `workspace_root` (or explicit `allowed_roots`).
    ///
    /// Symlinks on existing ancestors (and dangling symlink targets) are canonicalized so symlink
    /// escapes outside the allowed roots are always rejected, while non-existent target files
    /// inside an allowed root resolve cleanly.
    ///
    /// Unless `allow_protected` is `true`, protected secret/internal paths are rejected.
    pub fn resolve_safe_path(
        &self,
        path_str: &str,
        allow_protected: bool,
    ) -> Result<PathBuf, SecurityError> {
        if path_str.is_empty() {
            return Err(SecurityError::InvalidPath {
                path: String::new(),
                reason: "path must not be empty".to_string(),
            });
        }
        if path_str.contains('\0') {
            return Err(SecurityError::InvalidPath {
                path: path_str.to_string(),
                reason: "path must not contain NUL bytes".to_string(),
            });
        }

        let expanded = expand_tilde(path_str);
        let candidate = if expanded.is_absolute() {
            expanded
        } else {
            self.workspace_root.join(expanded)
        };

        let resolved = canonicalize_with_existing_ancestor(&candidate, 0)?;

        let all_roots = self.all_roots();
        let inside_root = all_roots.iter().any(|root| resolved.starts_with(root));
        if !inside_root {
            return Err(SecurityError::PathOutsideWorkspace {
                path: path_str.to_string(),
                roots: all_roots.iter().map(|r| r.display().to_string()).collect(),
            });
        }

        if !allow_protected {
            if let Some(reason) = protected_path_reason(&resolved, &all_roots) {
                return Err(SecurityError::ProtectedPath {
                    path: path_str.to_string(),
                    reason,
                });
            }
            // Also block if the un-resolved lexical path itself names a protected location
            // (e.g. a symlink named `.env` pointing to a benign file inside the workspace).
            let lexical = normalize_lexical(&candidate);
            if all_roots.iter().any(|root| lexical.starts_with(root)) {
                if let Some(reason) = protected_path_reason(&lexical, &all_roots) {
                    return Err(SecurityError::ProtectedPath {
                        path: path_str.to_string(),
                        reason,
                    });
                }
            }
        }

        Ok(resolved)
    }

    /// Returns `true` if `path` matches any protected secret or internal path rule relative to
    /// this policy's workspace root or explicit allowed roots.
    pub fn is_protected_path(&self, path: &Path) -> bool {
        let roots = self.all_roots();
        protected_path_reason(path, &roots).is_some()
    }
}

/// Checks whether `path` is a protected path relative to `workspace_root`.
pub fn is_protected_path(path: &Path, workspace_root: &Path) -> bool {
    let candidate = if path.is_absolute() {
        normalize_lexical(path)
    } else {
        normalize_lexical(&workspace_root.join(path))
    };
    let root = normalize_lexical(workspace_root);
    protected_path_reason(&candidate, &[root.as_path()]).is_some()
}

/// Resolves a root directory to a canonical absolute path (handling non-existent leaf dirs).
fn resolve_root_dir(raw: &Path) -> Result<PathBuf, SecurityError> {
    if raw.as_os_str().is_empty() {
        return Err(SecurityError::InvalidPath {
            path: String::new(),
            reason: "root path must not be empty".to_string(),
        });
    }
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir()?.join(raw)
    };
    canonicalize_with_existing_ancestor(&abs, 0)
}

/// Expands a leading `~` or `~/` using the current user's home directory.
fn expand_tilde(path_str: &str) -> PathBuf {
    if path_str == "~" {
        if let Some(home) = home_dir() {
            return home;
        }
    } else if let Some(rest) = path_str.strip_prefix("~/") {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(path_str)
}

/// Lexically normalizes `.` and `..` components without touching the filesystem.
pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !path.is_absolute() {
                    out.push("..");
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// Resolves `path` component-by-component, canonicalizing every existing prefix and following
/// symlinks (including dangling symlinks) so `link/../target` never bypasses symlink checks.
pub fn canonicalize_with_existing_ancestor(
    path: &Path,
    depth: usize,
) -> Result<PathBuf, SecurityError> {
    if depth > MAX_SYMLINK_HOPS {
        return Err(SecurityError::InvalidPath {
            path: path.display().to_string(),
            reason: "too many levels of symbolic links".to_string(),
        });
    }

    let base = if path.is_absolute() {
        PathBuf::new()
    } else {
        std::env::current_dir()?
    };

    let mut current = base;
    let components: Vec<Component<'_>> = path.components().collect();

    for (idx, comp) in components.iter().enumerate() {
        match comp {
            Component::Prefix(prefix) => {
                current.push(prefix.as_os_str());
            }
            Component::RootDir => {
                current.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                current.pop();
            }
            Component::Normal(part) => {
                let next = current.join(part);
                match fs::symlink_metadata(&next) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            let target = fs::read_link(&next).map_err(|e| {
                                SecurityError::InvalidPath {
                                    path: next.display().to_string(),
                                    reason: format!("failed to read symlink: {e}"),
                                }
                            })?;
                            let mut expanded = if target.is_absolute() {
                                target
                            } else {
                                current.join(target)
                            };
                            for rest in &components[idx + 1..] {
                                expanded.push(rest.as_os_str());
                            }
                            return canonicalize_with_existing_ancestor(&expanded, depth + 1);
                        }
                        if let Ok(canon) = fs::canonicalize(&next) {
                            current = canon;
                        } else {
                            current = next;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        current = next;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => {
                        current = next;
                    }
                    Err(e) => {
                        return Err(SecurityError::InvalidPath {
                            path: next.display().to_string(),
                            reason: e.to_string(),
                        });
                    }
                }
            }
        }
    }

    Ok(current)
}

/// Protected directory names blocked as any path component at any depth inside a workspace.
pub const PROTECTED_DIR_NAMES: &[&str] = &[
    ".git",
    ".code-companion",
    ".claude",
    ".codex",
    ".cursor",
    ".gemini",
];

/// Returns `Some(reason)` if a bare filename matches any protected secret file pattern.
///
/// Covers `.env`, `.env.*` (except [`ALLOWED_ENV_TEMPLATES`]), certificates/keys (`*.pem`,
/// `*.key`, `*.p12`, `*.pfx`), SSH private keys (`id_rsa*`, `id_ed25519*`, `id_ecdsa*`),
/// credential dotfiles (`.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`), `credentials.json`,
/// and `*service-account*.json` / `*client_secret*.json`.
pub fn protected_secret_filename_reason(file_name: &str) -> Option<String> {
    let lower = file_name.to_ascii_lowercase();

    // `.env` and `.env.*` (except allowed example/template files)
    if lower == ".env" {
        return Some(".env secret file".to_string());
    }
    if lower.starts_with(".env.") && !ALLOWED_ENV_TEMPLATES.contains(&lower.as_str()) {
        return Some(format!("environment secret file ({lower})"));
    }

    // Certificates & private keys
    for ext in [".pem", ".key", ".p12", ".pfx"] {
        if lower.ends_with(ext) {
            return Some(format!("key/certificate file (*{ext})"));
        }
    }

    // SSH keys
    for prefix in ["id_rsa", "id_ed25519", "id_ecdsa"] {
        if lower.starts_with(prefix) {
            return Some(format!("SSH private key ({prefix}*)"));
        }
    }

    // Credential dotfiles & exact credential filenames
    if matches!(
        lower.as_str(),
        ".npmrc" | ".pypirc" | ".netrc" | ".git-credentials" | "credentials.json" | "creds.json"
    ) {
        return Some(format!("credential file ({lower})"));
    }

    // Service account / OAuth client secret JSON files
    if lower.ends_with(".json")
        && (lower.contains("service-account") || lower.contains("client_secret"))
    {
        return Some(format!("credential JSON file ({lower})"));
    }

    None
}

/// Returns `true` if a bare filename matches any protected secret file pattern.
pub fn is_protected_secret_filename(file_name: &str) -> bool {
    protected_secret_filename_reason(file_name).is_some()
}

/// Returns `Some(reason)` if `path` matches any protected path rule relative to `roots`.
fn protected_path_reason(path: &Path, roots: &[&Path]) -> Option<String> {
    // Check workspace-internal protected directory names at ANY depth relative to each root
    // (so e.g. `.git`, `sub/.git`, `sub/.git/config`, `a/b/.code-companion`, `.claude/**`,
    // `.codex/**`, `.cursor/**`, `.gemini/**` are all blocked, without falsely blocking a workspace
    // whose own parent path happens to sit under `~/.gemini/...`).
    let mut matched_root = false;
    for root in roots {
        if let Ok(rel) = path.strip_prefix(root) {
            matched_root = true;
            for comp in rel.components() {
                if let Component::Normal(s) = comp {
                    let lower = s.to_string_lossy().to_ascii_lowercase();
                    if PROTECTED_DIR_NAMES.contains(&lower.as_str()) {
                        return Some(format!(
                            "protected directory or internal config tree ({lower})"
                        ));
                    }
                }
            }
        }
    }

    // If `path` is relative and was not stripped against a root, still inspect its components.
    if !matched_root && !path.is_absolute() {
        for comp in path.components() {
            if let Component::Normal(s) = comp {
                let lower = s.to_string_lossy().to_ascii_lowercase();
                if PROTECTED_DIR_NAMES.contains(&lower.as_str()) {
                    return Some(format!(
                        "protected directory or internal config tree ({lower})"
                    ));
                }
            }
        }
    }

    let file_name = path.file_name()?.to_string_lossy();
    protected_secret_filename_reason(&file_name)
}

/// Strips a Windows verbatim extended-length path prefix (`\\?\C:\...` -> `C:\...` and
/// `\\?\UNC\server\share\...` -> `\\server\share\...`), leaving non-drive device paths
/// (such as `\\?\Volume{...}` or `\\?\pipe\...`) and all other paths untouched.
///
/// External tools such as Git for Windows reject verbatim paths in `git init --bare` and
/// `--git-dir`/`--work-tree` arguments. Keep canonical paths intact for policy containment
/// checks and apply this helper when formatting or passing paths to external executables.
pub fn strip_windows_verbatim_str(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if rest.len() >= 4
            && rest[..4].eq_ignore_ascii_case(r"UNC\")
        {
            return format!(r"\\{}", &rest[4..]);
        }
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            return rest.to_string();
        }
    }
    raw.to_string()
}

/// Returns `path` with any Windows verbatim extended-length prefix stripped on Windows.
///
/// On non-Windows platforms this is a no-op returning `path.to_path_buf()`.
pub fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(raw) = path.to_str() {
            return PathBuf::from(strip_windows_verbatim_str(raw));
        }
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_windows_verbatim_str_handles_drive_unc_and_other_paths() {
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\C:\Users\runneradmin\AppData\Local\Temp\.tmp\repo"),
            r"C:\Users\runneradmin\AppData\Local\Temp\.tmp\repo"
        );
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\d:\work"),
            r"d:\work"
        );
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\UNC\server\share\dir\file.txt"),
            r"\\server\share\dir\file.txt"
        );
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\unc\server\share"),
            r"\\server\share"
        );
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\"),
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\"
        );
        assert_eq!(
            strip_windows_verbatim_str(r"\\?\pipe\test"),
            r"\\?\pipe\test"
        );
        assert_eq!(
            strip_windows_verbatim_str(r"C:\normal\path"),
            r"C:\normal\path"
        );
        assert_eq!(
            strip_windows_verbatim_str("/tmp/unix/path"),
            "/tmp/unix/path"
        );
    }
}
