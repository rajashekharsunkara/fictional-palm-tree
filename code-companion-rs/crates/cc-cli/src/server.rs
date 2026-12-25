use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use cc_core::{
    build_scrubbed_env, harden_git_argv, resolve_and_validate_outbound_request,
    resolve_trusted_command_binary, scrub_secrets, snapshot_text_digests,
    validate_and_split_command, validate_outbound_request_with_blocked_ports, CleanRoomOptions,
    CleanRoomSession, PermissionProfile, ToolProfile, TripwireHit, WorkspacePolicy,
};
use cc_storage::{
    diff_workspace_digests, sha256_hex, snapshot_workspace_digests, ActivityLedger,
    CheckpointManager, EntryStatus, FileReadRecord, FileWriteRecord, LedgerEntryDraft,
};
use cc_tools::browser::{inspect_browser_page, BrowserOptions};
use cc_tools::context::{
    find_definition, get_code_outline, get_git_diff, get_workspace_summary, list_project_files,
    search_code, view_file_with_meta,
};
use cc_tools::diagnostics::{
    diagnose_test_failure_with_options, get_diagnostics_with_sandbox, inspect_traceback,
};
use cc_tools::editor::{replace_content, replace_lines, replace_symbol, write_file, UndoHistory};
use cc_tools::web::{
    custom_fetch_page, extract_page_content, run_deep_research, web_search, FetchOptions,
};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::io::AsyncReadExt;

use crate::cli::{ProfileArg, ToolProfileArg};
use crate::http::{current_http_client_id, AuthenticatedClient};
use crate::tools::{
    tool_category, tools_for_profile, CustomFetchPageParams, DeepResearchParams,
    DiagnoseTestFailureParams, FetchWebPageParams, FindDefinitionParams, GetCodeOutlineParams,
    GetDiagnosticsParams, GetGitDiffParams, GetWorkspaceSummaryParams, InspectBrowserPageParams,
    InspectTracebackParams, ListProjectFilesParams, ReplaceContentParams, ReplaceLinesParams,
    ReplaceSymbolParams, RunCommandParams, SearchCodeParams, SwitchWorkspaceParams,
    UndoLastEditParams, ViewFileParams, WebSearchParams, WriteFileParams,
};

const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 60;
const MAX_SCREENSHOT_UNDO_BYTES: u64 = 10 * 1024 * 1024;
const MAX_SCREENSHOT_UNDO_ENTRIES: usize = 20;

#[derive(Debug, Clone)]
struct ScreenshotUndoEntry {
    path: PathBuf,
    before_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct ScreenshotUndoOutcome {
    restored: bool,
    path: PathBuf,
    before_sha256: Option<String>,
    after_sha256: Option<String>,
    message: String,
}

#[derive(Debug, Clone, Default)]
pub struct ScreenshotUndoHistory {
    entries: Arc<RwLock<Vec<ScreenshotUndoEntry>>>,
    last_was_screenshot: Arc<RwLock<bool>>,
}

impl ScreenshotUndoHistory {
    pub fn new() -> Self {
        Self::default()
    }

    fn record(&self, path: PathBuf, before_bytes: Option<Vec<u8>>) {
        let mut entries = self.entries.write().expect("screenshot_undo lock poisoned");
        entries.push(ScreenshotUndoEntry { path, before_bytes });
        if entries.len() > MAX_SCREENSHOT_UNDO_ENTRIES {
            let excess = entries.len() - MAX_SCREENSHOT_UNDO_ENTRIES;
            entries.drain(0..excess);
        }
        *self
            .last_was_screenshot
            .write()
            .expect("last_was_screenshot lock poisoned") = true;
    }

    fn mark_text_edit(&self) {
        *self
            .last_was_screenshot
            .write()
            .expect("last_was_screenshot lock poisoned") = false;
    }

    fn last_was_screenshot(&self) -> bool {
        *self
            .last_was_screenshot
            .read()
            .expect("last_was_screenshot lock poisoned")
    }

    fn contains_target(&self, target: &Path) -> bool {
        let entries = self.entries.read().expect("screenshot_undo lock poisoned");
        entries.iter().rev().any(|e| paths_match(&e.path, target))
    }

    fn undo(&self, root: &Path, target: Option<&Path>) -> Option<ScreenshotUndoOutcome> {
        let entry = {
            let mut entries = self.entries.write().expect("screenshot_undo lock poisoned");
            let idx = match target {
                Some(t) => entries.iter().rposition(|e| paths_match(&e.path, t))?,
                None => entries.len().checked_sub(1)?,
            };
            entries.remove(idx)
        };
        *self
            .last_was_screenshot
            .write()
            .expect("last_was_screenshot lock poisoned") = false;

        let rel = CodeCompanionServer::make_display_rel(root, &entry.path);
        if !entry.path.starts_with(root) {
            return Some(ScreenshotUndoOutcome {
                restored: false,
                path: entry.path,
                before_sha256: None,
                after_sha256: None,
                message: format!("Security Block: refusing to undo screenshot outside workspace: '{rel}'."),
            });
        }

        let current_sha = cc_storage::sha256_file(&entry.path).ok();
        match entry.before_bytes {
            None => {
                if entry.path.exists() {
                    if let Err(e) = std::fs::remove_file(&entry.path) {
                        return Some(ScreenshotUndoOutcome {
                            restored: false,
                            path: entry.path,
                            before_sha256: current_sha,
                            after_sha256: None,
                            message: format!("Error removing screenshot '{rel}': {e}"),
                        });
                    }
                    Some(ScreenshotUndoOutcome {
                        restored: true,
                        path: entry.path,
                        before_sha256: current_sha,
                        after_sha256: None,
                        message: format!("Undid screenshot creation: removed '{rel}'."),
                    })
                } else {
                    Some(ScreenshotUndoOutcome {
                        restored: true,
                        path: entry.path,
                        before_sha256: None,
                        after_sha256: None,
                        message: format!("Screenshot '{rel}' was already removed."),
                    })
                }
            }
            Some(bytes) => {
                if let Err(e) = std::fs::write(&entry.path, &bytes) {
                    return Some(ScreenshotUndoOutcome {
                        restored: false,
                        path: entry.path,
                        before_sha256: current_sha,
                        after_sha256: None,
                        message: format!("Error restoring screenshot '{rel}': {e}"),
                    });
                }
                Some(ScreenshotUndoOutcome {
                    restored: true,
                    path: entry.path,
                    before_sha256: current_sha,
                    after_sha256: Some(sha256_hex(&bytes)),
                    message: format!("Restored previous screenshot '{rel}'."),
                })
            }
        }
    }
}

fn paths_match(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn snapshot_screenshot_before(path: &Path) -> Option<Option<Vec<u8>>> {
    if !path.exists() {
        return Some(None);
    }
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_SCREENSHOT_UNDO_BYTES {
        return None;
    }
    Some(Some(std::fs::read(path).ok()?))
}

type EgressValidatorFn =
    Box<dyn Fn(&str, &[(String, String)], bool) -> Result<Vec<std::net::SocketAddr>, String> + Send + Sync>;

fn command_timeout_secs() -> u64 {
    std::env::var("CODE_COMPANION_COMMAND_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&secs| secs >= 1)
        .unwrap_or(DEFAULT_COMMAND_TIMEOUT_SECS)
}

#[derive(Debug, Clone)]
pub struct ToolExecutionOutput {
    pub content: Vec<ContentBlock>,
    pub is_error: bool,
    pub status: EntryStatus,
    pub reason: Option<String>,
    pub files_read: Vec<FileReadRecord>,
    pub files_written: Vec<FileWriteRecord>,
    pub command_argv: Option<Vec<String>>,
    pub egress_url: Option<String>,
}

impl ToolExecutionOutput {
    pub fn ok_text(text: impl Into<String>) -> Self {
        Self {
            content: vec![ContentBlock::text(text.into())],
            is_error: false,
            status: EntryStatus::Allowed,
            reason: None,
            files_read: Vec::new(),
            files_written: Vec::new(),
            command_argv: None,
            egress_url: None,
        }
    }

    pub fn err_text(text: impl Into<String>) -> Self {
        let msg = text.into();
        Self {
            content: vec![ContentBlock::text(msg.clone())],
            is_error: true,
            status: EntryStatus::Error,
            reason: Some(msg),
            files_read: Vec::new(),
            files_written: Vec::new(),
            command_argv: None,
            egress_url: None,
        }
    }

    pub fn blocked_text(text: impl Into<String>) -> Self {
        let msg = text.into();
        Self {
            content: vec![ContentBlock::text(msg.clone())],
            is_error: true,
            status: EntryStatus::Blocked,
            reason: Some(msg),
            files_read: Vec::new(),
            files_written: Vec::new(),
            command_argv: None,
            egress_url: None,
        }
    }
}

/// Configuration for the MCP server runtime.
#[derive(Debug, Clone)]
pub struct ServerRuntimeConfig {
    pub workspace_root: PathBuf,
    pub profile: ProfileArg,
    pub tool_profile: ToolProfileArg,
    pub allow_interpreters: bool,
    pub allow_roots: Vec<PathBuf>,
    pub strict_domains: bool,
    pub allow_domains: Vec<String>,
    pub allow_localhost: bool,
    pub browser_allow_localhost: bool,
    pub browser_allow_external: bool,
    pub bound_http_port: Option<u16>,
    pub allow_network: bool,
    pub unsafe_no_sandbox: bool,
}

/// Per-canonical-workspace storage handle shared safely across sessions touching the same root.
pub struct WorkspaceHandle {
    pub ledger: ActivityLedger,
    pub checkpoints: CheckpointManager,
}

impl WorkspaceHandle {
    pub fn open(root: &Path) -> anyhow::Result<Self> {
        if let Err(e) = cc_verify::ensure_baseline_recorded(root) {
            tracing::warn!(
                root = %root.display(),
                error = %e,
                "Failed to record baseline commit on workspace attach"
            );
        }
        Ok(Self {
            ledger: ActivityLedger::new(root)?,
            checkpoints: CheckpointManager::new(root)?,
        })
    }
}

/// Immutable server-wide policy template plus thread-safe map of per-workspace storage handles.
///
/// Active workspace root and in-memory undo history are isolated per authenticated HTTP token
/// (`client_id`) so stateless per-call reconnects (such as `claude.ai`) retain `switch_workspace`
/// while distinct tokens never interfere with each other. For stdio (`"default"`) and
/// `--unsafe-no-auth`, state stays strictly per-session on `CodeCompanionServer`.
pub struct SharedServerState {
    pub initial_root: PathBuf,
    pub initial_extra_roots: Vec<PathBuf>,
    pub permission_profile: PermissionProfile,
    pub tool_profile: ToolProfile,
    pub tool_profile_arg: ToolProfileArg,
    pub allow_interpreters: bool,
    pub allow_localhost: bool,
    pub browser_allow_localhost: bool,
    pub browser_allow_external: bool,
    pub allowed_domains: Vec<String>,
    pub strict_domains: bool,
    pub bound_http_port: Option<u16>,
    pub allow_network: bool,
    pub unsafe_no_sandbox: bool,
    pub workspaces: RwLock<BTreeMap<PathBuf, Arc<WorkspaceHandle>>>,
    pub client_roots: RwLock<BTreeMap<String, PathBuf>>,
    pub client_undos: RwLock<BTreeMap<String, UndoHistory>>,
    pub client_screenshot_undos: RwLock<BTreeMap<String, ScreenshotUndoHistory>>,
}

impl SharedServerState {
    pub fn new(config: ServerRuntimeConfig) -> anyhow::Result<Self> {
        // Canonicalize initial roots via WorkspacePolicy validation.
        let base = WorkspacePolicy::new(&config.workspace_root)?
            .with_allowed_roots(config.allow_roots.clone())?;
        let initial_root = base.workspace_root.clone();
        let initial_extra_roots = base.allowed_roots.clone();

        let mut workspaces = BTreeMap::new();
        workspaces.insert(
            initial_root.clone(),
            Arc::new(WorkspaceHandle::open(&initial_root)?),
        );

        Ok(Self {
            initial_root,
            initial_extra_roots,
            permission_profile: PermissionProfile::from(config.profile),
            tool_profile: ToolProfile::from(config.tool_profile),
            tool_profile_arg: config.tool_profile,
            allow_interpreters: config.allow_interpreters,
            allow_localhost: config.allow_localhost,
            browser_allow_localhost: config.browser_allow_localhost,
            browser_allow_external: config.browser_allow_external,
            allowed_domains: config.allow_domains,
            strict_domains: config.strict_domains,
            bound_http_port: config.bound_http_port,
            allow_network: config.allow_network,
            unsafe_no_sandbox: config.unsafe_no_sandbox,
            workspaces: RwLock::new(workspaces),
            client_roots: RwLock::new(BTreeMap::new()),
            client_undos: RwLock::new(BTreeMap::new()),
            client_screenshot_undos: RwLock::new(BTreeMap::new()),
        })
    }

    /// Returns a `WorkspacePolicy` rooted at `active_root` with all immutable allowed roots.
    pub fn policy_for_root(&self, active_root: &Path) -> WorkspacePolicy {
        let mut extra = Vec::with_capacity(self.initial_extra_roots.len() + 1);
        if self.initial_root != active_root {
            extra.push(self.initial_root.clone());
        }
        for r in &self.initial_extra_roots {
            if r != active_root && !extra.contains(r) {
                extra.push(r.clone());
            }
        }
        WorkspacePolicy {
            workspace_root: active_root.to_path_buf(),
            allowed_roots: extra,
            permission_profile: self.permission_profile,
            tool_profile: self.tool_profile,
            allow_interpreters: self.allow_interpreters,
            allow_localhost: self.allow_localhost,
            allowed_domains: self.allowed_domains.clone(),
            strict_domains: self.strict_domains,
        }
    }

    /// Returns a `WorkspacePolicy` anchored at the immutable initial roots (for `switch_workspace`).
    pub fn initial_policy(&self) -> WorkspacePolicy {
        WorkspacePolicy {
            workspace_root: self.initial_root.clone(),
            allowed_roots: self.initial_extra_roots.clone(),
            permission_profile: self.permission_profile,
            tool_profile: self.tool_profile,
            allow_interpreters: self.allow_interpreters,
            allow_localhost: self.allow_localhost,
            allowed_domains: self.allowed_domains.clone(),
            strict_domains: self.strict_domains,
        }
    }

    pub fn workspace_handle(&self, root: &Path) -> anyhow::Result<Arc<WorkspaceHandle>> {
        if let Some(existing) = self
            .workspaces
            .read()
            .expect("workspaces lock poisoned")
            .get(root)
            .cloned()
        {
            return Ok(existing);
        }
        let opened = Arc::new(WorkspaceHandle::open(root)?);
        let mut guard = self.workspaces.write().expect("workspaces lock poisoned");
        Ok(guard
            .entry(root.to_path_buf())
            .or_insert_with(|| opened)
            .clone())
    }

    pub fn blocked_localhost_ports(&self) -> Vec<u16> {
        self.bound_http_port.into_iter().collect()
    }

    fn is_persistent_client_id(client_id: &str) -> bool {
        !client_id.is_empty() && client_id != "default" && client_id != "unsafe-no-auth"
    }

    pub fn active_root_for(&self, client_id: &str, session_root: &RwLock<PathBuf>) -> PathBuf {
        if Self::is_persistent_client_id(client_id) {
            if let Some(root) = self
                .client_roots
                .read()
                .expect("client_roots lock poisoned")
                .get(client_id)
                .cloned()
            {
                return root;
            }
        }
        session_root
            .read()
            .expect("active_root lock poisoned")
            .clone()
    }

    pub fn set_active_root_for(
        &self,
        client_id: &str,
        session_root: &RwLock<PathBuf>,
        target: PathBuf,
    ) {
        *session_root.write().expect("active_root lock poisoned") = target.clone();
        if Self::is_persistent_client_id(client_id) {
            self.client_roots
                .write()
                .expect("client_roots lock poisoned")
                .insert(client_id.to_string(), target);
        }
    }

    pub fn undo_for(&self, client_id: &str, session_undo: &UndoHistory) -> UndoHistory {
        if Self::is_persistent_client_id(client_id) {
            return self
                .client_undos
                .write()
                .expect("client_undos lock poisoned")
                .entry(client_id.to_string())
                .or_default()
                .clone();
        }
        session_undo.clone()
    }

    pub fn screenshot_undo_for(
        &self,
        client_id: &str,
        session_undo: &ScreenshotUndoHistory,
    ) -> ScreenshotUndoHistory {
        if Self::is_persistent_client_id(client_id) {
            return self
                .client_screenshot_undos
                .write()
                .expect("client_screenshot_undos lock poisoned")
                .entry(client_id.to_string())
                .or_default()
                .clone();
        }
        session_undo.clone()
    }
}

/// Cloneable per-session MCP server handler implementing `rmcp::ServerHandler`.
#[derive(Clone)]
pub struct CodeCompanionServer {
    pub state: Arc<SharedServerState>,
    pub active_root: Arc<RwLock<PathBuf>>,
    pub undo: UndoHistory,
    pub screenshot_undo: ScreenshotUndoHistory,
    pub session_id: String,
    pub client_id: String,
}

impl CodeCompanionServer {
    pub fn new(config: ServerRuntimeConfig) -> anyhow::Result<Self> {
        Ok(Self::from_shared(Arc::new(SharedServerState::new(config)?)))
    }

    pub fn from_shared(state: Arc<SharedServerState>) -> Self {
        let initial_root = state.initial_root.clone();
        Self {
            state,
            active_root: Arc::new(RwLock::new(initial_root)),
            undo: UndoHistory::new(),
            screenshot_undo: ScreenshotUndoHistory::new(),
            session_id: uuid::Uuid::new_v4().to_string(),
            client_id: "default".to_string(),
        }
    }

    fn current_root_for(&self, client_id: &str) -> PathBuf {
        self.state.active_root_for(client_id, &self.active_root)
    }

    fn current_policy_for(&self, client_id: &str) -> WorkspacePolicy {
        let root = self.current_root_for(client_id);
        self.state.policy_for_root(&root)
    }

    fn current_undo_for(&self, client_id: &str) -> UndoHistory {
        self.state.undo_for(client_id, &self.undo)
    }

    fn current_screenshot_undo_for(&self, client_id: &str) -> ScreenshotUndoHistory {
        self.state
            .screenshot_undo_for(client_id, &self.screenshot_undo)
    }

    fn current_handle_for(&self, client_id: &str) -> Option<Arc<WorkspaceHandle>> {
        let root = self.current_root_for(client_id);
        match self.state.workspace_handle(&root) {
            Ok(h) => Some(h),
            Err(e) => {
                tracing::warn!(root = %root.display(), error = %e, "Failed to open workspace handle");
                None
            }
        }
    }

    fn record_checkpoint_for(&self, client_id: &str, label: &str, tool_name: &str) {
        if let Some(handle) = self.current_handle_for(client_id) {
            if let Err(e) = handle
                .checkpoints
                .create_checkpoint(label, Some(tool_name), false)
            {
                tracing::warn!(tool = tool_name, error = %e, "Failed to create pre-mutation checkpoint");
            }
        }
    }

    fn log_entry_for(&self, client_id: &str, draft: LedgerEntryDraft) {
        if let Some(handle) = self.current_handle_for(client_id) {
            if let Err(e) = handle.ledger.append(draft) {
                tracing::warn!(error = %e, "Failed to append activity ledger entry");
            }
        }
    }

    fn parse_args<T: DeserializeOwned>(args: Value) -> Result<T, String> {
        serde_json::from_value(args).map_err(|e| format!("Invalid tool arguments: {e}"))
    }

    fn make_display_rel(root: &Path, path: &Path) -> String {
        path.strip_prefix(root)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| path.display().to_string())
    }

    fn build_egress_validator(&self, policy: &WorkspacePolicy) -> EgressValidatorFn {
        let allowed_domains = policy.allowed_domains.clone();
        let strict_domains = policy.strict_domains;
        let blocked_ports = self.state.blocked_localhost_ports();
        Box::new(
            move |url: &str, headers: &[(String, String)], allow_localhost: bool| {
                resolve_and_validate_outbound_request(
                    url,
                    headers,
                    allow_localhost,
                    &allowed_domains,
                    strict_domains,
                    &blocked_ports,
                )
                .map(|target| target.resolved_addrs)
                .map_err(|e| format!("Security Block: {e}"))
            },
        )
    }

    fn build_fetch_egress_validator(&self, policy: &WorkspacePolicy) -> EgressValidatorFn {
        let allowed_domains = policy.allowed_domains.clone();
        let strict_domains = policy.strict_domains;
        let blocked_ports = self.state.blocked_localhost_ports();
        let allow_localhost_policy = policy.allow_localhost;
        Box::new(
            move |url: &str, headers: &[(String, String)], allow_localhost: bool| {
                resolve_and_validate_outbound_request(
                    url,
                    headers,
                    allow_localhost || allow_localhost_policy,
                    &allowed_domains,
                    strict_domains,
                    &blocked_ports,
                )
                .map(|target| target.resolved_addrs)
                .map_err(|e| format!("Security Block: {e}"))
            },
        )
    }

    fn scrub_output_content(content: Vec<ContentBlock>) -> (Vec<ContentBlock>, usize) {
        let mut total_scrubbed = 0usize;
        let scrubbed_blocks = content
            .into_iter()
            .map(|block| match block.as_text() {
                Some(text_content) => {
                    let (clean, count) = scrub_secrets(&text_content.text);
                    if count > 0 {
                        total_scrubbed += count;
                        ContentBlock::text(clean)
                    } else {
                        block
                    }
                }
                None => block,
            })
            .collect();
        (scrubbed_blocks, total_scrubbed)
    }

    async fn dispatch_tool(&self, client_id: &str, name: &str, args: Value) -> ToolExecutionOutput {
        let policy = self.current_policy_for(client_id);
        let root = policy.workspace_root.clone();
        let undo = self.current_undo_for(client_id);
        let screenshot_undo = self.current_screenshot_undo_for(client_id);
        let blocked_ports = self.state.blocked_localhost_ports();

        match name {
            "get_current_workspace" => {
                ToolExecutionOutput::ok_text(format!("Current workspace root: {}", root.display()))
            }

            "switch_workspace" => {
                let params: SwitchWorkspaceParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                // Validate against immutable initial roots so a session can never escape
                // or target protected directories (.git, .code-companion, .claude, etc.).
                let initial_policy = self.state.initial_policy();
                let target = match initial_policy.resolve_safe_path(&params.folder_path, false) {
                    Ok(p) => p,
                    Err(e) => {
                        return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                    }
                };
                if !target.exists() {
                    return ToolExecutionOutput::err_text(format!(
                        "Error: Directory '{}' does not exist.",
                        target.display()
                    ));
                }
                if !target.is_dir() {
                    return ToolExecutionOutput::err_text(format!(
                        "Error: '{}' is not a directory.",
                        target.display()
                    ));
                }
                if let Err(e) = self.state.workspace_handle(&target) {
                    return ToolExecutionOutput::err_text(format!(
                        "Error initializing workspace state for '{}': {e}",
                        target.display()
                    ));
                }
                self.state
                    .set_active_root_for(client_id, &self.active_root, target.clone());

                ToolExecutionOutput::ok_text(format!(
                    "Active workspace switched to: {}",
                    target.display()
                ))
            }

            "list_project_files" => {
                let params: ListProjectFilesParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let target_dir = match policy.resolve_safe_path(&params.directory, false) {
                    Ok(p) => p,
                    Err(e) => {
                        return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                    }
                };
                let out = list_project_files(&root, &target_dir, params.max_depth);
                if out.starts_with("Error:") {
                    return ToolExecutionOutput::err_text(out);
                }
                if !target_dir.is_dir() {
                    return ToolExecutionOutput::err_text(format!(
                        "Error: '{}' is not a directory.",
                        Self::make_display_rel(&root, &target_dir)
                    ));
                }
                ToolExecutionOutput::ok_text(out)
            }

            "view_file" => {
                let params: ViewFileParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let target = match policy.resolve_safe_path(&params.file_path, false) {
                    Ok(p) => p,
                    Err(e) => {
                        return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                    }
                };
                let out = view_file_with_meta(&root, &target, params.start_line, params.end_line);
                if !out.ok {
                    return ToolExecutionOutput::err_text(out.text);
                }
                let mut result = ToolExecutionOutput::ok_text(out.text);
                result.files_read.push(FileReadRecord {
                    path: Self::make_display_rel(&root, &target),
                    start_line: Some(out.start_line),
                    end_line: Some(out.end_line),
                    content_sha256: sha256_hex(out.slice_content.as_bytes()),
                });
                result
            }

            "get_code_outline" => {
                let params: GetCodeOutlineParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let target = match policy.resolve_safe_path(&params.file_path, false) {
                    Ok(p) => p,
                    Err(e) => {
                        return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                    }
                };
                let out = get_code_outline(&root, &target);
                if is_security_block_output(&out) {
                    return ToolExecutionOutput::blocked_text(out);
                }
                if out.starts_with("Error:") {
                    return ToolExecutionOutput::err_text(out);
                }
                let content_hash = std::fs::read(&target).ok().map(|b| sha256_hex(&b));
                let mut result = ToolExecutionOutput::ok_text(out);
                if let Some(hash) = content_hash {
                    result.files_read.push(FileReadRecord {
                        path: Self::make_display_rel(&root, &target),
                        start_line: None,
                        end_line: None,
                        content_sha256: hash,
                    });
                }
                result
            }

            "search_code" => {
                let params: SearchCodeParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                if params.max_results == 0 {
                    return ToolExecutionOutput::err_text(
                        "Error: max_results must be at least 1.",
                    );
                }
                let dir_str = params.directory.as_deref().unwrap_or(".");
                let search_dir = match policy.resolve_safe_path(dir_str, false) {
                    Ok(p) => p,
                    Err(e) => {
                        return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                    }
                };
                let out = search_code(
                    &root,
                    &search_dir,
                    &params.query,
                    &params.pattern,
                    params.is_regex,
                    params.max_results,
                );
                if out.starts_with("Error:") || out.starts_with("Search error (") {
                    ToolExecutionOutput::err_text(out)
                } else {
                    ToolExecutionOutput::ok_text(out)
                }
            }

            "find_definition" => {
                let params: FindDefinitionParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let dir_str = params.directory.as_deref().unwrap_or(".");
                let search_dir = match policy.resolve_safe_path(dir_str, false) {
                    Ok(p) => p,
                    Err(e) => {
                        return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                    }
                };
                let out = find_definition(&root, &search_dir, &params.symbol_name);
                if out.starts_with("Error:") {
                    ToolExecutionOutput::err_text(out)
                } else {
                    ToolExecutionOutput::ok_text(out)
                }
            }

            "get_git_diff" => {
                let params: GetGitDiffParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let target = match params.file_path {
                    Some(fp) => match policy.resolve_safe_path(&fp, false) {
                        Ok(p) => Some(p),
                        Err(e) => {
                            return ToolExecutionOutput::blocked_text(format!(
                                "Security Block: {e}"
                            ));
                        }
                    },
                    None => None,
                };
                let out = get_git_diff(&root, target.as_deref(), params.staged);
                if is_security_block_output(&out) {
                    ToolExecutionOutput::blocked_text(out)
                } else if out.starts_with("Error ") || out.starts_with("Error:") {
                    ToolExecutionOutput::err_text(out)
                } else {
                    ToolExecutionOutput::ok_text(out)
                }
            }

            "get_workspace_summary" => {
                let params: GetWorkspaceSummaryParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let target_dir = match params.folder_path {
                    Some(fp) => match policy.resolve_safe_path(&fp, false) {
                        Ok(p) => p,
                        Err(e) => {
                            return ToolExecutionOutput::blocked_text(format!(
                                "Security Block: {e}"
                            ));
                        }
                    },
                    None => root.clone(),
                };
                if !target_dir.exists() {
                    return ToolExecutionOutput::err_text(format!(
                        "Error: Directory '{}' does not exist.",
                        target_dir.display()
                    ));
                }
                let mut out = get_workspace_summary(&root, &target_dir);
                if let Some(status_line) = format_git_status_line(&target_dir, &policy) {
                    out = out
                        .lines()
                        .map(|line| {
                            if line.starts_with("Git Status: ") {
                                format!("Git Status: {status_line}")
                            } else {
                                line.to_string()
                            }
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                }
                ToolExecutionOutput::ok_text(out)
            }

            "replace_content" => {
                if !policy.permission_profile.can_write() {
                    return ToolExecutionOutput::blocked_text(format!(
                        "Security Block: 'replace_content' is denied under profile '{}'.",
                        policy.permission_profile
                    ));
                }
                let params: ReplaceContentParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let target = match policy.resolve_safe_path(&params.file_path, false) {
                    Ok(p) => p,
                    Err(e) => {
                        return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                    }
                };
                self.record_checkpoint_for(client_id, "pre replace_content", "replace_content");
                let edit = replace_content(
                    &root,
                    &target,
                    &params.target_content,
                    &params.replacement_content,
                    params.start_line,
                    params.end_line,
                    Some(&undo),
                );
                if edit.changed {
                    screenshot_undo.mark_text_edit();
                }
                self.edit_to_output(&root, &target, edit)
            }

            "replace_lines" => {
                if !policy.permission_profile.can_write() {
                    return ToolExecutionOutput::blocked_text(format!(
                        "Security Block: 'replace_lines' is denied under profile '{}'.",
                        policy.permission_profile
                    ));
                }
                let params: ReplaceLinesParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let target = match policy.resolve_safe_path(&params.file_path, false) {
                    Ok(p) => p,
                    Err(e) => {
                        return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                    }
                };
                self.record_checkpoint_for(client_id, "pre replace_lines", "replace_lines");
                let edit = replace_lines(
                    &root,
                    &target,
                    params.start_line,
                    params.end_line,
                    &params.replacement_content,
                    Some(&undo),
                );
                if edit.changed {
                    screenshot_undo.mark_text_edit();
                }
                self.edit_to_output(&root, &target, edit)
            }

            "replace_symbol" => {
                if !policy.permission_profile.can_write() {
                    return ToolExecutionOutput::blocked_text(format!(
                        "Security Block: 'replace_symbol' is denied under profile '{}'.",
                        policy.permission_profile
                    ));
                }
                let params: ReplaceSymbolParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let target = match policy.resolve_safe_path(&params.file_path, false) {
                    Ok(p) => p,
                    Err(e) => {
                        return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                    }
                };
                self.record_checkpoint_for(client_id, "pre replace_symbol", "replace_symbol");
                let edit = replace_symbol(
                    &root,
                    &target,
                    &params.symbol_name,
                    &params.replacement_content,
                    Some(&undo),
                );
                if edit.changed {
                    screenshot_undo.mark_text_edit();
                }
                self.edit_to_output(&root, &target, edit)
            }

            "write_file" => {
                if !policy.permission_profile.can_write() {
                    return ToolExecutionOutput::blocked_text(format!(
                        "Security Block: 'write_file' is denied under profile '{}'.",
                        policy.permission_profile
                    ));
                }
                let params: WriteFileParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let target = match policy.resolve_safe_path(&params.file_path, false) {
                    Ok(p) => p,
                    Err(e) => {
                        return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                    }
                };
                self.record_checkpoint_for(client_id, "pre write_file", "write_file");
                let edit = write_file(&root, &target, &params.content, Some(&undo));
                if edit.changed {
                    screenshot_undo.mark_text_edit();
                }
                self.edit_to_output(&root, &target, edit)
            }

            "undo_last_edit" => {
                if !policy.permission_profile.can_write() {
                    return ToolExecutionOutput::blocked_text(format!(
                        "Security Block: 'undo_last_edit' is denied under profile '{}'.",
                        policy.permission_profile
                    ));
                }
                let params: UndoLastEditParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let target = match params.file_path {
                    Some(fp) => match policy.resolve_safe_path(&fp, false) {
                        Ok(p) => Some(p),
                        Err(e) => {
                            return ToolExecutionOutput::blocked_text(format!(
                                "Security Block: {e}"
                            ));
                        }
                    },
                    None => None,
                };

                // 1a. Handle in-memory screenshot undo when targeting a tracked screenshot
                //     or when the most recent mutation was a screenshot capture.
                let prefer_screenshot_undo = match target.as_deref() {
                    Some(t) => screenshot_undo.contains_target(t),
                    None => screenshot_undo.last_was_screenshot(),
                };
                if prefer_screenshot_undo {
                    if let Some(shot) = screenshot_undo.undo(&root, target.as_deref()) {
                        if !shot.restored {
                            return ToolExecutionOutput::err_text(shot.message);
                        }
                        let mut result = ToolExecutionOutput::ok_text(shot.message);
                        result.files_written.push(FileWriteRecord {
                            path: Self::make_display_rel(&root, &shot.path),
                            before_sha256: shot.before_sha256,
                            after_sha256: shot.after_sha256,
                            operation: "undo_screenshot".to_string(),
                        });
                        return result;
                    }
                }

                // 1b. Try per-session in-memory undo (covers modified AND newly created text files).
                let mem = undo.undo_last_edit(&root, target.as_deref());
                if mem.restored {
                    let mut result = ToolExecutionOutput::ok_text(mem.message);
                    if let Some(path) = mem.path {
                        result.files_written.push(FileWriteRecord {
                            path: Self::make_display_rel(&root, &path),
                            before_sha256: mem
                                .before_content
                                .as_deref()
                                .map(|s| sha256_hex(s.as_bytes())),
                            after_sha256: mem
                                .after_content
                                .as_deref()
                                .map(|s| sha256_hex(s.as_bytes())),
                            operation: "undo".to_string(),
                        });
                    }
                    return result;
                }

                // 1c. If text undo was empty and no specific file was requested, undo the latest
                //     tracked screenshot before falling back to shadow-git checkpoint restore.
                if target.is_none() {
                    if let Some(shot) = screenshot_undo.undo(&root, None) {
                        if !shot.restored {
                            return ToolExecutionOutput::err_text(shot.message);
                        }
                        let mut result = ToolExecutionOutput::ok_text(shot.message);
                        result.files_written.push(FileWriteRecord {
                            path: Self::make_display_rel(&root, &shot.path),
                            before_sha256: shot.before_sha256,
                            after_sha256: shot.after_sha256,
                            operation: "undo_screenshot".to_string(),
                        });
                        return result;
                    }
                }

                let Some(handle) = self.current_handle_for(client_id) else {
                    return ToolExecutionOutput::err_text(mem.message);
                };

                // 2. When a specific file was requested, NEVER restore the whole workspace!
                //    Verify the AI actually wrote the file before single-file checkpoint fallback.
                if let Some(target_path) = target {
                    let rel = Self::make_display_rel(&root, &target_path);
                    match handle.ledger.was_file_written_by_ai(&rel) {
                        Ok(false) => {
                            return ToolExecutionOutput::err_text(format!(
                                "Refusing to revert '{rel}': no AI edit is recorded for this file."
                            ));
                        }
                        Err(e) => {
                            return ToolExecutionOutput::err_text(format!(
                                "Refusing to revert '{rel}': failed to verify AI edit history ({e})."
                            ));
                        }
                        Ok(true) => {}
                    }

                    let latest_id = match handle.checkpoints.list_checkpoints(1) {
                        Ok(list) if !list.is_empty() => list[0].id.clone(),
                        Ok(_) => return ToolExecutionOutput::err_text(mem.message),
                        Err(e) => {
                            return ToolExecutionOutput::err_text(format!(
                                "{}\nCheckpoint lookup failed: {e}",
                                mem.message
                            ));
                        }
                    };

                    return match handle.checkpoints.restore_single_file(&latest_id, &rel) {
                        Ok(summary) => {
                            if !summary.restored && !summary.removed {
                                return ToolExecutionOutput::ok_text(format!(
                                    "Nothing to undo for '{rel}' (file already matches latest checkpoint {}).",
                                    summary.checkpoint_id
                                ));
                            }
                            let action = if summary.removed {
                                "removed"
                            } else {
                                "restored"
                            };
                            let backup_note = summary
                                .backup_checkpoint_id
                                .as_deref()
                                .map(|id| format!(" (pre-restore backup: {id})"))
                                .unwrap_or_default();
                            let mut result = ToolExecutionOutput::ok_text(format!(
                                "In-memory undo empty; {action} single file '{rel}' from shadow-git checkpoint {}{backup_note}.",
                                summary.checkpoint_id
                            ));
                            result.files_written.push(FileWriteRecord {
                                path: rel,
                                before_sha256: None,
                                after_sha256: cc_storage::sha256_file(&target_path).ok(),
                                operation: if summary.removed {
                                    "checkpoint_single_remove".to_string()
                                } else {
                                    "checkpoint_single_restore".to_string()
                                },
                            });
                            result
                        }
                        Err(e) => ToolExecutionOutput::err_text(format!(
                            "Single-file checkpoint restore failed for '{rel}': {e}"
                        )),
                    };
                }

                // 3. No specific file requested: fall back to latest shadow-git checkpoint
                //    (which auto-creates pre_restore_backup and preserves nested git repos).
                let fallback = match handle.checkpoints.list_checkpoints(1) {
                    Ok(list) if !list.is_empty() => {
                        handle.checkpoints.restore_checkpoint(&list[0].id)
                    }
                    Ok(_) => return ToolExecutionOutput::err_text(mem.message),
                    Err(e) => {
                        return ToolExecutionOutput::err_text(format!(
                            "{}\nCheckpoint fallback failed: {e}",
                            mem.message
                        ));
                    }
                };

                match fallback {
                    Ok(summary) => {
                        if summary.restored_files.is_empty() && summary.removed_files.is_empty() {
                            return ToolExecutionOutput::ok_text(format!(
                                "Nothing to undo (workspace already matches latest checkpoint {} ('{}')).",
                                summary.checkpoint_id, summary.label
                            ));
                        }
                        let backup_note = summary
                            .backup_checkpoint_id
                            .as_deref()
                            .map(|id| format!(" (pre-restore backup: {id})"))
                            .unwrap_or_default();
                        let mut result = ToolExecutionOutput::ok_text(format!(
                            "In-memory undo empty; restored latest shadow-git checkpoint {} ('{}'): {} restored, {} removed{backup_note}.",
                            summary.checkpoint_id,
                            summary.label,
                            summary.restored_files.len(),
                            summary.removed_files.len()
                        ));
                        for path in summary.restored_files {
                            result.files_written.push(FileWriteRecord {
                                path,
                                before_sha256: None,
                                after_sha256: None,
                                operation: "checkpoint_restore".to_string(),
                            });
                        }
                        for path in summary.removed_files {
                            result.files_written.push(FileWriteRecord {
                                path,
                                before_sha256: None,
                                after_sha256: None,
                                operation: "checkpoint_remove".to_string(),
                            });
                        }
                        result
                    }
                    Err(e) => ToolExecutionOutput::err_text(format!(
                        "{}\nCheckpoint restore failed: {e}",
                        mem.message
                    )),
                }
            }

            "get_diagnostics" => {
                let params: GetDiagnosticsParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let target = match params.file_path {
                    Some(fp) => match policy.resolve_safe_path(&fp, false) {
                        Ok(p) => Some(p),
                        Err(e) => {
                            return ToolExecutionOutput::blocked_text(format!(
                                "Security Block: {e}"
                            ));
                        }
                    },
                    None => None,
                };
                let allow_build_exec = policy.permission_profile.can_run_tests();
                let scrubbed = build_scrubbed_env(&root);
                let out = get_diagnostics_with_sandbox(
                    &root,
                    target.as_deref(),
                    allow_build_exec,
                    Some(&scrubbed),
                    self.state.unsafe_no_sandbox,
                );
                if is_security_block_output(&out) {
                    ToolExecutionOutput::blocked_text(out)
                } else if is_diagnostics_error_output(&out) {
                    ToolExecutionOutput::err_text(out)
                } else {
                    ToolExecutionOutput::ok_text(out)
                }
            }

            "diagnose_test_failure" => {
                if !policy.permission_profile.can_run_tests() {
                    return ToolExecutionOutput::blocked_text(format!(
                        "Security Block: 'diagnose_test_failure' is denied under profile '{}'.",
                        policy.permission_profile
                    ));
                }
                let params: DiagnoseTestFailureParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let target = if params.test_path.trim().is_empty() {
                    None
                } else {
                    match policy.resolve_safe_path(&params.test_path, false) {
                        Ok(p) => Some(p),
                        Err(e) => {
                            return ToolExecutionOutput::blocked_text(format!(
                                "Security Block: {e}"
                            ));
                        }
                    }
                };
                let scrubbed = build_scrubbed_env(&root);
                let out = diagnose_test_failure_with_options(
                    &root,
                    target.as_deref(),
                    Some(&scrubbed),
                    self.state.unsafe_no_sandbox,
                );
                if is_security_block_output(&out) {
                    ToolExecutionOutput::blocked_text(out)
                } else if is_test_runner_crash_output(&out) {
                    ToolExecutionOutput::err_text(out)
                } else {
                    ToolExecutionOutput::ok_text(out)
                }
            }

            "inspect_traceback" => {
                let params: InspectTracebackParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let out = inspect_traceback(&root, &params.traceback_text);
                if is_security_block_output(&out) {
                    ToolExecutionOutput::blocked_text(out)
                } else if out.starts_with("Error ") || out.starts_with("Error:") {
                    ToolExecutionOutput::err_text(out)
                } else {
                    ToolExecutionOutput::ok_text(out)
                }
            }

            "run_command" | "run_safe_command" => {
                let params: RunCommandParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                self.exec_governed_command(client_id, name, &policy, &params).await
            }

            "web_search" => {
                let params: WebSearchParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let search_type = params.search_type.trim().to_ascii_lowercase();
                if !matches!(search_type.as_str(), "text" | "news") {
                    return ToolExecutionOutput::err_text(format!(
                        "Error: Invalid search_type '{}'. Expected 'text' or 'news'.",
                        params.search_type
                    ));
                }
                let validator = self.build_egress_validator(&policy);
                let text = web_search(
                    &params.query,
                    params.max_results,
                    &search_type,
                    Some(validator.as_ref()),
                )
                .await;
                let mut result = if text.starts_with("Error searching ") {
                    if text.contains("Security Block:") {
                        ToolExecutionOutput::blocked_text(text)
                    } else {
                        ToolExecutionOutput::err_text(text)
                    }
                } else {
                    ToolExecutionOutput::ok_text(text)
                };
                result.egress_url = Some("https://html.duckduckgo.com/html/".to_string());
                result
            }

            "fetch_web_page" => {
                let params: FetchWebPageParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                if let Err(e) = validate_outbound_request_with_blocked_ports(
                    &params.url,
                    &[],
                    policy.allow_localhost,
                    &policy.allowed_domains,
                    policy.strict_domains,
                    &blocked_ports,
                ) {
                    let mut out = ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                    out.egress_url = Some(params.url);
                    return out;
                }
                let validator = self.build_fetch_egress_validator(&policy);
                let text = extract_page_content(
                    &params.url,
                    params.max_chars,
                    false,
                    Some(validator.as_ref()),
                )
                .await;
                let mut result = if text.starts_with("Error: Security Block:")
                    || text.starts_with("Security Block:")
                {
                    ToolExecutionOutput::blocked_text(text)
                } else if text.starts_with("Error:") {
                    ToolExecutionOutput::err_text(text)
                } else {
                    ToolExecutionOutput::ok_text(text)
                };
                result.egress_url = Some(params.url);
                result
            }

            "deep_research" => {
                let params: DeepResearchParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                if params.topic.trim().is_empty() {
                    return ToolExecutionOutput::err_text("Error: Topic cannot be empty.");
                }
                let validator = self.build_egress_validator(&policy);
                let text =
                    run_deep_research(&params.topic, params.max_sources, Some(validator.as_ref()))
                        .await;
                if text.starts_with("Error:") {
                    ToolExecutionOutput::err_text(text)
                } else {
                    ToolExecutionOutput::ok_text(text)
                }
            }

            "custom_fetch_page" => {
                let params: CustomFetchPageParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let output_format = params.output_format.trim().to_ascii_lowercase();
                if !matches!(output_format.as_str(), "markdown" | "text" | "raw" | "json") {
                    return ToolExecutionOutput::err_text(format!(
                        "Error: Invalid output_format '{}'. Expected 'markdown', 'text', 'raw', or 'json'.",
                        params.output_format
                    ));
                }
                let parsed_headers = match parse_headers_json(params.headers.as_deref()) {
                    Ok(h) => h,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                if let Err(e) = validate_outbound_request_with_blocked_ports(
                    &params.url,
                    &parsed_headers,
                    policy.allow_localhost,
                    &policy.allowed_domains,
                    policy.strict_domains,
                    &blocked_ports,
                ) {
                    let mut out = ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                    out.egress_url = Some(params.url);
                    return out;
                }
                let validator = self.build_egress_validator(&policy);
                let opts = FetchOptions {
                    css_selector: params.css_selector,
                    output_format,
                    render_js: params.render_js,
                    headers: parsed_headers,
                    user_agent: params.user_agent,
                    timeout_secs: params.timeout,
                    max_chars: params.max_chars,
                    allow_localhost: policy.allow_localhost,
                };
                let text = custom_fetch_page(&params.url, opts, Some(validator.as_ref())).await;
                let mut result = if text.starts_with("Error:")
                    || text.starts_with("Error fetching '")
                {
                    if text.contains("Security Block:") {
                        ToolExecutionOutput::blocked_text(text)
                    } else {
                        ToolExecutionOutput::err_text(text)
                    }
                } else {
                    ToolExecutionOutput::ok_text(text)
                };
                result.egress_url = Some(params.url);
                result
            }

            "inspect_browser_page" => {
                let params: InspectBrowserPageParams = match Self::parse_args(args) {
                    Ok(p) => p,
                    Err(e) => return ToolExecutionOutput::err_text(e),
                };
                let browser_allow_localhost = self.state.browser_allow_localhost;
                let (effective_target, egress_url) = if let Some(url_target) =
                    normalize_browser_url_target(&params.target)
                {
                    if let Err(e) = validate_outbound_request_with_blocked_ports(
                        &url_target,
                        &[],
                        browser_allow_localhost,
                        &policy.allowed_domains,
                        policy.strict_domains,
                        &blocked_ports,
                    ) {
                        let mut out =
                            ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                        out.egress_url = Some(url_target);
                        return out;
                    }
                    (url_target.clone(), Some(url_target))
                } else {
                    let local_str = params
                        .target
                        .strip_prefix("file://")
                        .unwrap_or(&params.target);
                    if let Err(e) = policy.resolve_safe_path(local_str, false) {
                        return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                    }
                    (params.target.clone(), None)
                };

                let screenshot_out = match params.screenshot_path {
                    Some(sp) => {
                        if !policy.permission_profile.can_write() {
                            return ToolExecutionOutput::blocked_text(format!(
                                "Security Block: saving screenshot is denied under profile '{}'.",
                                policy.permission_profile
                            ));
                        }
                        match policy.resolve_safe_path(&sp, false) {
                            Ok(p) => {
                                self.record_checkpoint_for(
                                    client_id,
                                    "pre inspect_browser_page screenshot",
                                    "inspect_browser_page",
                                );
                                Some(p)
                            }
                            Err(e) => {
                                return ToolExecutionOutput::blocked_text(format!(
                                    "Security Block: {e}"
                                ));
                            }
                        }
                    }
                    None => None,
                };

                let screenshot_before = screenshot_out.as_deref().and_then(snapshot_screenshot_before);
                let validator = self.build_egress_validator(&policy);
                let opts = BrowserOptions {
                    wait_ms: params.wait_ms,
                    wait_for_console: params.wait_for_console,
                    wait_for_selector: params.wait_for_selector,
                    click_selector: params.click_selector,
                    evaluate_js: params.evaluate_js,
                    console_filter: params.console_filter,
                    serve_local_dir: params.serve_local_dir,
                    viewport: params.viewport,
                    capture_screenshot: params.capture_screenshot,
                    timeout_secs: params.timeout,
                    include_dom_summary: params.include_dom_summary,
                    allow_localhost: browser_allow_localhost,
                    allow_external: self.state.browser_allow_external,
                };

                let inspected = inspect_browser_page(
                    &root,
                    &effective_target,
                    opts,
                    screenshot_out.as_deref(),
                    Some(validator.as_ref()),
                )
                .await;

                let mut content = vec![ContentBlock::text(inspected.report)];
                if params.capture_screenshot {
                    if let Some(png) = inspected.screenshot_png {
                        content.push(ContentBlock::image(
                            BASE64_STANDARD.encode(png),
                            "image/png",
                        ));
                    }
                }

                let mut files_written = Vec::new();
                if let Some(saved) = inspected.saved_screenshot {
                    let before_sha256 = screenshot_before
                        .as_ref()
                        .and_then(|opt| opt.as_deref())
                        .map(sha256_hex);
                    if let Some(before_bytes) = screenshot_before {
                        screenshot_undo.record(saved.clone(), before_bytes);
                    }
                    files_written.push(FileWriteRecord {
                        path: Self::make_display_rel(&root, &saved),
                        before_sha256,
                        after_sha256: cc_storage::sha256_file(&saved).ok(),
                        operation: "screenshot".to_string(),
                    });
                }

                ToolExecutionOutput {
                    content,
                    is_error: false,
                    status: EntryStatus::Allowed,
                    reason: None,
                    files_read: Vec::new(),
                    files_written,
                    command_argv: None,
                    egress_url,
                }
            }

            _ => ToolExecutionOutput::err_text(format!("Unknown tool: '{name}'")),
        }
    }

    fn edit_to_output(
        &self,
        root: &Path,
        target: &Path,
        edit: cc_tools::editor::EditOutcome,
    ) -> ToolExecutionOutput {
        if edit.blocked_by_syntax || (!edit.changed && edit.message.starts_with("Error:")) {
            return ToolExecutionOutput::err_text(edit.message);
        }
        let mut out = ToolExecutionOutput::ok_text(edit.message);
        if edit.changed {
            out.files_written.push(FileWriteRecord {
                path: Self::make_display_rel(root, target),
                before_sha256: edit
                    .before_content
                    .as_deref()
                    .map(|s| sha256_hex(s.as_bytes())),
                after_sha256: edit
                    .after_content
                    .as_deref()
                    .map(|s| sha256_hex(s.as_bytes())),
                operation: edit.operation,
            });
        }
        out
    }

    async fn exec_governed_command(
        &self,
        client_id: &str,
        tool_name: &str,
        policy: &WorkspacePolicy,
        params: &RunCommandParams,
    ) -> ToolExecutionOutput {
        let root = &policy.workspace_root;
        let cwd = match params.cwd.as_deref() {
            Some(c) => match policy.resolve_safe_path(c, false) {
                Ok(p) => p,
                Err(e) => {
                    return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
                }
            },
            None => root.clone(),
        };
        if !cwd.is_dir() {
            return ToolExecutionOutput::err_text(format!(
                "Error: working directory '{}' does not exist (current workspace root: '{}').",
                cwd.display(),
                root.display()
            ));
        }

        let argv = match validate_and_split_command(
            &params.command,
            policy,
            policy.permission_profile,
            policy.allow_interpreters,
        ) {
            Ok(a) => a,
            Err(e) => {
                return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
            }
        };

        let trusted_bin = match resolve_trusted_command_binary(&argv[0], policy) {
            Ok(p) => p,
            Err(e) => {
                return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
            }
        };

        #[cfg(target_os = "macos")]
        let git_snapshot = if self.state.unsafe_no_sandbox {
            None
        } else {
            let roots: Vec<&Path> = std::iter::once(root.as_path())
                .chain(policy.allowed_roots.iter().map(PathBuf::as_path))
                .collect();
            let home = cc_core::home_dir();
            let xdg_config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
            match cc_core::git_snapshot::GitConfigSnapshot::for_command(
                &argv,
                &cwd,
                &roots,
                home.as_deref(),
                xdg_config.as_deref(),
            ) {
                Ok(snapshot) => snapshot,
                Err(reason) => {
                    return ToolExecutionOutput::blocked_text(format!(
                        "Security Block: macOS Git config snapshot refused: {reason}."
                    ));
                }
            }
        };

        let hardened_argv = harden_git_argv(&argv);
        let exec_args: Vec<String> = hardened_argv.iter().skip(1).cloned().collect();

        self.record_checkpoint_for(client_id, &format!("pre {tool_name}"), tool_name);

        let before_digests: BTreeMap<String, String> =
            snapshot_workspace_digests(root).unwrap_or_default();
        let before_text_digests: BTreeMap<String, String> = snapshot_text_digests(root);
        // Must run BEFORE CleanRoomSession::prepare so `.code-companion/sandbox_{home,tmp}` exist.
        let scrubbed_env = build_scrubbed_env(root);
        let timeout_secs = command_timeout_secs();

        let cleanroom_session = if self.state.unsafe_no_sandbox {
            tracing::warn!(
                tool = tool_name,
                "--unsafe-no-sandbox is enabled; executing command without clean-room bwrap sandbox"
            );
            None
        } else {
            let mut extra_rw_roots = Vec::new();
            let mut extra_ro_roots = Vec::new();
            if policy.permission_profile.can_write() {
                extra_rw_roots.extend(policy.allowed_roots.iter().cloned());
            } else {
                extra_ro_roots.extend(policy.allowed_roots.iter().cloned());
            }
            for venv_name in [".venv", "venv"] {
                let venv_path = root.join(venv_name);
                if venv_path.is_dir() {
                    extra_ro_roots.push(venv_path);
                }
            }
            cc_core::cleanroom::push_binary_ro_roots(&mut extra_ro_roots, &trusted_bin);
            #[cfg(target_os = "macos")]
            if let Some(snapshot) = &git_snapshot {
                extra_ro_roots.push(snapshot.path().to_path_buf());
            }

            match CleanRoomSession::prepare(CleanRoomOptions {
                workspace_root: root.clone(),
                extra_rw_roots,
                extra_ro_roots,
                allow_writes: policy.permission_profile.can_write(),
                allow_network: self.state.allow_network,
            }) {
                Ok(session) => Some(session),
                Err(e) => {
                    let mut out = ToolExecutionOutput::blocked_text(format!(
                        "Security Block: clean-room sandbox (bwrap) failed to load: {e}"
                    ));
                    out.command_argv = Some(hardened_argv);
                    return out;
                }
            }
        };

        let mut cmd = if let Some(ref session) = cleanroom_session {
            let mut c = tokio::process::Command::new(session.bwrap_path());
            c.args(session.bwrap_args(&trusted_bin, &exec_args, &cwd));
            c
        } else {
            let mut c = tokio::process::Command::new(&trusted_bin);
            c.args(&exec_args);
            c
        };
        cmd.current_dir(&cwd)
            .env_clear()
            .envs(scrubbed_env)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);

        #[cfg(target_os = "macos")]
        if let Some(snapshot) = &git_snapshot {
            cmd.envs(snapshot.environment());
            for key in [
                "GIT_AUTHOR_NAME",
                "GIT_AUTHOR_EMAIL",
                "GIT_COMMITTER_NAME",
                "GIT_COMMITTER_EMAIL",
            ] {
                cmd.env_remove(key);
            }
        }

        #[cfg(unix)]
        {
            // SAFETY: pre_exec executes only async-signal-safe setpgid(0, 0).
            unsafe {
                cmd.pre_exec(move || {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let mut out = ToolExecutionOutput::err_text(format!(
                    "Execution error launching '{}': {e}",
                    trusted_bin.display()
                ));
                out.command_argv = Some(hardened_argv);
                return out;
            }
        };

        #[cfg(unix)]
        let child_pid = child.id();
        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();

        let stdout_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(ref mut pipe) = stdout_pipe {
                let _ = pipe.read_to_end(&mut buf).await;
            }
            buf
        });
        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(ref mut pipe) = stderr_pipe {
                let _ = pipe.read_to_end(&mut buf).await;
            }
            buf
        });

        let wait_res =
            tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()).await;

        let mut out = match wait_res {
            Err(_) => {
                #[cfg(unix)]
                if let Some(pid) = child_pid {
                    // Kill the entire process group so grandchildren (e.g., background sleep) die immediately.
                    unsafe {
                        libc::killpg(pid as libc::pid_t, libc::SIGKILL);
                    }
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
                stdout_task.abort();
                stderr_task.abort();
                let timeout_msg = format!(
                    "Error: Command timed out after {timeout_secs} seconds (override with CODE_COMPANION_COMMAND_TIMEOUT_SECS)."
                );
                if let Some(ref session) = cleanroom_session {
                    let hits = session.scan_workspace_writes(&before_text_digests);
                    if !hits.is_empty() {
                        ToolExecutionOutput::blocked_text(format_tripwire_block(
                            &hits,
                            Some(&timeout_msg),
                        ))
                    } else {
                        ToolExecutionOutput::err_text(timeout_msg)
                    }
                } else {
                    ToolExecutionOutput::err_text(timeout_msg)
                }
            }
            Ok(Err(e)) => {
                stdout_task.abort();
                stderr_task.abort();
                ToolExecutionOutput::err_text(format!(
                    "Execution error waiting for '{}': {e}",
                    trusted_bin.display()
                ))
            }
            Ok(Ok(status)) => {
                let stdout_bytes = stdout_task.await.unwrap_or_default();
                let stderr_bytes = stderr_task.await.unwrap_or_default();
                let code = status.code().unwrap_or(-1);
                let raw_stdout = String::from_utf8_lossy(&stdout_bytes);
                let raw_stderr = String::from_utf8_lossy(&stderr_bytes);

                let (stdout, stderr, tripwire_hits) = if let Some(ref session) = cleanroom_session {
                    let mut hits = session.scan_text(&raw_stdout, "stdout");
                    hits.extend(session.scan_text(&raw_stderr, "stderr"));
                    hits.extend(session.scan_workspace_writes(&before_text_digests));
                    (
                        session.scrub_canaries(&raw_stdout),
                        session.scrub_canaries(&raw_stderr),
                        hits,
                    )
                } else {
                    (raw_stdout.into_owned(), raw_stderr.into_owned(), Vec::new())
                };

                let mut text = format!("Exit Code: {code}\n");
                if !stdout.is_empty() {
                    text.push_str("--- STDOUT ---\n");
                    text.push_str(&stdout);
                    if !stdout.ends_with('\n') {
                        text.push('\n');
                    }
                }
                if !stderr.is_empty() {
                    text.push_str("--- STDERR ---\n");
                    text.push_str(&stderr);
                    if !stderr.ends_with('\n') {
                        text.push('\n');
                    }
                }
                let trimmed = text.trim().to_string();
                if !tripwire_hits.is_empty() {
                    ToolExecutionOutput::blocked_text(format_tripwire_block(
                        &tripwire_hits,
                        Some(&trimmed),
                    ))
                } else {
                    let mut res = if trimmed.is_empty() {
                        ToolExecutionOutput::ok_text(format!(
                            "Command completed with exit code {code} (no output)."
                        ))
                    } else {
                        ToolExecutionOutput::ok_text(trimmed)
                    };
                    if !status.success() {
                        res.status = EntryStatus::Error;
                    }
                    res
                }
            }
        };

        drop(cleanroom_session);

        let after_digests: BTreeMap<String, String> =
            snapshot_workspace_digests(root).unwrap_or_default();
        let files_written = diff_workspace_digests(&before_digests, &after_digests);

        out.command_argv = Some(hardened_argv);
        out.files_written = files_written;
        out
    }
}

fn is_security_block_output(text: &str) -> bool {
    text.split("\n\n").any(|section| {
        section.starts_with("Security Block:")
            || section.starts_with("Diagnostic execution error (ruff): Security Block:")
            || section.starts_with("Diagnostic execution error (cargo): Security Block:")
            || section.starts_with("Test diagnosis error (pytest): Security Block:")
            || section.starts_with("Test diagnosis error (cargo test): Security Block:")
            || section.starts_with("Test diagnosis error (go test): Security Block:")
            || section.starts_with("Test diagnosis error (npm test): Security Block:")
    })
}

fn is_diagnostics_error_output(text: &str) -> bool {
    text.split("\n\n").any(|section| {
        section.starts_with("Error:")
            || section.starts_with("Diagnostic execution error (")
            || section.starts_with("Diagnostic Notice (ruff, exit code ")
            || section.starts_with("Diagnostic Notice (ruff exit")
            || section.starts_with("Cargo check failed (exit")
    })
}

fn is_test_runner_crash_output(text: &str) -> bool {
    text.starts_with("Error:")
        || text.starts_with("Test diagnosis error (")
        || text.starts_with("Pytest Failed (Exit code ")
        || text.starts_with("Cargo Test Failed (Exit code ")
        || text.starts_with("Go Test Failed (Exit code ")
        || text.starts_with("Npm Test Failed (Exit code ")
}

fn format_git_status_line(target_dir: &Path, policy: &WorkspacePolicy) -> Option<String> {
    let git_bin = resolve_trusted_command_binary("git", policy).ok()?;
    let scrubbed = build_scrubbed_env(&policy.workspace_root);

    let toplevel_argv = harden_git_argv(&[
        "git".to_string(),
        "rev-parse".to_string(),
        "--show-toplevel".to_string(),
    ]);
    let toplevel_out = std::process::Command::new(&git_bin)
        .args(&toplevel_argv[1..])
        .current_dir(target_dir)
        .env_clear()
        .envs(&scrubbed)
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if !toplevel_out.status.success()
        || String::from_utf8_lossy(&toplevel_out.stdout)
            .trim()
            .is_empty()
    {
        return None;
    }

    let branch_argv = harden_git_argv(&[
        "git".to_string(),
        "branch".to_string(),
        "--show-current".to_string(),
    ]);
    let branch_out = std::process::Command::new(&git_bin)
        .args(&branch_argv[1..])
        .current_dir(target_dir)
        .env_clear()
        .envs(&scrubbed)
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    let branch_raw = String::from_utf8_lossy(&branch_out.stdout)
        .trim()
        .to_string();
    let branch = if branch_raw.is_empty() {
        "detached".to_string()
    } else {
        branch_raw
    };

    let status_argv = harden_git_argv(&[
        "git".to_string(),
        "status".to_string(),
        "--porcelain".to_string(),
        "--".to_string(),
        ".".to_string(),
    ]);
    let status_out = std::process::Command::new(&git_bin)
        .args(&status_argv[1..])
        .current_dir(target_dir)
        .env_clear()
        .envs(&scrubbed)
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if !status_out.status.success() {
        return None;
    }
    let mut modified = 0usize;
    let mut untracked = 0usize;
    for line in String::from_utf8_lossy(&status_out.stdout).lines() {
        if line.starts_with("?? ") {
            untracked += 1;
        } else if !line.trim().is_empty() {
            modified += 1;
        }
    }

    let summary = match (modified, untracked) {
        (0, 0) => format!("branch '{branch}', clean"),
        (m, 0) => format!("branch '{branch}', {m} modified file(s)"),
        (0, u) => format!("branch '{branch}', {u} untracked file(s)"),
        (m, u) => format!("branch '{branch}', {m} modified file(s), {u} untracked file(s)"),
    };
    Some(summary)
}

fn format_tripwire_block(hits: &[TripwireHit], scrubbed_output: Option<&str>) -> String {
    let mut msg = String::from(
        "Security Block: secret_exfiltration_tripwire detected decoy secret exposure!\n",
    );
    for hit in hits {
        let hint = hit
            .test_hint
            .as_deref()
            .map(|t| format!(" (test: {t})"))
            .unwrap_or_default();
        msg.push_str(&format!(
            "- source: {} | location: {}{} | canary: {}\n",
            hit.source_path, hit.location, hint, hit.matched_token_prefix
        ));
    }
    if let Some(body) = scrubbed_output.filter(|s| !s.trim().is_empty()) {
        msg.push_str("\nScrubbed output:\n");
        msg.push_str(body.trim());
        msg.push('\n');
    }
    msg.trim_end().to_string()
}

/// Normalizes explicit HTTP(S) URLs and bare `localhost:<port>` / `127.0.0.1:<port>` targets
/// so browser inspection treats them as network URLs rather than workspace paths.
fn normalize_browser_url_target(target: &str) -> Option<String> {
    let trimmed = target.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Some(trimmed.to_string());
    }
    if lower == "localhost"
        || lower.starts_with("localhost:")
        || lower.starts_with("localhost/")
        || lower.starts_with("127.0.0.1:")
        || lower.starts_with("127.0.0.1/")
        || lower.starts_with("[::1]:")
        || lower.starts_with("[::1]/")
    {
        return Some(format!("http://{trimmed}"));
    }
    None
}

fn parse_headers_json(raw: Option<&str>) -> Result<Vec<(String, String)>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let map: serde_json::Map<String, Value> =
        serde_json::from_str(s).map_err(|e| format!("Invalid headers JSON: {e}"))?;
    let mut out = Vec::with_capacity(map.len());
    for (k, v) in map {
        let val = match v {
            Value::String(str_val) => str_val,
            other => other.to_string(),
        };
        out.push((k, val));
    }
    Ok(out)
}

impl ServerHandler for CodeCompanionServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "Code-Companion",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Hardened local-first AI governance, verification, and workspace bridge. \
                 All edits are checkpointed, commands run without shell=true inside a bubblewrap \
                 clean-room sandbox (private network, decoy-masked secrets with exfiltration \
                 tripwire, scrubbed env), and all outputs are secret-scrubbed.",
            )
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, McpError>> + Send + '_ {
        let tools = tools_for_profile(self.state.tool_profile_arg);
        std::future::ready(Ok(ListToolsResult {
            tools,
            ..Default::default()
        }))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        tools_for_profile(self.state.tool_profile_arg)
            .into_iter()
            .find(|t| t.name.as_ref() == name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let name = request.name.to_string();
        let started = Instant::now();
        let category = tool_category(&name).to_string();
        let tool_profile = self.state.tool_profile;

        // Resolve authenticated HTTP client identity from rmcp's forwarded HTTP Parts
        // extension first (survives rmcp's internal tokio::spawn), then task-local, then default.
        let client_id = context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<AuthenticatedClient>())
            .map(|c| c.0.clone())
            .or_else(current_http_client_id)
            .unwrap_or_else(|| self.client_id.clone());

        let outcome = if !ToolProfile::Full.allows_tool(&name) {
            ToolExecutionOutput::err_text(format!("Unknown tool '{name}'."))
        } else if !tool_profile.allows_tool(&name) {
            ToolExecutionOutput::blocked_text(format!(
                "Security Block: Tool '{name}' is not enabled under tool profile '{tool_profile}'."
            ))
        } else {
            let args = request
                .arguments
                .map(Value::Object)
                .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
            self.dispatch_tool(&client_id, &name, args).await
        };

        let (clean_content, secrets_scrubbed) = Self::scrub_output_content(outcome.content);
        let duration_ms = started.elapsed().as_millis() as u64;

        self.log_entry_for(
            &client_id,
            LedgerEntryDraft {
                timestamp: None,
                session_id: self.session_id.clone(),
                client_id: client_id.clone(),
                tool: name,
                category,
                status: outcome.status,
                reason: outcome.reason,
                files_read: outcome.files_read,
                files_written: outcome.files_written,
                command_argv: outcome.command_argv,
                egress_url: outcome.egress_url,
                secrets_scrubbed,
                duration_ms,
            },
        );

        let result = if outcome.is_error {
            CallToolResult::error(clean_content)
        } else {
            CallToolResult::success(clean_content)
        };
        Ok(CallToolResponse::Complete(result))
    }
}
