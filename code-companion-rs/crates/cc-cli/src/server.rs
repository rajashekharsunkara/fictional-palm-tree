use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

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
    PersistedFileMutation, UndoJournal,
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
    workspace_root: PathBuf,
    path: PathBuf,
    before_bytes: Option<Vec<u8>>,
    expected_after_sha256: String,
}

#[derive(Debug, Clone)]
struct ScreenshotUndoOutcome {
    restored: bool,
    #[allow(dead_code)]
    blocked_by_conflict: bool,
    path: PathBuf,
    before_sha256: Option<String>,
    after_sha256: Option<String>,
    message: String,
}

#[derive(Debug, Clone, Default)]
pub struct ScreenshotUndoHistory {
    entries: Arc<RwLock<Vec<ScreenshotUndoEntry>>>,
    last_was_screenshot: Arc<RwLock<BTreeMap<PathBuf, bool>>>,
}

impl ScreenshotUndoHistory {
    pub fn new() -> Self {
        Self::default()
    }

    fn record(
        &self,
        root: &Path,
        path: PathBuf,
        before_bytes: Option<Vec<u8>>,
        expected_after_sha256: String,
    ) {
        let norm_root = normalize_workspace_path(root);
        let mut entries = self.entries.write().expect("screenshot_undo lock poisoned");
        entries.push(ScreenshotUndoEntry {
            workspace_root: norm_root.clone(),
            path,
            before_bytes,
            expected_after_sha256,
        });
        let ws_count = entries
            .iter()
            .filter(|e| paths_match(&e.workspace_root, &norm_root))
            .count();
        if ws_count > MAX_SCREENSHOT_UNDO_ENTRIES {
            let mut to_drop = ws_count - MAX_SCREENSHOT_UNDO_ENTRIES;
            entries.retain(|e| {
                if to_drop > 0 && paths_match(&e.workspace_root, &norm_root) {
                    to_drop -= 1;
                    false
                } else {
                    true
                }
            });
        }
        self.last_was_screenshot
            .write()
            .expect("last_was_screenshot lock poisoned")
            .insert(norm_root, true);
    }

    fn mark_text_edit(&self, root: &Path) {
        let norm_root = normalize_workspace_path(root);
        self.last_was_screenshot
            .write()
            .expect("last_was_screenshot lock poisoned")
            .insert(norm_root, false);
    }

    fn last_was_screenshot(&self, root: &Path) -> bool {
        let norm_root = normalize_workspace_path(root);
        self.last_was_screenshot
            .read()
            .expect("last_was_screenshot lock poisoned")
            .get(&norm_root)
            .copied()
            .unwrap_or(false)
    }

    fn contains_target(&self, root: &Path, target: &Path) -> bool {
        let entries = self.entries.read().expect("screenshot_undo lock poisoned");
        entries
            .iter()
            .rev()
            .any(|e| paths_match(&e.workspace_root, root) && paths_match(&e.path, target))
    }

    fn undo(&self, root: &Path, target: Option<&Path>) -> Option<ScreenshotUndoOutcome> {
        let norm_root = normalize_workspace_path(root);
        let mut entries = self.entries.write().expect("screenshot_undo lock poisoned");
        let idx = match target {
            Some(t) => entries
                .iter()
                .rposition(|e| paths_match(&e.workspace_root, root) && paths_match(&e.path, t))?,
            None => entries
                .iter()
                .rposition(|e| paths_match(&e.workspace_root, root))?,
        };

        let entry = &entries[idx];
        let rel = CodeCompanionServer::make_display_rel(root, &entry.path);
        let norm_entry_path = normalize_workspace_path(&entry.path);
        if !paths_match(&entry.workspace_root, root) || !norm_entry_path.starts_with(&norm_root) {
            return Some(ScreenshotUndoOutcome {
                restored: false,
                blocked_by_conflict: false,
                path: entry.path.clone(),
                before_sha256: None,
                after_sha256: None,
                message: format!(
                    "Security Block: refusing to undo screenshot outside workspace: '{rel}'."
                ),
            });
        }

        let current_sha = match std::fs::symlink_metadata(&entry.path) {
            Ok(meta) if meta.is_file() => cc_storage::sha256_file(&entry.path).ok(),
            _ => None,
        };
        if current_sha.as_deref() != Some(entry.expected_after_sha256.as_str()) {
            return Some(ScreenshotUndoOutcome {
                restored: false,
                blocked_by_conflict: true,
                path: entry.path.clone(),
                before_sha256: current_sha,
                after_sha256: None,
                message: format!(
                    "Refusing to undo screenshot '{rel}': file was modified externally since the last AI capture."
                ),
            });
        }

        let outcome = match entry.before_bytes.as_ref() {
            None => {
                if let Err(e) = std::fs::remove_file(&entry.path) {
                    return Some(ScreenshotUndoOutcome {
                        restored: false,
                        blocked_by_conflict: false,
                        path: entry.path.clone(),
                        before_sha256: current_sha,
                        after_sha256: None,
                        message: format!("Error removing screenshot '{rel}': {e}"),
                    });
                }
                ScreenshotUndoOutcome {
                    restored: true,
                    blocked_by_conflict: false,
                    path: entry.path.clone(),
                    before_sha256: current_sha,
                    after_sha256: None,
                    message: format!("Undid screenshot creation: removed '{rel}'."),
                }
            }
            Some(bytes) => {
                if let Err(e) = std::fs::write(&entry.path, bytes) {
                    return Some(ScreenshotUndoOutcome {
                        restored: false,
                        blocked_by_conflict: false,
                        path: entry.path.clone(),
                        before_sha256: current_sha,
                        after_sha256: None,
                        message: format!("Error restoring screenshot '{rel}': {e}"),
                    });
                }
                ScreenshotUndoOutcome {
                    restored: true,
                    blocked_by_conflict: false,
                    path: entry.path.clone(),
                    before_sha256: current_sha,
                    after_sha256: Some(sha256_hex(bytes)),
                    message: format!("Restored previous screenshot '{rel}'."),
                }
            }
        };

        entries.remove(idx);
        self.last_was_screenshot
            .write()
            .expect("last_was_screenshot lock poisoned")
            .insert(norm_root, false);

        Some(outcome)
    }
}

fn normalize_workspace_path(path: &Path) -> PathBuf {
    cc_core::canonicalize_with_existing_ancestor(path, 0)
        .unwrap_or_else(|_| cc_core::normalize_lexical(path))
}

fn paths_match(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    normalize_workspace_path(a) == normalize_workspace_path(b)
}

// Serialize cooperating text editors from checkpoint selection through journal
// publication. Never wait and then apply a request against a newer workspace.
fn try_workspace_edit(root: &Path) -> std::io::Result<std::fs::File> {
    use std::{fs, io};
    let state = root.join(cc_storage::STATE_DIR_NAME);
    if !fs::symlink_metadata(&state)?.is_dir() {
        return Err(io::Error::other("invalid state directory"));
    }
    let mut opts = fs::OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x00200000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let lock = opts.open(state.join("edit.lock"))?;
    if !lock.metadata()?.is_file() {
        return Err(io::Error::other("invalid workspace edit lock"));
    }
    lock.try_lock()?;
    Ok(lock)
}

fn disk_matches_expected_after(target_path: &Path, expected_after_sha256: Option<&str>) -> bool {
    match expected_after_sha256 {
        Some(expected) => match std::fs::symlink_metadata(target_path) {
            Ok(meta) if meta.is_file() => {
                cc_storage::sha256_file(target_path).ok().as_deref() == Some(expected)
            }
            _ => false,
        },
        None => {
            matches!(std::fs::symlink_metadata(target_path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        }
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

type EgressValidatorFn = Box<
    dyn Fn(&str, &[(String, String)], bool) -> Result<Vec<std::net::SocketAddr>, String>
        + Send
        + Sync,
>;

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
    fn failed_change(
        message: String,
        path: String,
        proof: Option<cc_core::error::PublishedChange>,
    ) -> Self {
        let mut failure = Self::err_text(message);
        if let Some(proof) = proof {
            failure.files_written.push(FileWriteRecord {
                path,
                before_sha256: Some(proof.before_sha256),
                operation: if proof.after_sha256.is_some() {
                    "partial_write"
                } else {
                    "partial_remove"
                }
                .into(),
                after_sha256: proof.after_sha256,
            });
        }
        failure
    }

    fn checkpoint_failure(path: &str, error: &cc_storage::StorageError) -> Self {
        let proof = match error {
            cc_storage::StorageError::Io(io) => cc_core::error::PublishedChange::from_io(io),
            _ => None,
        };
        Self::failed_change(
            format!("Single-file checkpoint restore failed for '{path}': {error}"),
            path.into(),
            proof,
        )
    }

    fn journal_failed(mut self) -> Self {
        let warning = if self.files_written.is_empty() {
            "Could not confirm undo history. Inspect the file and history before retrying."
        } else {
            "File changes were observed, but undo history could not be confirmed. Inspect the files and history before retrying."
        };
        if !self.is_error {
            self.content.clear();
        }
        self.content.insert(0, ContentBlock::text(warning));
        self.reason = Some(match self.reason.take() {
            Some(reason) => format!("{warning} {reason}"),
            None => warning.into(),
        });
        self.is_error = true;
        self.status = EntryStatus::Error;
        self
    }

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
    pub undo_journal: UndoJournal,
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
            undo_journal: UndoJournal::new(root)?,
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
            return self
                .client_roots
                .read()
                .expect("client_roots lock poisoned")
                .get(client_id)
                .cloned()
                .unwrap_or_else(|| self.initial_root.clone());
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
        if Self::is_persistent_client_id(client_id) {
            self.client_roots
                .write()
                .expect("client_roots lock poisoned")
                .insert(client_id.to_string(), target);
        } else {
            *session_root.write().expect("active_root lock poisoned") = target;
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
    pub trial: Option<Arc<crate::trial::Scope>>,
    pub observer: Option<Arc<dyn crate::task::Observer>>,
    // Set on a request-local clone only. The session remains free to switch.
    bound_root: Option<PathBuf>,
    request_cancel: CancellationToken,
    pub(crate) operation_id: Option<String>,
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
            trial: None,
            observer: None,
            bound_root: None,
            request_cancel: CancellationToken::new(),
            operation_id: None,
            state,
            active_root: Arc::new(RwLock::new(initial_root)),
            undo: UndoHistory::new(),
            screenshot_undo: ScreenshotUndoHistory::new(),
            session_id: uuid::Uuid::new_v4().to_string(),
            client_id: "default".to_string(),
        }
    }

    fn current_root_for(&self, client_id: &str) -> PathBuf {
        self.bound_root
            .clone()
            .unwrap_or_else(|| self.state.active_root_for(client_id, &self.active_root))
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

    fn current_handle_result_for(&self, client_id: &str) -> Result<Arc<WorkspaceHandle>, String> {
        let root = self.current_root_for(client_id);
        self.state.workspace_handle(&root).map_err(|e| {
            tracing::warn!(root = %root.display(), error = %e, "Failed to open workspace handle");
            format!("failed to open workspace handle: {e}")
        })
    }

    fn current_handle_for(&self, client_id: &str) -> Option<Arc<WorkspaceHandle>> {
        self.current_handle_result_for(client_id).ok()
    }

    fn record_checkpoint_for(
        &self,
        client_id: &str,
        label: &str,
        tool_name: &str,
    ) -> Option<String> {
        let handle = self.current_handle_for(client_id)?;
        match handle
            .checkpoints
            .ensure_pre_edit_checkpoint(label, Some(tool_name))
        {
            Ok(info) => Some(info.id),
            Err(e) => {
                tracing::warn!(tool = tool_name, error = %e, "Failed to create pre-mutation checkpoint");
                None
            }
        }
    }

    fn finish_edit_for(
        &self,
        client_id: &str,
        tool_name: &str,
        checkpoint_id: Option<&str>,
        out: ToolExecutionOutput,
    ) -> ToolExecutionOutput {
        // A disputed change is evidence, never a fresh ordinary undo entry.
        if out.is_error
            || self.record_undo_journal_for(client_id, tool_name, checkpoint_id, &out.files_written)
        {
            out
        } else {
            out.journal_failed()
        }
    }

    fn record_undo_journal_for(
        &self,
        client_id: &str,
        tool_name: &str,
        checkpoint_id: Option<&str>,
        files_written: &[FileWriteRecord],
    ) -> bool {
        if files_written.is_empty() {
            return true;
        }
        let Some(cp_id) = checkpoint_id else {
            return false;
        };
        let Some(handle) = self.current_handle_for(client_id) else {
            return false;
        };
        let mutations: Vec<PersistedFileMutation> = files_written
            .iter()
            .map(|fw| PersistedFileMutation {
                path: fw.path.replace('\\', "/"),
                before_sha256: fw.before_sha256.clone(),
                after_sha256: fw.after_sha256.clone(),
                undone: false,
            })
            .collect();
        match handle.undo_journal.append_for_operation(
            self.operation_id.as_deref(),
            client_id,
            tool_name,
            cp_id,
            mutations,
        ) {
            Ok(record) => {
                if self.trial.is_none()
                    && matches!(
                        tool_name,
                        "write_file" | "replace_content" | "replace_lines" | "replace_symbol"
                    )
                {
                    let root = handle.undo_journal.workspace_root();
                    let undo = self.current_undo_for(client_id);
                    for edit in files_written {
                        undo.bind_journal_record(root, &root.join(&edit.path), record.id);
                    }
                }
                true
            }
            Err(e) => {
                tracing::warn!(tool = tool_name, error = %e, "Failed to append undo journal entry");
                false
            }
        }
    }

    fn mark_undo_journal_file_undone_for(&self, client_id: &str, rel_path: &str) -> bool {
        self.current_handle_for(client_id).is_some_and(|handle| {
            matches!(
                handle
                    .undo_journal
                    .mark_latest_file_undone_for_operation(rel_path, self.operation_id.as_deref()),
                Ok(true)
            )
        })
    }

    fn log_entry_for(&self, client_id: &str, draft: LedgerEntryDraft) -> Result<String, String> {
        let handle = self.current_handle_result_for(client_id)?;
        tokio::task::block_in_place(|| handle.ledger.append(draft))
            .map(|entry| entry.entry_hash)
            .map_err(|e| {
                tracing::warn!(error = %e, "Failed to append activity ledger entry");
                e.to_string()
            })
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
        let Some(scope) = &self.trial else {
            return self.dispatch_authorized_tool(client_id, name, args).await;
        };
        let Some(handle) = self.current_handle_for(client_id) else {
            return ToolExecutionOutput::err_text("Trial history unavailable");
        };
        let root = handle.undo_journal.workspace_root();
        if let Err(e) = scope.validate(root, name, &args, &handle) {
            return ToolExecutionOutput::blocked_text(format!("Security Block: {e}"));
        }
        let expected = match name {
            "write_file" => args["content"].as_str().map(|s| sha256_hex(s.as_bytes())),
            "undo_last_edit" => Some(scope.baseline.clone()),
            _ => None,
        };
        let result = self.dispatch_authorized_tool(client_id, name, args).await;
        if let Some(hash) = expected {
            if !result.is_error && scope.confirm(root, name, &hash, &handle).is_err() {
                let mut failure = ToolExecutionOutput::err_text(
                    "Trial file may have changed. Recovery could not be verified. Keep this copy and use trial reset.",
                );
                failure.files_written = result.files_written;
                return failure;
            }
        }
        result
    }

    async fn dispatch_authorized_tool(
        &self,
        client_id: &str,
        name: &str,
        args: Value,
    ) -> ToolExecutionOutput {
        let policy = self.current_policy_for(client_id);
        let root = policy.workspace_root.clone();
        let undo = self.current_undo_for(client_id);
        let screenshot_undo = self.current_screenshot_undo_for(client_id);
        let blocked_ports = self.state.blocked_localhost_ports();

        let _edit_lock = if self.trial.is_none()
            && policy.permission_profile.can_write()
            && matches!(
                name,
                "write_file"
                    | "replace_content"
                    | "replace_lines"
                    | "replace_symbol"
                    | "undo_last_edit"
            ) {
            match try_workspace_edit(&root) {
                Ok(lock) => Some(lock),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    return ToolExecutionOutput::blocked_text("Another workspace edit is in progress. Inspect the result before retrying.");
                }
                Err(_) => {
                    return ToolExecutionOutput::err_text(
                        "Cannot lock workspace edits. No change attempted.",
                    )
                }
            }
        } else {
            None
        };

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
                    return ToolExecutionOutput::err_text("Error: max_results must be at least 1.");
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
                let pre_cp =
                    self.record_checkpoint_for(client_id, "pre replace_content", "replace_content");
                if self.request_cancel.is_cancelled() {
                    return ToolExecutionOutput::err_text("Cancelled before mutation.");
                }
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
                    screenshot_undo.mark_text_edit(&root);
                }
                let out = self.edit_to_output(&root, &target, edit);
                self.finish_edit_for(client_id, name, pre_cp.as_deref(), out)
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
                let pre_cp =
                    self.record_checkpoint_for(client_id, "pre replace_lines", "replace_lines");
                if self.request_cancel.is_cancelled() {
                    return ToolExecutionOutput::err_text("Cancelled before mutation.");
                }
                let edit = replace_lines(
                    &root,
                    &target,
                    params.start_line,
                    params.end_line,
                    &params.replacement_content,
                    Some(&undo),
                );
                if edit.changed {
                    screenshot_undo.mark_text_edit(&root);
                }
                let out = self.edit_to_output(&root, &target, edit);
                self.finish_edit_for(client_id, name, pre_cp.as_deref(), out)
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
                let pre_cp =
                    self.record_checkpoint_for(client_id, "pre replace_symbol", "replace_symbol");
                if self.request_cancel.is_cancelled() {
                    return ToolExecutionOutput::err_text("Cancelled before mutation.");
                }
                let edit = replace_symbol(
                    &root,
                    &target,
                    &params.symbol_name,
                    &params.replacement_content,
                    Some(&undo),
                );
                if edit.changed {
                    screenshot_undo.mark_text_edit(&root);
                }
                let out = self.edit_to_output(&root, &target, edit);
                self.finish_edit_for(client_id, name, pre_cp.as_deref(), out)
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
                let pre_cp = self.record_checkpoint_for(client_id, "pre write_file", "write_file");
                if self.request_cancel.is_cancelled() {
                    return ToolExecutionOutput::err_text("Cancelled before mutation.");
                }
                let out = if let Some(scope) = &self.trial {
                    let captured = self.current_handle_for(client_id).and_then(|handle| {
                        handle
                            .checkpoints
                            .matches_root_file(pre_cp.as_deref()?, &scope.name, &scope.baseline)
                            .ok()
                    });
                    if captured != Some(true) || target != root.join(&scope.name) {
                        return ToolExecutionOutput::err_text(
                            "Trial capture failed. No edit attempted.",
                        );
                    }
                    let mut out = ToolExecutionOutput::ok_text("Trial file written.");
                    if let Err(err) = scope.write(
                        &root,
                        &params.content,
                        &mut out.files_written,
                        &self.request_cancel,
                    ) {
                        let mut failure = ToolExecutionOutput::err_text(format!("Trial write unconfirmed. Keep this copy and inspect versions before reset. {err}"));
                        failure.files_written = out.files_written;
                        return failure;
                    }
                    out
                } else {
                    let edit = write_file(&root, &target, &params.content, Some(&undo));
                    if edit.changed {
                        screenshot_undo.mark_text_edit(&root);
                    }
                    self.edit_to_output(&root, &target, edit)
                };
                self.finish_edit_for(client_id, name, pre_cp.as_deref(), out)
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

                if let Some(scope) = &self.trial {
                    let Some(handle) = self.current_handle_for(client_id) else {
                        return ToolExecutionOutput::err_text("Trial history unavailable");
                    };
                    if target.as_ref() != Some(&root.join(&scope.name)) {
                        return ToolExecutionOutput::blocked_text("Unexpected trial path");
                    }
                    let mut out = ToolExecutionOutput::ok_text("Trial edit undone.");
                    if let Err(err) = scope.undo(
                        &root,
                        &handle,
                        &mut out.files_written,
                        &self.request_cancel,
                        self.operation_id.as_deref(),
                    ) {
                        let mut failure = ToolExecutionOutput::err_text(format!("Trial undo unconfirmed. Keep this copy and inspect versions before reset. {err}"));
                        failure.files_written = out.files_written;
                        return failure;
                    }
                    return out;
                }

                if self.request_cancel.is_cancelled() {
                    return ToolExecutionOutput::err_text("Cancelled before mutation.");
                }
                // 1a. Handle in-memory screenshot undo when targeting a tracked screenshot
                //     in this workspace or when the most recent mutation in this workspace was a screenshot.
                let prefer_screenshot_undo = match target.as_deref() {
                    Some(t) => screenshot_undo.contains_target(&root, t),
                    None => screenshot_undo.last_was_screenshot(&root),
                };
                if prefer_screenshot_undo {
                    if let Some(shot) = screenshot_undo.undo(&root, target.as_deref()) {
                        if !shot.restored {
                            return ToolExecutionOutput::err_text(shot.message);
                        }
                        let rel = Self::make_display_rel(&root, &shot.path);
                        let synced = self.mark_undo_journal_file_undone_for(client_id, &rel);
                        let mut result = ToolExecutionOutput::ok_text(shot.message);
                        result.files_written.push(FileWriteRecord {
                            path: rel,
                            before_sha256: shot.before_sha256,
                            after_sha256: shot.after_sha256,
                            operation: "undo_screenshot".to_string(),
                        });
                        return if synced {
                            result
                        } else {
                            result.journal_failed()
                        };
                    }
                }

                // 1b. Try per-session in-memory undo scoped to `root`.
                let mut confirmed_record = None;
                let mem =
                    undo.undo_last_edit_checked(&root, target.as_deref(), |path, expected| {
                        let Some(handle) = self.current_handle_for(client_id) else {
                            return false;
                        };
                        let rel = Self::make_display_rel(&root, path);
                        confirmed_record = expected;
                        handle
                            .undo_journal
                            .latest_pending_for_file(&rel)
                            .is_ok_and(|pending| pending.map(|(record, _)| record.id) == expected)
                            && !self.request_cancel.is_cancelled()
                    });
                if let Some(proof) = mem.published {
                    let Some(path) = mem.path else {
                        return ToolExecutionOutput::err_text(mem.message);
                    };
                    return ToolExecutionOutput::failed_change(
                        mem.message,
                        Self::make_display_rel(&root, &path),
                        Some(proof),
                    );
                }
                if mem.restored {
                    let mut result = ToolExecutionOutput::ok_text(mem.message);
                    if let Some(path) = mem.path {
                        let rel = Self::make_display_rel(&root, &path);
                        // Never consume a newer record for the same path.
                        let synced = match confirmed_record {
                            None => true,
                            Some(id) => self.current_handle_for(client_id).is_some_and(|handle| {
                                matches!(
                                    handle.undo_journal.mark_file_undone_for_operation(
                                        id,
                                        &rel,
                                        self.operation_id.as_deref(),
                                    ),
                                    Ok(true)
                                )
                            }),
                        };
                        result.files_written.push(FileWriteRecord {
                            path: rel,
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
                        if !synced {
                            return result.journal_failed();
                        }
                    }
                    return result;
                }
                // NEVER fall through to checkpoint/journal restore on conflict or disk I/O error!
                if mem.blocked_by_conflict || mem.message.starts_with("Error ") {
                    return ToolExecutionOutput::err_text(mem.message);
                }

                // 1c. If text undo was empty and no specific file was requested, undo the latest
                //     tracked screenshot for this workspace before falling back to persisted undo journal.
                if target.is_none() {
                    if let Some(shot) = screenshot_undo.undo(&root, None) {
                        if !shot.restored {
                            return ToolExecutionOutput::err_text(shot.message);
                        }
                        let rel = Self::make_display_rel(&root, &shot.path);
                        let synced = self.mark_undo_journal_file_undone_for(client_id, &rel);
                        let mut result = ToolExecutionOutput::ok_text(shot.message);
                        result.files_written.push(FileWriteRecord {
                            path: rel,
                            before_sha256: shot.before_sha256,
                            after_sha256: shot.after_sha256,
                            operation: "undo_screenshot".to_string(),
                        });
                        return if synced {
                            result
                        } else {
                            result.journal_failed()
                        };
                    }
                }

                let Some(handle) = self.current_handle_for(client_id) else {
                    return ToolExecutionOutput::err_text(mem.message);
                };

                // 2. Targeted post-restart undo via persisted UndoJournal (exact edit checkpoint + conflict check).
                if let Some(target_path) = target {
                    let rel = Self::make_display_rel(&root, &target_path);
                    let pending = match handle.undo_journal.latest_pending_for_file(&rel) {
                        Ok(found) => found,
                        Err(e) => {
                            return ToolExecutionOutput::err_text(format!(
                                "Refusing to undo '{rel}': failed to read undo journal ({e})."
                            ));
                        }
                    };

                    let Some((record, mutation)) = pending else {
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
                            Ok(true) => {
                                return match handle.undo_journal.has_any_record_for_file(&rel) {
                                    Ok(true) => ToolExecutionOutput::ok_text(format!(
                                        "Nothing to undo for '{rel}': all recorded AI edits have already been undone."
                                    )),
                                    Ok(false) => ToolExecutionOutput::err_text(format!(
                                        "Refusing to revert '{rel}': no pending checkpointed AI edit record is available in undo_journal.json."
                                    )),
                                    Err(e) => ToolExecutionOutput::err_text(format!(
                                        "Refusing to revert '{rel}': failed to read undo journal ({e})."
                                    )),
                                };
                            }
                        }
                    };

                    if observed_command_cache(&record.tool, &mutation.path) {
                        return ToolExecutionOutput::err_text(
                            "This command cache is excluded from checkpoints. No change attempted.",
                        );
                    }
                    if self.request_cancel.is_cancelled() {
                        return ToolExecutionOutput::err_text("Cancelled before mutation.");
                    }
                    if !disk_matches_expected_after(&target_path, mutation.after_sha256.as_deref())
                    {
                        return ToolExecutionOutput::err_text(format!(
                            "Refusing to undo '{rel}': file was modified externally since the last AI edit."
                        ));
                    }

                    let before_sha = cc_storage::sha256_file(&target_path).ok();
                    return match handle.checkpoints.restore_journal_file_checked(
                        &record.checkpoint_id,
                        &mutation,
                        |file| {
                            !self.request_cancel.is_cancelled()
                                && disk_matches_expected_after(
                                    file,
                                    mutation.after_sha256.as_deref(),
                                )
                        },
                    ) {
                        Ok(summary) => {
                            let synced = matches!(
                                handle.undo_journal.mark_file_undone_for_operation(
                                    record.id,
                                    &rel,
                                    self.operation_id.as_deref(),
                                ),
                                Ok(true)
                            );
                            if !summary.restored && !summary.removed {
                                if !synced {
                                    return ToolExecutionOutput::ok_text("").journal_failed();
                                }
                                return ToolExecutionOutput::ok_text(format!(
                                    "Nothing to undo for '{rel}' (file already matches pre-edit checkpoint {}).",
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
                                "In-memory undo empty; {action} single file '{rel}' from pre-edit shadow-git checkpoint {}{backup_note}.",
                                summary.checkpoint_id
                            ));
                            result.files_written.push(FileWriteRecord {
                                path: rel,
                                before_sha256: before_sha,
                                after_sha256: cc_storage::sha256_file(&target_path).ok(),
                                operation: if summary.removed {
                                    "checkpoint_single_remove".to_string()
                                } else {
                                    "checkpoint_single_restore".to_string()
                                },
                            });
                            if synced {
                                result
                            } else {
                                result.journal_failed()
                            }
                        }
                        Err(e) => ToolExecutionOutput::checkpoint_failure(&rel, &e),
                    };
                }

                // 3. Untargeted post-restart undo: restore ONLY the un-undone files from the latest
                //    pending PersistedEditRecord (NEVER run full-workspace restore_checkpoint!).
                let record = match handle.undo_journal.latest_pending_record() {
                    Ok(Some(rec)) => rec,
                    Ok(None) => return ToolExecutionOutput::err_text(mem.message),
                    Err(e) => {
                        return ToolExecutionOutput::err_text(format!(
                            "Refusing to undo: failed to read undo journal ({e})."
                        ));
                    }
                };

                let pending_files: Vec<&PersistedFileMutation> =
                    record.files.iter().filter(|f| !f.undone).collect();
                if pending_files.is_empty() {
                    return ToolExecutionOutput::err_text(mem.message);
                }

                // Verify ALL pending files match their recorded post-edit digests BEFORE mutating anything.
                let mut validated_files: Vec<(&PersistedFileMutation, PathBuf)> =
                    Vec::with_capacity(pending_files.len());
                for f in &pending_files {
                    let abs = match policy.resolve_safe_path(&f.path, false) {
                        Ok(p) => p,
                        Err(e) => {
                            return ToolExecutionOutput::blocked_text(format!(
                                "Security Block: {e}"
                            ));
                        }
                    };
                    if !disk_matches_expected_after(&abs, f.after_sha256.as_deref()) {
                        return ToolExecutionOutput::err_text(format!(
                            "Refusing to undo '{}': file was modified externally since the last AI edit.",
                            f.path
                        ));
                    }
                    validated_files.push((f, abs));
                }

                // Preserve all observations and validate the entire batch above.
                // Excluded caches have no checkpoint bytes to restore. Never
                // infer a deletion or mark their observations undone.
                let observed = validated_files.len();
                validated_files.retain(|(f, _)| !observed_command_cache(&record.tool, &f.path));
                let caches = observed - validated_files.len();
                if validated_files.is_empty() {
                    return ToolExecutionOutput::err_text(
                        "Only excluded command caches remain. No change attempted. Target a specific file to undo an earlier edit.",
                    );
                }
                let cache_note = if caches == 0 {
                    String::new()
                } else {
                    format!(" Left {caches} checkpoint-excluded cache file(s) untouched.")
                };

                // Check again at each file. Preserve earlier receipts on interruption.
                if self.request_cancel.is_cancelled() {
                    return ToolExecutionOutput::err_text("Cancelled before mutation.");
                }
                let mut restored_paths = Vec::new();
                let mut removed_paths = Vec::new();
                let mut files_written = Vec::new();
                let mut backup_checkpoint_id: Option<String> = None;

                for (f, abs) in validated_files {
                    let before_sha = cc_storage::sha256_file(&abs).ok();
                    let summary = match handle.checkpoints.restore_journal_file_checked(
                        &record.checkpoint_id,
                        f,
                        |file| {
                            !self.request_cancel.is_cancelled()
                                && disk_matches_expected_after(file, f.after_sha256.as_deref())
                        },
                    ) {
                        Ok(s) => s,
                        Err(e) => {
                            let mut failure = ToolExecutionOutput::checkpoint_failure(&f.path, &e);
                            files_written.append(&mut failure.files_written);
                            failure.files_written = files_written;
                            return failure;
                        }
                    };
                    if backup_checkpoint_id.is_none() {
                        backup_checkpoint_id = summary.backup_checkpoint_id.clone();
                    }
                    if summary.removed {
                        removed_paths.push(f.path.clone());
                        files_written.push(FileWriteRecord {
                            path: f.path.clone(),
                            before_sha256: before_sha,
                            after_sha256: None,
                            operation: "checkpoint_single_remove".to_string(),
                        });
                    } else if summary.restored {
                        restored_paths.push(f.path.clone());
                        files_written.push(FileWriteRecord {
                            path: f.path.clone(),
                            before_sha256: before_sha,
                            after_sha256: cc_storage::sha256_file(&abs).ok(),
                            operation: "checkpoint_single_restore".to_string(),
                        });
                    }
                    if !matches!(
                        handle.undo_journal.mark_file_undone_for_operation(
                            record.id,
                            &f.path,
                            self.operation_id.as_deref(),
                        ),
                        Ok(true)
                    ) {
                        let mut failure = ToolExecutionOutput::ok_text("");
                        failure.files_written = files_written;
                        return failure.journal_failed();
                    }
                }

                if restored_paths.is_empty() && removed_paths.is_empty() {
                    return ToolExecutionOutput::ok_text(format!(
                        "Nothing to undo (files already match pre-edit checkpoint {}).{cache_note}",
                        record.checkpoint_id
                    ));
                }
                let backup_note = backup_checkpoint_id
                    .as_deref()
                    .map(|id| format!(" (pre-restore backup: {id})"))
                    .unwrap_or_default();
                let mut result = ToolExecutionOutput::ok_text(format!(
                    "In-memory undo empty; reverted {} edit from pre-edit shadow-git checkpoint {}: {} restored, {} removed{backup_note}.{cache_note}",
                    record.tool,
                    record.checkpoint_id,
                    restored_paths.len(),
                    removed_paths.len()
                ));
                result.files_written = files_written;
                result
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
                self.exec_governed_command(client_id, name, &policy, &params)
                    .await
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
                let mut result =
                    if text.starts_with("Error:") || text.starts_with("Error fetching '") {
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

                let (screenshot_out, pre_cp) = match params.screenshot_path {
                    Some(sp) => {
                        if !policy.permission_profile.can_write() {
                            return ToolExecutionOutput::blocked_text(format!(
                                "Security Block: saving screenshot is denied under profile '{}'.",
                                policy.permission_profile
                            ));
                        }
                        match policy.resolve_safe_path(&sp, false) {
                            Ok(p) => {
                                let cp = self.record_checkpoint_for(
                                    client_id,
                                    "pre inspect_browser_page screenshot",
                                    "inspect_browser_page",
                                );
                                (Some(p), cp)
                            }
                            Err(e) => {
                                return ToolExecutionOutput::blocked_text(format!(
                                    "Security Block: {e}"
                                ));
                            }
                        }
                    }
                    None => (None, None),
                };

                let screenshot_before = screenshot_out
                    .as_deref()
                    .and_then(snapshot_screenshot_before);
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
                    let after_sha256 = cc_storage::sha256_file(&saved).ok();
                    if let (Some(before_bytes), Some(expected_after)) =
                        (screenshot_before, after_sha256.clone())
                    {
                        screenshot_undo.record(&root, saved.clone(), before_bytes, expected_after);
                    }
                    files_written.push(FileWriteRecord {
                        path: Self::make_display_rel(&root, &saved),
                        before_sha256,
                        after_sha256,
                        operation: "screenshot".to_string(),
                    });
                }

                let out = ToolExecutionOutput {
                    content,
                    is_error: false,
                    status: EntryStatus::Allowed,
                    reason: None,
                    files_read: Vec::new(),
                    files_written,
                    command_argv: None,
                    egress_url,
                };
                self.finish_edit_for(client_id, name, pre_cp.as_deref(), out)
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
        if edit.blocked_by_syntax || !edit.changed {
            return ToolExecutionOutput::failed_change(
                edit.message,
                Self::make_display_rel(root, target),
                edit.published,
            );
        }
        let mut out = ToolExecutionOutput::ok_text(edit.message);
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

        let pre_cp = if policy.permission_profile.can_write() {
            tokio::task::block_in_place(|| {
                self.record_checkpoint_for(client_id, &format!("pre {tool_name}"), tool_name)
            })
        } else {
            None
        };

        let before_digests = snapshot_workspace_digests(root);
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

        if self.request_cancel.is_cancelled() {
            return ToolExecutionOutput::err_text("Cancelled before command launch.");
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

        // Cancel through the same process-group cleanup and workspace scan
        // as a timeout. Dropping the whole handler here would lose undo data.
        let wait_res = tokio::select! {
            biased;
            _ = self.request_cancel.cancelled() => Err("Command cancelled. Inspect partial effects.".to_owned()),
            result = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()) =>
                result.map_err(|_| format!(
                    "Error: Command timed out after {timeout_secs} seconds (override with CODE_COMPANION_COMMAND_TIMEOUT_SECS)."
                )),
        };

        let mut out = match wait_res {
            Err(timeout_msg) => {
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

        let files_written = match (before_digests, snapshot_workspace_digests(root)) {
            (Ok(before), Ok(after)) => diff_workspace_digests(&before, &after),
            _ => {
                // A failed sample must never become an empty tree and fabricated undo records.
                let warning = "Workspace comparison incomplete. Command effects are unknown.";
                tracing::warn!("{warning}");
                out.reason = Some(match out.reason.take() {
                    Some(reason) => format!("{reason} {warning}"),
                    None => warning.to_string(),
                });
                out.content.push(ContentBlock::text(warning));
                Vec::new()
            }
        };
        out.command_argv = Some(hardened_argv);
        out.files_written = files_written;
        if out
            .files_written
            .iter()
            .any(|w| observed_command_cache(tool_name, &w.path))
        {
            out.content.push(ContentBlock::text(
                "Command cache changes are logged. Checkpoint undo leaves those caches untouched.",
            ));
        }
        // A failed command may still have left changes. Keep its output and
        // journal those observations while signalling partial completion.
        if !out.files_written.is_empty() && out.status == EntryStatus::Error {
            out.is_error = true;
        }
        if !out.files_written.is_empty()
            && !tokio::task::block_in_place(|| {
                self.record_undo_journal_for(
                    client_id,
                    tool_name,
                    pre_cp.as_deref(),
                    &out.files_written,
                )
            })
        {
            return out.journal_failed();
        }
        out
    }
}

// Only command observations of known checkpoint-excluded caches qualify.
// Keep the regular path policy and all digest checks for every other file.
fn observed_command_cache(tool: &str, path: &str) -> bool {
    matches!(tool, "run_command" | "run_safe_command")
        && (path.ends_with(".pyc")
            || path
                .split('/')
                .any(|part| matches!(part, ".pytest_cache" | ".ruff_cache" | ".mypy_cache")))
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
        if let Some(scope) = &self.trial {
            return ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
                .with_server_info(Implementation::new("Code-Companion", env!("CARGO_PKG_VERSION")))
                .with_instructions(format!(
                    "Disposable copy of {} only. Supply this filename to every tool. One pending edit at a time. No original changes or behavior verification.{}",
                    scope.name, if scope.require_operation_key {
                        " Read first. For each new write or undo, echo the latest successful result's _meta code-companion/operation key in request _meta. Keep the original key on retries. Never automatically retry with a fresh key."
                    } else { "" }
                ));
        }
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
        let mut tools = tools_for_profile(self.state.tool_profile_arg);
        if let Some(scope) = &self.trial {
            tools.retain(|tool| scope.allows(&tool.name));
        }
        std::future::ready(Ok(ListToolsResult {
            tools,
            ..Default::default()
        }))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        tools_for_profile(self.state.tool_profile_arg)
            .into_iter()
            .filter(|t| self.trial.as_ref().is_none_or(|s| s.allows(&t.name)))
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

        let origin = self.current_root_for(&client_id);
        let mut call = self.clone();
        call.bound_root = Some(origin.clone());
        call.request_cancel = context.ct;
        let supplied = context.meta.get(crate::trial::OPERATION_KEY);

        let args = request
            .arguments
            .map(Value::Object)
            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        // One attempt spans dispatch, ledger append and the final observation.
        let _guard = match &self.trial {
            Some(scope) => Some(scope.gate.lock().await),
            None => None,
        };
        let attempt = if let Some(scope) = &self.trial {
            match scope.begin(
                &self.state.initial_root,
                &self.session_id,
                &client_id,
                &name,
                &args,
                supplied,
            ) {
                Ok(attempt) => attempt,
                Err(_) => {
                    let message = "Trial history unavailable or full. No operation attempted. Inspect the trial or reset.";
                    let error = CallToolResult::error(vec![ContentBlock::text(message)]);
                    return Ok(CallToolResponse::Complete(error));
                }
            }
        } else {
            None
        };

        let observed = self.observer.as_ref().and_then(|observer| {
            match observer.begin(&origin, &self.session_id, &client_id, &name, &args) {
                Ok(id) => Some((observer, id)),
                Err(_) => {
                    tracing::warn!(
                        "Task observation unavailable. Tool still governed by ordinary policy."
                    );
                    None
                }
            }
        });
        call.operation_id = if let Some(ref a) = attempt {
            Some(a.id.clone())
        } else if let Some((_, ref id)) = observed {
            Some(id.clone())
        } else if self.observer.is_none() {
            Some(uuid::Uuid::new_v4().to_string())
        } else {
            // Observation was requested at launch but failed to record begin;
            // never mint an unrecorded ID that looks observed.
            None
        };
        // Even a cancelled request queued behind the trial gate gets its own
        // attempt. Never let it reach dispatch once its turn arrives.
        let mut outcome = if call.request_cancel.is_cancelled() {
            ToolExecutionOutput::err_text("Cancelled before dispatch.")
        } else if let Some(reason) = attempt.as_ref().and_then(|a| a.refusal.as_ref()) {
            ToolExecutionOutput::blocked_text(reason.clone())
        } else if supplied.is_some()
            && !self.trial.as_ref().is_some_and(|s| s.require_operation_key)
        {
            ToolExecutionOutput::blocked_text("Operation keys require a guarded trial.")
        } else if !ToolProfile::Full.allows_tool(&name) {
            ToolExecutionOutput::err_text(format!("Unknown tool '{name}'."))
        } else if !tool_profile.allows_tool(&name) {
            ToolExecutionOutput::blocked_text(format!(
                "Security Block: Tool '{name}' is not enabled under tool profile '{tool_profile}'."
            ))
        } else if matches!(
            name.as_str(),
            "write_file"
                | "replace_content"
                | "replace_lines"
                | "replace_symbol"
                | "undo_last_edit"
        ) {
            // These handlers do synchronous filesystem and Git work. Hand the
            // runtime worker back while waiting for locks, even with a single
            // worker. Keep the future, trial gate and receipts in this request.
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current()
                    .block_on(call.dispatch_tool(&client_id, &name, args))
            })
        } else {
            call.dispatch_tool(&client_id, &name, args).await
        };

        // Once a mutation has started, finish journaling its effects even if
        // the peer has stopped waiting. Never discard the file receipts.
        if call.request_cancel.is_cancelled() && outcome.status == EntryStatus::Allowed {
            let msg = "Cancellation observed after dispatch. Inspect effects before retrying.";
            outcome.status = EntryStatus::Error;
            outcome.is_error = true;
            outcome.reason = Some(msg.into());
            outcome.content = vec![ContentBlock::text(msg)];
        }
        let (mut final_content, secrets_scrubbed) = Self::scrub_output_content(outcome.content);
        let duration_ms = started.elapsed().as_millis() as u64;
        let mut is_error = outcome.is_error;
        let recorded_writes = outcome.files_written.len();
        let file_success = !is_error && recorded_writes > 0 && outcome.command_argv.is_none();

        let ledger = call.log_entry_for(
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
        if let Err(ref ledger_err) = ledger {
            let (scrubbed_err, _) =
                scrub_secrets(&format!("Activity ledger write failed: {ledger_err}"));
            if file_success {
                final_content.clear();
            }
            if let Some(first_text) = final_content.first().and_then(|b| b.as_text()) {
                let combined = format!("{scrubbed_err}\n\n{}", first_text.text);
                final_content[0] = ContentBlock::text(combined);
            } else {
                final_content.insert(0, ContentBlock::text(scrubbed_err));
            }
            is_error = true;
        }

        if let Some((observer, id)) = observed {
            if observer
                .finish(
                    &id,
                    outcome.status,
                    ledger.as_ref().ok().cloned(),
                    &call.request_cancel,
                )
                .is_err()
            {
                tracing::warn!(
                    "Task observation incomplete. Inspect the task before relying on the result."
                );
            }
        }

        if let (Some(scope), Some(attempt)) = (&self.trial, attempt) {
            if scope
                .finish(
                    &self.state.initial_root,
                    &attempt.id,
                    outcome.status,
                    ledger.ok(),
                    &call.request_cancel,
                )
                .is_err()
            {
                let message = "Trial outcome recording failed. Effects are uncertain. Inspect before retrying.";
                final_content.insert(0, ContentBlock::text(message));
                is_error = true;
            }
        }
        // Some clients display only the first text block and discard MCP metadata.
        if is_error && recorded_writes > 0 {
            let warning = format!("Partial operation. File changes observed: {recorded_writes}. Inspect the files and undo history before retrying.");
            if let Some(first) = final_content.first().and_then(|b| b.as_text()) {
                final_content[0] = ContentBlock::text(format!("{warning}\n\n{}", first.text));
            } else {
                final_content.insert(0, ContentBlock::text(warning));
            }
        }
        let result = if is_error {
            CallToolResult::error(final_content)
        } else {
            CallToolResult::success(final_content)
        };
        let mut result = result;
        if is_error {
            let status = if outcome.status == EntryStatus::Allowed {
                EntryStatus::Error
            } else {
                outcome.status
            };
            result.meta.get_or_insert_with(Default::default).insert(
                "code-companion/completion".into(),
                status.completion(recorded_writes).into(),
            );
        } else {
            if let Some(key) = self
                .trial
                .as_ref()
                .filter(|s| s.require_operation_key)
                .and_then(|s| s.next_operation_key(&self.state.initial_root).ok())
            {
                result
                    .meta
                    .get_or_insert_with(Default::default)
                    .insert(crate::trial::OPERATION_KEY.into(), key.into());
            }
        }
        Ok(CallToolResponse::Complete(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn a_new_authenticated_client_starts_at_the_initial_root_even_on_a_reused_session() {
        let a = tempdir().unwrap();
        let b = tempdir().unwrap();
        let state = SharedServerState::new(ServerRuntimeConfig {
            workspace_root: a.path().to_owned(),
            profile: ProfileArg::ReadOnly,
            tool_profile: ToolProfileArg::Full,
            allow_interpreters: false,
            allow_roots: vec![b.path().to_owned()],
            strict_domains: true,
            allow_domains: vec![],
            allow_localhost: false,
            browser_allow_localhost: false,
            browser_allow_external: false,
            bound_http_port: None,
            allow_network: false,
            unsafe_no_sandbox: false,
        })
        .unwrap();
        let start = state.initial_root.clone();
        let other = state.initial_extra_roots[0].clone();
        let session = RwLock::new(start.clone());
        state.set_active_root_for("client-a", &session, other.clone());
        assert_eq!(state.active_root_for("client-a", &session), other);
        assert_eq!(state.active_root_for("default", &session), start);
        state.set_active_root_for("default", &session, other.clone());
        assert_eq!(state.active_root_for("default", &session), other);
        assert_eq!(state.active_root_for("client-b", &session), start);
    }

    #[test]
    fn screenshot_undo_isolates_workspaces_and_blocks_external_modifications() {
        let ws_a = tempdir().unwrap();
        let ws_b = tempdir().unwrap();
        let hist = ScreenshotUndoHistory::new();

        let shot_a = ws_a.path().join("shots/a.png");
        std::fs::create_dir_all(shot_a.parent().unwrap()).unwrap();
        std::fs::write(&shot_a, b"png-ai-v1").unwrap();
        let ai_sha = sha256_hex(b"png-ai-v1");

        hist.record(ws_a.path(), shot_a.clone(), None, ai_sha);
        assert!(hist.last_was_screenshot(ws_a.path()));
        assert!(!hist.last_was_screenshot(ws_b.path()));
        assert!(hist.contains_target(ws_a.path(), &shot_a));
        assert!(!hist.contains_target(ws_b.path(), &shot_a));

        // Workspace B must NOT see, pop, or modify Workspace A's screenshot entry.
        assert!(hist.undo(ws_b.path(), None).is_none());
        assert!(hist.undo(ws_b.path(), Some(&shot_a)).is_none());
        assert!(shot_a.is_file());
        assert!(hist.contains_target(ws_a.path(), &shot_a));

        // External modification in Workspace A -> conflict refusal, file & entry preserved!
        std::fs::write(&shot_a, b"human-edited-png").unwrap();
        let conflict = hist.undo(ws_a.path(), Some(&shot_a)).expect("entry exists");
        assert!(!conflict.restored);
        assert!(conflict.blocked_by_conflict);
        assert!(conflict.message.contains("modified externally"));
        assert_eq!(std::fs::read(&shot_a).unwrap(), b"human-edited-png");
        assert!(hist.contains_target(ws_a.path(), &shot_a));

        // Restore expected bytes -> undo succeeds and removes entry.
        std::fs::write(&shot_a, b"png-ai-v1").unwrap();
        let ok = hist.undo(ws_a.path(), None).expect("entry still present");
        assert!(ok.restored);
        assert!(!ok.blocked_by_conflict);
        assert!(!shot_a.exists());
        assert!(!hist.contains_target(ws_a.path(), &shot_a));
    }
}
