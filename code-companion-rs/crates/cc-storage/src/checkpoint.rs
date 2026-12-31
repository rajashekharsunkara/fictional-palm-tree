//! Isolated shadow-git checkpoint manager.
//!
//! Stores checkpoints in a bare git repository at `<workspace>/.code-companion/checkpoints.git`
//! with an isolated index at `<workspace>/.code-companion/checkpoints.index`, so `<workspace>/.git`
//! and the user's branches, staged index, and commit history are never touched.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::{
    ensure_state_dir, set_owner_only_permissions, FileLockGuard, StorageError, STATE_DIR_NAME,
};

/// Bare shadow-git repository directory name inside `.code-companion/`.
pub const CHECKPOINTS_GIT_DIR: &str = "checkpoints.git";

/// Isolated git index filename inside `.code-companion/`.
pub const CHECKPOINTS_INDEX_FILE: &str = "checkpoints.index";

/// Cross-process lock filename for shadow-git checkpoints inside `.code-companion/`.
pub const CHECKPOINTS_LOCK_FILE: &str = "checkpoints.lock";

/// Persistent undo journal filename inside `.code-companion/`.
pub const UNDO_JOURNAL_FILE: &str = "undo_journal.json";

/// Cross-process lock filename for the persistent undo journal inside `.code-companion/`.
pub const UNDO_JOURNAL_LOCK_FILE: &str = "undo_journal.json.lock";

const MAX_UNDO_JOURNAL_RECORDS: usize = 500;

/// Patterns written to `checkpoints.git/info/exclude`.
pub const CHECKPOINT_EXCLUDES: &[&str] = &[
    ".git",
    ".code-companion",
    ".venv",
    "venv",
    "node_modules",
    "target",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "dist",
    "build",
    "*.pyc",
];

const EXCLUDED_DIR_NAMES: &[&str] = &[
    ".git",
    ".code-companion",
    ".venv",
    "venv",
    "node_modules",
    "target",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "dist",
    "build",
];

const TOOL_TRAILER_KEY: &str = "Code-Companion-Tool";
const PRE_RESTORE_BACKUP_LABEL: &str = "auto-backup before restore";
const PRE_RESTORE_BACKUP_TOOL: &str = "pre_restore_backup";

/// Metadata describing a single shadow-git checkpoint commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointInfo {
    pub id: String,
    pub short_id: String,
    pub label: String,
    pub tool_name: Option<String>,
    pub timestamp: String,
    pub files_changed: usize,
}

/// Summary of files restored and newly created files removed by [`CheckpointManager::restore_checkpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreSummary {
    pub checkpoint_id: String,
    pub backup_checkpoint_id: Option<String>,
    pub label: String,
    pub restored_files: Vec<String>,
    pub removed_files: Vec<String>,
}

/// Summary of a single-file restore performed by [`CheckpointManager::restore_single_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRestoreSummary {
    pub checkpoint_id: String,
    pub backup_checkpoint_id: Option<String>,
    pub path: String,
    pub existed_in_checkpoint: bool,
    pub restored: bool,
    pub removed: bool,
}

/// Manages persistent shadow-git checkpoints for a workspace.
#[derive(Debug, Clone)]
pub struct CheckpointManager {
    workspace_root: PathBuf,
    state_dir: PathBuf,
    git_dir: PathBuf,
    index_file: PathBuf,
    lock_path: PathBuf,
    lock: Arc<Mutex<()>>,
}

struct TempIndexGuard(PathBuf);

impl Drop for TempIndexGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl CheckpointManager {
    /// Creates a checkpoint manager targeting `workspace_root`.
    ///
    /// Bootstraps `<workspace_root>/.code-companion/` (and its `.gitignore`). The shadow-git bare
    /// repository is initialized lazily on first write.
    pub fn new(workspace_root: impl AsRef<Path>) -> std::io::Result<Self> {
        let workspace_root = workspace_root.as_ref().to_path_buf();
        let state_dir = ensure_state_dir(&workspace_root)?;
        let git_dir = state_dir.join(CHECKPOINTS_GIT_DIR);
        let index_file = state_dir.join(CHECKPOINTS_INDEX_FILE);
        let lock_path = state_dir.join(CHECKPOINTS_LOCK_FILE);

        Ok(Self {
            workspace_root,
            state_dir,
            git_dir,
            index_file,
            lock_path,
            lock: Arc::new(Mutex::new(())),
        })
    }

    /// Returns the workspace root directory.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Returns the bare shadow-git directory (`<workspace>/.code-companion/checkpoints.git`).
    pub fn git_dir(&self) -> &Path {
        &self.git_dir
    }

    /// Returns the isolated index file path (`<workspace>/.code-companion/checkpoints.index`).
    pub fn index_file(&self) -> &Path {
        &self.index_file
    }

    /// Creates a shadow-git checkpoint of the current workspace tree.
    ///
    /// Returns `Ok(None)` when the workspace tree matches `HEAD` (or is empty on the first
    /// checkpoint) and `force` is `false`.
    pub fn create_checkpoint(
        &self,
        label: &str,
        tool_name: Option<&str>,
        force: bool,
    ) -> Result<Option<CheckpointInfo>, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_exclusive(&self.lock_path)?;
        self.create_checkpoint_locked(label, tool_name, force)
    }

    /// Ensures a shadow-git commit exists representing the exact pre-edit workspace tree.
    ///
    /// Under the checkpoint mutex and cross-process `.code-companion/checkpoints.lock`:
    /// - If no `HEAD` exists yet, creates an initial commit with `--allow-empty` so even the
    ///   first edit in an empty workspace has a real pre-edit checkpoint commit.
    /// - Otherwise, if any files changed relative to `HEAD`, commits the current workspace tree.
    /// - Otherwise, returns `HEAD`'s [`CheckpointInfo`].
    pub fn ensure_pre_edit_checkpoint(
        &self,
        label: &str,
        tool_name: Option<&str>,
    ) -> Result<CheckpointInfo, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_exclusive(&self.lock_path)?;
        self.ensure_repo()?;

        self.run_git_checked(&self.index_file, ["add", "-A", "--", "."])?;

        let has_head = self.has_head()?;
        if !has_head {
            let clean_label = sanitize_single_line(label, "checkpoint");
            let mut args: Vec<String> = vec![
                "commit".into(),
                "--allow-empty".into(),
                "-m".into(),
                clean_label,
            ];
            if let Some(tool) = tool_name
                .map(|t| sanitize_single_line(t, ""))
                .filter(|t| !t.is_empty())
            {
                args.push("-m".into());
                args.push(format!("{TOOL_TRAILER_KEY}: {tool}"));
            }
            self.run_git_checked(&self.index_file, args)?;
            return self.read_commit_info("HEAD");
        }

        let diff_out = self.run_git_checked(
            &self.index_file,
            ["diff", "--cached", "--name-only", "-z"],
        )?;
        let changed_files = split_nul(&diff_out.stdout).len();
        if changed_files > 0 {
            let clean_label = sanitize_single_line(label, "checkpoint");
            let mut args: Vec<String> = vec!["commit".into(), "-m".into(), clean_label];
            if let Some(tool) = tool_name
                .map(|t| sanitize_single_line(t, ""))
                .filter(|t| !t.is_empty())
            {
                args.push("-m".into());
                args.push(format!("{TOOL_TRAILER_KEY}: {tool}"));
            }
            self.run_git_checked(&self.index_file, args)?;
        }

        self.read_commit_info("HEAD")
    }

    fn create_checkpoint_locked(
        &self,
        label: &str,
        tool_name: Option<&str>,
        force: bool,
    ) -> Result<Option<CheckpointInfo>, StorageError> {
        self.ensure_repo()?;

        // Stage the live workspace into our isolated index.
        self.run_git_checked(&self.index_file, ["add", "-A", "--", "."])?;

        let has_head = self.has_head()?;
        let changed_files = if has_head {
            let out = self.run_git_checked(
                &self.index_file,
                ["diff", "--cached", "--name-only", "-z"],
            )?;
            split_nul(&out.stdout).len()
        } else {
            let out = self.run_git_checked(&self.index_file, ["ls-files", "-z"])?;
            split_nul(&out.stdout).len()
        };

        if changed_files == 0 && !force {
            return Ok(None);
        }

        let clean_label = sanitize_single_line(label, "checkpoint");
        let mut args: Vec<String> = vec!["commit".into(), "-m".into(), clean_label.clone()];
        if let Some(tool) = tool_name.map(|t| sanitize_single_line(t, "")).filter(|t| !t.is_empty()) {
            args.push("-m".into());
            args.push(format!("{TOOL_TRAILER_KEY}: {tool}"));
        }
        if changed_files == 0 && force {
            args.push("--allow-empty".into());
        }
        self.run_git_checked(&self.index_file, args)?;

        let info = self.read_commit_info("HEAD")?;
        Ok(Some(info))
    }

    /// Lists up to `limit` most recent checkpoints, newest first.
    pub fn list_checkpoints(&self, limit: usize) -> Result<Vec<CheckpointInfo>, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_shared(&self.lock_path)?;
        if limit == 0 || !self.repo_exists() || !self.has_head()? {
            return Ok(Vec::new());
        }

        let format = format!(
            "--format=%x1e%H%x1f%h%x1f%aI%x1f%s%x1f%(trailers:key={TOOL_TRAILER_KEY},valueonly,separator=,)%x1f"
        );
        let limit_arg = limit.to_string();
        let out = self.run_git_checked(
            &self.index_file,
            ["log", "-n", &limit_arg, "--no-color", "--name-only", &format],
        )?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut checkpoints = Vec::new();

        for record in text.split('\x1e') {
            if record.trim().is_empty() {
                continue;
            }
            let parts: Vec<&str> = record.splitn(6, '\x1f').collect();
            if parts.len() < 5 {
                continue;
            }
            let id = parts[0].trim().to_string();
            let short_id = parts[1].trim().to_string();
            let timestamp = parts[2].trim().to_string();
            let label = parts[3].trim().to_string();
            let tool_raw = parts[4].trim();
            let tool_name = if tool_raw.is_empty() {
                None
            } else {
                Some(tool_raw.to_string())
            };
            let files_changed = parts
                .get(5)
                .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
                .unwrap_or(0);

            checkpoints.push(CheckpointInfo {
                id,
                short_id,
                label,
                tool_name,
                timestamp,
                files_changed,
            });
        }

        Ok(checkpoints)
    }

    /// Returns a unified diff between checkpoint `id` and the current live workspace
    /// (including newly created non-excluded untracked files) without mutating history.
    pub fn diff_checkpoint(&self, id: &str) -> Result<String, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_shared(&self.lock_path)?;
        let commit_id = self.resolve_commit_id(id)?;

        let tmp_index = self.temp_index_path("diff");
        let _cleanup = TempIndexGuard(tmp_index.clone());
        let _ = fs::remove_file(&tmp_index);

        self.run_git_checked(&tmp_index, ["add", "-A", "--", "."])?;
        let out = self.run_git_checked(
            &tmp_index,
            ["diff", "--cached", "--no-color", &commit_id],
        )?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Restores tracked files to checkpoint `id` and removes newly created non-excluded
    /// workspace files introduced since `id`, while preserving excluded directories and nested
    /// git repositories. Automatically records a pre-restore backup checkpoint first so manual
    /// edits and untracked human files remain recoverable.
    pub fn restore_checkpoint(&self, id: &str) -> Result<RestoreSummary, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_exclusive(&self.lock_path)?;
        let commit_id = self.resolve_commit_id(id)?;
        let info = self.read_commit_info(&commit_id)?;

        // Snapshot current live workspace state before modifying or deleting anything.
        let backup_checkpoint_id = self
            .create_checkpoint_locked(
                PRE_RESTORE_BACKUP_LABEL,
                Some(PRE_RESTORE_BACKUP_TOOL),
                false,
            )?
            .map(|cp| cp.id);

        // Load the target checkpoint tree into our isolated index without touching HEAD.
        self.run_git_checked(&self.index_file, ["read-tree", &commit_id])?;

        // Find newly created, non-excluded untracked files currently in the workspace.
        let untracked_out = self.run_git_checked(
            &self.index_file,
            ["ls-files", "--others", "--exclude-standard", "-z"],
        )?;
        let mut removed_files = Vec::new();
        let mut parent_dirs_to_prune = BTreeSet::new();
        for rel in split_nul(&untracked_out.stdout) {
            if is_safe_workspace_rel_path(&rel) && !self.is_protected_nested_git_path(&rel) {
                removed_files.push(rel);
            }
        }
        removed_files.sort();

        // Find tracked files in the checkpoint that were modified, deleted, or replaced in workspace.
        let diff_out = self.run_git_checked(
            &self.index_file,
            ["diff", "--name-only", "--no-renames", "-z"],
        )?;
        let mut restored_files: Vec<String> = split_nul(&diff_out.stdout)
            .into_iter()
            .filter(|rel| {
                is_safe_workspace_rel_path(rel) && !self.is_protected_nested_git_path(rel)
            })
            .collect();
        restored_files.sort();

        // Remove newly created files before checkout-index so file/dir type swaps succeed.
        // Never call fs::remove_dir_all; preserve directories and nested git repositories.
        let mut actually_removed = Vec::new();
        for rel in removed_files {
            let full_path = self.workspace_root.join(&rel);
            if let Ok(meta) = fs::symlink_metadata(&full_path) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    continue;
                }
                fs::remove_file(&full_path)?;
                if let Some(parent) = Path::new(&rel).parent() {
                    if !parent.as_os_str().is_empty() {
                        parent_dirs_to_prune.insert(parent.to_path_buf());
                    }
                }
                actually_removed.push(rel);
            }
        }

        // Restore only the non-nested-git files from the target checkpoint index.
        if !restored_files.is_empty() {
            self.checkout_index_paths(&self.index_file, &restored_files)?;
        }

        // Prune directories left empty after removing newly created files (deepest first).
        self.prune_empty_dirs(parent_dirs_to_prune);

        Ok(RestoreSummary {
            checkpoint_id: info.id,
            backup_checkpoint_id,
            label: info.label,
            restored_files,
            removed_files: actually_removed,
        })
    }

    /// Confirm a selected top-level file was actually captured, including its exact bytes.
    pub fn matches_root_file(
        &self,
        id: &str,
        name: &str,
        expected_sha256: &str,
    ) -> Result<bool, StorageError> {
        if name.starts_with(['-', '.'])
            || name.contains(['/', '\\', ':'])
            || !is_safe_workspace_rel_path(name)
        {
            return Err(StorageError::InvalidInput("invalid root filename".into()));
        }
        let commit = self.resolve_commit_id(id)?;
        let blob = format!("{commit}:{name}");
        let output = self.run_git_checked(&self.index_file, ["cat-file", "blob", &blob])?;
        Ok(crate::sha256_hex(&output.stdout) == expected_sha256)
    }

    /// Restores (or removes, if absent in `id`) a single relative file path from checkpoint `id`
    /// without modifying any other file in the workspace. Automatically creates a pre-restore
    /// backup checkpoint first.
    pub fn restore_single_file(
        &self,
        id: &str,
        rel_path: &str,
    ) -> Result<FileRestoreSummary, StorageError> {
        self.restore_single_file_checked(id, rel_path, |_| true)
    }

    /// The caller's earlier check may predate a long wait for the checkpoint lock.
    /// Check again after acquiring it and after preparing the backup and index.
    pub fn restore_single_file_checked(
        &self,
        id: &str,
        rel_path: &str,
        matches: impl Fn(&Path) -> bool,
    ) -> Result<FileRestoreSummary, StorageError> {
        self.restore_file_inner(id, rel_path, None, matches)
    }

    /// Undo only when the pre-edit checkpoint agrees with this journal entry.
    /// A file omitted by Git ignore rules is not evidence of creation.
    pub fn restore_journal_file_checked(
        &self,
        id: &str,
        mutation: &PersistedFileMutation,
        matches: impl Fn(&Path) -> bool,
    ) -> Result<FileRestoreSummary, StorageError> {
        self.restore_file_inner(id, &mutation.path, Some(mutation), matches)
    }

    fn restore_file_inner(
        &self,
        id: &str,
        rel_path: &str,
        mutation: Option<&PersistedFileMutation>,
        matches: impl Fn(&Path) -> bool,
    ) -> Result<FileRestoreSummary, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_exclusive(&self.lock_path)?;
        let commit_id = self.resolve_commit_id(id)?;
        let normalized = normalize_checkpoint_rel_path(rel_path)?;
        if normalized.starts_with('-') || !is_safe_workspace_rel_path(&normalized) {
            return Err(StorageError::InvalidInput(format!(
                "invalid workspace relative path: {rel_path:?}"
            )));
        }
        if self.is_protected_nested_git_path(&normalized) {
            return Err(StorageError::InvalidInput(format!(
                "refusing to modify path inside nested git repository: {normalized:?}"
            )));
        }

        let full_path = self.workspace_root.join(&normalized);
        let validate = || {
            if matches(&full_path) {
                Ok(())
            } else {
                Err(StorageError::InvalidInput(format!(
                    "file changed while preparing undo: {normalized:?}"
                )))
            }
        };
        validate()?;
        let backup_checkpoint_id = self
            .create_checkpoint_locked(
                PRE_RESTORE_BACKUP_LABEL,
                Some(PRE_RESTORE_BACKUP_TOOL),
                false,
            )?
            .map(|cp| cp.id);

        let tmp_index = self.temp_index_path("restore-file");
        let _cleanup = TempIndexGuard(tmp_index.clone());
        let _ = fs::remove_file(&tmp_index);

        self.run_git_checked(&tmp_index, ["read-tree", &commit_id])?;

        let ls_out = self.run_git_checked(&tmp_index, ["ls-files", "-z", "--", &normalized])?;
        let existed_in_checkpoint = split_nul(&ls_out.stdout)
            .into_iter()
            .any(|p| p == normalized);

        if let Some(change) = mutation {
            let agrees = match (existed_in_checkpoint, change.before_sha256.as_deref()) {
                (false, None) => true,
                (true, Some(expected)) => {
                    let object = format!("{commit_id}:{normalized}");
                    let output = self.run_git_checked(&tmp_index, ["cat-file", "blob", &object])?;
                    crate::sha256_hex(&output.stdout) == expected
                }
                _ => false,
            };
            if !agrees {
                return Err(StorageError::InvalidInput(format!(
                    "checkpoint cannot confirm original contents of '{normalized}'. File left untouched."
                )));
            }
        }

        let mut restored = false;
        let mut removed = false;

        if existed_in_checkpoint {
            if let Ok(meta) = fs::symlink_metadata(&full_path) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    return Err(StorageError::InvalidInput(format!(
                        "refusing to overwrite directory with file: {normalized:?}"
                    )));
                }
            }
            let diff_out = self.run_git_checked(
                &tmp_index,
                [
                    "diff",
                    "--name-only",
                    "--no-renames",
                    "-z",
                    "--",
                    &normalized,
                ],
            )?;
            let needs_restore = !split_nul(&diff_out.stdout).is_empty()
                || fs::symlink_metadata(&full_path).is_err();
            if needs_restore {
                validate()?;
                self.checkout_index_paths(&tmp_index, std::slice::from_ref(&normalized))?;
                restored = true;
            }
        } else if let Ok(meta) = fs::symlink_metadata(&full_path) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                return Err(StorageError::InvalidInput(format!(
                    "refusing to remove directory: {normalized:?}"
                )));
            }
            validate()?;
            fs::remove_file(&full_path)?;
            removed = true;
            if let Some(parent) = Path::new(&normalized).parent() {
                if !parent.as_os_str().is_empty() {
                    let mut dirs = BTreeSet::new();
                    dirs.insert(parent.to_path_buf());
                    self.prune_empty_dirs(dirs);
                }
            }
        }

        Ok(FileRestoreSummary {
            checkpoint_id: commit_id,
            backup_checkpoint_id,
            path: normalized,
            existed_in_checkpoint,
            restored,
            removed,
        })
    }

    fn checkout_index_paths(
        &self,
        index_file: &Path,
        paths: &[String],
    ) -> Result<(), StorageError> {
        let git_dir = cc_core::strip_windows_verbatim_prefix(&self.git_dir);
        let work_tree = cc_core::strip_windows_verbatim_prefix(&self.workspace_root);
        let index_arg = cc_core::strip_windows_verbatim_prefix(index_file);
        let mut cmd = self.trusted_git_command()?;
        cmd.arg("--git-dir")
            .arg(&git_dir)
            .arg("--work-tree")
            .arg(&work_tree)
            .args(["checkout-index", "-f", "-z", "--stdin"])
            .current_dir(&work_tree)
            .env("GIT_INDEX_FILE", &index_arg)
            .env("GIT_DIR", &git_dir)
            .env("GIT_WORK_TREE", &work_tree)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            for rel in paths {
                stdin.write_all(rel.as_bytes())?;
                stdin.write_all(&[0])?;
            }
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(StorageError::Git(format_git_error(
                "checkout-index -f -z --stdin",
                &output,
            )));
        }
        Ok(())
    }

    fn prune_empty_dirs(&self, parent_dirs: BTreeSet<PathBuf>) {
        let mut dirs: Vec<PathBuf> = parent_dirs.into_iter().collect();
        dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
        for rel_dir in dirs {
            let mut cur = Some(rel_dir.as_path());
            while let Some(rel) = cur {
                if rel.as_os_str().is_empty()
                    || has_excluded_component(rel)
                    || self.is_in_nested_git_repo(rel)
                {
                    break;
                }
                let abs = self.workspace_root.join(rel);
                match fs::remove_dir(&abs) {
                    Ok(()) => cur = rel.parent(),
                    Err(_) => break,
                }
            }
        }
    }

    /// Returns `true` if `rel` is a directory, contains a `.git` component, or sits inside any
    /// nested git repository (`<subdir>/.git` below `workspace_root`).
    fn is_protected_nested_git_path(&self, rel: &str) -> bool {
        let path = Path::new(rel);
        if path.components().any(|c| match c {
            Component::Normal(name) => name == ".git",
            _ => false,
        }) {
            return true;
        }
        let full = self.workspace_root.join(path);
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                return true;
            }
        }
        self.is_in_nested_git_repo(path)
    }

    fn is_in_nested_git_repo(&self, rel: &Path) -> bool {
        let mut acc = PathBuf::new();
        for comp in rel.components() {
            if let Component::Normal(name) = comp {
                if name == ".git" {
                    return true;
                }
                acc.push(name);
                let marker = self.workspace_root.join(&acc).join(".git");
                if fs::symlink_metadata(&marker).is_ok() {
                    return true;
                }
            }
        }
        false
    }

    fn repo_exists(&self) -> bool {
        self.git_dir.join("HEAD").is_file()
    }

    fn ensure_repo(&self) -> Result<(), StorageError> {
        ensure_state_dir(&self.workspace_root)?;
        let git_dir = cc_core::strip_windows_verbatim_prefix(&self.git_dir);
        if !self.repo_exists() {
            let mut cmd = self.trusted_git_command()?;
            cmd.arg("init").arg("--bare").arg(&git_dir);
            let output = cmd.output()?;
            if !output.status.success() {
                return Err(StorageError::Git(format_git_error("init --bare", &output)));
            }
        }

        let configs = [
            ("user.name", "Code Companion"),
            ("user.email", "checkpoints@code-companion.local"),
            ("core.quotepath", "false"),
            ("core.autocrlf", "false"),
            ("commit.gpgsign", "false"),
            ("gc.auto", "0"),
        ];
        for (key, value) in configs {
            let mut cmd = self.trusted_git_command()?;
            cmd.arg("--git-dir")
                .arg(&git_dir)
                .args(["config", "--local", key, value]);
            let output = cmd.output()?;
            if !output.status.success() {
                return Err(StorageError::Git(format_git_error(
                    &format!("config --local {key}"),
                    &output,
                )));
            }
        }

        let info_dir = self.git_dir.join("info");
        fs::create_dir_all(&info_dir)?;
        let exclude_path = info_dir.join("exclude");
        let mut expected = String::new();
        for pattern in CHECKPOINT_EXCLUDES {
            expected.push_str(pattern);
            expected.push('\n');
        }
        let needs_write = match fs::read_to_string(&exclude_path) {
            Ok(existing) => existing != expected,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Err(err) => return Err(StorageError::Io(err)),
        };
        if needs_write {
            fs::write(&exclude_path, expected)?;
        }

        Ok(())
    }

    fn has_head(&self) -> Result<bool, StorageError> {
        let output = self.run_git(
            &self.index_file,
            ["rev-parse", "--verify", "--quiet", "HEAD"],
        )?;
        Ok(output.status.success())
    }

    fn resolve_commit_id(&self, id: &str) -> Result<String, StorageError> {
        let trimmed = id.trim();
        if trimmed.is_empty() || trimmed.starts_with('-') {
            return Err(StorageError::InvalidInput(format!(
                "invalid checkpoint id: {id:?}"
            )));
        }
        if !self.repo_exists() || !self.has_head()? {
            return Err(StorageError::NotFound(trimmed.to_string()));
        }
        let spec = format!("{trimmed}^{{commit}}");
        let output = self.run_git(&self.index_file, ["rev-parse", "--verify", "--quiet", &spec])?;
        if !output.status.success() {
            return Err(StorageError::NotFound(trimmed.to_string()));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    fn read_commit_info(&self, commit_ref: &str) -> Result<CheckpointInfo, StorageError> {
        let format = format!(
            "--format=%H%x1f%h%x1f%aI%x1f%s%x1f%(trailers:key={TOOL_TRAILER_KEY},valueonly,separator=,)%x1f"
        );
        let out = self.run_git_checked(
            &self.index_file,
            ["show", "--no-patch", "--no-color", &format, commit_ref],
        )?;
        let raw = String::from_utf8_lossy(&out.stdout);
        let parts: Vec<&str> = raw.split('\x1f').collect();
        if parts.len() < 5 {
            return Err(StorageError::Git(format!(
                "unexpected git show format for {commit_ref}"
            )));
        }
        let id = parts[0].trim().to_string();
        let short_id = parts[1].trim().to_string();
        let timestamp = parts[2].trim().to_string();
        let label = parts[3].trim().to_string();
        let tool_raw = parts[4].trim();
        let tool_name = if tool_raw.is_empty() {
            None
        } else {
            Some(tool_raw.to_string())
        };

        let files_out = self.run_git_checked(
            &self.index_file,
            [
                "diff-tree",
                "--no-commit-id",
                "--name-only",
                "-r",
                "--root",
                "-z",
                &id,
            ],
        )?;
        let files_changed = split_nul(&files_out.stdout).len();

        Ok(CheckpointInfo {
            id,
            short_id,
            label,
            tool_name,
            timestamp,
            files_changed,
        })
    }

    fn temp_index_path(&self, purpose: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        self.state_dir.join(format!(
            "checkpoints.{purpose}.{}.{nanos}.index",
            std::process::id()
        ))
    }

    fn trusted_git_command(&self) -> Result<Command, StorageError> {
        let policy = cc_core::WorkspacePolicy::new(self.workspace_root.clone())
            .map_err(|e| StorageError::Git(format!("workspace policy error: {e}")))?;
        let git = cc_core::resolve_trusted_command_binary("git", &policy)
            .map_err(|e| StorageError::Git(format!("trusted git binary unavailable: {e}")))?;
        let hooks_path_arg = format!("core.hooksPath={}", cc_core::null_device_path());
        let mut cmd = Command::new(git);
        cmd.args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            hooks_path_arg.as_str(),
            "-c",
            "protocol.file.allow=never",
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", cc_core::null_device_path())
        .env("GIT_TERMINAL_PROMPT", "0");
        Ok(cmd)
    }

    fn run_git<I, S>(&self, index_file: &Path, args: I) -> Result<Output, StorageError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let git_dir = cc_core::strip_windows_verbatim_prefix(&self.git_dir);
        let work_tree = cc_core::strip_windows_verbatim_prefix(&self.workspace_root);
        let index_arg = cc_core::strip_windows_verbatim_prefix(index_file);
        let mut cmd = self.trusted_git_command()?;
        cmd.arg("--git-dir")
            .arg(&git_dir)
            .arg("--work-tree")
            .arg(&work_tree)
            .args(args)
            .current_dir(&work_tree)
            .env("GIT_INDEX_FILE", &index_arg)
            .env("GIT_DIR", &git_dir)
            .env("GIT_WORK_TREE", &work_tree);
        Ok(cmd.output()?)
    }

    fn run_git_checked<I, S>(&self, index_file: &Path, args: I) -> Result<Output, StorageError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let arg_vec: Vec<std::ffi::OsString> =
            args.into_iter().map(|s| s.as_ref().to_os_string()).collect();
        let output = self.run_git(index_file, &arg_vec)?;
        if !output.status.success() {
            let desc = arg_vec
                .iter()
                .map(|a| a.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            return Err(StorageError::Git(format_git_error(&desc, &output)));
        }
        Ok(output)
    }
}

fn sanitize_single_line(input: &str, fallback: &str) -> String {
    let normalized = input
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect::<String>();
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn format_git_error(args: &str, output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = if !stderr.trim().is_empty() {
        stderr.trim()
    } else {
        stdout.trim()
    };
    format!("git {args} (exit {:?}): {detail}", output.status.code())
}

fn split_nul(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .collect()
}

fn normalize_checkpoint_rel_path(rel_path: &str) -> Result<String, StorageError> {
    if rel_path.contains('\0') {
        return Err(StorageError::InvalidInput(format!(
            "path contains NUL byte: {rel_path:?}"
        )));
    }
    let replaced = rel_path.replace('\\', "/");
    if replaced.starts_with('/') {
        return Err(StorageError::InvalidInput(format!(
            "expected relative path, got: {rel_path:?}"
        )));
    }
    let mut parts = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(StorageError::InvalidInput(format!(
            "empty relative path: {rel_path:?}"
        )));
    }
    Ok(parts.join("/"))
}

fn has_excluded_component(path: &Path) -> bool {
    path.components().any(|comp| match comp {
        Component::Normal(name) => {
            let s = name.to_string_lossy();
            s == STATE_DIR_NAME || EXCLUDED_DIR_NAMES.contains(&s.as_ref())
        }
        _ => false,
    })
}

fn is_safe_workspace_rel_path(rel: &str) -> bool {
    if rel.is_empty() {
        return false;
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return false;
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
            Component::Normal(name) => {
                let s = name.to_string_lossy();
                if s == STATE_DIR_NAME || EXCLUDED_DIR_NAMES.contains(&s.as_ref()) {
                    return false;
                }
            }
            Component::CurDir => {}
        }
    }
    true
}

/// A single file mutation recorded inside [`PersistedEditRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedFileMutation {
    pub path: String,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    #[serde(default)]
    pub undone: bool,
}

/// A persisted AI edit linking mutated file digests to their exact pre-edit shadow-git checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedEditRecord {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undo_operations: Vec<String>,
    pub timestamp: String,
    pub client_id: String,
    pub tool: String,
    pub checkpoint_id: String,
    pub files: Vec<PersistedFileMutation>,
    #[serde(default)]
    pub undone: bool,
}

fn default_undo_journal_version() -> u32 {
    1
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct UndoJournalDisk {
    #[serde(default = "default_undo_journal_version")]
    version: u32,
    #[serde(default)]
    next_id: u64,
    #[serde(default)]
    records: Vec<PersistedEditRecord>,
}

/// Persistent, cross-process file-locked edit journal at `<workspace>/.code-companion/undo_journal.json`.
#[derive(Debug, Clone)]
pub struct UndoJournal {
    workspace_root: PathBuf,
    journal_path: PathBuf,
    lock_path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl UndoJournal {
    /// Opens or initializes the undo journal for `workspace_root`.
    pub fn new(workspace_root: impl AsRef<Path>) -> std::io::Result<Self> {
        let workspace_root = workspace_root.as_ref().to_path_buf();
        let state_dir = ensure_state_dir(&workspace_root)?;
        let journal_path = state_dir.join(UNDO_JOURNAL_FILE);
        let lock_path = state_dir.join(UNDO_JOURNAL_LOCK_FILE);

        Ok(Self {
            workspace_root,
            journal_path,
            lock_path,
            lock: Arc::new(Mutex::new(())),
        })
    }

    /// Returns the workspace root associated with this undo journal.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Returns the path to `undo_journal.json`.
    pub fn path(&self) -> &Path {
        &self.journal_path
    }

    /// Appends a new edit record linking mutated file(s) to their pre-edit `checkpoint_id`.
    pub fn append(
        &self,
        client_id: &str,
        tool: &str,
        checkpoint_id: &str,
        files: Vec<PersistedFileMutation>,
    ) -> Result<PersistedEditRecord, StorageError> {
        self.append_for_operation(None, client_id, tool, checkpoint_id, files)
    }

    /// Appends a new edit record optionally bound to a durable `operation_id`.
    pub fn append_for_operation(
        &self,
        operation_id: Option<&str>,
        client_id: &str,
        tool: &str,
        checkpoint_id: &str,
        files: Vec<PersistedFileMutation>,
    ) -> Result<PersistedEditRecord, StorageError> {
        let normalized_files: Vec<PersistedFileMutation> = files
            .into_iter()
            .filter_map(|mut f| {
                let norm = normalize_journal_rel_path(&f.path);
                if norm.is_empty() {
                    None
                } else {
                    f.path = norm;
                    Some(f)
                }
            })
            .collect();

        if normalized_files.is_empty() {
            return Err(StorageError::InvalidInput(
                "undo journal record must contain at least one file mutation".to_string(),
            ));
        }

        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_exclusive(&self.lock_path)?;

        let mut disk = self.load_unlocked()?;
        if disk.version == 0 {
            disk.version = default_undo_journal_version();
        }
        let max_existing = disk.records.iter().map(|r| r.id).max().unwrap_or(0);
        let id = disk.next_id.max(max_existing + 1).max(1);
        disk.next_id = id + 1;

        let undone = normalized_files.iter().all(|f| f.undone);
        let record = PersistedEditRecord {
            id,
            operation_id: operation_id.map(ToOwned::to_owned),
            undo_operations: Vec::new(),
            timestamp: Utc::now().to_rfc3339(),
            client_id: client_id.to_string(),
            tool: tool.to_string(),
            checkpoint_id: checkpoint_id.to_string(),
            files: normalized_files,
            undone,
        };
        disk.records.push(record.clone());
        if disk.records.len() > MAX_UNDO_JOURNAL_RECORDS {
            let excess = disk.records.len() - MAX_UNDO_JOURNAL_RECORDS;
            disk.records.drain(0..excess);
        }
        self.save_unlocked(&disk)?;
        Ok(record)
    }

    /// Reads all persisted edit records (oldest first).
    pub fn read_records(&self) -> Result<Vec<PersistedEditRecord>, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_shared(&self.lock_path)?;
        Ok(self.load_unlocked()?.records)
    }

    /// Finds the latest un-undone mutation for `rel_path` along with its owning edit record.
    pub fn latest_pending_for_file(
        &self,
        rel_path: &str,
    ) -> Result<Option<(PersistedEditRecord, PersistedFileMutation)>, StorageError> {
        let target = normalize_journal_rel_path(rel_path);
        if target.is_empty() {
            return Ok(None);
        }
        let records = self.read_records()?;
        for record in records.into_iter().rev() {
            if record.undone {
                continue;
            }
            if let Some(file) = record
                .files
                .iter()
                .rev()
                .find(|f| !f.undone && normalize_journal_rel_path(&f.path) == target)
                .cloned()
            {
                return Ok(Some((record, file)));
            }
        }
        Ok(None)
    }

    /// Returns `true` if any journal record (pending or already undone) mentions `rel_path`.
    pub fn has_any_record_for_file(&self, rel_path: &str) -> Result<bool, StorageError> {
        let target = normalize_journal_rel_path(rel_path);
        if target.is_empty() {
            return Ok(false);
        }
        let records = self.read_records()?;
        Ok(records.iter().any(|record| {
            record
                .files
                .iter()
                .any(|f| normalize_journal_rel_path(&f.path) == target)
        }))
    }

    /// Finds the latest edit record that still has at least one un-undone file mutation.
    pub fn latest_pending_record(&self) -> Result<Option<PersistedEditRecord>, StorageError> {
        let records = self.read_records()?;
        Ok(records
            .into_iter()
            .rev()
            .find(|r| !r.undone && r.files.iter().any(|f| !f.undone)))
    }

    /// Marks `rel_path` as undone inside record `record_id`, updating `record.undone` when all
    /// files in that record have been undone.
    pub fn mark_file_undone(
        &self,
        record_id: u64,
        rel_path: &str,
    ) -> Result<bool, StorageError> {
        self.mark_file_undone_for_operation(record_id, rel_path, None)
    }

    /// Marks `rel_path` as undone inside record `record_id`, recording `operation_id` when given.
    pub fn mark_file_undone_for_operation(
        &self,
        record_id: u64,
        rel_path: &str,
        operation_id: Option<&str>,
    ) -> Result<bool, StorageError> {
        let target = normalize_journal_rel_path(rel_path);
        if target.is_empty() {
            return Ok(false);
        }
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_exclusive(&self.lock_path)?;
        let mut disk = self.load_unlocked()?;
        let mut changed = false;
        if let Some(record) = disk.records.iter_mut().find(|r| r.id == record_id) {
            for f in &mut record.files {
                if !f.undone && normalize_journal_rel_path(&f.path) == target {
                    f.undone = true;
                    changed = true;
                }
            }
            if changed {
                record.undone = record.files.iter().all(|f| f.undone);
                if let Some(op) = operation_id {
                    if !record.undo_operations.iter().any(|existing| existing == op) {
                        record.undo_operations.push(op.to_string());
                    }
                }
            }
        }
        if changed {
            self.save_unlocked(&disk)?;
        }
        Ok(changed)
    }

    /// Marks the latest un-undone mutation matching `rel_path` as undone (used to keep the
    /// persistent journal synchronized with in-memory text/screenshot undo).
    pub fn mark_latest_file_undone(&self, rel_path: &str) -> Result<bool, StorageError> {
        self.mark_latest_file_undone_for_operation(rel_path, None)
    }

    /// Marks the latest un-undone mutation matching `rel_path` as undone, recording `operation_id`.
    pub fn mark_latest_file_undone_for_operation(
        &self,
        rel_path: &str,
        operation_id: Option<&str>,
    ) -> Result<bool, StorageError> {
        let target = normalize_journal_rel_path(rel_path);
        if target.is_empty() {
            return Ok(false);
        }
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_exclusive(&self.lock_path)?;
        let mut disk = self.load_unlocked()?;
        let mut changed = false;
        for record in disk.records.iter_mut().rev() {
            if record.undone {
                continue;
            }
            if let Some(file) = record
                .files
                .iter_mut()
                .rev()
                .find(|f| !f.undone && normalize_journal_rel_path(&f.path) == target)
            {
                file.undone = true;
                record.undone = record.files.iter().all(|f| f.undone);
                if let Some(op) = operation_id {
                    if !record.undo_operations.iter().any(|existing| existing == op) {
                        record.undo_operations.push(op.to_string());
                    }
                }
                changed = true;
                break;
            }
        }
        if changed {
            self.save_unlocked(&disk)?;
        }
        Ok(changed)
    }

    /// Marks every file mutation inside `record_id` as undone.
    pub fn mark_record_undone(&self, record_id: u64) -> Result<bool, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_exclusive(&self.lock_path)?;
        let mut disk = self.load_unlocked()?;
        let mut changed = false;
        if let Some(record) = disk.records.iter_mut().find(|r| r.id == record_id) {
            for f in &mut record.files {
                if !f.undone {
                    f.undone = true;
                    changed = true;
                }
            }
            if !record.undone {
                record.undone = true;
                changed = true;
            }
        }
        if changed {
            self.save_unlocked(&disk)?;
        }
        Ok(changed)
    }

    fn load_unlocked(&self) -> Result<UndoJournalDisk, StorageError> {
        let raw = match fs::read_to_string(&self.journal_path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(UndoJournalDisk {
                    version: default_undo_journal_version(),
                    next_id: 1,
                    records: Vec::new(),
                });
            }
            Err(err) => return Err(StorageError::Io(err)),
        };
        if raw.trim().is_empty() {
            return Ok(UndoJournalDisk {
                version: default_undo_journal_version(),
                next_id: 1,
                records: Vec::new(),
            });
        }
        Ok(serde_json::from_str(&raw)?)
    }

    fn save_unlocked(&self, disk: &UndoJournalDisk) -> Result<(), StorageError> {
        if let Some(parent) = self.journal_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = self.journal_path.with_file_name(format!(
            ".{UNDO_JOURNAL_FILE}.tmp.{}.{nanos}",
            std::process::id()
        ));
        let serialized = serde_json::to_string_pretty(disk)?;
        {
            let mut file = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            file.write_all(serialized.as_bytes())?;
            file.flush()?;
            file.sync_data()?;
        }
        let _ = set_owner_only_permissions(&tmp_path);
        if let Err(err) = fs::rename(&tmp_path, &self.journal_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(StorageError::Io(err));
        }
        let _ = set_owner_only_permissions(&self.journal_path);
        #[cfg(unix)]
        if let Some(parent) = self.journal_path.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }
}

fn normalize_journal_rel_path(path: &str) -> String {
    path.replace('\\', "/")
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn journal_restore_requires_matching_pre_edit_bytes_or_confirmed_creation() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join(".gitignore"), "ignored.txt\n").unwrap();
        for path in ["ignored.txt", "kept.txt"] {
            fs::write(root.join(path), "original").unwrap();
        }
        let mgr = CheckpointManager::new(root).unwrap();
        let cp = mgr
            .ensure_pre_edit_checkpoint("before", Some("write_file"))
            .unwrap();
        for (name, before) in [
            ("ignored.txt", Some("original")),
            ("kept.txt", Some("wrong")),
            ("kept.txt", None),
        ] {
            let target = root.join(name);
            fs::write(&target, "current").unwrap();
            let mutation = PersistedFileMutation {
                path: name.into(),
                before_sha256: before.map(|s| crate::sha256_hex(s.as_bytes())),
                after_sha256: Some(crate::sha256_hex(b"current")),
                undone: false,
            };
            let err = mgr
                .restore_journal_file_checked(&cp.id, &mutation, |_| true)
                .unwrap_err();
            assert!(err.to_string().contains("cannot confirm original"), "{err}");
            assert_eq!(fs::read_to_string(target).unwrap(), "current");
        }
    }

    #[test]
    fn works_in_non_git_workspace_and_is_idempotent() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("app.py"), "print('v1')\n").unwrap();

        let mgr = CheckpointManager::new(root).unwrap();
        assert!(mgr.list_checkpoints(10).unwrap().is_empty());

        let cp1 = mgr
            .create_checkpoint("initial", Some("write_file"), false)
            .unwrap()
            .expect("initial checkpoint should be created");
        assert_eq!(cp1.label, "initial");
        assert_eq!(cp1.tool_name.as_deref(), Some("write_file"));
        assert_eq!(cp1.files_changed, 1);

        // No changes -> idempotent None.
        assert!(mgr
            .create_checkpoint("noop", Some("write_file"), false)
            .unwrap()
            .is_none());

        // Forced checkpoint still commits.
        let cp2 = mgr
            .create_checkpoint("forced", Some("run_command"), true)
            .unwrap()
            .expect("forced checkpoint should be created");
        assert_ne!(cp1.id, cp2.id);

        let list = mgr.list_checkpoints(10).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, cp2.id);
        assert_eq!(list[1].id, cp1.id);
        assert_eq!(list[1].tool_name.as_deref(), Some("write_file"));

        // Never created a user .git directory.
        assert!(!root.join(".git").exists());
        assert!(root.join(".code-companion/checkpoints.git").is_dir());
        assert_eq!(
            fs::read_to_string(root.join(".code-companion/.gitignore")).unwrap(),
            "*\n"
        );
    }

    #[test]
    fn diff_and_restore_recover_modified_deleted_and_remove_untracked_while_preserving_excludes() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/main.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();
        fs::write(root.join("delete_me.txt"), "restore me\n").unwrap();

        // Excluded directories that must survive restore.
        fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        fs::write(root.join("node_modules/pkg/index.js"), "keep").unwrap();
        fs::create_dir_all(root.join("target/debug")).unwrap();
        fs::write(root.join("target/debug/bin"), "keep").unwrap();
        fs::create_dir_all(root.join(".venv/lib")).unwrap();
        fs::write(root.join(".venv/lib/mod.py"), "keep").unwrap();
        fs::write(root.join("cache.pyc"), "keep").unwrap();

        let mgr = CheckpointManager::new(root).unwrap();
        let cp = mgr
            .create_checkpoint("before edit", Some("run_command"), false)
            .unwrap()
            .unwrap();

        // Mutate workspace: modify, delete, and add new files (including nested subdir).
        fs::write(root.join("src/main.rs"), "fn main() { println!(\"v2\"); }\n").unwrap();
        fs::remove_file(root.join("delete_me.txt")).unwrap();
        fs::create_dir_all(root.join("new_dir/sub")).unwrap();
        fs::write(root.join("new_dir/sub/temp.txt"), "untracked\n").unwrap();
        fs::write(root.join("extra.txt"), "also untracked\n").unwrap();

        let diff = mgr.diff_checkpoint(&cp.id).unwrap();
        assert!(diff.contains("src/main.rs"));
        assert!(diff.contains("v2"));
        assert!(diff.contains("delete_me.txt"));
        assert!(diff.contains("extra.txt"));
        assert!(!diff.contains("node_modules"));

        let summary = mgr.restore_checkpoint(&cp.id).unwrap();
        assert_eq!(summary.checkpoint_id, cp.id);
        assert_eq!(summary.label, "before edit");
        assert!(summary.restored_files.contains(&"src/main.rs".to_string()));
        assert!(summary.restored_files.contains(&"delete_me.txt".to_string()));
        assert!(summary.removed_files.contains(&"extra.txt".to_string()));
        assert!(summary
            .removed_files
            .contains(&"new_dir/sub/temp.txt".to_string()));

        assert_eq!(
            fs::read_to_string(root.join("src/main.rs")).unwrap(),
            "fn main() { println!(\"v1\"); }\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("delete_me.txt")).unwrap(),
            "restore me\n"
        );
        assert!(!root.join("extra.txt").exists());
        assert!(!root.join("new_dir").exists());

        // Excluded dirs and .pyc files must remain intact.
        assert_eq!(
            fs::read_to_string(root.join("node_modules/pkg/index.js")).unwrap(),
            "keep"
        );
        assert_eq!(
            fs::read_to_string(root.join("target/debug/bin")).unwrap(),
            "keep"
        );
        assert_eq!(
            fs::read_to_string(root.join(".venv/lib/mod.py")).unwrap(),
            "keep"
        );
        assert_eq!(fs::read_to_string(root.join("cache.pyc")).unwrap(), "keep");
    }

    #[test]
    fn never_touches_user_git_repo_index_or_branches() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        let git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "User")
                .env("GIT_AUTHOR_EMAIL", "user@example.com")
                .env("GIT_COMMITTER_NAME", "User")
                .env("GIT_COMMITTER_EMAIL", "user@example.com")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", cc_core::null_device_path())
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };

        git(&["init", "-b", "main"]);
        fs::write(root.join("tracked.txt"), "committed\n").unwrap();
        git(&["add", "tracked.txt"]);
        git(&["commit", "-m", "user commit"]);

        // Stage a user change without committing.
        fs::write(root.join("staged.txt"), "user staged\n").unwrap();
        git(&["add", "staged.txt"]);

        let head_before = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(root)
            .output()
            .unwrap()
            .stdout;
        let status_before = Command::new("git")
            .args(["status", "--porcelain"])
            .current_dir(root)
            .output()
            .unwrap()
            .stdout;
        let index_before = fs::read(root.join(".git/index")).unwrap();

        let mgr = CheckpointManager::new(root).unwrap();
        let cp = mgr
            .create_checkpoint("shadow snap", Some("replace_content"), false)
            .unwrap()
            .unwrap();
        assert_eq!(
            index_before,
            fs::read(root.join(".git/index")).unwrap(),
            "create_checkpoint must not touch user .git/index"
        );
        fs::write(root.join("tracked.txt"), "ai broke it\n").unwrap();
        fs::write(root.join("ai_extra.txt"), "junk\n").unwrap();
        mgr.restore_checkpoint(&cp.id).unwrap();

        let index_after = fs::read(root.join(".git/index")).unwrap();
        let head_after = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(root)
            .output()
            .unwrap()
            .stdout;
        let status_after = Command::new("git")
            .args(["status", "--porcelain"])
            .current_dir(root)
            .output()
            .unwrap()
            .stdout;

        assert_eq!(head_before, head_after);
        assert_eq!(status_before, status_after);
        assert_eq!(
            index_before, index_after,
            "restore_checkpoint must not touch user .git/index"
        );
        assert_eq!(
            fs::read_to_string(root.join("tracked.txt")).unwrap(),
            "committed\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("staged.txt")).unwrap(),
            "user staged\n"
        );
        assert!(!root.join("ai_extra.txt").exists());
    }

    #[test]
    fn rejects_flag_like_and_missing_checkpoint_ids() {
        let dir = tempdir().unwrap();
        let mgr = CheckpointManager::new(dir.path()).unwrap();

        assert!(matches!(
            mgr.diff_checkpoint("--exec=evil"),
            Err(StorageError::InvalidInput(_))
        ));
        assert!(matches!(
            mgr.restore_checkpoint("-n"),
            Err(StorageError::InvalidInput(_))
        ));
        assert!(matches!(
            mgr.restore_checkpoint("deadbeef"),
            Err(StorageError::NotFound(_))
        ));
    }

    #[test]
    fn info_exclude_contains_all_required_patterns() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("a.txt"), "hello").unwrap();
        let mgr = CheckpointManager::new(dir.path()).unwrap();
        mgr.create_checkpoint("init", None, false).unwrap();

        let exclude =
            fs::read_to_string(mgr.git_dir().join("info/exclude")).unwrap();
        for pat in CHECKPOINT_EXCLUDES {
            assert!(
                exclude.lines().any(|l| l == *pat),
                "missing exclude pattern {pat}"
            );
        }
    }

    #[test]
    fn restore_creates_pre_restore_backup_recovering_hand_made_files() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("code.rs"), "fn main() {}\n").unwrap();

        let mgr = CheckpointManager::new(root).unwrap();
        let cp = mgr
            .create_checkpoint("initial", Some("write_file"), false)
            .unwrap()
            .unwrap();

        // Simulate a human adding a precious file and modifying code.rs after checkpoint.
        fs::write(root.join("my_thesis.txt"), "years of research\n").unwrap();
        fs::write(root.join("code.rs"), "fn main() { /* human edit */ }\n").unwrap();

        let summary = mgr.restore_checkpoint(&cp.id).unwrap();
        let backup_id = summary
            .backup_checkpoint_id
            .expect("restore must create an automatic pre-restore backup checkpoint");

        // After restore, workspace matches cp.
        assert!(!root.join("my_thesis.txt").exists());
        assert_eq!(
            fs::read_to_string(root.join("code.rs")).unwrap(),
            "fn main() {}\n"
        );

        // Verify the backup checkpoint preserves the human's file and edit.
        let list = mgr.list_checkpoints(10).unwrap();
        let backup = list.iter().find(|c| c.id == backup_id).unwrap();
        assert_eq!(backup.label, "auto-backup before restore");
        assert_eq!(backup.tool_name.as_deref(), Some("pre_restore_backup"));

        mgr.restore_checkpoint(&backup_id).unwrap();
        assert_eq!(
            fs::read_to_string(root.join("my_thesis.txt")).unwrap(),
            "years of research\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("code.rs")).unwrap(),
            "fn main() { /* human edit */ }\n"
        );
    }

    #[test]
    fn restore_preserves_nested_git_repository() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("app.txt"), "v1\n").unwrap();

        let mgr = CheckpointManager::new(root).unwrap();
        let cp = mgr
            .create_checkpoint("before vendor", Some("write_file"), false)
            .unwrap()
            .unwrap();

        // Create a nested git repository at vendor/lib/.git after cp.
        let vendor = root.join("vendor/lib");
        fs::create_dir_all(&vendor).unwrap();
        let git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(&vendor)
                .env("GIT_AUTHOR_NAME", "Vendor")
                .env("GIT_AUTHOR_EMAIL", "vendor@example.com")
                .env("GIT_COMMITTER_NAME", "Vendor")
                .env("GIT_COMMITTER_EMAIL", "vendor@example.com")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", cc_core::null_device_path())
                .status()
                .unwrap();
            assert!(status.success(), "vendor git {args:?} failed");
        };
        git(&["init", "-b", "main"]);
        fs::write(vendor.join("lib.rs"), "pub fn vendored() {}\n").unwrap();
        git(&["add", "lib.rs"]);
        git(&["commit", "-m", "vendor commit"]);
        fs::write(vendor.join("untracked.rs"), "// keep me\n").unwrap();

        let vendor_head_before = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&vendor)
            .output()
            .unwrap()
            .stdout;

        // Also modify app.txt and add a normal untracked file that SHOULD be cleaned.
        fs::write(root.join("app.txt"), "v2\n").unwrap();
        fs::write(root.join("junk.tmp"), "remove me\n").unwrap();

        let summary = mgr.restore_checkpoint(&cp.id).unwrap();
        assert!(summary.restored_files.contains(&"app.txt".to_string()));
        assert!(summary.removed_files.contains(&"junk.tmp".to_string()));
        assert!(!summary.removed_files.iter().any(|p| p.starts_with("vendor/")));
        assert!(!root.join("junk.tmp").exists());
        assert_eq!(fs::read_to_string(root.join("app.txt")).unwrap(), "v1\n");

        // Nested git repo must be completely intact.
        assert!(vendor.join(".git").is_dir());
        assert_eq!(
            fs::read_to_string(vendor.join("lib.rs")).unwrap(),
            "pub fn vendored() {}\n"
        );
        assert_eq!(
            fs::read_to_string(vendor.join("untracked.rs")).unwrap(),
            "// keep me\n"
        );
        let vendor_head_after = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&vendor)
            .output()
            .unwrap()
            .stdout;
        assert_eq!(vendor_head_before, vendor_head_after);

        // Single-file restore must also refuse paths inside nested git repos.
        assert!(matches!(
            mgr.restore_single_file(&cp.id, "vendor/lib/lib.rs"),
            Err(StorageError::InvalidInput(_))
        ));
    }

    #[test]
    fn restore_single_file_leaves_siblings_untouched_and_removes_new_file() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/a.rs"), "a v1\n").unwrap();
        fs::write(root.join("src/b.rs"), "b v1\n").unwrap();

        let mgr = CheckpointManager::new(root).unwrap();
        let cp = mgr
            .create_checkpoint("base", Some("write_file"), false)
            .unwrap()
            .unwrap();

        fs::write(root.join("src/a.rs"), "a v2\n").unwrap();
        fs::write(root.join("src/b.rs"), "b v2\n").unwrap();
        fs::create_dir_all(root.join("new_pkg")).unwrap();
        fs::write(root.join("new_pkg/gen.rs"), "generated\n").unwrap();

        // Restore only src/a.rs — src/b.rs and new_pkg/gen.rs must stay untouched.
        let s1 = mgr.restore_single_file(&cp.id, "./src\\a.rs").unwrap();
        assert_eq!(s1.checkpoint_id, cp.id);
        assert!(s1.backup_checkpoint_id.is_some());
        assert_eq!(s1.path, "src/a.rs");
        assert!(s1.existed_in_checkpoint);
        assert!(s1.restored);
        assert!(!s1.removed);

        assert_eq!(fs::read_to_string(root.join("src/a.rs")).unwrap(), "a v1\n");
        assert_eq!(fs::read_to_string(root.join("src/b.rs")).unwrap(), "b v2\n");
        assert_eq!(
            fs::read_to_string(root.join("new_pkg/gen.rs")).unwrap(),
            "generated\n"
        );

        // Remove only new_pkg/gen.rs (didn't exist in cp) — src/b.rs must stay v2.
        let s2 = mgr.restore_single_file(&cp.id, "new_pkg/gen.rs").unwrap();
        assert!(!s2.existed_in_checkpoint);
        assert!(!s2.restored);
        assert!(s2.removed);
        assert!(!root.join("new_pkg/gen.rs").exists());
        assert!(!root.join("new_pkg").exists());
        assert_eq!(fs::read_to_string(root.join("src/b.rs")).unwrap(), "b v2\n");
    }

    #[test]
    fn ensure_pre_edit_checkpoint_handles_empty_workspace_and_reuses_unchanged_head() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let mgr = CheckpointManager::new(root).unwrap();

        // Empty workspace still produces a real root commit via --allow-empty.
        let cp_empty = mgr
            .ensure_pre_edit_checkpoint("pre first write", Some("write_file"))
            .unwrap();
        assert!(!cp_empty.id.is_empty());

        // Calling again with no workspace changes returns the same HEAD commit.
        let cp_same = mgr
            .ensure_pre_edit_checkpoint("pre second check", Some("write_file"))
            .unwrap();
        assert_eq!(cp_same.id, cp_empty.id);

        // Create a file -> next ensure_pre_edit_checkpoint creates a new commit.
        fs::write(root.join("first.txt"), "hello\n").unwrap();
        let cp_after = mgr
            .ensure_pre_edit_checkpoint("pre modify", Some("replace_content"))
            .unwrap();
        assert_ne!(cp_after.id, cp_empty.id);

        // Restoring first.txt from cp_empty removes it cleanly!
        let restored = mgr.restore_single_file(&cp_empty.id, "first.txt").unwrap();
        assert!(!restored.existed_in_checkpoint);
        assert!(restored.removed);
        assert!(!root.join("first.txt").exists());
    }

    #[test]
    fn undo_journal_tracks_per_file_undone_and_exact_checkpoints() {
        let dir = tempdir().unwrap();
        let journal = UndoJournal::new(dir.path()).unwrap();

        let rec1 = journal
            .append(
                "client-1",
                "replace_content",
                "cp111",
                vec![PersistedFileMutation {
                    path: "./src\\a.py".into(),
                    before_sha256: Some("aaa1".into()),
                    after_sha256: Some("aaa2".into()),
                    undone: false,
                }],
            )
            .unwrap();
        let rec2 = journal
            .append(
                "client-1",
                "run_command",
                "cp222",
                vec![
                    PersistedFileMutation {
                        path: "src/b.py".into(),
                        before_sha256: Some("bbb1".into()),
                        after_sha256: Some("bbb2".into()),
                        undone: false,
                    },
                    PersistedFileMutation {
                        path: "src/c.py".into(),
                        before_sha256: None,
                        after_sha256: Some("ccc1".into()),
                        undone: false,
                    },
                ],
            )
            .unwrap();

        // Lookup for a.py returns rec1's checkpoint cp111 (not rec2's cp222).
        let (found_rec, found_file) = journal
            .latest_pending_for_file("src/a.py")
            .unwrap()
            .expect("pending a.py");
        assert_eq!(found_rec.id, rec1.id);
        assert_eq!(found_rec.checkpoint_id, "cp111");
        assert_eq!(found_file.after_sha256.as_deref(), Some("aaa2"));

        // Mark only src/b.py undone in multi-file rec2 -> rec2 stays pending for src/c.py!
        assert!(journal.mark_file_undone(rec2.id, "src/b.py").unwrap());
        assert!(journal.latest_pending_for_file("src/b.py").unwrap().is_none());
        assert!(journal.has_any_record_for_file("src/b.py").unwrap());

        let pending_rec = journal.latest_pending_record().unwrap().unwrap();
        assert_eq!(pending_rec.id, rec2.id);
        assert_eq!(
            pending_rec
                .files
                .iter()
                .filter(|f| !f.undone)
                .map(|f| f.path.as_str())
                .collect::<Vec<_>>(),
            vec!["src/c.py"]
        );

        // Marking src/c.py undone completes rec2 so latest_pending_record advances to rec1.
        assert!(journal.mark_latest_file_undone("src/c.py").unwrap());
        let next_pending = journal.latest_pending_record().unwrap().unwrap();
        assert_eq!(next_pending.id, rec1.id);

        assert!(journal.mark_record_undone(rec1.id).unwrap());
        assert!(journal.latest_pending_record().unwrap().is_none());
    }

    #[test]
    fn undo_journal_binds_operation_ids_while_omitting_empty_fields() {
        let dir = tempdir().unwrap();
        let journal = UndoJournal::new(dir.path()).unwrap();

        let legacy = journal
            .append(
                "client-1",
                "write_file",
                "cp1",
                vec![PersistedFileMutation {
                    path: "a.txt".into(),
                    before_sha256: Some("b1".into()),
                    after_sha256: Some("a1".into()),
                    undone: false,
                }],
            )
            .unwrap();
        let raw_legacy = fs::read_to_string(journal.path()).unwrap();
        assert!(!raw_legacy.contains("operation_id"));
        assert!(!raw_legacy.contains("undo_operations"));
        assert_eq!(legacy.operation_id, None);
        assert!(legacy.undo_operations.is_empty());

        let bound = journal
            .append_for_operation(
                Some("op-write-1"),
                "client-1",
                "write_file",
                "cp2",
                vec![PersistedFileMutation {
                    path: "a.txt".into(),
                    before_sha256: Some("a1".into()),
                    after_sha256: Some("a2".into()),
                    undone: false,
                }],
            )
            .unwrap();
        assert_eq!(bound.operation_id.as_deref(), Some("op-write-1"));
        assert!(
            journal
                .mark_file_undone_for_operation(bound.id, "a.txt", Some("op-undo-1"))
                .unwrap()
        );
        let records = journal.read_records().unwrap();
        assert_eq!(records[1].operation_id.as_deref(), Some("op-write-1"));
        assert_eq!(records[1].undo_operations, vec!["op-undo-1"]);
    }
}
