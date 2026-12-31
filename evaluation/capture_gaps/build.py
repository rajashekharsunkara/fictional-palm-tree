"""Compile disposable Stage 1 capture-gap candidate and negative-control binaries in /var/tmp.

NEVER edits, builds, or writes inside `code-companion-rs/`. Every build copies
`code-companion-rs/{Cargo.toml,Cargo.lock,crates}` into a fresh `/var/tmp` temp dir,
clones `code-companion-rs/target/debug/{deps,build,.fingerprint}` with `cp -a --reflink=auto`,
builds offline/locked with `CC=/usr/bin/gcc CXX=/usr/bin/g++`, and deletes all temp dirs on exit.

Modes:
- candidate: Full fix for PRODUCT_PLAN.md §5.3 line 495 (digest classification, pre-edit
  verification & excluded-vs-failed distinction, upfront batch snapshot readability/identity
  verification, truncated/missing journal hardening, durable restart incomplete marking).
- no-digest-guard: Negative control disabling digest capture classification and error-path
  non-empty/non-allowed guards (restores Round-42 digest collection behavior).
- no-preedit-guard: Negative control disabling pre-edit capture refusal, snapshot verification
  before mutation, and excluded-target refusal (restores Round-42 `Option<String>` behavior).
- no-snapshot-verify: Negative control disabling upfront batch-undo snapshot verification,
  0-byte truncated undo_journal rejection, and honest unconfirmed-write undo reporting.
- no-restart-incomplete: Negative control disabling durable operations.json restart
  reconciliation and task/linux.rs restart `incomplete` marking.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
RUST_ROOT = REPO / "code-companion-rs"

MODES = (
    "candidate",
    "no-digest-guard",
    "no-preedit-guard",
    "no-snapshot-verify",
    "no-restart-incomplete",
)


def replace_once(text: str, old: str, new: str, label: str = "") -> str:
    count = text.count(old)
    if count != 1:
        raise ValueError(f"Expected 1 occurrence of {label or old[:60]!r}, found {count}")
    return text.replace(old, new, 1)


def edit_file(path: Path, old: str, new: str, label: str = "") -> None:
    path.write_text(replace_once(path.read_text(), old, new, f"{path.name}: {label or old[:50]}"))


# ---------------------------------------------------------------------------
# Patch 1: cc-storage/src/lib.rs + cc-storage/src/operations.rs
# ---------------------------------------------------------------------------

def patch_storage_lib(crates: Path) -> None:
    shutil.copy2(HERE / "operations.rs", crates / "cc-storage/src/operations.rs")
    lib = crates / "cc-storage/src/lib.rs"
    edit_file(
        lib,
        "pub mod observation;\nmod report;",
        "pub mod observation;\npub mod operations;\nmod report;",
        "export operations module",
    )
    edit_file(
        lib,
        """pub use ledger::{
    diff_workspace_digests, snapshot_workspace_digests, ActivityLedger, ChainVerifyError,
    EntryStatus, FileReadRecord, FileWriteRecord, LedgerEntry, LedgerEntryDraft, ACTIVITY_LOG_FILE,
    GENESIS_HASH, LOGS_DIR_NAME, REPORT_HTML_FILE,
};""",
        """pub use ledger::{
    capture_workspace_digests, diff_workspace_captures, diff_workspace_digests,
    snapshot_workspace_digests, ActivityLedger, CaptureStatus, ChainVerifyError, EntryStatus,
    FileReadRecord, FileWriteRecord, LedgerEntry, LedgerEntryDraft, WorkspaceCaptureDiff,
    WorkspaceDigestCapture, ACTIVITY_LOG_FILE, GENESIS_HASH, LOGS_DIR_NAME, REPORT_HTML_FILE,
};
pub use operations::{
    OperationJournal, OperationRecord, OperationState, SessionLockGuard, OPERATIONS_JOURNAL_FILE,
    OPERATIONS_JOURNAL_LOCK_FILE,
};""",
        "re-export capture and operations types",
    )


# ---------------------------------------------------------------------------
# Patch 2: cc-storage/src/ledger.rs
# ---------------------------------------------------------------------------

CAPTURE_STATUS_AND_DIFF_CODE = r'''
/// Classification of workspace or pre-edit capture coverage.
///
/// An observation gap (`Partial` or `Failed`) must never be interpreted as empty,
/// deleted, unchanged, or safely recoverable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureStatus {
    Complete,
    Partial,
    Failed,
    Excluded,
}

impl CaptureStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Excluded => "excluded",
        }
    }
}

impl fmt::Display for CaptureStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of capturing workspace file digests with explicit failure and exclusion tracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDigestCapture {
    pub status: CaptureStatus,
    pub digests: BTreeMap<String, String>,
    pub failed_paths: Vec<String>,
    pub failed_dirs: Vec<String>,
    pub excluded_paths: Vec<String>,
}

/// Result of comparing two [`WorkspaceDigestCapture`] observations without turning gaps into diffs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceCaptureDiff {
    pub status: CaptureStatus,
    pub files_written: Vec<FileWriteRecord>,
    pub unobserved_paths: Vec<String>,
    pub excluded_paths: Vec<String>,
}

fn format_rel_posix(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn is_internal_metadata_dir(name: &str) -> bool {
    matches!(name, ".git" | ".code-companion")
}

fn walk_capture(root: &Path, dir: &Path, out: &mut WorkspaceDigestCapture) {
    let rel_dir = if dir == root {
        ".".to_string()
    } else {
        format_rel_posix(root, dir)
    };
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => {
            out.failed_dirs.push(rel_dir.clone());
            out.failed_paths.push(rel_dir);
            return;
        }
    };

    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => {
                out.failed_dirs.push(rel_dir.clone());
                out.failed_paths.push(rel_dir.clone());
                continue;
            }
        };
        let path = entry.path();
        let rel = format_rel_posix(root, &path);
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => {
                out.failed_paths.push(rel);
                continue;
            }
        };
        if file_type.is_symlink() {
            out.excluded_paths.push(rel);
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if file_type.is_dir() {
            if is_internal_metadata_dir(name_str.as_ref()) {
                continue;
            }
            if DEFAULT_EXCLUDED_DIRS.contains(&name_str.as_ref()) {
                out.excluded_paths.push(format!("{rel}/"));
                continue;
            }
            walk_capture(root, &path, out);
        } else if file_type.is_file() {
            match sha256_file(&path) {
                Ok(digest) => {
                    out.digests.insert(rel, digest);
                }
                Err(_) => {
                    out.failed_paths.push(rel);
                }
            }
        } else {
            out.excluded_paths.push(rel);
        }
    }
}

/// Captures workspace digests while explicitly distinguishing `Complete`, `Excluded`,
/// `Partial`, and `Failed` coverage. Never substitutes an empty map on root/read errors.
pub fn capture_workspace_digests(root: &Path) -> WorkspaceDigestCapture {
    let mut capture = WorkspaceDigestCapture {
        status: CaptureStatus::Complete,
        digests: BTreeMap::new(),
        failed_paths: Vec::new(),
        failed_dirs: Vec::new(),
        excluded_paths: Vec::new(),
    };
    match fs::symlink_metadata(root) {
        Ok(meta) if meta.is_dir() => {}
        _ => {
            capture.status = CaptureStatus::Failed;
            capture.failed_dirs.push(".".to_string());
            capture.failed_paths.push(".".to_string());
            return capture;
        }
    }
    walk_capture(root, root, &mut capture);
    capture.failed_paths.sort();
    capture.failed_paths.dedup();
    capture.failed_dirs.sort();
    capture.failed_dirs.dedup();
    capture.excluded_paths.sort();
    capture.excluded_paths.dedup();
    capture.status = if capture.failed_paths.is_empty() && capture.failed_dirs.is_empty() {
        if capture.excluded_paths.is_empty() {
            CaptureStatus::Complete
        } else {
            CaptureStatus::Excluded
        }
    } else if capture.digests.is_empty() || capture.failed_dirs.iter().any(|d| d == ".") {
        CaptureStatus::Failed
    } else {
        CaptureStatus::Partial
    };
    capture
}

fn path_covered_by_failure(path: &str, capture: &WorkspaceDigestCapture) -> bool {
    if capture.failed_paths.iter().any(|p| p == path) {
        return true;
    }
    capture.failed_dirs.iter().any(|d| {
        d == "."
            || path == d
            || path
                .strip_prefix(d.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Compares two workspace captures without fabricating creations, deletions, or unchanged
/// verdicts for any path whose before or after observation failed.
pub fn diff_workspace_captures(
    before: &WorkspaceDigestCapture,
    after: &WorkspaceDigestCapture,
) -> WorkspaceCaptureDiff {
    let mut unobserved: BTreeSet<String> = before
        .failed_paths
        .iter()
        .chain(&after.failed_paths)
        .cloned()
        .collect();
    let excluded: BTreeSet<String> = before
        .excluded_paths
        .iter()
        .chain(&after.excluded_paths)
        .cloned()
        .collect();

    let all_paths: BTreeSet<&String> = before.digests.keys().chain(after.digests.keys()).collect();
    let mut changes = Vec::new();
    for path in all_paths {
        if path_covered_by_failure(path, before) || path_covered_by_failure(path, after) {
            unobserved.insert(path.clone());
            continue;
        }
        match (before.digests.get(path), after.digests.get(path)) {
            (None, Some(after_hash)) => changes.push(FileWriteRecord {
                path: path.clone(),
                before_sha256: None,
                after_sha256: Some(after_hash.clone()),
                operation: "create".to_string(),
            }),
            (Some(before_hash), None) => changes.push(FileWriteRecord {
                path: path.clone(),
                before_sha256: Some(before_hash.clone()),
                after_sha256: None,
                operation: "delete".to_string(),
            }),
            (Some(before_hash), Some(after_hash)) if before_hash != after_hash => {
                changes.push(FileWriteRecord {
                    path: path.clone(),
                    before_sha256: Some(before_hash.clone()),
                    after_sha256: Some(after_hash.clone()),
                    operation: "modify".to_string(),
                });
            }
            _ => {}
        }
    }

    let status = if before.status == CaptureStatus::Failed || after.status == CaptureStatus::Failed
    {
        CaptureStatus::Failed
    } else if before.status == CaptureStatus::Partial
        || after.status == CaptureStatus::Partial
        || !unobserved.is_empty()
    {
        CaptureStatus::Partial
    } else if before.status == CaptureStatus::Excluded
        || after.status == CaptureStatus::Excluded
        || !excluded.is_empty()
    {
        CaptureStatus::Excluded
    } else {
        CaptureStatus::Complete
    };

    WorkspaceCaptureDiff {
        status,
        files_written: changes,
        unobserved_paths: unobserved.into_iter().collect(),
        excluded_paths: excluded.into_iter().collect(),
    }
}
'''

LEDGER_UNIT_TESTS = r'''
    #[test]
    fn capture_distinguishes_complete_excluded_partial_and_failed_without_fabricating_deletes() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("clean.txt"), "v1").unwrap();

        let clean = capture_workspace_digests(root);
        assert_eq!(clean.status, CaptureStatus::Complete);
        assert_eq!(clean.digests.len(), 1);

        fs::create_dir_all(root.join("dist")).unwrap();
        fs::write(root.join("dist/out.js"), "bundle").unwrap();
        let excl = capture_workspace_digests(root);
        assert_eq!(excl.status, CaptureStatus::Excluded);
        assert!(excl.excluded_paths.iter().any(|p| p == "dist/"));

        let missing_root = root.join("does-not-exist");
        let failed = capture_workspace_digests(&missing_root);
        assert_eq!(failed.status, CaptureStatus::Failed);
        assert!(snapshot_workspace_digests(&missing_root).is_err());

        // Simulated after-capture read failure on a pre-existing file must NEVER emit "delete".
        let mut after_gap = clean.clone();
        after_gap.digests.remove("clean.txt");
        after_gap.failed_paths.push("clean.txt".into());
        after_gap.status = CaptureStatus::Failed;
        let diff = diff_workspace_captures(&clean, &after_gap);
        assert_eq!(diff.status, CaptureStatus::Failed);
        assert!(diff.files_written.is_empty(), "must not fabricate deletion");
        assert!(diff.unobserved_paths.iter().any(|p| p == "clean.txt"));
    }
'''


def patch_ledger(crates: Path, mode: str) -> None:
    ledger = crates / "cc-storage/src/ledger.rs"
    # Add has_unconfirmed_file_write helper right after was_file_written_by_ai
    edit_file(
        ledger,
        """    pub fn was_file_written_by_ai(&self, rel_path: &str) -> Result<bool, StorageError> {
        let target = normalize_rel_path(rel_path);
        if target.is_empty() {
            return Ok(false);
        }
        let entries = self.read_entries()?;
        Ok(entries.iter().any(|entry| {
            entry.status == EntryStatus::Allowed
                && entry
                    .files_written
                    .iter()
                    .any(|w| normalize_rel_path(&w.path) == target)
        }))
    }""",
        """    pub fn was_file_written_by_ai(&self, rel_path: &str) -> Result<bool, StorageError> {
        let target = normalize_rel_path(rel_path);
        if target.is_empty() {
            return Ok(false);
        }
        let entries = self.read_entries()?;
        Ok(entries.iter().any(|entry| {
            entry.status == EntryStatus::Allowed
                && entry
                    .files_written
                    .iter()
                    .any(|w| normalize_rel_path(&w.path) == target)
        }))
    }

    /// Returns `true` if any `Error` ledger entry recorded an observed disk mutation on `rel_path`
    /// (for example when a file edit succeeded on disk but undo journal append failed).
    pub fn has_unconfirmed_file_write(&self, rel_path: &str) -> Result<bool, StorageError> {
        let target = normalize_rel_path(rel_path);
        if target.is_empty() {
            return Ok(false);
        }
        let entries = self.read_entries()?;
        Ok(entries.iter().any(|entry| {
            entry.status == EntryStatus::Error
                && entry.files_written.iter().any(|w| {
                    normalize_rel_path(&w.path) == target
                        && (w.before_sha256.is_some() || w.after_sha256.is_some())
                })
        }))
    }""",
        "add has_unconfirmed_file_write",
    )

    # Fix snapshot_workspace_digests to never silently return empty map when root is missing
    if mode != "no-digest-guard":
        edit_file(
            ledger,
            """pub fn snapshot_workspace_digests(root: &Path) -> io::Result<BTreeMap<String, String>> {
    let mut digests = BTreeMap::new();
    walk_digests(root, root, &mut digests)?;
    Ok(digests)
}

fn walk_digests(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, String>,
) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };""",
            """pub fn snapshot_workspace_digests(root: &Path) -> io::Result<BTreeMap<String, String>> {
    let meta = fs::symlink_metadata(root)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "workspace root is not a directory",
        ));
    }
    let mut digests = BTreeMap::new();
    walk_digests(root, root, &mut digests)?;
    Ok(digests)
}

fn walk_digests(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, String>,
) -> io::Result<()> {
    let entries = fs::read_dir(dir)?;""",
            "strict snapshot_workspace_digests",
        )

    # Add CaptureStatus, WorkspaceDigestCapture, capture_workspace_digests, diff_workspace_captures
    edit_file(
        ledger,
        "/// Walks `root` and computes SHA-256 digests for every regular file, keyed by POSIX relative path.",
        CAPTURE_STATUS_AND_DIFF_CODE
        + "\n/// Walks `root` and computes SHA-256 digests for every regular file, keyed by POSIX relative path.",
        "insert capture_workspace_digests",
    )

    if mode == "candidate":
        edit_file(
            ledger,
            "    #[test]\n    fn empty_ledger_verifies_as_zero() {",
            LEDGER_UNIT_TESTS + "\n    #[test]\n    fn empty_ledger_verifies_as_zero() {",
            "add ledger unit test",
        )


# ---------------------------------------------------------------------------
# Patch 3: cc-storage/src/checkpoint.rs
# ---------------------------------------------------------------------------

CHECKPOINT_VERIFY_METHODS = r'''
    /// Returns `true` if `rel_path` is excluded from shadow-git checkpoints by built-in
    /// exclude rules, nested-git protection, or workspace `.gitignore`.
    pub fn is_path_excluded(&self, rel_path: &str) -> Result<bool, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_shared(&self.lock_path)?;
        self.is_path_excluded_locked(rel_path)
    }

    fn is_path_excluded_locked(&self, rel_path: &str) -> Result<bool, StorageError> {
        let normalized = normalize_checkpoint_rel_path(rel_path)?;
        if normalized.starts_with('-') || !is_safe_workspace_rel_path(&normalized) {
            return Ok(true);
        }
        if normalized.ends_with(".pyc") || self.is_protected_nested_git_path(&normalized) {
            return Ok(true);
        }
        if !self.repo_exists() {
            return Ok(false);
        }
        let output = self.run_git(
            &self.index_file,
            ["check-ignore", "--quiet", "--no-index", "--", &normalized],
        )?;
        match output.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(StorageError::Git(format_git_error(
                "check-ignore --quiet --no-index",
                &output,
            ))),
        }
    }

    /// Verifies that checkpoint `id` resolves to a readable commit and tree object.
    pub fn verify_checkpoint_tree_readable(&self, id: &str) -> Result<String, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_shared(&self.lock_path)?;
        self.verify_checkpoint_tree_readable_locked(id)
    }

    fn verify_checkpoint_tree_readable_locked(&self, id: &str) -> Result<String, StorageError> {
        let commit_id = self.resolve_commit_id(id)?;
        let tree_spec = format!("{commit_id}^{{tree}}");
        let out = self.run_git_checked(&self.index_file, ["cat-file", "-t", &tree_spec])?;
        if String::from_utf8_lossy(&out.stdout).trim() != "tree" {
            return Err(StorageError::Git(format!(
                "checkpoint {commit_id} tree object is unreadable"
            )));
        }
        Ok(commit_id)
    }

    /// Verifies snapshot readability and exact pre-edit byte identity for `rel_path` in
    /// checkpoint `id` BEFORE mutating live files or promising recovery.
    ///
    /// Returns:
    /// - `Ok(CaptureStatus::Complete)` when the commit/tree are readable and either the blob
    ///   is readable and its SHA-256 matches `Some(expected)`, or the path is genuinely absent
    ///   and not excluded when `expected` is `None`.
    /// - `Ok(CaptureStatus::Excluded)` when the path is excluded from shadow-git capture.
    /// - `Err(_)` when the checkpoint, tree, or blob is missing, unreadable, corrupt, or
    ///   disagrees with `expected_before_sha256`.
    pub fn verify_snapshot_entry(
        &self,
        id: &str,
        rel_path: &str,
        expected_before_sha256: Option<&str>,
    ) -> Result<crate::CaptureStatus, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_shared(&self.lock_path)?;
        self.verify_snapshot_entry_locked(id, rel_path, expected_before_sha256)
    }

    fn verify_snapshot_entry_locked(
        &self,
        id: &str,
        rel_path: &str,
        expected_before_sha256: Option<&str>,
    ) -> Result<crate::CaptureStatus, StorageError> {
        let commit_id = self.verify_checkpoint_tree_readable_locked(id)?;
        let normalized = normalize_checkpoint_rel_path(rel_path)?;
        if normalized.starts_with('-') {
            return Err(StorageError::InvalidInput(format!(
                "invalid workspace relative path: {rel_path:?}"
            )));
        }

        let tmp_index = self.temp_index_path("verify");
        let _cleanup = TempIndexGuard(tmp_index.clone());
        let _ = fs::remove_file(&tmp_index);
        self.run_git_checked(&tmp_index, ["read-tree", &commit_id])?;
        let ls_out = self.run_git_checked(&tmp_index, ["ls-files", "-z", "--", &normalized])?;
        let existed_in_checkpoint = split_nul(&ls_out.stdout)
            .into_iter()
            .any(|p| p == normalized);

        match (existed_in_checkpoint, expected_before_sha256) {
            (true, Some(expected)) => {
                let object = format!("{commit_id}:{normalized}");
                let output = self.run_git_checked(&tmp_index, ["cat-file", "blob", &object])?;
                let actual = crate::sha256_hex(&output.stdout);
                if actual != expected {
                    return Err(StorageError::InvalidInput(format!(
                        "snapshot identity mismatch for '{normalized}': checkpoint blob does not match expected pre-edit digest"
                    )));
                }
                Ok(crate::CaptureStatus::Complete)
            }
            (false, Some(_)) => {
                if self.is_path_excluded_locked(&normalized)? {
                    Ok(crate::CaptureStatus::Excluded)
                } else {
                    Err(StorageError::InvalidInput(format!(
                        "snapshot unreadable or missing pre-edit entry for '{normalized}'"
                    )))
                }
            }
            (false, None) => {
                if self.is_path_excluded_locked(&normalized)? {
                    Ok(crate::CaptureStatus::Excluded)
                } else {
                    Ok(crate::CaptureStatus::Complete)
                }
            }
            (true, None) => Err(StorageError::InvalidInput(format!(
                "snapshot identity mismatch for '{normalized}': path unexpectedly exists in checkpoint"
            ))),
        }
    }

    /// Creates/ensures a pre-edit checkpoint and immediately verifies snapshot readability and
    /// identity for `rel_path` under the same checkpoint lock before any live mutation occurs.
    pub fn ensure_and_verify_pre_edit_checkpoint(
        &self,
        label: &str,
        tool_name: Option<&str>,
        rel_path: &str,
        expected_before_sha256: Option<&str>,
    ) -> Result<(CheckpointInfo, crate::CaptureStatus), StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_exclusive(&self.lock_path)?;
        self.ensure_repo()?;

        self.run_git_checked(&self.index_file, ["add", "-A", "--", "."])?;

        let has_head = self.has_head()?;
        let info = if !has_head {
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
            self.read_commit_info("HEAD")?
        } else {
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
            self.read_commit_info("HEAD")?
        };

        let status =
            self.verify_snapshot_entry_locked(&info.id, rel_path, expected_before_sha256)?;
        Ok((info, status))
    }
'''

CHECKPOINT_UNIT_TESTS = r'''
    #[test]
    fn verify_snapshot_entry_detects_corrupt_blob_and_distinguishes_excluded() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join(".gitignore"), "ignored.txt\n").unwrap();
        fs::write(root.join("ignored.txt"), "secret-ignored").unwrap();
        fs::write(root.join("tracked.txt"), "hello-v1").unwrap();

        let mgr = CheckpointManager::new(root).unwrap();
        let before_tracked = crate::sha256_hex(b"hello-v1");
        let before_ignored = crate::sha256_hex(b"secret-ignored");

        let (cp, status_tracked) = mgr
            .ensure_and_verify_pre_edit_checkpoint(
                "pre write",
                Some("write_file"),
                "tracked.txt",
                Some(&before_tracked),
            )
            .unwrap();
        assert_eq!(status_tracked, crate::CaptureStatus::Complete);

        let status_ignored = mgr
            .verify_snapshot_entry(&cp.id, "ignored.txt", Some(&before_ignored))
            .unwrap();
        assert_eq!(status_ignored, crate::CaptureStatus::Excluded);

        // Corrupt tracked.txt's blob object under checkpoints.git/objects
        let rev = mgr
            .run_git_checked(&mgr.index_file, ["rev-parse", &format!("{}:tracked.txt", cp.id)])
            .unwrap();
        let oid = String::from_utf8_lossy(&rev.stdout).trim().to_string();
        let obj_path = mgr.git_dir().join("objects").join(&oid[..2]).join(&oid[2..]);
        let mut perms = fs::metadata(&obj_path).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o644);
            fs::set_permissions(&obj_path, perms).unwrap();
        }
        fs::write(&obj_path, b"corrupt-zlib-bytes").unwrap();

        // Re-running pre-edit verification must catch the corrupt blob even though HEAD is unchanged!
        let err = mgr
            .ensure_and_verify_pre_edit_checkpoint(
                "pre write 2",
                Some("write_file"),
                "tracked.txt",
                Some(&before_tracked),
            )
            .unwrap_err();
        assert!(
            matches!(err, StorageError::Git(_) | StorageError::InvalidInput(_)),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn zero_byte_undo_journal_fails_closed_instead_of_empty() {
        let dir = tempdir().unwrap();
        let journal = UndoJournal::new(dir.path()).unwrap();
        fs::write(journal.path(), b"").unwrap();
        let err = journal.read_records().unwrap_err();
        assert!(err.to_string().contains("empty or truncated"), "{err}");
    }
'''


def patch_checkpoint(crates: Path, mode: str) -> None:
    cp = crates / "cc-storage/src/checkpoint.rs"
    edit_file(
        cp,
        "    /// Confirm a selected top-level file was actually captured, including its exact bytes.",
        CHECKPOINT_VERIFY_METHODS
        + "\n    /// Confirm a selected top-level file was actually captured, including its exact bytes.",
        "add snapshot verification methods",
    )

    if mode != "no-snapshot-verify":
        edit_file(
            cp,
            """        if raw.trim().is_empty() {
            return Ok(UndoJournalDisk {
                version: default_undo_journal_version(),
                next_id: 1,
                records: Vec::new(),
            });
        }""",
            """        if raw.trim().is_empty() {
            return Err(StorageError::InvalidInput(
                "undo journal is empty or truncated; cannot assume empty history".to_string(),
            ));
        }""",
            "reject 0-byte truncated undo_journal.json",
        )

    if mode == "candidate":
        edit_file(
            cp,
            "    #[test]\n    fn journal_restore_requires_matching_pre_edit_bytes_or_confirmed_creation() {",
            CHECKPOINT_UNIT_TESTS
            + "\n    #[test]\n    fn journal_restore_requires_matching_pre_edit_bytes_or_confirmed_creation() {",
            "add checkpoint unit tests",
        )


# ---------------------------------------------------------------------------
# Patch 4: cc-cli/src/server.rs
# ---------------------------------------------------------------------------

def patch_server(crates: Path, mode: str) -> None:
    srv = crates / "cc-cli/src/server.rs"

    # 1. Imports from cc_storage
    edit_file(
        srv,
        """use cc_storage::{
    diff_workspace_digests, sha256_hex, snapshot_workspace_digests, ActivityLedger,
    CheckpointManager, EntryStatus, FileReadRecord, FileWriteRecord, LedgerEntryDraft,
    PersistedFileMutation, UndoJournal,
};""",
        """#[allow(unused_imports)]
use cc_storage::{
    capture_workspace_digests, diff_workspace_captures, diff_workspace_digests, sha256_hex,
    snapshot_workspace_digests, ActivityLedger, CaptureStatus, CheckpointManager, EntryStatus,
    FileReadRecord, FileWriteRecord, LedgerEntryDraft, OperationJournal, OperationState,
    PersistedFileMutation, SessionLockGuard, UndoJournal,
};""",
        "update cc_storage imports",
    )

    # 2. Add capture_status and capture_recoverable fields to ToolExecutionOutput
    edit_file(
        srv,
        """pub struct ToolExecutionOutput {
    pub content: Vec<ContentBlock>,
    pub is_error: bool,
    pub status: EntryStatus,
    pub reason: Option<String>,
    pub files_read: Vec<FileReadRecord>,
    pub files_written: Vec<FileWriteRecord>,
    pub command_argv: Option<Vec<String>>,
    pub egress_url: Option<String>,
}""",
        """pub struct ToolExecutionOutput {
    pub content: Vec<ContentBlock>,
    pub is_error: bool,
    pub status: EntryStatus,
    pub reason: Option<String>,
    pub files_read: Vec<FileReadRecord>,
    pub files_written: Vec<FileWriteRecord>,
    pub command_argv: Option<Vec<String>>,
    pub egress_url: Option<String>,
    pub capture_status: Option<CaptureStatus>,
    pub capture_recoverable: Option<bool>,
}""",
        "add capture fields to ToolExecutionOutput",
    )

    # Update constructors of ToolExecutionOutput
    edit_file(
        srv,
        """        self.is_error = true;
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
    }""",
        """        self.is_error = true;
        self.status = EntryStatus::Error;
        self.capture_recoverable = Some(false);
        self
    }

    #[allow(dead_code)]
    fn with_capture(mut self, status: CaptureStatus, recoverable: bool) -> Self {
        self.capture_status = Some(status);
        self.capture_recoverable = Some(recoverable);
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
            capture_status: None,
            capture_recoverable: None,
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
            capture_status: None,
            capture_recoverable: None,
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
            capture_status: None,
            capture_recoverable: None,
        }
    }""",
        "update ToolExecutionOutput constructors",
    )

    # Also initialize capture_status/capture_recoverable on the literal struct in inspect_browser_page
    edit_file(
        srv,
        """                let out = ToolExecutionOutput {
                    content,
                    is_error: false,
                    status: EntryStatus::Allowed,
                    reason: None,
                    files_read: Vec::new(),
                    files_written,
                    command_argv: None,
                    egress_url,
                };""",
        """                let out = ToolExecutionOutput {
                    content,
                    is_error: false,
                    status: EntryStatus::Allowed,
                    reason: None,
                    files_read: Vec::new(),
                    files_written,
                    command_argv: None,
                    egress_url,
                    capture_status: pre_cp.as_ref().map(|_| CaptureStatus::Complete),
                    capture_recoverable: pre_cp.as_ref().map(|_| true),
                };""",
        "initialize capture fields on inspect_browser_page output",
    )

    # 3. WorkspaceHandle + SharedServerState operations journal + restart reconciliation
    reconcile_on_open = (
        ""
        if mode == "no-restart-incomplete"
        else """        if let Err(e) = operations.reconcile_on_restart(None) {
            tracing::warn!(
                root = %root.display(),
                error = %e,
                "Failed to reconcile interrupted operations on workspace attach"
            );
        }"""
    )

    edit_file(
        srv,
        """pub struct WorkspaceHandle {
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
}""",
        f"""pub struct WorkspaceHandle {{
    pub ledger: ActivityLedger,
    pub checkpoints: CheckpointManager,
    pub undo_journal: UndoJournal,
    pub operations: OperationJournal,
}}

impl WorkspaceHandle {{
    pub fn open(root: &Path) -> anyhow::Result<Self> {{
        if let Err(e) = cc_verify::ensure_baseline_recorded(root) {{
            tracing::warn!(
                root = %root.display(),
                error = %e,
                "Failed to record baseline commit on workspace attach"
            );
        }}
        let operations = OperationJournal::new(root)?;
{reconcile_on_open}
        Ok(Self {{
            ledger: ActivityLedger::new(root)?,
            checkpoints: CheckpointManager::new(root)?,
            undo_journal: UndoJournal::new(root)?,
            operations,
        }})
    }}
}}""",
        "add OperationJournal to WorkspaceHandle",
    )

    edit_file(
        srv,
        """    pub client_undos: RwLock<BTreeMap<String, UndoHistory>>,
    pub client_screenshot_undos: RwLock<BTreeMap<String, ScreenshotUndoHistory>>,
}""",
        """    pub client_undos: RwLock<BTreeMap<String, UndoHistory>>,
    pub client_screenshot_undos: RwLock<BTreeMap<String, ScreenshotUndoHistory>>,
    pub op_session_locks: RwLock<BTreeMap<(PathBuf, String), Arc<SessionLockGuard>>>,
}""",
        "add op_session_locks to SharedServerState",
    )

    edit_file(
        srv,
        """            client_undos: RwLock::new(BTreeMap::new()),
            client_screenshot_undos: RwLock::new(BTreeMap::new()),
        })""",
        """            client_undos: RwLock::new(BTreeMap::new()),
            client_screenshot_undos: RwLock::new(BTreeMap::new()),
            op_session_locks: RwLock::new(BTreeMap::new()),
        })""",
        "initialize op_session_locks",
    )

    # 4. Pre-edit capture helpers on CodeCompanionServer
    preedit_helpers = r'''
    #[allow(dead_code)]
    fn capture_verified_pre_edit_for(
        &self,
        client_id: &str,
        root: &Path,
        target: &Path,
        label: &str,
        tool_name: &str,
    ) -> Result<(String, CaptureStatus), Box<ToolExecutionOutput>> {
        let rel = Self::make_display_rel(root, target);
        // Let the editor report normal directory/non-file I/O errors cleanly.
        let expected_before = match std::fs::symlink_metadata(target) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                return Err(Box::new(
                    ToolExecutionOutput::err_text(format!(
                        "Error: target path '{rel}' is a directory."
                    ))
                    .with_capture(CaptureStatus::Failed, false),
                ));
            }
            Ok(meta) if meta.is_symlink() => {
                return Err(Box::new(
                    ToolExecutionOutput::err_text(format!(
                        "Error: Pre-edit capture excluded symlink '{rel}'; recovery cannot be verified or promised. No change attempted."
                    ))
                    .with_capture(CaptureStatus::Excluded, false),
                ));
            }
            Ok(meta) if meta.is_file() => match cc_storage::sha256_file(target) {
                Ok(hash) => Some(hash),
                Err(e) => {
                    return Err(Box::new(
                        ToolExecutionOutput::err_text(format!(
                            "Error: Pre-edit capture failed reading '{rel}' ({e}). Refusing to mutate without a verified snapshot."
                        ))
                        .with_capture(CaptureStatus::Failed, false),
                    ));
                }
            },
            Ok(_) => {
                return Err(Box::new(
                    ToolExecutionOutput::err_text(format!(
                        "Error: Pre-edit capture excluded non-regular path '{rel}'; recovery cannot be verified or promised. No change attempted."
                    ))
                    .with_capture(CaptureStatus::Excluded, false),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(Box::new(
                    ToolExecutionOutput::err_text(format!(
                        "Error: Pre-edit capture failed inspecting '{rel}' ({e}). Refusing to mutate without a verified snapshot."
                    ))
                    .with_capture(CaptureStatus::Failed, false),
                ));
            }
        };

        let handle = self.current_handle_result_for(client_id).map_err(|e| {
            Box::new(
                ToolExecutionOutput::err_text(format!(
                    "Error: Pre-edit capture failed ({e}). Refusing to mutate '{rel}' without a verified snapshot."
                ))
                .with_capture(CaptureStatus::Failed, false),
            )
        })?;

        match handle.checkpoints.ensure_and_verify_pre_edit_checkpoint(
            label,
            Some(tool_name),
            &rel,
            expected_before.as_deref(),
        ) {
            Ok((info, CaptureStatus::Complete)) => Ok((info.id, CaptureStatus::Complete)),
            Ok((_, CaptureStatus::Excluded)) => Err(Box::new(
                ToolExecutionOutput::err_text(format!(
                    "Error: Pre-edit capture excluded '{rel}' from shadow-git checkpoints; recovery cannot be verified or promised. No change attempted."
                ))
                .with_capture(CaptureStatus::Excluded, false),
            )),
            Ok((_, other)) => Err(Box::new(
                ToolExecutionOutput::err_text(format!(
                    "Error: Pre-edit capture incomplete ({other}) for '{rel}'. Refusing to mutate without a verified snapshot."
                ))
                .with_capture(other, false),
            )),
            Err(e) => Err(Box::new(
                ToolExecutionOutput::err_text(format!(
                    "Error: Pre-edit capture failed ({e}). Refusing to mutate '{rel}' without a verified recoverable snapshot."
                ))
                .with_capture(CaptureStatus::Failed, false),
            )),
        }
    }

    #[allow(dead_code)]
    fn capture_verified_command_checkpoint_for(
        &self,
        client_id: &str,
        label: &str,
        tool_name: &str,
    ) -> Result<String, Box<ToolExecutionOutput>> {
        let handle = self.current_handle_result_for(client_id).map_err(|e| {
            Box::new(
                ToolExecutionOutput::err_text(format!(
                    "Error: Pre-edit capture failed ({e}). Refusing to execute writable command without a verified pre-edit checkpoint."
                ))
                .with_capture(CaptureStatus::Failed, false),
            )
        })?;
        let info = handle
            .checkpoints
            .ensure_pre_edit_checkpoint(label, Some(tool_name))
            .map_err(|e| {
                Box::new(
                    ToolExecutionOutput::err_text(format!(
                        "Error: Pre-edit capture failed ({e}). Refusing to execute writable command without a verified pre-edit checkpoint."
                    ))
                    .with_capture(CaptureStatus::Failed, false),
                )
            })?;
        handle
            .checkpoints
            .verify_checkpoint_tree_readable(&info.id)
            .map_err(|e| {
                Box::new(
                    ToolExecutionOutput::err_text(format!(
                        "Error: Pre-edit snapshot unreadable ({e}). Refusing to execute writable command without a verified pre-edit checkpoint."
                    ))
                    .with_capture(CaptureStatus::Failed, false),
                )
            })?;
        Ok(info.id)
    }

    #[allow(dead_code)]
    fn ensure_op_session_lock(&self, root: &Path, handle: &WorkspaceHandle) {
        let key = (root.to_path_buf(), self.session_id.clone());
        if self
            .state
            .op_session_locks
            .read()
            .expect("op_session_locks lock poisoned")
            .contains_key(&key)
        {
            return;
        }
        if let Ok(guard) = handle.operations.acquire_session_lock(&self.session_id) {
            self.state
                .op_session_locks
                .write()
                .expect("op_session_locks lock poisoned")
                .entry(key)
                .or_insert_with(|| Arc::new(guard));
        }
    }
'''

    edit_file(
        srv,
        """    fn record_checkpoint_for(
        &self,
        client_id: &str,
        label: &str,
        tool_name: &str,
    ) -> Option<String> {""",
        preedit_helpers
        + """
    #[allow(dead_code)]
    fn record_checkpoint_for(
        &self,
        client_id: &str,
        label: &str,
        tool_name: &str,
    ) -> Option<String> {""",
        "add preedit capture & session lock helpers",
    )

    # 5. Wire strict pre-edit capture on replace_content, replace_lines, replace_symbol, write_file
    if mode != "no-preedit-guard":
        for tool_name in ("replace_content", "replace_lines", "replace_symbol"):
            edit_file(
                srv,
                f'''                let pre_cp =
                    self.record_checkpoint_for(client_id, "pre {tool_name}", "{tool_name}");''',
                f'''                let (pre_cp_id, pre_capture_status) = match self.capture_verified_pre_edit_for(
                    client_id,
                    &root,
                    &target,
                    "pre {tool_name}",
                    "{tool_name}",
                ) {{
                    Ok(ok) => ok,
                    Err(err_out) => return *err_out,
                }};
                let pre_cp = Some(pre_cp_id);''',
                f"strict pre-edit capture for {tool_name}",
            )
            edit_file(
                srv,
                f'''                let out = self.edit_to_output(&root, &target, edit);
                self.finish_edit_for(client_id, name, pre_cp.as_deref(), out)
            }}

            "{'replace_lines' if tool_name == 'replace_content' else 'replace_symbol' if tool_name == 'replace_lines' else 'write_file'}" => {{''',
                f'''                let mut out = self.edit_to_output(&root, &target, edit);
                out.capture_status = Some(pre_capture_status);
                if !out.is_error {{
                    out.capture_recoverable = Some(true);
                }}
                self.finish_edit_for(client_id, name, pre_cp.as_deref(), out)
            }}

            "{'replace_lines' if tool_name == 'replace_content' else 'replace_symbol' if tool_name == 'replace_lines' else 'write_file'}" => {{''',
                f"attach capture metadata for {tool_name}",
            )

        # write_file (keep trial path intact, guard ordinary path strictly!)
        edit_file(
            srv,
            """                let pre_cp = self.record_checkpoint_for(client_id, "pre write_file", "write_file");
                if self.request_cancel.is_cancelled() {
                    return ToolExecutionOutput::err_text("Cancelled before mutation.");
                }
                let out = if let Some(scope) = &self.trial {""",
            """                let (pre_cp, pre_capture_status) = if self.trial.is_some() {
                    (
                        self.record_checkpoint_for(client_id, "pre write_file", "write_file"),
                        None,
                    )
                } else {
                    match self.capture_verified_pre_edit_for(
                        client_id,
                        &root,
                        &target,
                        "pre write_file",
                        "write_file",
                    ) {
                        Ok((id, status)) => (Some(id), Some(status)),
                        Err(err_out) => return *err_out,
                    }
                };
                if self.request_cancel.is_cancelled() {
                    return ToolExecutionOutput::err_text("Cancelled before mutation.");
                }
                let out = if let Some(scope) = &self.trial {""",
            "strict pre-edit capture for write_file",
        )
        edit_file(
            srv,
            """                } else {
                    let edit = write_file(&root, &target, &params.content, Some(&undo));
                    if edit.changed {
                        screenshot_undo.mark_text_edit(&root);
                    }
                    self.edit_to_output(&root, &target, edit)
                };
                self.finish_edit_for(client_id, name, pre_cp.as_deref(), out)""",
            """                } else {
                    let edit = write_file(&root, &target, &params.content, Some(&undo));
                    if edit.changed {
                        screenshot_undo.mark_text_edit(&root);
                    }
                    let mut out = self.edit_to_output(&root, &target, edit);
                    out.capture_status = pre_capture_status;
                    if !out.is_error {
                        out.capture_recoverable = Some(true);
                    }
                    out
                };
                self.finish_edit_for(client_id, name, pre_cp.as_deref(), out)""",
            "attach capture metadata for write_file",
        )

    # 6. Targeted & batch undo_last_edit hardening (snapshot verification + honest missing-journal/incomplete refusal)
    if mode != "no-snapshot-verify":
        edit_file(
            srv,
            """                    let Some((record, mutation)) = pending else {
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
                    };""",
            """                    let Some((record, mutation)) = pending else {
                        if matches!(
                            handle.operations.has_incomplete_affecting_path(&rel),
                            Ok(true)
                        ) {
                            return ToolExecutionOutput::err_text(format!(
                                "Refusing to revert '{rel}': a prior operation was interrupted and marked incomplete on restart; recovery cannot be verified or promised."
                            ))
                            .with_capture(CaptureStatus::Failed, false);
                        }
                        match handle.ledger.was_file_written_by_ai(&rel) {
                            Ok(false) => {
                                match handle.ledger.has_unconfirmed_file_write(&rel) {
                                    Ok(true) => {
                                        return ToolExecutionOutput::err_text(format!(
                                            "Refusing to revert '{rel}': an earlier AI edit wrote to this file without a confirmed undo journal record; recovery cannot be guaranteed."
                                        ))
                                        .with_capture(CaptureStatus::Failed, false);
                                    }
                                    Err(e) => {
                                        return ToolExecutionOutput::err_text(format!(
                                            "Refusing to revert '{rel}': failed to verify AI edit history ({e})."
                                        ))
                                        .with_capture(CaptureStatus::Failed, false);
                                    }
                                    Ok(false) => {
                                        return ToolExecutionOutput::err_text(format!(
                                            "Refusing to revert '{rel}': no AI edit is recorded for this file."
                                        ));
                                    }
                                }
                            }
                            Err(e) => {
                                return ToolExecutionOutput::err_text(format!(
                                    "Refusing to revert '{rel}': failed to verify AI edit history ({e})."
                                ))
                                .with_capture(CaptureStatus::Failed, false);
                            }
                            Ok(true) => {
                                return match handle.undo_journal.has_any_record_for_file(&rel) {
                                    Ok(true) => ToolExecutionOutput::ok_text(format!(
                                        "Nothing to undo for '{rel}': all recorded AI edits have already been undone."
                                    )),
                                    Ok(false) => ToolExecutionOutput::err_text(format!(
                                        "Refusing to revert '{rel}': no pending checkpointed AI edit record is available in undo_journal.json."
                                    ))
                                    .with_capture(CaptureStatus::Failed, false),
                                    Err(e) => ToolExecutionOutput::err_text(format!(
                                        "Refusing to revert '{rel}': failed to read undo journal ({e})."
                                    ))
                                    .with_capture(CaptureStatus::Failed, false),
                                };
                            }
                        }
                    };""",
            "honest targeted undo refusal on missing journal or incomplete op",
        )

        # Verify targeted snapshot readability & identity upfront (and tag capture/recoverable on failure)
        edit_file(
            srv,
            """                    let before_sha = cc_storage::sha256_file(&target_path).ok();
                    return match handle.checkpoints.restore_journal_file_checked(""",
            """                    match handle.checkpoints.verify_snapshot_entry(
                        &record.checkpoint_id,
                        &mutation.path,
                        mutation.before_sha256.as_deref(),
                    ) {
                        Ok(CaptureStatus::Complete) => {}
                        Ok(CaptureStatus::Excluded) => {
                            return ToolExecutionOutput::err_text(format!(
                                "Refusing to undo '{rel}': pre-edit checkpoint excluded this file; recovery cannot be promised."
                            ))
                            .with_capture(CaptureStatus::Excluded, false);
                        }
                        Ok(other) => {
                            return ToolExecutionOutput::err_text(format!(
                                "Refusing to undo '{rel}': snapshot verification returned {other}; recovery cannot be promised."
                            ))
                            .with_capture(other, false);
                        }
                        Err(e) => {
                            return ToolExecutionOutput::err_text(format!(
                                "Refusing to undo '{rel}': snapshot readability or identity check failed ({e}). File left untouched."
                            ))
                            .with_capture(CaptureStatus::Failed, false);
                        }
                    }

                    let before_sha = cc_storage::sha256_file(&target_path).ok();
                    return match handle.checkpoints.restore_journal_file_checked(""",
            "verify targeted undo snapshot readability and identity",
        )

        # Upfront batch snapshot readability & identity verification BEFORE mutating any file in batch undo!
        edit_file(
            srv,
            """                // Check again at each file. Preserve earlier receipts on interruption.
                if self.request_cancel.is_cancelled() {""",
            """                // Verify snapshot readability & pre-edit identity for EVERY non-cache file
                // in the batch BEFORE mutating the first file on disk.
                for (f, _) in &validated_files {
                    match handle.checkpoints.verify_snapshot_entry(
                        &record.checkpoint_id,
                        &f.path,
                        f.before_sha256.as_deref(),
                    ) {
                        Ok(CaptureStatus::Complete) => {}
                        Ok(CaptureStatus::Excluded) => {
                            return ToolExecutionOutput::err_text(format!(
                                "Refusing batch undo: pre-edit checkpoint excluded '{}'; no files were modified.",
                                f.path
                            ))
                            .with_capture(CaptureStatus::Excluded, false);
                        }
                        Ok(other) => {
                            return ToolExecutionOutput::err_text(format!(
                                "Refusing batch undo: snapshot verification returned {other} for '{}'; no files were modified.",
                                f.path
                            ))
                            .with_capture(other, false);
                        }
                        Err(e) => {
                            return ToolExecutionOutput::err_text(format!(
                                "Refusing batch undo: snapshot readability or identity check failed for '{}' ({e}); no files were modified.",
                                f.path
                            ))
                            .with_capture(CaptureStatus::Failed, false);
                        }
                    }
                }

                // Check again at each file. Preserve earlier receipts on interruption.
                if self.request_cancel.is_cancelled() {""",
            "upfront batch undo snapshot readability/identity check",
        )
    else:
        # Even in no-snapshot-verify, keep incomplete-op check active unless no-restart-incomplete
        edit_file(
            srv,
            """                    let Some((record, mutation)) = pending else {
                        match handle.ledger.was_file_written_by_ai(&rel) {""",
            """                    let Some((record, mutation)) = pending else {
                        if matches!(
                            handle.operations.has_incomplete_affecting_path(&rel),
                            Ok(true)
                        ) {
                            return ToolExecutionOutput::err_text(format!(
                                "Refusing to revert '{rel}': a prior operation was interrupted and marked incomplete on restart; recovery cannot be verified or promised."
                            ))
                            .with_capture(CaptureStatus::Failed, false);
                        }
                        match handle.ledger.was_file_written_by_ai(&rel) {""",
            "keep incomplete-op check in no-snapshot-verify control",
        )

    # 7. exec_governed_command: pre-edit checkpoint refusal + structured digest capture
    if mode != "no-preedit-guard":
        edit_file(
            srv,
            """        let pre_cp = if policy.permission_profile.can_write() {
            tokio::task::block_in_place(|| {
                self.record_checkpoint_for(client_id, &format!("pre {tool_name}"), tool_name)
            })
        } else {
            None
        };""",
            """        let pre_cp = if policy.permission_profile.can_write() {
            match tokio::task::block_in_place(|| {
                self.capture_verified_command_checkpoint_for(
                    client_id,
                    &format!("pre {tool_name}"),
                    tool_name,
                )
            }) {
                Ok(id) => Some(id),
                Err(mut err_out) => {
                    err_out.command_argv = Some(hardened_argv);
                    return *err_out;
                }
            }
        } else {
            None
        };""",
            "refuse writable command when pre-edit checkpoint fails",
        )

    if mode != "no-digest-guard":
        edit_file(
            srv,
            "        let before_digests = snapshot_workspace_digests(root);",
            "        let before_capture = capture_workspace_digests(root);",
            "use capture_workspace_digests before command",
        )
        edit_file(
            srv,
            """        let files_written = match (before_digests, snapshot_workspace_digests(root)) {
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
        out.files_written = files_written;""",
            """        let after_capture = capture_workspace_digests(root);
        let capture_diff = diff_workspace_captures(&before_capture, &after_capture);
        let capture_gap = matches!(
            capture_diff.status,
            CaptureStatus::Failed | CaptureStatus::Partial
        );
        out.capture_status = Some(capture_diff.status);
        if capture_gap {
            let warning = format!(
                "Capture gap ({}): workspace digest comparison incomplete ({} unobserved path(s)). Effects cannot be confirmed empty, deleted, unchanged, or safely recoverable.",
                capture_diff.status,
                capture_diff.unobserved_paths.len(),
            );
            tracing::warn!("{warning}");
            out.reason = Some(match out.reason.take() {
                Some(reason) => format!("{warning} {reason}"),
                None => warning.clone(),
            });
            if let Some(first) = out.content.first().and_then(|b| b.as_text()) {
                out.content[0] = ContentBlock::text(format!("{warning}\\n\\n{}", first.text));
            } else {
                out.content.insert(0, ContentBlock::text(warning));
            }
            out.is_error = true;
            out.status = EntryStatus::Error;
            out.capture_recoverable = Some(false);
        } else {
            out.capture_recoverable = Some(pre_cp.is_some());
        }
        out.command_argv = Some(hardened_argv);
        out.files_written = capture_diff.files_written;""",
            "structured capture classification and fail-closed gap handling in exec_governed_command",
        )

    # 8. call_tool: record durable InProgress operation BEFORE dispatch, finish AFTER ledger,
    #    and emit _meta["code-companion/capture"] + _meta["code-companion/recoverable"].
    if mode != "no-restart-incomplete":
        begin_op_snippet = r'''        let mutating_op_id = if self.trial.is_none()
            && !call.request_cancel.is_cancelled()
            && attempt.as_ref().and_then(|a| a.refusal.as_ref()).is_none()
            && tool_profile.allows_tool(&name)
            && (matches!(
                name.as_str(),
                "write_file"
                    | "replace_content"
                    | "replace_lines"
                    | "replace_symbol"
                    | "undo_last_edit"
                    | "run_command"
                    | "run_safe_command"
            ) || (name == "inspect_browser_page"
                && args
                    .get("screenshot_path")
                    .and_then(|v| v.as_str())
                    .is_some()))
        {
            if let (Some(op_id), Some(handle)) = (
                call.operation_id.clone(),
                call.current_handle_for(&client_id),
            ) {
                call.ensure_op_session_lock(&origin, &handle);
                let mut targets = Vec::new();
                for key in ["file_path", "screenshot_path"] {
                    if let Some(p) = args.get(key).and_then(|v| v.as_str()) {
                        let resolved = Path::new(p);
                        let rel = if resolved.is_absolute() {
                            Self::make_display_rel(&origin, resolved)
                        } else {
                            p.to_string()
                        };
                        targets.push(rel);
                    }
                }
                let _ = tokio::task::block_in_place(|| {
                    handle.operations.begin_operation(
                        &op_id,
                        &self.session_id,
                        &client_id,
                        &name,
                        targets,
                    )
                });
                Some(op_id)
            } else {
                None
            }
        } else {
            None
        };

'''
        finish_op_snippet = r'''        if let (Some(op_id), Some(handle)) =
            (mutating_op_id.as_deref(), call.current_handle_for(&client_id))
        {
            let final_state = if !is_error && outcome.status == EntryStatus::Allowed {
                OperationState::Completed
            } else if recorded_writes > 0 {
                OperationState::Partial
            } else {
                OperationState::Failed
            };
            let _ = tokio::task::block_in_place(|| {
                handle.operations.finish_operation(
                    op_id,
                    final_state,
                    outcome.capture_status,
                    None,
                    &written_paths_for_op,
                    if is_error { Some("error_or_partial".to_string()) } else { None },
                )
            });
        }
'''
    else:
        begin_op_snippet = ""
        finish_op_snippet = ""

    edit_file(
        srv,
        "        // Even a cancelled request queued behind the trial gate gets its own",
        begin_op_snippet
        + "        // Even a cancelled request queued behind the trial gate gets its own",
        "begin durable in-flight operation before dispatch",
    )

    edit_file(
        srv,
        """        let recorded_writes = outcome.files_written.len();
        let file_success = !is_error && recorded_writes > 0 && outcome.command_argv.is_none();""",
        """        let recorded_writes = outcome.files_written.len();
        #[allow(unused_variables)]
        let written_paths_for_op: Vec<String> = outcome
            .files_written
            .iter()
            .map(|w| w.path.clone())
            .collect();
        let file_success = !is_error && recorded_writes > 0 && outcome.command_argv.is_none();""",
        "capture written paths before moving outcome.files_written",
    )

    edit_file(
        srv,
        """        if let Some((observer, id)) = observed {""",
        finish_op_snippet + """        if let Some((observer, id)) = observed {""",
        "finish durable operation after ledger append",
    )

    edit_file(
        srv,
        """        let mut result = result;
        if is_error {""",
        """        let mut result = result;
        if let Some(capture) = outcome.capture_status {
            result.meta.get_or_insert_with(Default::default).insert(
                "code-companion/capture".into(),
                capture.as_str().into(),
            );
        }
        if let Some(recoverable) = outcome.capture_recoverable {
            result.meta.get_or_insert_with(Default::default).insert(
                "code-companion/recoverable".into(),
                recoverable.into(),
            );
        }
        if is_error {""",
        "emit code-companion/capture and code-companion/recoverable metadata",
    )


# ---------------------------------------------------------------------------
# Patch 5: cc-cli/src/task/linux.rs
# ---------------------------------------------------------------------------

def patch_task_linux(crates: Path, mode: str) -> None:
    if mode == "no-restart-incomplete":
        return

    task_rs = crates / "cc-cli/src/task/linux.rs"

    edit_file(
        task_rs,
        """struct Call {
    operation: Operation,
    origin: String,
    begin: u64,
    end: Option<u64>,
    overlaps: bool,
    prior_gap: bool,
}""",
        """struct Call {
    operation: Operation,
    origin: String,
    begin: u64,
    end: Option<u64>,
    overlaps: bool,
    prior_gap: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    interrupted_on_restart: Option<bool>,
}""",
        "add interrupted_on_restart to Call",
    )

    edit_file(
        task_rs,
        """struct Local {
    dir: PathBuf,
    id: String,
    policy: WorkspacePolicy,
    roots: Vec<String>,
}""",
        """struct Local {
    dir: PathBuf,
    id: String,
    policy: WorkspacePolicy,
    roots: Vec<String>,
    session_locks: std::sync::Mutex<HashMap<String, File>>,
}""",
        "add session_locks to Local",
    )

    edit_file(
        task_rs,
        """        Ok(Self {
            dir,
            id: id.into(),
            policy,
            roots,
        })""",
        """        Ok(Self {
            dir,
            id: id.into(),
            policy,
            roots,
            session_locks: std::sync::Mutex::new(HashMap::new()),
        })""",
        "initialize session_locks",
    )

    # Add session lock & restart reconciliation methods on Local
    edit_file(
        task_rs,
        "    fn mark_gap(&self) -> Result<()> {",
        """    fn session_lock_path(&self, session: &str) -> PathBuf {
        let safe: String = session
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let leaf = if safe.is_empty() {
            "unknown".to_string()
        } else {
            safe
        };
        self.dir.join("sessions").join(format!("{leaf}.lock"))
    }

    fn hold_session_lock(&self, session: &str) -> Result<()> {
        let mut guard = self
            .session_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.contains_key(session) {
            return Ok(());
        }
        let sessions_dir = self.dir.join("sessions");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&sessions_dir)?;
        private_dir(&sessions_dir)?;
        let path = self.session_lock_path(session);
        use std::os::unix::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        file.lock()?;
        guard.insert(session.to_string(), file);
        Ok(())
    }

    fn session_lock_is_dead(&self, session: &str) -> bool {
        let path = self.session_lock_path(session);
        let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(&path) else {
            return true;
        };
        match file.try_lock() {
            Ok(()) => {
                let _ = file.unlock();
                true
            }
            Err(std::fs::TryLockError::WouldBlock) => false,
            Err(_) => false,
        }
    }

    fn reconcile_interrupted_on_restart(&self) -> Result<()> {
        let trace = self.load()?;
        let has_dead_open = trace.calls.iter().any(|c| {
            c.end.is_none()
                && c.interrupted_on_restart != Some(true)
                && self.session_lock_is_dead(&c.operation.session)
        });
        if !has_dead_open {
            return Ok(());
        }
        let mut stale_paths = Vec::new();
        self.update(|trace| {
            for call in &mut trace.calls {
                if call.end.is_none()
                    && call.interrupted_on_restart != Some(true)
                    && self.session_lock_is_dead(&call.operation.session)
                {
                    call.interrupted_on_restart = Some(true);
                    stale_paths.push(self.session_lock_path(&call.operation.session));
                }
            }
            Ok(())
        })?;
        for p in stale_paths {
            let _ = fs::remove_file(p);
        }
        Ok(())
    }

    fn mark_gap(&self) -> Result<()> {""",
        "add session lock and restart reconciliation to task/linux.rs",
    )

    # Report completion = "incomplete" for restart-interrupted calls and expose top-level `incomplete`
    edit_file(
        task_rs,
        """            let completion = if conflict {
                "unknown"
            } else {
                receipt.map_or("unknown", |row| {
                    row.status.completion(row.files_written.len())
                })
            };""",
        """            let completion = if call.end.is_none() && call.interrupted_on_restart == Some(true) {
                "incomplete"
            } else if conflict {
                "unknown"
            } else {
                receipt.map_or("unknown", |row| {
                    row.status.completion(row.files_written.len())
                })
            };""",
        "mark restart-interrupted task calls incomplete",
    )

    edit_file(
        task_rs,
        """        let open = trace.calls.iter().filter(|call| call.end.is_none()).count();
        Ok(
            json!({"schema":trace.schema,"task":trace.id,"revision":trace.revision(),"link":link,"roots":trace.roots,
            "file":trace.file,"baseline":trace.baseline,"current":current,
            "current_gap":current.is_none() || current.as_ref()!=last,
            "coverage":"partial","sample_scope":"one primary file","other_files":"unobserved",
            "authorship":"unknown","delivery":"unknown","authority_granted":false,
            "verified_behavior":false,"unresolved":open,"at_capacity":trace.calls.len()>=MAX_CALLS,
            "observation_gap_recorded":gap_recorded, "calls":attempts}),
        )""",
        """        let open = trace.calls.iter().filter(|call| call.end.is_none()).count();
        let incomplete = trace
            .calls
            .iter()
            .filter(|call| call.end.is_none() && call.interrupted_on_restart == Some(true))
            .count();
        Ok(
            json!({"schema":trace.schema,"task":trace.id,"revision":trace.revision(),"link":link,"roots":trace.roots,
            "file":trace.file,"baseline":trace.baseline,"current":current,
            "current_gap":current.is_none() || current.as_ref()!=last,
            "coverage":"partial","sample_scope":"one primary file","other_files":"unobserved",
            "authorship":"unknown","delivery":"unknown","authority_granted":false,
            "verified_behavior":false,"unresolved":open,"incomplete":incomplete,"at_capacity":trace.calls.len()>=MAX_CALLS,
            "observation_gap_recorded":gap_recorded, "calls":attempts}),
        )""",
        "add incomplete count to task status report",
    )

    # In Observer::begin: hold session lock before recording call; do not mark dead
    # interrupted_on_restart calls as overlapping new post-restart calls.
    edit_file(
        task_rs,
        """        self.update(|trace| {
            ensure!(trace.calls.len() < MAX_CALLS, "Task full");
            let before = self.sample(&trace.file).ok();
            let prior_gap = before.is_none() || before.as_ref() != trace.last_sample();
            let mut overlaps = false;
            for pending in trace.calls.iter_mut().filter(|c| c.end.is_none()) {
                pending.overlaps = true;
                overlaps = true;
            }""",
        """        self.hold_session_lock(session)?;
        self.update(|trace| {
            ensure!(trace.calls.len() < MAX_CALLS, "Task full");
            let before = self.sample(&trace.file).ok();
            let prior_gap = before.is_none() || before.as_ref() != trace.last_sample();
            let mut overlaps = false;
            for pending in trace
                .calls
                .iter_mut()
                .filter(|c| c.end.is_none() && c.interrupted_on_restart != Some(true))
            {
                pending.overlaps = true;
                overlaps = true;
            }""",
        "hold session lock and skip dead interrupted calls for overlap check",
    )

    edit_file(
        task_rs,
        """                overlaps,
                prior_gap,
                operation: Operation {""",
        """                overlaps,
                prior_gap,
                interrupted_on_restart: None,
                operation: Operation {""",
        "initialize interrupted_on_restart on new Call",
    )

    # Reconcile on attach (server restart!)
    edit_file(
        task_rs,
        """    ensure!(
        local.load()?.calls.len() < MAX_CALLS,
        "Task full. Start another observation."
    );
    Ok(Arc::new(local))""",
        """    ensure!(
        local.load()?.calls.len() < MAX_CALLS,
        "Task full. Start another observation."
    );
    local.reconcile_interrupted_on_restart()?;
    Ok(Arc::new(local))""",
        "reconcile interrupted task calls on server attach/restart",
    )


def apply_patches(mode: str, work: Path) -> None:
    if mode not in MODES:
        raise ValueError(f"Unsupported mode {mode!r}; expected one of {MODES}")
    crates = work / "crates"
    patch_storage_lib(crates)
    patch_ledger(crates, mode)
    patch_checkpoint(crates, mode)
    patch_server(crates, mode)
    patch_task_linux(crates, mode)


def prepare_disposable_workspace(mode: str, work: Path) -> dict[str, str]:
    for f in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(RUST_ROOT / f, work / f)
    shutil.copytree(RUST_ROOT / "crates", work / "crates")
    apply_patches(mode, work)

    target_debug = work / "target/debug"
    target_debug.mkdir(parents=True)
    for folder in ("deps", "build", ".fingerprint"):
        subprocess.run(
            ["cp", "-a", "--reflink=auto", str(RUST_ROOT / "target/debug" / folder), str(target_debug / folder)],
            check=True,
        )
    for rs in (work / "crates").glob("*/src/**/*.rs"):
        rs.touch()

    env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"))
    env["CC"] = "/usr/bin/gcc"
    env["CXX"] = "/usr/bin/g++"
    return env


def compile_copy(mode: str, output: Path) -> None:
    with tempfile.TemporaryDirectory(prefix=f"cc-capture-{mode}-", dir="/var/tmp") as temp:
        work = Path(temp)
        env = prepare_disposable_workspace(mode, work)
        subprocess.run(
            ["cargo", "build", "--offline", "--locked", "-p", "cc-cli"],
            cwd=work,
            env=env,
            check=True,
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(work / "target/debug/code-companion", output)


def run_workspace_checks(mode: str) -> None:
    with tempfile.TemporaryDirectory(prefix=f"cc-capture-check-{mode}-", dir="/var/tmp") as temp:
        repo_copy = Path(temp)
        work = repo_copy / "code-companion-rs"
        work.mkdir()
        env = prepare_disposable_workspace(mode, work)
        # Mirror read-only repo files referenced by existing integration tests (action.yml, scripts, .github).
        for extra_file in ("action.yml", "README.md"):
            src_f = RUST_ROOT / extra_file
            if src_f.is_file():
                shutil.copy2(src_f, work / extra_file)
        for extra_dir in ("scripts", ".github"):
            src_d = RUST_ROOT / extra_dir
            if src_d.is_dir():
                shutil.copytree(src_d, work / extra_dir)
        for root_file in ("action.yml",):
            src_rf = REPO / root_file
            if src_rf.is_file():
                shutil.copy2(src_rf, repo_copy / root_file)
        if (REPO / ".github").is_dir():
            shutil.copytree(REPO / ".github", repo_copy / ".github")
        print(f"=== Running clippy on disposable /var/tmp copy ({mode}) ===", flush=True)
        subprocess.run(
            [
                "cargo",
                "clippy",
                "--offline",
                "--workspace",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
            cwd=work,
            env=env,
            check=True,
        )
        print(f"=== Running cargo test on disposable /var/tmp copy ({mode}) ===", flush=True)
        subprocess.run(
            [
                "cargo",
                "test",
                "--workspace",
                "--locked",
                "--offline",
                "--no-fail-fast",
            ],
            cwd=work,
            env=env,
            check=True,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Build disposable capture-gap binaries in /var/tmp")
    sub = parser.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="Compile a single mode to an output binary path")
    b.add_argument("mode", choices=MODES)
    b.add_argument("output", type=Path)

    c = sub.add_parser("check", help="Run clippy + workspace cargo test in a disposable /var/tmp copy")
    c.add_argument("mode", choices=MODES, default="candidate", nargs="?")

    args = parser.parse_args()
    if args.cmd == "build":
        compile_copy(args.mode, args.output.resolve())
    elif args.cmd == "check":
        run_workspace_checks(args.mode)


if __name__ == "__main__":
    main()
