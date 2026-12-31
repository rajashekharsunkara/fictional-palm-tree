//! Durable in-flight operation journal with per-session liveness locks and restart reconciliation.
//!
//! Records mutating operations in `<workspace>/.code-companion/operations.json` BEFORE dispatch
//! so that if a server process dies mid-operation, restarting on the workspace detects dead
//! session locks and durably marks every abandoned `in_progress` operation as `incomplete`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::{
    ensure_state_dir, set_owner_only_permissions, CaptureStatus, FileLockGuard, StorageError,
};

/// Filename of the durable operation lifecycle journal inside `.code-companion/`.
pub const OPERATIONS_JOURNAL_FILE: &str = "operations.json";

/// Cross-process lock filename for `operations.json`.
pub const OPERATIONS_JOURNAL_LOCK_FILE: &str = "operations.json.lock";

/// Subdirectory holding per-session advisory liveness lock files inside `.code-companion/`.
pub const OP_SESSIONS_DIR: &str = "op_sessions";

const MAX_OPERATION_RECORDS: usize = 500;

/// Durable execution state of a mutating tool operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    InProgress,
    Completed,
    Partial,
    Failed,
    Incomplete,
}

/// Persisted lifecycle record for a mutating MCP operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRecord {
    pub operation_id: String,
    pub session_id: String,
    pub client_id: String,
    pub tool: String,
    #[serde(default)]
    pub target_paths: Vec<String>,
    pub state: OperationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_status: Option<CaptureStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    #[serde(default)]
    pub interrupted_on_restart: bool,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn default_operations_version() -> u32 {
    1
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct OperationsDisk {
    #[serde(default = "default_operations_version")]
    version: u32,
    #[serde(default)]
    records: Vec<OperationRecord>,
}

/// Advisory liveness lock held by an active server session for the lifetime of the process.
#[derive(Debug)]
pub struct SessionLockGuard {
    file: File,
    #[allow(dead_code)]
    path: PathBuf,
}

impl Drop for SessionLockGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: `self.file` holds an open valid file descriptor until drop finishes.
            unsafe {
                let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

/// Persistent cross-process operation journal at `<workspace>/.code-companion/operations.json`.
#[derive(Debug, Clone)]
pub struct OperationJournal {
    workspace_root: PathBuf,
    journal_path: PathBuf,
    lock_path: PathBuf,
    sessions_dir: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl OperationJournal {
    /// Opens or initializes the operation journal for `workspace_root`.
    pub fn new(workspace_root: impl AsRef<Path>) -> io::Result<Self> {
        let workspace_root = workspace_root.as_ref().to_path_buf();
        let state_dir = ensure_state_dir(&workspace_root)?;
        let journal_path = state_dir.join(OPERATIONS_JOURNAL_FILE);
        let lock_path = state_dir.join(OPERATIONS_JOURNAL_LOCK_FILE);
        let sessions_dir = state_dir.join(OP_SESSIONS_DIR);
        Ok(Self {
            workspace_root,
            journal_path,
            lock_path,
            sessions_dir,
            lock: Arc::new(Mutex::new(())),
        })
    }

    /// Returns the workspace root directory associated with this operation journal.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Returns the path to `operations.json`.
    pub fn path(&self) -> &Path {
        &self.journal_path
    }

    /// Acquires an exclusive advisory liveness lock for `session_id` under `.code-companion/op_sessions/`.
    pub fn acquire_session_lock(&self, session_id: &str) -> Result<SessionLockGuard, StorageError> {
        ensure_private_dir(&self.sessions_dir)?;
        let path = self.session_lock_path(session_id);
        let file = open_session_lock_file(&path)?;
        lock_session_file(&file, false)?;
        Ok(SessionLockGuard { file, path })
    }

    /// Records a new mutating operation as `InProgress` BEFORE any filesystem mutation occurs.
    pub fn begin_operation(
        &self,
        operation_id: &str,
        session_id: &str,
        client_id: &str,
        tool: &str,
        target_paths: Vec<String>,
    ) -> Result<OperationRecord, StorageError> {
        let normalized_targets: Vec<String> = target_paths
            .into_iter()
            .filter_map(|p| {
                let norm = normalize_op_rel_path(&p);
                if norm.is_empty() {
                    None
                } else {
                    Some(norm)
                }
            })
            .collect();

        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_exclusive(&self.lock_path)?;
        let mut disk = self.load_unlocked()?;
        if disk.version == 0 {
            disk.version = default_operations_version();
        }
        let record = OperationRecord {
            operation_id: operation_id.to_string(),
            session_id: session_id.to_string(),
            client_id: client_id.to_string(),
            tool: tool.to_string(),
            target_paths: normalized_targets,
            state: OperationState::InProgress,
            capture_status: None,
            checkpoint_id: None,
            interrupted_on_restart: false,
            started_at: Utc::now().to_rfc3339(),
            finished_at: None,
            note: None,
        };
        disk.records.push(record.clone());
        if disk.records.len() > MAX_OPERATION_RECORDS {
            let excess = disk.records.len() - MAX_OPERATION_RECORDS;
            disk.records.drain(0..excess);
        }
        self.save_unlocked(&disk)?;
        Ok(record)
    }

    /// Transitions an `InProgress` operation to its settled terminal state (`Completed`, `Partial`, `Failed`).
    pub fn finish_operation(
        &self,
        operation_id: &str,
        state: OperationState,
        capture_status: Option<CaptureStatus>,
        checkpoint_id: Option<String>,
        extra_paths: &[String],
        note: Option<String>,
    ) -> Result<bool, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_exclusive(&self.lock_path)?;
        let mut disk = self.load_unlocked()?;
        let mut updated = false;
        if let Some(rec) = disk
            .records
            .iter_mut()
            .rev()
            .find(|r| r.operation_id == operation_id)
        {
            rec.state = state;
            if capture_status.is_some() {
                rec.capture_status = capture_status;
            }
            if checkpoint_id.is_some() {
                rec.checkpoint_id = checkpoint_id;
            }
            for raw in extra_paths {
                let norm = normalize_op_rel_path(raw);
                if !norm.is_empty() && !rec.target_paths.contains(&norm) {
                    rec.target_paths.push(norm);
                }
            }
            rec.finished_at = Some(Utc::now().to_rfc3339());
            rec.note = note;
            updated = true;
        }
        if updated {
            self.save_unlocked(&disk)?;
        }
        Ok(updated)
    }

    /// Reconciles abandoned `InProgress` operations on server startup/restart.
    ///
    /// Any `InProgress` operation whose originating session no longer holds its advisory flock
    /// is durably transitioned to `OperationState::Incomplete` with `interrupted_on_restart = true`.
    /// Operations belonging to still-running peer servers (whose session locks return `WouldBlock`)
    /// are left untouched in `InProgress`.
    pub fn reconcile_on_restart(
        &self,
        active_session_id: Option<&str>,
    ) -> Result<Vec<OperationRecord>, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_exclusive(&self.lock_path)?;
        let mut disk = self.load_unlocked()?;
        let mut transitioned = Vec::new();
        let now = Utc::now().to_rfc3339();
        let mut stale_lock_paths = Vec::new();

        for rec in &mut disk.records {
            if rec.state != OperationState::InProgress {
                continue;
            }
            if active_session_id == Some(rec.session_id.as_str()) {
                continue;
            }
            let lock_path = self.session_lock_path(&rec.session_id);
            if session_is_dead(&lock_path)? {
                rec.state = OperationState::Incomplete;
                rec.interrupted_on_restart = true;
                rec.finished_at = Some(now.clone());
                rec.note = Some(
                    "Operation interrupted before completion; marked incomplete on restart."
                        .to_string(),
                );
                transitioned.push(rec.clone());
                stale_lock_paths.push(lock_path);
            }
        }

        if !transitioned.is_empty() {
            self.save_unlocked(&disk)?;
            for path in stale_lock_paths {
                let _ = fs::remove_file(path);
            }
        }
        Ok(transitioned)
    }

    /// Reads all persisted operation records (oldest first).
    pub fn read_records(&self) -> Result<Vec<OperationRecord>, StorageError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_shared(&self.lock_path)?;
        Ok(self.load_unlocked()?.records)
    }

    /// Returns all records marked `Incomplete` (interrupted on restart).
    pub fn incomplete_operations(&self) -> Result<Vec<OperationRecord>, StorageError> {
        Ok(self
            .read_records()?
            .into_iter()
            .filter(|r| r.state == OperationState::Incomplete)
            .collect())
    }

    /// Returns `true` if any `Incomplete` operation targeted `rel_path` or was a workspace-wide
    /// mutating command (`run_command` / `run_safe_command` / untargeted `undo_last_edit`).
    pub fn has_incomplete_affecting_path(&self, rel_path: &str) -> Result<bool, StorageError> {
        let target = normalize_op_rel_path(rel_path);
        if target.is_empty() {
            return Ok(false);
        }
        let records = self.read_records()?;
        Ok(records.iter().any(|rec| {
            rec.state == OperationState::Incomplete
                && (rec.target_paths.iter().any(|p| p == &target)
                    || (rec.target_paths.is_empty()
                        && matches!(
                            rec.tool.as_str(),
                            "run_command" | "run_safe_command" | "undo_last_edit"
                        )))
        }))
    }

    fn session_lock_path(&self, session_id: &str) -> PathBuf {
        let safe: String = session_id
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
        self.sessions_dir.join(format!("{leaf}.lock"))
    }

    fn load_unlocked(&self) -> Result<OperationsDisk, StorageError> {
        let raw = match fs::read_to_string(&self.journal_path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(OperationsDisk {
                    version: default_operations_version(),
                    records: Vec::new(),
                });
            }
            Err(err) => return Err(StorageError::Io(err)),
        };
        if raw.trim().is_empty() {
            return Err(StorageError::InvalidInput(
                "operations journal is empty or truncated; cannot assume no interrupted operations"
                    .to_string(),
            ));
        }
        let disk: OperationsDisk = serde_json::from_str(&raw)?;
        if disk.version != 1 {
            return Err(StorageError::InvalidInput(format!(
                "unsupported operations journal version: {}",
                disk.version
            )));
        }
        Ok(disk)
    }

    fn save_unlocked(&self, disk: &OperationsDisk) -> Result<(), StorageError> {
        if let Some(parent) = self.journal_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = self.journal_path.with_file_name(format!(
            ".{OPERATIONS_JOURNAL_FILE}.tmp.{}.{nanos}",
            std::process::id()
        ));
        let serialized = serde_json::to_string_pretty(disk)?;
        {
            let mut file = OpenOptions::new()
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
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    }
}

fn normalize_op_rel_path(path: &str) -> String {
    path.replace('\\', "/")
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

fn open_session_lock_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let _ = set_owner_only_permissions(path);
    Ok(file)
}

#[cfg(unix)]
fn lock_session_file(file: &File, nonblocking: bool) -> io::Result<bool> {
    use std::os::unix::io::AsRawFd;
    let flags = if nonblocking {
        libc::LOCK_EX | libc::LOCK_NB
    } else {
        libc::LOCK_EX
    };
    loop {
        // SAFETY: `file` holds a valid open descriptor for the duration of the call.
        let rc = unsafe { libc::flock(file.as_raw_fd(), flags) };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if nonblocking && err.kind() == io::ErrorKind::WouldBlock {
            return Ok(false);
        }
        return Err(err);
    }
}

#[cfg(not(unix))]
fn lock_session_file(_file: &File, _nonblocking: bool) -> io::Result<bool> {
    Ok(true)
}

fn session_is_dead(lock_path: &Path) -> io::Result<bool> {
    let file = match OpenOptions::new().read(true).write(true).open(lock_path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(err) => return Err(err),
    };
    let acquired = lock_session_file(&file, true)?;
    if acquired {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: `file` is valid and currently locked by us.
            unsafe {
                let _ = libc::flock(file.as_raw_fd(), libc::LOCK_UN);
            }
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn reconcile_marks_dead_session_incomplete_while_keeping_live_session_in_progress() {
        let dir = tempdir().unwrap();
        let journal = OperationJournal::new(dir.path()).unwrap();

        let live_guard = journal.acquire_session_lock("sess-live").unwrap();
        journal
            .begin_operation(
                "op-live",
                "sess-live",
                "default",
                "write_file",
                vec!["live.txt".into()],
            )
            .unwrap();

        {
            let _dead_guard = journal.acquire_session_lock("sess-dead").unwrap();
            journal
                .begin_operation(
                    "op-dead",
                    "sess-dead",
                    "default",
                    "write_file",
                    vec!["dead.txt".into()],
                )
                .unwrap();
        }

        let marked = journal.reconcile_on_restart(None).unwrap();
        assert_eq!(marked.len(), 1);
        assert_eq!(marked[0].operation_id, "op-dead");
        assert_eq!(marked[0].state, OperationState::Incomplete);
        assert!(marked[0].interrupted_on_restart);

        let all = journal.read_records().unwrap();
        assert_eq!(all[0].state, OperationState::InProgress);
        assert_eq!(all[1].state, OperationState::Incomplete);
        assert!(journal.has_incomplete_affecting_path("dead.txt").unwrap());
        assert!(!journal.has_incomplete_affecting_path("live.txt").unwrap());

        drop(live_guard);
    }

    #[test]
    fn zero_byte_operations_journal_is_rejected_not_treated_as_empty() {
        let dir = tempdir().unwrap();
        let journal = OperationJournal::new(dir.path()).unwrap();
        fs::write(journal.path(), b"").unwrap();
        let err = journal.read_records().unwrap_err();
        assert!(err.to_string().contains("empty or truncated"), "{err}");
    }
}
