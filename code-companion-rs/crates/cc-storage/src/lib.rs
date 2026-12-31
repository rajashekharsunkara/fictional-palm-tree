//! Persistent local storage for Code Companion.
//!
//! Provides:
//! - [`ensure_state_dir`]: bootstraps `<workspace>/.code-companion/` with a self-ignoring `.gitignore`.
//! - [`ActivityLedger`]: append-only SHA-256 hash-chained JSONL activity & "what the AI saw" log,
//!   workspace digest snapshotting/diffing, chain verification, and standalone HTML reporting.
//! - [`CheckpointManager`]: isolated shadow-git checkpoints stored under
//!   `<workspace>/.code-companion/checkpoints.git` that never touch `<workspace>/.git`.

pub mod checkpoint;
pub mod ledger;
pub mod observation;
mod report;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use thiserror::Error;

pub use checkpoint::{
    CheckpointInfo, CheckpointManager, FileRestoreSummary, PersistedEditRecord,
    PersistedFileMutation, RestoreSummary, UndoJournal, CHECKPOINTS_GIT_DIR,
    CHECKPOINTS_INDEX_FILE, CHECKPOINTS_LOCK_FILE, CHECKPOINT_EXCLUDES, UNDO_JOURNAL_FILE,
    UNDO_JOURNAL_LOCK_FILE,
};
pub use ledger::{
    diff_workspace_digests, snapshot_workspace_digests, ActivityLedger, ChainVerifyError,
    EntryStatus, FileReadRecord, FileWriteRecord, LedgerEntry, LedgerEntryDraft, ACTIVITY_LOG_FILE,
    GENESIS_HASH, LOGS_DIR_NAME, REPORT_HTML_FILE,
};

/// Name of the hidden Code Companion state directory inside a workspace.
pub const STATE_DIR_NAME: &str = ".code-companion";

/// Directory names excluded when computing workspace digests for shell-mutation attribution.
pub const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".code-companion",
    ".venv",
    "venv",
    "node_modules",
    "target",
    "__pycache__",
    "dist",
    "build",
];

/// Errors returned by `cc-storage` operations.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("git command failed: {0}")]
    Git(String),

    #[error("activity ledger chain verification failed: {0}")]
    Chain(#[from] ChainVerifyError),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("checkpoint not found: {0}")]
    NotFound(String),
}

/// Ensures `<workspace_root>/.code-companion/` exists and contains a `.gitignore` with `*\n`
/// so internal Code Companion files never dirty the user's git status.
pub fn ensure_state_dir(workspace_root: &Path) -> io::Result<PathBuf> {
    let state_dir = workspace_root.join(STATE_DIR_NAME);
    fs::create_dir_all(&state_dir)?;

    let gitignore_path = state_dir.join(".gitignore");
    let expected = "*\n";
    let needs_write = match fs::read_to_string(&gitignore_path) {
        Ok(existing) => existing != expected,
        Err(err) if err.kind() == io::ErrorKind::NotFound => true,
        Err(err) => return Err(err),
    };
    if needs_write {
        fs::write(&gitignore_path, expected)?;
    }

    Ok(state_dir)
}

/// Computes the lowercase hex-encoded SHA-256 digest of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

/// Computes the lowercase hex-encoded SHA-256 digest of a file streamed from disk.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher)?;
    Ok(hex_encode(&hasher.finalize()))
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(unix)]
pub(crate) fn set_owner_only_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms)
}

#[cfg(not(unix))]
pub(crate) fn set_owner_only_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Cross-platform advisory file lock guard backed by `flock(2)` on Unix and `LockFileEx` on Windows.
#[derive(Debug)]
pub struct FileLockGuard {
    file: fs::File,
}

impl FileLockGuard {
    /// Acquires an exclusive (writer) advisory lock on `lock_path`, creating it (`0o600` on Unix) if needed.
    pub fn lock_exclusive(lock_path: &Path) -> io::Result<Self> {
        let file = open_lock_file(lock_path, true)?;
        lock_file(&file, true)?;
        Ok(Self { file })
    }

    /// Acquires a shared (reader) advisory lock on `lock_path`, creating it (`0o600` on Unix) if needed.
    pub fn lock_shared(lock_path: &Path) -> io::Result<Self> {
        let file = open_lock_file(lock_path, false)?;
        lock_file(&file, false)?;
        Ok(Self { file })
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        unlock_file(&self.file);
    }
}

fn open_lock_file(lock_path: &Path, exclusive: bool) -> io::Result<fs::File> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(lock_path) {
        Ok(file) => {
            let _ = set_owner_only_permissions(lock_path);
            Ok(file)
        }
        Err(err) if !exclusive && err.kind() == io::ErrorKind::PermissionDenied && lock_path.exists() => {
            fs::OpenOptions::new().read(true).open(lock_path)
        }
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
fn lock_file(file: &fs::File, exclusive: bool) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let op = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    loop {
        // SAFETY: `file` holds an open valid file descriptor for the duration of the call.
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(unix)]
fn unlock_file(file: &fs::File) {
    use std::os::unix::io::AsRawFd;
    // SAFETY: `file` holds an open valid file descriptor until `self.file` is dropped.
    unsafe {
        let _ = libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
}

#[cfg(windows)]
mod win_lock {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::AsRawHandle;

    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(
            h_file: *mut c_void,
            dw_flags: u32,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;

        fn UnlockFileEx(
            h_file: *mut c_void,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
    }

    pub(super) fn lock(file: &std::fs::File, exclusive: bool) -> io::Result<()> {
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: std::ptr::null_mut(),
        };
        let flags = if exclusive {
            LOCKFILE_EXCLUSIVE_LOCK
        } else {
            0
        };
        // SAFETY: `file` holds an open valid Win32 HANDLE and `overlapped` is valid for the call.
        let ok = unsafe {
            LockFileEx(
                file.as_raw_handle(),
                flags,
                0,
                1,
                0,
                &mut overlapped,
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn unlock(file: &std::fs::File) {
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: std::ptr::null_mut(),
        };
        // SAFETY: `file` holds an open valid Win32 HANDLE and `overlapped` is valid for the call.
        unsafe {
            let _ = UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &mut overlapped);
        }
    }
}

#[cfg(windows)]
fn lock_file(file: &fs::File, exclusive: bool) -> io::Result<()> {
    win_lock::lock(file, exclusive)
}

#[cfg(windows)]
fn unlock_file(file: &fs::File) {
    win_lock::unlock(file);
}

#[cfg(not(any(unix, windows)))]
fn lock_file(_file: &fs::File, _exclusive: bool) -> io::Result<()> {
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn unlock_file(_file: &fs::File) {}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn ensure_state_dir_creates_dir_and_gitignore() {
        let dir = tempdir().unwrap();
        let state_dir = ensure_state_dir(dir.path()).unwrap();

        assert_eq!(state_dir, dir.path().join(".code-companion"));
        assert!(state_dir.is_dir());
        assert_eq!(
            fs::read_to_string(state_dir.join(".gitignore")).unwrap(),
            "*\n"
        );

        // Calling again is idempotent and restores modified .gitignore.
        fs::write(state_dir.join(".gitignore"), "wrong\n").unwrap();
        let state_dir_again = ensure_state_dir(dir.path()).unwrap();
        assert_eq!(state_dir_again, state_dir);
        assert_eq!(
            fs::read_to_string(state_dir.join(".gitignore")).unwrap(),
            "*\n"
        );
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }
}
