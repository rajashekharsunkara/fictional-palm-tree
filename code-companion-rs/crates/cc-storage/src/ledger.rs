//! Append-only SHA-256 hash-chained activity ledger and workspace digest diffing.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::report::render_html_document;
use crate::{
    ensure_state_dir, set_owner_only_permissions, sha256_file, sha256_hex, FileLockGuard,
    StorageError, DEFAULT_EXCLUDED_DIRS,
};

/// Subdirectory under `.code-companion/` storing activity logs and reports.
pub const LOGS_DIR_NAME: &str = "logs";

/// Filename of the hash-chained JSONL activity log.
pub const ACTIVITY_LOG_FILE: &str = "activity.jsonl";

/// Default filename of the standalone HTML activity report.
pub const REPORT_HTML_FILE: &str = "report.html";

/// Previous hash recorded on the very first ledger entry (`seq = 1`).
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Outcome status of a recorded tool invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum EntryStatus {
    #[default]
    Allowed,
    Blocked,
    Error,
}

impl EntryStatus {
    /// Completion of the call, independent of delivery or durability.
    /// Failure without a receipt is not evidence that nothing changed.
    pub fn completion(self, recorded_writes: usize) -> &'static str {
        match self {
            Self::Allowed => "completed",
            _ if recorded_writes > 0 => "partial",
            Self::Blocked => "refused",
            Self::Error => "unknown",
        }
    }
}

impl fmt::Display for EntryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EntryStatus::Allowed => f.write_str("allowed"),
            EntryStatus::Blocked => f.write_str("blocked"),
            EntryStatus::Error => f.write_str("error"),
        }
    }
}

/// Record of file content exposed to an AI client ("what the AI saw").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadRecord {
    pub path: String,
    pub start_line: Option<usize>,
    pub end_line: Option<usize>,
    pub content_sha256: String,
}

/// Record of a file mutation attributed to a tool call or command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileWriteRecord {
    pub path: String,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    pub operation: String,
}

/// A single immutable, hash-chained entry in `activity.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    pub timestamp: String,
    pub session_id: String,
    pub client_id: String,
    pub tool: String,
    pub category: String,
    pub status: EntryStatus,
    pub reason: Option<String>,
    pub files_read: Vec<FileReadRecord>,
    pub files_written: Vec<FileWriteRecord>,
    pub command_argv: Option<Vec<String>>,
    pub egress_url: Option<String>,
    pub secrets_scrubbed: usize,
    pub duration_ms: u64,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Caller-supplied fields for appending a new [`LedgerEntry`].
///
/// `seq`, `prev_hash`, `entry_hash`, and (when omitted) `timestamp` are populated automatically.
#[derive(Debug, Clone, Default)]
pub struct LedgerEntryDraft {
    pub timestamp: Option<String>,
    pub session_id: String,
    pub client_id: String,
    pub tool: String,
    pub category: String,
    pub status: EntryStatus,
    pub reason: Option<String>,
    pub files_read: Vec<FileReadRecord>,
    pub files_written: Vec<FileWriteRecord>,
    pub command_argv: Option<Vec<String>>,
    pub egress_url: Option<String>,
    pub secrets_scrubbed: usize,
    pub duration_ms: u64,
}

/// Errors produced when verifying the hash chain of `activity.jsonl`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ChainVerifyError {
    #[error("failed to read activity log: {message}")]
    Io { message: String },

    #[error("invalid JSON at line {line}: {message}")]
    InvalidJson { line: usize, message: String },

    #[error("sequence mismatch at line {line}: expected {expected}, found {actual}")]
    SequenceMismatch {
        line: usize,
        expected: u64,
        actual: u64,
    },

    #[error("prev_hash mismatch at line {line} (seq {seq}): expected {expected}, found {actual}")]
    PrevHashMismatch {
        line: usize,
        seq: u64,
        expected: String,
        actual: String,
    },

    #[error("entry_hash mismatch at line {line} (seq {seq}): expected {expected}, found {actual}")]
    EntryHashMismatch {
        line: usize,
        seq: u64,
        expected: String,
        actual: String,
    },
}

/// Canonical payload hashed to produce `LedgerEntry::entry_hash`.
#[derive(Serialize)]
struct HashableLedgerPayload<'a> {
    seq: u64,
    timestamp: &'a str,
    session_id: &'a str,
    client_id: &'a str,
    tool: &'a str,
    category: &'a str,
    status: EntryStatus,
    reason: &'a Option<String>,
    files_read: &'a [FileReadRecord],
    files_written: &'a [FileWriteRecord],
    command_argv: &'a Option<Vec<String>>,
    egress_url: &'a Option<String>,
    secrets_scrubbed: usize,
    duration_ms: u64,
    prev_hash: &'a str,
}

impl LedgerEntry {
    /// Recomputes the canonical SHA-256 hash over all entry fields except `entry_hash`.
    pub fn compute_hash(&self) -> String {
        let payload = HashableLedgerPayload {
            seq: self.seq,
            timestamp: &self.timestamp,
            session_id: &self.session_id,
            client_id: &self.client_id,
            tool: &self.tool,
            category: &self.category,
            status: self.status,
            reason: &self.reason,
            files_read: &self.files_read,
            files_written: &self.files_written,
            command_argv: &self.command_argv,
            egress_url: &self.egress_url,
            secrets_scrubbed: self.secrets_scrubbed,
            duration_ms: self.duration_ms,
            prev_hash: &self.prev_hash,
        };
        // All fields are infallible JSON types; unwrap is unreachable.
        let bytes = serde_json::to_vec(&payload).expect("ledger payload serializes to JSON");
        sha256_hex(&bytes)
    }
}

/// Append-only hash-chained JSONL activity log rooted at `<workspace>/.code-companion/logs/`.
#[derive(Debug, Clone)]
pub struct ActivityLedger {
    workspace_root: PathBuf,
    log_path: PathBuf,
    lock_path: PathBuf,
    write_lock: Arc<Mutex<()>>,
}

impl ActivityLedger {
    /// Opens or initializes the activity ledger for `workspace_root`.
    ///
    /// Bootstraps `<workspace_root>/.code-companion/` (with `.gitignore`) and the `logs/` directory.
    pub fn new(workspace_root: impl AsRef<Path>) -> io::Result<Self> {
        let workspace_root = workspace_root.as_ref().to_path_buf();
        let state_dir = ensure_state_dir(&workspace_root)?;
        let logs_dir = state_dir.join(LOGS_DIR_NAME);
        fs::create_dir_all(&logs_dir)?;
        let log_path = logs_dir.join(ACTIVITY_LOG_FILE);
        let lock_path = logs_dir.join(format!("{ACTIVITY_LOG_FILE}.lock"));

        Ok(Self {
            workspace_root,
            log_path,
            lock_path,
            write_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Returns the workspace root directory associated with this ledger.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Returns the path to `activity.jsonl`.
    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    /// Returns the default standalone HTML report path (`<workspace>/.code-companion/logs/report.html`).
    pub fn default_report_path(&self) -> PathBuf {
        self.workspace_root
            .join(crate::STATE_DIR_NAME)
            .join(LOGS_DIR_NAME)
            .join(REPORT_HTML_FILE)
    }

    /// Appends a new hash-chained entry to `activity.jsonl` and returns the finalized entry.
    pub fn append(&self, draft: LedgerEntryDraft) -> Result<LedgerEntry, StorageError> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if let Some(parent) = self.log_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let _os_lock = FileLockGuard::lock_exclusive(&self.lock_path)?;
        let (_count, prev_seq, prev_hash) = self.verify_chain_unlocked()?;
        let timestamp = draft
            .timestamp
            .unwrap_or_else(|| Utc::now().to_rfc3339());

        let mut entry = LedgerEntry {
            seq: prev_seq + 1,
            timestamp,
            session_id: draft.session_id,
            client_id: draft.client_id,
            tool: draft.tool,
            category: draft.category,
            status: draft.status,
            reason: draft.reason,
            files_read: draft.files_read,
            files_written: draft.files_written,
            command_argv: draft.command_argv,
            egress_url: draft.egress_url,
            secrets_scrubbed: draft.secrets_scrubbed,
            duration_ms: draft.duration_ms,
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = entry.compute_hash();

        let line = serde_json::to_string(&entry)?;
        let existed = self.log_path.exists();
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)?;
        if !existed {
            let _ = set_owner_only_permissions(&self.log_path);
        }
        writeln!(file, "{line}")?;
        file.flush()?;
        file.sync_data()?;

        Ok(entry)
    }

    /// Reads and hash-chain-verifies all entries from `activity.jsonl`.
    /// Returns an empty vector if the file does not exist, or `Err(StorageError::Chain(_))`
    /// if any entry is malformed, missing, out of sequence, or tampered.
    pub fn read_entries(&self) -> Result<Vec<LedgerEntry>, StorageError> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_shared(&self.lock_path)?;
        self.read_entries_verified_unlocked()
            .map_err(StorageError::Chain)
    }

    /// Verifies sequence continuity, `prev_hash` links, and `entry_hash` digests across the entire log.
    ///
    /// Returns the number of verified entries (`Ok(0)` if the log does not exist or is empty).
    pub fn verify_chain(&self) -> Result<usize, ChainVerifyError> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = FileLockGuard::lock_shared(&self.lock_path).map_err(|err| {
            ChainVerifyError::Io {
                message: err.to_string(),
            }
        })?;
        self.verify_chain_unlocked().map(|(count, _, _)| count)
    }

    /// Generates a standalone, HTML-escaped report summarizing activity, exposure, mutations,
    /// blocked actions, secret scrubs, and hash-chain integrity.
    ///
    /// If `output_path` is `None`, writes to `<workspace>/.code-companion/logs/report.html`.
    pub fn render_html_report(&self, output_path: Option<&Path>) -> Result<PathBuf, StorageError> {
        let out_path = output_path
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.default_report_path());

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let (chain_status, entries) = {
            let _guard = self
                .write_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _os_lock = FileLockGuard::lock_shared(&self.lock_path)?;
            let status = self.verify_chain_unlocked().map(|(count, _, _)| count);
            let (entries, _) = self.read_entries_lenient_unlocked();
            (status, entries)
        };
        let html = render_html_document(
            &self.workspace_root,
            &entries,
            &chain_status,
            &Utc::now().to_rfc3339(),
        );
        fs::write(&out_path, html)?;
        Ok(out_path)
    }

    /// Returns `true` iff any `Allowed` entry in `activity.jsonl` recorded `rel_path` in
    /// `files_written`, normalizing `./` prefixes and `\` path separators.
    pub fn was_file_written_by_ai(&self, rel_path: &str) -> Result<bool, StorageError> {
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

    fn verify_chain_unlocked(&self) -> Result<(usize, u64, String), ChainVerifyError> {
        let file = match fs::File::open(&self.log_path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok((0, 0, GENESIS_HASH.to_string()));
            }
            Err(err) => {
                return Err(ChainVerifyError::Io {
                    message: err.to_string(),
                });
            }
        };

        let reader = BufReader::new(file);
        let mut expected_seq = 1u64;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut count = 0usize;

        for (idx, raw_line) in reader.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.map_err(|err| ChainVerifyError::Io {
                message: err.to_string(),
            })?;
            if line.trim().is_empty() {
                continue;
            }

            let entry: LedgerEntry =
                serde_json::from_str(&line).map_err(|err| ChainVerifyError::InvalidJson {
                    line: line_no,
                    message: err.to_string(),
                })?;

            if entry.seq != expected_seq {
                return Err(ChainVerifyError::SequenceMismatch {
                    line: line_no,
                    expected: expected_seq,
                    actual: entry.seq,
                });
            }
            if entry.prev_hash != expected_prev {
                return Err(ChainVerifyError::PrevHashMismatch {
                    line: line_no,
                    seq: entry.seq,
                    expected: expected_prev,
                    actual: entry.prev_hash,
                });
            }
            let recomputed = entry.compute_hash();
            if entry.entry_hash != recomputed {
                return Err(ChainVerifyError::EntryHashMismatch {
                    line: line_no,
                    seq: entry.seq,
                    expected: recomputed,
                    actual: entry.entry_hash,
                });
            }

            expected_seq += 1;
            expected_prev = entry.entry_hash;
            count += 1;
        }

        let last_seq = expected_seq - 1;
        Ok((count, last_seq, expected_prev))
    }

    fn read_entries_verified_unlocked(&self) -> Result<Vec<LedgerEntry>, ChainVerifyError> {
        let file = match fs::File::open(&self.log_path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(ChainVerifyError::Io {
                    message: err.to_string(),
                });
            }
        };

        let reader = BufReader::new(file);
        let mut expected_seq = 1u64;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut entries = Vec::new();

        for (idx, raw_line) in reader.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.map_err(|err| ChainVerifyError::Io {
                message: err.to_string(),
            })?;
            if line.trim().is_empty() {
                continue;
            }

            let entry: LedgerEntry =
                serde_json::from_str(&line).map_err(|err| ChainVerifyError::InvalidJson {
                    line: line_no,
                    message: err.to_string(),
                })?;

            if entry.seq != expected_seq {
                return Err(ChainVerifyError::SequenceMismatch {
                    line: line_no,
                    expected: expected_seq,
                    actual: entry.seq,
                });
            }
            if entry.prev_hash != expected_prev {
                return Err(ChainVerifyError::PrevHashMismatch {
                    line: line_no,
                    seq: entry.seq,
                    expected: expected_prev,
                    actual: entry.prev_hash,
                });
            }
            let recomputed = entry.compute_hash();
            if entry.entry_hash != recomputed {
                return Err(ChainVerifyError::EntryHashMismatch {
                    line: line_no,
                    seq: entry.seq,
                    expected: recomputed,
                    actual: entry.entry_hash,
                });
            }

            expected_seq += 1;
            expected_prev = entry.entry_hash.clone();
            entries.push(entry);
        }

        Ok(entries)
    }

    #[allow(dead_code)]
    pub(crate) fn read_entries_lenient(&self) -> (Vec<LedgerEntry>, Option<ChainVerifyError>) {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _os_lock = match FileLockGuard::lock_shared(&self.lock_path) {
            Ok(lock) => lock,
            Err(err) => {
                return (
                    Vec::new(),
                    Some(ChainVerifyError::Io {
                        message: err.to_string(),
                    }),
                );
            }
        };
        self.read_entries_lenient_unlocked()
    }

    fn read_entries_lenient_unlocked(&self) -> (Vec<LedgerEntry>, Option<ChainVerifyError>) {
        let file = match fs::File::open(&self.log_path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return (Vec::new(), None),
            Err(err) => {
                return (
                    Vec::new(),
                    Some(ChainVerifyError::Io {
                        message: err.to_string(),
                    }),
                );
            }
        };

        let mut entries = Vec::new();
        let mut first_err = None;
        let reader = BufReader::new(file);
        for (idx, raw_line) in reader.lines().enumerate() {
            let line_no = idx + 1;
            let line = match raw_line {
                Ok(line) => line,
                Err(err) => {
                    first_err = Some(ChainVerifyError::Io {
                        message: err.to_string(),
                    });
                    break;
                }
            };
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<LedgerEntry>(&line) {
                Ok(entry) => entries.push(entry),
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(ChainVerifyError::InvalidJson {
                            line: line_no,
                            message: err.to_string(),
                        });
                    }
                }
            }
        }

        (entries, first_err)
    }
}

/// Normalizes a relative path by converting `\` to `/` and stripping redundant `.` / empty segments.
fn normalize_rel_path(path: &str) -> String {
    path.replace('\\', "/")
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Walks `root` and computes SHA-256 digests for every regular file, keyed by POSIX relative path.
///
/// Excludes `.git`, `.code-companion`, `.venv`, `venv`, `node_modules`, `target`,
/// `__pycache__`, `dist`, and `build`, and skips symlinks.
pub fn snapshot_workspace_digests(root: &Path) -> io::Result<BTreeMap<String, String>> {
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
    };

    for entry in entries {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let path = entry.path();

        if file_type.is_dir() {
            if DEFAULT_EXCLUDED_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            walk_digests(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            out.insert(rel, sha256_file(&path)?);
        }
    }

    Ok(())
}

/// Diffs two workspace digest snapshots and returns sorted [`FileWriteRecord`] entries for
/// created, modified, and deleted files.
pub fn diff_workspace_digests(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> Vec<FileWriteRecord> {
    let all_paths: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    let mut changes = Vec::new();

    for path in all_paths {
        match (before.get(path), after.get(path)) {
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

    changes
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_draft(tool: &str, status: EntryStatus) -> LedgerEntryDraft {
        LedgerEntryDraft {
            session_id: "sess-1".into(),
            client_id: "claude".into(),
            tool: tool.into(),
            category: "read".into(),
            status,
            duration_ms: 12,
            ..Default::default()
        }
    }

    #[test]
    fn empty_ledger_verifies_as_zero() {
        let dir = tempdir().unwrap();
        let ledger = ActivityLedger::new(dir.path()).unwrap();
        assert_eq!(ledger.verify_chain().unwrap(), 0);
        assert!(ledger.read_entries().unwrap().is_empty());
    }

    #[test]
    fn append_and_verify_chain() {
        let dir = tempdir().unwrap();
        let ledger = ActivityLedger::new(dir.path()).unwrap();

        let mut d1 = sample_draft("view_file", EntryStatus::Allowed);
        d1.files_read.push(FileReadRecord {
            path: "src/main.rs".into(),
            start_line: Some(1),
            end_line: Some(40),
            content_sha256: sha256_hex(b"fn main() {}"),
        });
        let e1 = ledger.append(d1).unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e1.prev_hash, GENESIS_HASH);
        assert_eq!(e1.entry_hash.len(), 64);

        let mut d2 = sample_draft("replace_content", EntryStatus::Allowed);
        d2.category = "write".into();
        d2.files_written.push(FileWriteRecord {
            path: "src/main.rs".into(),
            before_sha256: Some(sha256_hex(b"old")),
            after_sha256: Some(sha256_hex(b"new")),
            operation: "modify".into(),
        });
        d2.secrets_scrubbed = 2;
        let e2 = ledger.append(d2).unwrap();
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);

        let mut d3 = sample_draft("custom_fetch_page", EntryStatus::Blocked);
        d3.category = "egress".into();
        d3.reason = Some("SSRF blocked".into());
        d3.egress_url = Some("http://169.254.169.254/latest/meta-data".into());
        let e3 = ledger.append(d3).unwrap();
        assert_eq!(e3.seq, 3);
        assert_eq!(e3.prev_hash, e2.entry_hash);

        assert_eq!(ledger.verify_chain().unwrap(), 3);
        assert_eq!(ledger.read_entries().unwrap().len(), 3);
    }

    #[test]
    fn verify_chain_detects_tampered_payload() {
        let dir = tempdir().unwrap();
        let ledger = ActivityLedger::new(dir.path()).unwrap();
        ledger
            .append(sample_draft("view_file", EntryStatus::Allowed))
            .unwrap();
        ledger
            .append(sample_draft("run_command", EntryStatus::Blocked))
            .unwrap();

        let original = fs::read_to_string(ledger.log_path()).unwrap();
        let tampered = original.replace("run_command", "harmless_op");
        fs::write(ledger.log_path(), tampered).unwrap();

        let err = ledger.verify_chain().unwrap_err();
        assert!(matches!(err, ChainVerifyError::EntryHashMismatch { line: 2, seq: 2, .. }));
    }

    #[test]
    fn verify_chain_detects_deleted_line_and_broken_prev_hash() {
        let dir = tempdir().unwrap();
        let ledger = ActivityLedger::new(dir.path()).unwrap();
        ledger
            .append(sample_draft("t1", EntryStatus::Allowed))
            .unwrap();
        ledger
            .append(sample_draft("t2", EntryStatus::Allowed))
            .unwrap();
        ledger
            .append(sample_draft("t3", EntryStatus::Allowed))
            .unwrap();

        let lines: Vec<String> = fs::read_to_string(ledger.log_path())
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        fs::write(
            ledger.log_path(),
            format!("{}\n{}\n", lines[0], lines[2]),
        )
        .unwrap();

        let err = ledger.verify_chain().unwrap_err();
        assert!(matches!(
            err,
            ChainVerifyError::SequenceMismatch {
                line: 2,
                expected: 2,
                actual: 3
            }
        ));
    }

    #[test]
    fn snapshot_and_diff_workspace_digests_excludes_ignored_dirs() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src/a.rs"), "v1").unwrap();
        fs::write(root.join("keep.txt"), "same").unwrap();
        fs::write(root.join("remove.txt"), "bye").unwrap();

        for excluded in DEFAULT_EXCLUDED_DIRS {
            let p = root.join(excluded);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("ignored.txt"), "noise").unwrap();
        }

        let before = snapshot_workspace_digests(root).unwrap();
        assert_eq!(before.len(), 3);
        assert!(before.contains_key("src/a.rs"));
        assert!(before.contains_key("keep.txt"));
        assert!(before.contains_key("remove.txt"));

        fs::write(root.join("src/a.rs"), "v2").unwrap();
        fs::remove_file(root.join("remove.txt")).unwrap();
        fs::write(root.join("created.txt"), "hello").unwrap();
        fs::write(root.join("node_modules/ignored.txt"), "changed noise").unwrap();

        let after = snapshot_workspace_digests(root).unwrap();
        let diff = diff_workspace_digests(&before, &after);
        assert_eq!(diff.len(), 3);

        assert_eq!(diff[0].path, "created.txt");
        assert_eq!(diff[0].operation, "create");
        assert!(diff[0].before_sha256.is_none());
        assert!(diff[0].after_sha256.is_some());

        assert_eq!(diff[1].path, "remove.txt");
        assert_eq!(diff[1].operation, "delete");
        assert!(diff[1].before_sha256.is_some());
        assert!(diff[1].after_sha256.is_none());

        assert_eq!(diff[2].path, "src/a.rs");
        assert_eq!(diff[2].operation, "modify");
        assert_ne!(diff[2].before_sha256, diff[2].after_sha256);
    }

    #[test]
    fn render_html_report_escapes_html_and_shows_chain_badge() {
        let dir = tempdir().unwrap();
        let ledger = ActivityLedger::new(dir.path()).unwrap();

        let mut d1 = sample_draft("view_file", EntryStatus::Allowed);
        d1.client_id = "<script>alert(1)</script>".into();
        d1.files_read.push(FileReadRecord {
            path: "src/<evil>.rs".into(),
            start_line: Some(1),
            end_line: Some(10),
            content_sha256: "abcdef0123456789".into(),
        });
        d1.files_written.push(FileWriteRecord {
            path: "out/\"quoted\".txt".into(),
            before_sha256: None,
            after_sha256: Some("1234567890abcdef".into()),
            operation: "create".into(),
        });
        d1.secrets_scrubbed = 1;
        ledger.append(d1).unwrap();

        let mut d2 = sample_draft("run_command", EntryStatus::Blocked);
        d2.category = "command".into();
        d2.reason = Some("Blocked <b>shell</b> operator & 'pipe'".into());
        d2.command_argv = Some(vec!["echo".into(), "<hi>".into()]);
        d2.egress_url = Some("https://example.com/?a=1&b=<2>".into());
        ledger.append(d2).unwrap();

        let report_path = ledger.render_html_report(None).unwrap();
        assert_eq!(report_path, ledger.default_report_path());
        let html = fs::read_to_string(&report_path).unwrap();

        assert!(html.contains("VERIFIED (2 entries)"));
        assert!(html.contains("What the AI Saw"));
        assert!(html.contains("Modified Files"));
        assert!(html.contains("Blocked Actions &amp; Secret Scrubs"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("src/&lt;evil&gt;.rs"));
        assert!(html.contains("out/&quot;quoted&quot;.txt"));
        assert!(html.contains("Blocked &lt;b&gt;shell&lt;/b&gt; operator &amp; &#39;pipe&#39;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("src/<evil>.rs"));

        // Tamper the log and ensure report renders TAMPERED badge.
        let orig = fs::read_to_string(ledger.log_path()).unwrap();
        fs::write(ledger.log_path(), orig.replace("view_file", "tampered")).unwrap();
        let report_path_2 = ledger.render_html_report(Some(&dir.path().join("custom.html"))).unwrap();
        let html_2 = fs::read_to_string(&report_path_2).unwrap();
        assert!(html_2.contains("TAMPERED"));
    }

    #[test]
    fn was_file_written_by_ai_normalizes_paths_and_requires_allowed_status() {
        let dir = tempdir().unwrap();
        let ledger = ActivityLedger::new(dir.path()).unwrap();

        assert!(!ledger.was_file_written_by_ai("src/app.rs").unwrap());
        assert!(!ledger.was_file_written_by_ai("").unwrap());

        let mut allowed = sample_draft("replace_content", EntryStatus::Allowed);
        allowed.category = "write".into();
        allowed.files_written.push(FileWriteRecord {
            path: "./src\\sub/app.rs".into(),
            before_sha256: Some(sha256_hex(b"old")),
            after_sha256: Some(sha256_hex(b"new")),
            operation: "modify".into(),
        });
        ledger.append(allowed).unwrap();

        let mut blocked = sample_draft("write_file", EntryStatus::Blocked);
        blocked.category = "write".into();
        blocked.files_written.push(FileWriteRecord {
            path: "secret.txt".into(),
            before_sha256: None,
            after_sha256: None,
            operation: "create".into(),
        });
        ledger.append(blocked).unwrap();

        let mut errored = sample_draft("write_file", EntryStatus::Error);
        errored.category = "write".into();
        errored.files_written.push(FileWriteRecord {
            path: "failed.txt".into(),
            before_sha256: None,
            after_sha256: None,
            operation: "create".into(),
        });
        ledger.append(errored).unwrap();

        assert!(ledger.was_file_written_by_ai("src/sub/app.rs").unwrap());
        assert!(ledger.was_file_written_by_ai("./src/sub/app.rs").unwrap());
        assert!(ledger.was_file_written_by_ai("src\\sub\\app.rs").unwrap());
        assert!(!ledger.was_file_written_by_ai("secret.txt").unwrap());
        assert!(!ledger.was_file_written_by_ai("failed.txt").unwrap());
        assert!(!ledger.was_file_written_by_ai("human_file.txt").unwrap());
    }

    #[test]
    fn read_entries_and_append_fail_closed_on_tampered_valid_json() {
        let dir = tempdir().unwrap();
        let ledger = ActivityLedger::new(dir.path()).unwrap();

        let mut d1 = sample_draft("write_file", EntryStatus::Allowed);
        d1.category = "write".into();
        d1.files_written.push(FileWriteRecord {
            path: "a.py".into(),
            before_sha256: None,
            after_sha256: Some(sha256_hex(b"hi")),
            operation: "create".into(),
        });
        ledger.append(d1).unwrap();
        ledger
            .append(sample_draft("view_file", EntryStatus::Allowed))
            .unwrap();

        // Tamper payload while preserving valid JSON syntax.
        let orig = fs::read_to_string(ledger.log_path()).unwrap();
        let tampered = orig.replace("view_file", "tampered_tool");
        fs::write(ledger.log_path(), tampered).unwrap();

        assert!(matches!(
            ledger.read_entries(),
            Err(StorageError::Chain(ChainVerifyError::EntryHashMismatch {
                line: 2,
                seq: 2,
                ..
            }))
        ));
        assert!(matches!(
            ledger.was_file_written_by_ai("a.py"),
            Err(StorageError::Chain(ChainVerifyError::EntryHashMismatch { .. }))
        ));
        assert!(matches!(
            ledger.append(sample_draft("after_tamper", EntryStatus::Allowed)),
            Err(StorageError::Chain(ChainVerifyError::EntryHashMismatch { .. }))
        ));
    }

    #[test]
    fn independent_ledger_instances_serialize_concurrent_appends() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();

        let mut handles = Vec::new();
        for worker in 0..4 {
            let root = root.clone();
            handles.push(std::thread::spawn(move || {
                // Separate ActivityLedger instance per thread exercises OS-level file locking.
                let ledger = ActivityLedger::new(&root).unwrap();
                for i in 0..20 {
                    let mut draft = sample_draft(&format!("tool_{worker}_{i}"), EntryStatus::Allowed);
                    draft.client_id = format!("worker-{worker}");
                    ledger.append(draft).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let ledger = ActivityLedger::new(&root).unwrap();
        assert_eq!(ledger.verify_chain().unwrap(), 80);
        let entries = ledger.read_entries().unwrap();
        assert_eq!(entries.len(), 80);
        for (idx, entry) in entries.iter().enumerate() {
            assert_eq!(entry.seq, (idx as u64) + 1);
        }
    }
}
