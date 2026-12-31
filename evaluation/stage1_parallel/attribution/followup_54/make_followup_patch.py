"""Generate minimal incremental followup.patch relative to integ (capture_gaps + recovery + attribution).

Usage:
    python3 -B make_followup_patch.py /path/to/staged/integ/code-companion-rs
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
OUT_PATCH = HERE / "followup.patch"


def replace_once(path: Path, old: str, new: str, label: str) -> None:
    text = path.read_text()
    count = text.count(old)
    if count != 1:
        raise ValueError(f"{path.name} [{label}]: expected 1 occurrence, found {count}")
    path.write_text(text.replace(old, new, 1))


def apply_edits(work: Path) -> None:
    lib_rs = work / "crates/cc-storage/src/lib.rs"
    ops_rs = work / "crates/cc-storage/src/operations.rs"
    server_rs = work / "crates/cc-cli/src/server.rs"

    # 1. Re-export SessionLiveness and UndoBlockReason from cc-storage.
    replace_once(
        lib_rs,
        """pub use operations::{
    inspect_operations_readonly, OperationJournal, OperationRecord, OperationState,
    OperationsSnapshot, SessionLockGuard, MAX_OPERATION_RECORDS, OPERATIONS_JOURNAL_FILE,
    OPERATIONS_JOURNAL_LOCK_FILE,
};""",
        """pub use operations::{
    inspect_operations_readonly, OperationJournal, OperationRecord, OperationState,
    OperationsSnapshot, SessionLiveness, SessionLockGuard, UndoBlockReason,
    MAX_OPERATION_RECORDS, OPERATIONS_JOURNAL_FILE, OPERATIONS_JOURNAL_LOCK_FILE,
};""",
        "lib:reexport",
    )

    # 2. Add SessionLiveness & UndoBlockReason and use BTreeMap for per-call probe caching.
    replace_once(
        ops_rs,
        """use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};""",
        """use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};""",
        "ops:import",
    )

    replace_once(
        ops_rs,
        """/// Durable execution state of a mutating tool operation.""",
        """/// Observed liveness of a session lock file (strictly non-blocking probe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLiveness {
    /// Single-link regular lock file is currently exclusively held by a live session.
    Live,
    /// Single-link regular lock file allowed a non-blocking exclusive lock (confirmed dead).
    Dead,
    /// Lock file is missing, non-regular, symlinked, multi-linked, unreadable, or failed to probe.
    Unknown,
}

/// Classification of why an undo request is blocked by unresolved operation records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UndoBlockReason {
    /// Blocking operation(s) belong to a confirmed-live session still in progress.
    InProgress,
    /// Blocking operation(s) are confirmed interrupted/incomplete (or confirmed dead).
    Interrupted,
    /// At least one blocking `in_progress` operation has unavailable/unverifiable liveness.
    LivenessUnknown,
    /// Both an interrupted/incomplete operation and a live in-progress operation block this undo.
    InterruptedAndInProgress,
    /// A prior `partial` edit without a reliable undo journal blocks this undo.
    PartialUnreliable,
}

impl UndoBlockReason {
    /// User-visible refusal message matching the observed operation state.
    pub fn message(self) -> &'static str {
        match self {
            Self::InProgress => "Another operation is currently in progress. Undo refused.",
            Self::Interrupted => "An interrupted operation is incomplete. Undo refused.",
            Self::LivenessUnknown => {
                "Operation liveness is unknown and unavailable; state cannot be confirmed. Undo refused."
            }
            Self::InterruptedAndInProgress => {
                "An interrupted operation is incomplete and another operation is in progress. Undo refused."
            }
            Self::PartialUnreliable => {
                "A prior partial edit makes the undo journal unreliable. Undo refused."
            }
        }
    }
}

/// Durable execution state of a mutating tool operation.""",
        "ops:enums",
    )

    # 3. Replace begin_operation_with_context's conflated message with scoped liveness classification.
    replace_once(
        ops_rs,
        """        // Refuse workspace-wide/ambiguous undo and targeted undo that touches or may alias
        // an unresolved file. Clean targeted undo on an unrelated single-file target proceeds
        // and is re-checked against undo_journal.json and inode link counts before mutation.
        if tool == "undo_last_edit" {
            let has_incomplete = disk.records.iter().any(|r| {
                matches!(
                    r.state,
                    OperationState::Incomplete | OperationState::InProgress
                )
            });
            let refusal = || {
                Err(StorageError::InvalidInput(if has_incomplete {
                    "Interrupted or incomplete operation. Undo refused.".into()
                } else {
                    "Partial edit without reliable undo journal".into()
                }))
            };
            match unresolved_targets_from_records(&disk.records, session_id, None) {
                None => return refusal(),
                Some(targets) if !targets.is_empty() => {
                    if !targets_all_safe
                        || normalized_targets.is_empty()
                        || !normalized_targets.iter().all(|p| is_safe_op_rel_path(p))
                        || normalized_targets
                            .iter()
                            .any(|t| targets.iter().any(|b| paths_may_overlap(t, b)))
                    {
                        return refusal();
                    }
                }
                Some(_) => {}
            }
        }""",
        """        // Refuse workspace-wide/ambiguous undo and targeted undo that touches or may alias
        // an unresolved file. Clean targeted undo on an unrelated single-file target proceeds
        // and is re-checked against undo_journal.json and inode link counts before mutation.
        if tool == "undo_last_edit" {
            let blockers = self.blocking_records_for_undo(
                &disk.records,
                session_id,
                None,
                if targets_all_safe {
                    Some(&normalized_targets)
                } else {
                    None
                },
                &[],
            );
            if !blockers.is_empty() {
                let reason = self.classify_undo_blockers(&blockers, session_id);
                return Err(StorageError::InvalidInput(reason.message().into()));
            }
        }""",
        "ops:begin-classify",
    )

    # 4. Update reconcile_on_restart to require positive evidence of death (never fabricate Incomplete on Unknown).
    replace_once(
        ops_rs,
        """        let mut stale_lock_paths = Vec::new();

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
            self.save_unlocked(&disk, &mut guard)?;
            for path in stale_lock_paths {
                let _ = fs::remove_file(path);
            }
        }
        Ok(transitioned)""",
        """        let mut stale_lock_paths = Vec::new();
        let mut liveness_cache: HashMap<String, SessionLiveness> = HashMap::new();
        let mut unknown_liveness = false;

        for rec in &mut disk.records {
            if rec.state != OperationState::InProgress {
                continue;
            }
            if active_session_id == Some(rec.session_id.as_str()) {
                continue;
            }
            let lock_path = self.session_lock_path(&rec.session_id);
            let liveness = *liveness_cache
                .entry(rec.session_id.clone())
                .or_insert_with(|| probe_session_liveness_path(&lock_path));
            match liveness {
                SessionLiveness::Dead => {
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
                SessionLiveness::Live => {}
                SessionLiveness::Unknown => {
                    unknown_liveness = true;
                }
            }
        }

        if !transitioned.is_empty() {
            self.save_unlocked(&disk, &mut guard)?;
            for path in stale_lock_paths {
                let _ = fs::remove_file(path);
            }
        }
        if unknown_liveness {
            return Err(StorageError::InvalidInput(
                "Operation liveness is unknown; state cannot be confirmed.".into(),
            ));
        }
        Ok(transitioned)""",
        "ops:reconcile",
    )

    # 5. Add probe_session_liveness, check_undo_scope, blocking_records_for_undo, classify_undo_blockers.
    replace_once(
        ops_rs,
        """    /// Looks up `operation_id` read-only, returning `(record, total_records, journal_existed)`.""",
        """    /// Probes whether `session_id` currently holds its advisory liveness lock without blocking.
    pub fn probe_session_liveness(&self, session_id: &str) -> SessionLiveness {
        probe_session_liveness_path(&self.session_lock_path(session_id))
    }

    /// Checks whether an undo targeting `target_file` (plus any paths in its matched journal
    /// record) is blocked by unresolved operations. Returns `Err(InvalidInput)` with a
    /// state-accurate [`UndoBlockReason`] message when blocked, or `Ok(single_file_unresolved)`
    /// for follow-on symlink/hardlink checks when permitted.
    pub fn check_undo_scope(
        &self,
        session_id: &str,
        exclude_op_id: Option<&str>,
        target_file: Option<&str>,
        record_paths: &[String],
    ) -> Result<Vec<String>, StorageError> {
        let records = match inspect_operations_readonly(&self.workspace_root) {
            OperationsSnapshot::Absent => return Ok(Vec::new()),
            OperationsSnapshot::Damaged => return Err(unavailable()),
            OperationsSnapshot::Loaded(records) => records,
        };
        let target_norm = target_file
            .filter(|p| is_safe_op_rel_path(p))
            .map(normalize_op_rel_path)
            .filter(|p| !p.is_empty());
        let record_norm: Vec<String> = record_paths
            .iter()
            .filter(|p| is_safe_op_rel_path(p))
            .map(|p| normalize_op_rel_path(p))
            .filter(|p| !p.is_empty())
            .collect();
        let blockers = self.blocking_records_for_undo(
            &records,
            session_id,
            exclude_op_id,
            target_norm.as_ref().map(std::slice::from_ref),
            &record_norm,
        );
        if !blockers.is_empty() {
            let reason = self.classify_undo_blockers(&blockers, session_id);
            return Err(StorageError::InvalidInput(reason.message().into()));
        }
        Ok(unresolved_targets_from_records(&records, session_id, exclude_op_id).unwrap_or_default())
    }

    fn blocking_records_for_undo<'a>(
        &self,
        records: &'a [OperationRecord],
        session_id: &str,
        exclude_op_id: Option<&str>,
        safe_targets: Option<&[String]>,
        extra_record_paths: &[String],
    ) -> Vec<&'a OperationRecord> {
        let targeted_safe = safe_targets.is_some_and(|targets| {
            !targets.is_empty() && targets.iter().all(|p| is_safe_op_rel_path(p))
        });
        let mut blockers = Vec::new();
        for rec in records {
            if exclude_op_id.is_some_and(|id| rec.operation_id == id) {
                continue;
            }
            let blocks = matches!(
                rec.state,
                OperationState::Incomplete | OperationState::InProgress
            ) || (rec.state == OperationState::Partial
                && rec.tool != "undo_last_edit"
                && rec.session_id != session_id
                && !has_confirmed_command_journal(rec));
            if !blocks {
                continue;
            }
            let rec_scoped = is_single_file_op_tool(&rec.tool)
                && !rec.target_paths.is_empty()
                && rec.target_paths.iter().all(|p| is_safe_op_rel_path(p));
            if !rec_scoped || !targeted_safe {
                blockers.push(rec);
                continue;
            }
            let rec_norm: Vec<String> = rec
                .target_paths
                .iter()
                .map(|p| normalize_op_rel_path(p))
                .collect();
            let targets = safe_targets.unwrap_or(&[]);
            let hits_target = targets
                .iter()
                .any(|t| rec_norm.iter().any(|b| paths_may_overlap(t, b)));
            let hits_record = extra_record_paths
                .iter()
                .any(|fp| rec_norm.iter().any(|b| paths_may_overlap(fp, b)));
            if hits_target || hits_record {
                blockers.push(rec);
            }
        }
        blockers
    }

    fn classify_undo_blockers(
        &self,
        blockers: &[&OperationRecord],
        caller_session_id: &str,
    ) -> UndoBlockReason {
        let mut liveness_cache: HashMap<&str, SessionLiveness> = HashMap::new();
        let mut in_progress = false;
        let mut interrupted = false;
        let mut unknown = false;
        let mut partial = false;
        for rec in blockers {
            match rec.state {
                OperationState::Incomplete => interrupted = true,
                OperationState::InProgress => {
                    let liveness = if rec.session_id == caller_session_id {
                        SessionLiveness::Live
                    } else {
                        *liveness_cache
                            .entry(rec.session_id.as_str())
                            .or_insert_with(|| {
                                probe_session_liveness_path(&self.session_lock_path(&rec.session_id))
                            })
                    };
                    match liveness {
                        SessionLiveness::Live => in_progress = true,
                        SessionLiveness::Dead => interrupted = true,
                        SessionLiveness::Unknown => unknown = true,
                    }
                }
                OperationState::Partial => partial = true,
                OperationState::Completed | OperationState::Failed => {}
            }
        }
        if unknown {
            UndoBlockReason::LivenessUnknown
        } else if interrupted && in_progress {
            UndoBlockReason::InterruptedAndInProgress
        } else if interrupted {
            UndoBlockReason::Interrupted
        } else if in_progress {
            UndoBlockReason::InProgress
        } else if partial {
            UndoBlockReason::PartialUnreliable
        } else {
            UndoBlockReason::LivenessUnknown
        }
    }

    /// Looks up `operation_id` read-only, returning `(record, total_records, journal_existed)`.""",
        "ops:helpers",
    )

    replace_once(
        ops_rs,
        """fn unresolved_targets_from_records(
    records: &[OperationRecord],
    session_id: &str,
    exclude_op_id: Option<&str>,
) -> Option<Vec<String>> {
    let mut targets = Vec::new();
    for rec in records {
        if exclude_op_id.is_some_and(|id| rec.operation_id == id) {
            continue;
        }
        let has_confirmed_command_journal = matches!(
            rec.tool.as_str(),
            "run_command" | "run_safe_command"
        ) && rec.checkpoint_id.is_some()
            && matches!(
                rec.capture_status,
                Some(CaptureStatus::Complete | CaptureStatus::Excluded)
            );
        let blocks = matches!(
            rec.state,
            OperationState::Incomplete | OperationState::InProgress
        ) || (rec.state == OperationState::Partial
            && rec.tool != "undo_last_edit"
            && rec.session_id != session_id
            && !has_confirmed_command_journal);""",
        """fn has_confirmed_command_journal(rec: &OperationRecord) -> bool {
    matches!(rec.tool.as_str(), "run_command" | "run_safe_command")
        && rec.checkpoint_id.is_some()
        && matches!(
            rec.capture_status,
            Some(CaptureStatus::Complete | CaptureStatus::Excluded)
        )
}

fn unresolved_targets_from_records(
    records: &[OperationRecord],
    session_id: &str,
    exclude_op_id: Option<&str>,
) -> Option<Vec<String>> {
    let mut targets = Vec::new();
    for rec in records {
        if exclude_op_id.is_some_and(|id| rec.operation_id == id) {
            continue;
        }
        let blocks = matches!(
            rec.state,
            OperationState::Incomplete | OperationState::InProgress
        ) || (rec.state == OperationState::Partial
            && rec.tool != "undo_last_edit"
            && rec.session_id != session_id
            && !has_confirmed_command_journal(rec));""",
        "ops:extract-confirmed-cmd",
    )

    replace_once(
        ops_rs,
        """fn session_is_dead(lock_path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lock_path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("Liveness lock unavailable"));
    }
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
}""",
        """#[cfg(unix)]
fn probe_session_liveness_path(lock_path: &Path) -> SessionLiveness {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lock_path)
    {
        Ok(file) => file,
        Err(_) => return SessionLiveness::Unknown,
    };
    let Ok(meta) = file.metadata() else {
        return SessionLiveness::Unknown;
    };
    if !meta.is_file() || meta.nlink() != 1 {
        return SessionLiveness::Unknown;
    }
    match lock_session_file(&file, true) {
        Ok(true) => {
            use std::os::unix::io::AsRawFd;
            // SAFETY: `file` is valid and currently locked by us.
            unsafe {
                let _ = libc::flock(file.as_raw_fd(), libc::LOCK_UN);
            }
            SessionLiveness::Dead
        }
        Ok(false) => SessionLiveness::Live,
        Err(_) => SessionLiveness::Unknown,
    }
}

#[cfg(not(unix))]
fn probe_session_liveness_path(_lock_path: &Path) -> SessionLiveness {
    SessionLiveness::Unknown
}""",
        "ops:probe-liveness",
    )

    # 6. Add focused unit test in operations.rs for live vs dead vs unknown liveness.
    replace_once(
        ops_rs,
        """        assert!(journal
            .begin_operation("u-blocked", "s4", "default", "undo_last_edit", vec!["b.txt".into()])
            .is_err());
    }
}""",
        """        assert!(journal
            .begin_operation("u-blocked", "s4", "default", "undo_last_edit", vec!["b.txt".into()])
            .is_err());
    }

    #[test]
    fn live_dead_and_unknown_session_liveness_produce_distinct_undo_refusals() {
        let dir = tempdir().unwrap();
        let journal = OperationJournal::new(dir.path()).unwrap();

        // 1. Live session -> refused as "in progress" (not interrupted/incomplete).
        let live_guard = journal.acquire_session_lock("sess-live").unwrap();
        journal
            .begin_operation("op-live", "sess-live", "default", "undo_last_edit", vec!["a.txt".into()])
            .unwrap();
        let err_live = journal
            .begin_operation("u-live", "sess-peer", "default", "undo_last_edit", vec!["a.txt".into()])
            .unwrap_err()
            .to_string();
        assert!(err_live.contains("in progress"), "{err_live}");
        assert!(!err_live.contains("interrupted") && !err_live.contains("incomplete"), "{err_live}");

        // 2. Confirmed dead session -> refused as interrupted/incomplete.
        drop(live_guard);
        let err_dead = journal
            .begin_operation("u-dead", "sess-peer", "default", "undo_last_edit", vec!["a.txt".into()])
            .unwrap_err()
            .to_string();
        assert!(err_dead.contains("interrupted") && err_dead.contains("incomplete"), "{err_dead}");

        // 3. Missing lock file on in_progress record -> stays unknown, never marked incomplete.
        fs::remove_file(journal.session_lock_path("sess-live")).unwrap();
        let err_unk = journal
            .begin_operation("u-unk", "sess-peer", "default", "undo_last_edit", vec!["a.txt".into()])
            .unwrap_err()
            .to_string();
        assert!(err_unk.contains("unknown"), "{err_unk}");
        assert!(!err_unk.contains("interrupted") && !err_unk.contains("in progress"), "{err_unk}");
        let rec_err = journal.reconcile_on_restart(None).unwrap_err().to_string();
        assert!(rec_err.contains("unknown"), "{rec_err}");
        let records = journal.read_records().unwrap();
        assert_eq!(records[0].state, OperationState::InProgress);
        assert!(!records[0].interrupted_on_restart);
    }
}""",
        "ops:unit-test",
    )

    # 7. Update server.rs WorkspaceHandle, validate_unresolved_scope, validate_recovery_record, and call_tool.
    replace_once(
        server_rs,
        """pub struct WorkspaceHandle {
    pub ledger: ActivityLedger,
    pub checkpoints: CheckpointManager,
    pub undo_journal: UndoJournal,
    pub operations: OperationJournal,
    recovery_available: bool,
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
        let operations = OperationJournal::new(root)?;
        let recovery_available = operations.reconcile_on_restart(None).is_ok();
        if !recovery_available {
            tracing::warn!("Operation history unavailable. Mutations disabled on this attachment.");
        }
        Ok(Self {
            ledger: ActivityLedger::new(root)?,
            checkpoints: CheckpointManager::new(root)?,
            undo_journal: UndoJournal::new(root)?,
            operations,
            recovery_available,
        })
    }
}""",
        """pub struct WorkspaceHandle {
    pub ledger: ActivityLedger,
    pub checkpoints: CheckpointManager,
    pub undo_journal: UndoJournal,
    pub operations: OperationJournal,
    recovery_available: bool,
    recovery_error: Option<&'static str>,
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
        let operations = OperationJournal::new(root)?;
        let (recovery_available, recovery_error) = match operations.reconcile_on_restart(None) {
            Ok(_) => (true, None),
            Err(cc_storage::StorageError::InvalidInput(ref msg))
                if msg.contains("liveness is unknown") =>
            {
                tracing::warn!(
                    "Operation liveness is unknown. Mutations disabled on this attachment."
                );
                (
                    false,
                    Some("Operation liveness is unknown and unavailable; state cannot be confirmed. Mutation refused."),
                )
            }
            Err(_) => {
                tracing::warn!(
                    "Operation history unavailable. Mutations disabled on this attachment."
                );
                (false, None)
            }
        };
        Ok(Self {
            ledger: ActivityLedger::new(root)?,
            checkpoints: CheckpointManager::new(root)?,
            undo_journal: UndoJournal::new(root)?,
            operations,
            recovery_available,
            recovery_error,
        })
    }
}""",
        "server:handle",
    )

    replace_once(
        server_rs,
        """    fn validate_unresolved_scope(
        &self,
        root: &Path,
        handle: &WorkspaceHandle,
        target_file: Option<&str>,
        record: Option<&PersistedEditRecord>,
    ) -> Result<(), String> {
        let unresolved = handle
            .operations
            .unresolved_targets_for_undo(
                &self.session_id,
                self.reservation_op_id
                    .as_deref()
                    .or(self.operation_id.as_deref()),
            )
            .map_err(|_| "Operation history unavailable. Undo refused.".to_string())?;
        let Some(unresolved) = unresolved else {
            return Err("An interrupted operation is incomplete. Undo refused.".to_string());
        };
        if unresolved.is_empty() {
            return Ok(());
        }
        let Some(rel) = target_file else {
            return Err("An interrupted operation is incomplete. Undo refused.".to_string());
        };
        let norm_target = rel.replace('\\\\', "/");
        if unresolved.iter().any(|u| {
            u == &norm_target
                || norm_target
                    .strip_prefix(u.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
                || u.strip_prefix(norm_target.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        }) {
            return Err("An interrupted operation is incomplete. Undo refused.".to_string());
        }
        if let Some(rec) = record {
            if rec.files.iter().any(|f| {
                let fp = f.path.replace('\\\\', "/");
                unresolved.iter().any(|u| {
                    u == &fp
                        || fp
                            .strip_prefix(u.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                        || u.strip_prefix(fp.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                })
            }) {
                return Err(
                    "Refusing undo: edit record also covers a file with an unresolved operation."
                        .to_string(),
                );
            }
        }""",
        """    fn validate_unresolved_scope(
        &self,
        root: &Path,
        handle: &WorkspaceHandle,
        target_file: Option<&str>,
        record: Option<&PersistedEditRecord>,
    ) -> Result<(), String> {
        let record_paths: Vec<String> = record
            .map(|rec| rec.files.iter().map(|f| f.path.clone()).collect())
            .unwrap_or_default();
        let unresolved = handle
            .operations
            .check_undo_scope(
                &self.session_id,
                self.reservation_op_id
                    .as_deref()
                    .or(self.operation_id.as_deref()),
                target_file,
                &record_paths,
            )
            .map_err(|err| match err {
                cc_storage::StorageError::InvalidInput(msg)
                    if msg.ends_with("Undo refused.") =>
                {
                    msg
                }
                _ => "Operation history unavailable. Undo refused.".to_string(),
            })?;
        if unresolved.is_empty() {
            return Ok(());
        }
        let Some(rel) = target_file else {
            return Err("An interrupted operation is incomplete. Undo refused.".to_string());
        };
        let norm_target = rel.replace('\\\\', "/");""",
        "server:scope",
    )

    replace_once(
        server_rs,
        """                if !state_ok {
                    return Err(
                        "Refusing undo: originating operation is incomplete or did not complete cleanly."
                            .to_string(),
                    );
                }""",
        """                if !state_ok {
                    let msg = if op.state == OperationState::InProgress {
                        if op.session_id == self.session_id {
                            "Refusing undo: originating operation is still in progress."
                        } else {
                            match handle.operations.probe_session_liveness(&op.session_id) {
                                cc_storage::SessionLiveness::Live => {
                                    "Refusing undo: originating operation is still in progress."
                                }
                                cc_storage::SessionLiveness::Unknown => {
                                    "Refusing undo: originating operation liveness is unknown."
                                }
                                cc_storage::SessionLiveness::Dead => {
                                    "Refusing undo: originating operation is incomplete or did not complete cleanly."
                                }
                            }
                        }
                    } else {
                        "Refusing undo: originating operation did not complete cleanly."
                    };
                    return Err(msg.to_string());
                }""",
        "server:orig-liveness",
    )

    replace_once(
        server_rs,
        """                tokio::task::block_in_place(|| {
                    if !handle.recovery_available || !call.ensure_op_session_lock(&origin, &handle) {
                        return Err("Operation history unavailable. Mutation refused.");
                    }
                    handle.operations.begin_operation_with_context(
                        &op_id,
                        &self.session_id,
                        &client_id,
                        &name,
                        targets,
                        origin_root_id.as_deref(),
                        call.task_revision,
                    ).map(|_| Some((op_id, handle))).map_err(|err| match err {
                        cc_storage::StorageError::InvalidInput(ref msg)
                            if msg == "Interrupted or incomplete operation. Undo refused." =>
                                "An interrupted operation is incomplete. Undo refused.",
                        cc_storage::StorageError::InvalidInput(ref msg)
                            if msg == "Partial edit without reliable undo journal" =>
                                "A prior partial edit makes the undo journal unreliable. Undo refused.",
                        _ => "Operation history unavailable or full. Mutation refused.",
                    })
                })""",
        """                tokio::task::block_in_place(|| {
                    if !handle.recovery_available || !call.ensure_op_session_lock(&origin, &handle) {
                        return Err(
                            handle
                                .recovery_error
                                .unwrap_or("Operation history unavailable. Mutation refused.")
                                .to_string(),
                        );
                    }
                    handle.operations.begin_operation_with_context(
                        &op_id,
                        &self.session_id,
                        &client_id,
                        &name,
                        targets,
                        origin_root_id.as_deref(),
                        call.task_revision,
                    ).map(|_| Some((op_id, handle))).map_err(|err| match err {
                        cc_storage::StorageError::InvalidInput(ref msg)
                            if msg.ends_with("Undo refused.") =>
                        {
                            msg.clone()
                        }
                        _ => "Operation history unavailable or full. Mutation refused.".to_string(),
                    })
                })""",
        "server:call-tool",
    )

    replace_once(
        server_rs,
        """            } else {
                Err("Operation history unavailable. Mutation refused.")
            }""",
        """            } else {
                Err("Operation history unavailable. Mutation refused.".to_string())
            }""",
        "server:call-tool-else",
    )

    replace_once(
        server_rs,
        """        let mut outcome = if let Err(msg) = reservation {
            ToolExecutionOutput::err_text(msg).with_capture(CaptureStatus::Failed, false)""",
        """        let mut outcome = if let Err(ref msg) = reservation {
            ToolExecutionOutput::err_text(msg.as_str()).with_capture(CaptureStatus::Failed, false)""",
        "server:call-tool-ref-msg",
    )


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit("usage: make_followup_patch.py <staged-integ-code-companion-rs>")
    src = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="cc-a54-diff-", dir="/var/tmp") as td:
        base = Path(td) / "a"
        mod = Path(td) / "b"
        for rel in (
            "crates/cc-storage/src/lib.rs",
            "crates/cc-storage/src/operations.rs",
            "crates/cc-cli/src/server.rs",
        ):
            (base / rel).parent.mkdir(parents=True, exist_ok=True)
            (mod / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src / rel, base / rel)
            shutil.copy2(src / rel, mod / rel)
        apply_edits(mod)
        proc = subprocess.run(
            ["git", "diff", "--no-index", "a", "b"],
            cwd=td,
            capture_output=True,
            text=True,
        )
        if proc.returncode not in (0, 1):
            raise RuntimeError(proc.stderr)
        diff_lines = []
        for line in proc.stdout.splitlines(keepends=True):
            if line.startswith("diff --git a/a/"):
                line = line.replace("diff --git a/a/", "diff --git a/", 1).replace(" b/b/", " b/", 1)
            elif line.startswith("--- a/a/"):
                line = line.replace("--- a/a/", "--- a/", 1)
            elif line.startswith("+++ b/b/"):
                line = line.replace("+++ b/b/", "+++ b/", 1)
            diff_lines.append(line)
        OUT_PATCH.write_text("".join(diff_lines))
    # Verify patch applies cleanly to the staged integ copy without modifying it.
    subprocess.run(
        ["git", "apply", "--check", "--whitespace=error", str(OUT_PATCH)],
        cwd=src,
        check=True,
    )
    print(f"wrote and verified {OUT_PATCH} ({OUT_PATCH.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
