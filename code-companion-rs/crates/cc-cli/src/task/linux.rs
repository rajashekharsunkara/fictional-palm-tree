use super::*;
mod link;
use crate::cli::TaskRoots;
use crate::trial::{
    history::publish,
    linux::{private_config, private_dir, read_bounded, read_file, reject_repo},
};
use anyhow::{ensure, Context};
use cc_core::WorkspacePolicy;
use cc_storage::{
    observation::{Operation, Outcome},
    sha256_hex, LedgerEntry,
};
use link::Link;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::PathBuf,
    time::{Duration, Instant},
};
use uuid::Uuid;

const MAX_CALLS: usize = 512;
const MAX_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    operation: Operation,
    origin: String,
    begin: u64,
    end: Option<u64>,
    overlaps: bool,
    prior_gap: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trace {
    schema: u8,
    id: String,
    roots: Vec<String>,
    file: String,
    baseline: String,
    clock: u64,
    calls: Vec<Call>,
    // Omit new empty fields when verifying the checksum of a Round 30 task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    selection: Option<crate::trial::linux::Selection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    links: Vec<Link>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    trace: Trace,
    checksum: String,
}

struct Local {
    dir: PathBuf,
    id: String,
    policy: WorkspacePolicy,
    roots: Vec<String>,
}

fn identity(root: &Path) -> Result<String> {
    let meta = fs::symlink_metadata(root)?;
    ensure!(
        meta.is_dir() && root.canonicalize()? == root,
        "Workspace path changed"
    );
    let mut key = root.as_os_str().as_encoded_bytes().to_vec();
    key.extend(meta.dev().to_le_bytes());
    key.extend(meta.ino().to_le_bytes());
    Ok(sha256_hex(&key))
}

fn roots(policy: &WorkspacePolicy) -> Result<Vec<String>> {
    policy.all_roots().into_iter().map(identity).collect()
}

impl Local {
    fn open(id: &str, policy: WorkspacePolicy, create: bool) -> Result<Self> {
        ensure!(Uuid::parse_str(id)?.to_string() == id, "Invalid task ID");
        let base = private_config()?.join("tasks");
        for root in policy.all_roots() {
            ensure!(
                !base.starts_with(root) && !root.starts_with(&base),
                "Task storage must be separate from every workspace"
            );
        }
        let roots = roots(&policy)?;
        let dir = base.join(id);
        if create {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&base)?;
        }
        private_dir(&base)?;
        if !create {
            private_dir(&dir)?;
        }
        Ok(Self {
            dir,
            id: id.into(),
            policy,
            roots,
        })
    }

    fn sample(&self, file: &str) -> Result<String> {
        let root = &self.policy.workspace_root;
        ensure!(
            file.len() <= 1024
                && file.split('/').all(|p| !p.is_empty()
                    && !p.starts_with(['.', '-'])
                    && p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))),
            "Select a plain relative file"
        );
        ensure!(
            self.policy.resolve_safe_path(file, false)? == root.join(file),
            "Unsafe task file"
        );
        for parent in Path::new(file)
            .ancestors()
            .skip(1)
            .filter(|p| !p.as_os_str().is_empty())
        {
            reject_repo(&root.join(parent))?;
        }
        Ok(sha256_hex(&read_file(root, file)?))
    }

    fn load(&self) -> Result<Trace> {
        private_dir(&self.dir)?;
        let bytes = read_bounded(&self.dir, "task.json", MAX_BYTES)?;
        let Envelope { trace, checksum } = serde_json::from_slice(&bytes)
            .ok()
            .context("Unreadable task observation")?;
        ensure!(
            trace.schema == 1
                && trace.id == self.id
                && trace.roots == self.roots
                && roots(&self.policy)? == self.roots
                && sha256_hex(&serde_json::to_vec(&trace)?) == checksum,
            "Task integrity or workspace identity mismatch"
        );
        Ok(trace)
    }

    fn save(&self, trace: &Trace) -> Result<()> {
        let checksum = sha256_hex(&serde_json::to_vec(trace)?);
        publish(
            &self.dir,
            &serde_json::to_vec(&json!({"trace":trace,"checksum":checksum}))?,
        )
    }

    // Serialize samples and publication across stdio servers, never the tool itself.
    fn update<T>(&self, change: impl FnOnce(&mut Trace) -> Result<T>) -> Result<T> {
        private_dir(&self.dir)?;
        let lock = File::open(&self.dir)?;
        // A stalled observer must not stall ordinary tools. Allow short bursts
        // of contention with another recording process, then report a gap.
        let deadline = Instant::now() + Duration::from_millis(25);
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(e) => return Err(e.into()),
            }
        }
        let mut trace = self.load()?;
        trace.clock = trace
            .clock
            .checked_add(1)
            .context("Observation counter exhausted")?;
        let result = change(&mut trace)?;
        self.save(&trace)?;
        Ok(result)
    }

    fn mark_gap(&self) -> Result<()> {
        // Never rewrite the task or follow a pre-existing path on failure.
        private_dir(&self.dir)?;
        File::create_new(self.dir.join("missed"))?.sync_all()?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    fn observed_calls(&self, trace: &Trace) -> (Vec<Value>, bool) {
        let logs: HashMap<_, _> = self
            .policy
            .all_roots()
            .into_iter()
            .zip(&self.roots)
            .filter_map(|(root, key)| {
                let needed: HashSet<_> = trace
                    .calls
                    .iter()
                    .filter(|c| c.origin == *key)
                    .filter_map(|c| c.operation.outcome.as_ref()?.ledger_hash.as_deref())
                    .collect();
                if needed.is_empty() {
                    None
                } else {
                    ledger(root, &needed).ok().map(|entries| (key, entries))
                }
            })
            .collect();
        let journals: HashMap<_, _> = self
            .policy
            .all_roots()
            .into_iter()
            .zip(&self.roots)
            .filter(|(_, key)| trace.calls.iter().any(|c| c.origin == **key))
            .map(|(root, key)| (key, journal(root)))
            .collect();
        let mut consistent = true;
        let mut attempts = Vec::new();
        let mut previous = HashMap::new();
        for call in &trace.calls {
            let op = &call.operation;
            let outcome = op.outcome.as_ref();
            let after = outcome.and_then(|end| end.after.as_ref());
            let effect = match (&op.before, after) {
                (Some(a), Some(b)) if a == b => "same_bytes",
                (Some(_), Some(_)) => "different_bytes",
                _ => "unknown",
            };
            let receipt = outcome.and_then(|end| {
                end.ledger_hash
                    .as_ref()
                    .and_then(|hash| logs.get(&call.origin)?.get(hash))
                    .filter(|row| {
                        row.session_id == op.session
                            && row.client_id == op.client
                            && row.status == end.status
                            && (op.tool == "other" || row.tool == op.tool)
                    })
            });
            let matched = receipt.is_some();
            let conflict =
                receipt.is_some_and(|row| journal_conflicts(call, row, journals.get(&call.origin)));
            let completion = if conflict {
                "unknown"
            } else {
                receipt.map_or("unknown", |row| {
                    row.status.completion(row.files_written.len())
                })
            };
            // A successful result from an earlier revision is evidence for that
            // attempt only. It must not establish a clean start for a later link.
            consistent &= matched
                && !conflict
                && !matches!(completion, "partial" | "unknown")
                && op.finished_in_revision_without_cancellation()
                && !call.overlaps
                && !call.prior_gap
                && op.before.as_ref() == Some(&trace.baseline)
                && after == Some(&trace.baseline);
            let mut item = serde_json::to_value(call).expect("operation serializes");
            item["ledger_matched"] = matched.into();
            item["completion"] = completion.into();
            if conflict {
                item["journal_conflict"] = true.into();
            }
            if let Some(row) = receipt {
                item["recorded_writes"] = row.files_written.len().into();
            }
            item["selected_effect"] = effect.into();
            // Repetition is observable. Whether it was a retry is not.
            if let Some(id) = previous.insert((&call.origin, &op.arguments_sha256), &op.id) {
                item["previous_matching_arguments"] = json!(id);
                item["repeat_intent"] = "unknown".into();
            }
            attempts.push(item);
        }
        (attempts, consistent)
    }

    fn gap_recorded(&self) -> bool {
        !matches!(fs::symlink_metadata(self.dir.join("missed")),
            Err(err) if err.kind()==std::io::ErrorKind::NotFound)
    }

    fn report(&self) -> Result<Value> {
        let trace = self.load()?;
        let (attempts, consistent) = self.observed_calls(&trace);
        let gap_recorded = self.gap_recorded();
        let current = self.sample(&trace.file).ok();
        let link = self.link_status(
            &trace,
            consistent && !gap_recorded && current.as_ref() == Some(&trace.baseline),
        );
        let last = trace.last_sample();
        let open = trace.calls.iter().filter(|call| call.end.is_none()).count();
        Ok(
            json!({"schema":trace.schema,"task":trace.id,"revision":trace.revision(),"link":link,"roots":trace.roots,
            "file":trace.file,"baseline":trace.baseline,"current":current,
            "current_gap":current.is_none() || current.as_ref()!=last,
            "coverage":"partial","sample_scope":"one primary file","other_files":"unobserved",
            "authorship":"unknown","delivery":"unknown","authority_granted":false,
            "verified_behavior":false,"unresolved":open,"at_capacity":trace.calls.len()>=MAX_CALLS,
            "observation_gap_recorded":gap_recorded, "calls":attempts}),
        )
    }
}

impl Trace {
    fn revision(&self) -> u64 {
        self.revision.unwrap_or(1)
    }
    fn last_sample(&self) -> Option<&String> {
        let last = self.calls.iter().max_by_key(|c| c.end.unwrap_or(c.begin));
        match last {
            None => Some(&self.baseline),
            Some(c) => match &c.operation.outcome {
                None => c.operation.before.as_ref(),
                Some(end) => end.after.as_ref(),
            },
        }
    }
}

impl Observer for Local {
    fn begin(
        &self,
        origin: &Path,
        session: &str,
        client: &str,
        name: &str,
        args: &Value,
    ) -> Result<String> {
        self.update(|trace| {
            ensure!(trace.calls.len() < MAX_CALLS, "Task full");
            let before = self.sample(&trace.file).ok();
            let prior_gap = before.is_none() || before.as_ref() != trace.last_sample();
            let mut overlaps = false;
            for pending in trace.calls.iter_mut().filter(|c| c.end.is_none()) {
                pending.overlaps = true;
                overlaps = true;
            }
            let id = Uuid::new_v4().to_string();
            let tool = if cc_core::ToolProfile::Full.allows_tool(name) {
                name
            } else {
                "other"
            };
            trace.calls.push(Call {
                origin: identity(origin)?,
                begin: trace.clock,
                end: None,
                overlaps,
                prior_gap,
                operation: Operation {
                    operation_key: None,
                    reference: None,
                    id: id.clone(),
                    session: session.into(),
                    client: client.into(),
                    tool: tool.into(),
                    revision: trace.revision(),
                    arguments_sha256: sha256_hex(&serde_json::to_vec(&(name, args))?),
                    started: chrono::Utc::now().to_rfc3339(),
                    before,
                    expected: None,
                    outcome: None,
                },
            });
            Ok(id)
        })
        .inspect_err(|_| {
            // The private store may itself be unavailable. The server also
            // warns on stderr, and status never claims exhaustive coverage.
            let _ = self.mark_gap();
        })
    }

    fn finish(
        &self,
        id: &str,
        status: EntryStatus,
        ledger_hash: Option<String>,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<()> {
        self.update(|trace| {
            let finish_revision = trace.revision();
            let call = trace
                .calls
                .iter_mut()
                .find(|c| c.operation.id == id)
                .context("Missing attempt")?;
            ensure!(call.end.is_none(), "Attempt already settled");
            call.end = Some(trace.clock);
            call.operation.outcome = Some(Outcome {
                cancellation_observed: Some(cancel.is_cancelled()),
                finish_revision: Some(finish_revision),
                status,
                ledger_hash,
                after: self.sample(&trace.file).ok(),
                finished: chrono::Utc::now().to_rfc3339(),
            });
            Ok(())
        })
    }
}

// Never bootstrap or mutate an unrelated ledger during an observation query.
fn ledger(root: &Path, needed: &HashSet<&str>) -> Result<HashMap<String, LedgerEntry>> {
    let relative = format!(
        "{}/{}/{}",
        cc_storage::STATE_DIR_NAME,
        cc_storage::LOGS_DIR_NAME,
        cc_storage::ACTIVITY_LOG_FILE
    );
    let bytes = read_bounded(root, &relative, 16 * 1024 * 1024)?;
    let mut entries = HashMap::new();
    let mut previous = cc_storage::GENESIS_HASH.to_string();
    for (i, line) in std::str::from_utf8(&bytes)?.lines().enumerate() {
        let entry: LedgerEntry = serde_json::from_str(line)?;
        ensure!(
            entry.seq == i as u64 + 1
                && entry.prev_hash == previous
                && entry.compute_hash() == entry.entry_hash,
            "Invalid activity chain"
        );
        previous = entry.entry_hash.clone();
        if needed.contains(previous.as_str()) {
            entries.insert(previous.clone(), entry);
        }
    }
    Ok(entries)
}

#[derive(Deserialize)]
struct JournalView {
    version: u32,
    next_id: u64,
    records: Vec<cc_storage::PersistedEditRecord>,
}

enum JournalObservation {
    Absent,
    Damaged,
    Loaded(Vec<cc_storage::PersistedEditRecord>),
}

fn norm_rel(path: &str) -> String {
    path.replace('\\', "/")
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

// Read-only inspection of undo_journal.json; never bootstrap or repair workspace state.
fn journal(root: &Path) -> JournalObservation {
    let relative = format!(
        "{}/{}",
        cc_storage::STATE_DIR_NAME,
        cc_storage::UNDO_JOURNAL_FILE
    );
    let full = root.join(&relative);
    match fs::symlink_metadata(&full) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return JournalObservation::Absent;
        }
        Err(_) => return JournalObservation::Damaged,
        Ok(_) => {}
    }
    let Ok(bytes) = read_bounded(root, &relative, 16 * 1024 * 1024) else {
        return JournalObservation::Damaged;
    };
    let Ok(raw) = std::str::from_utf8(&bytes) else {
        return JournalObservation::Damaged;
    };
    let Ok(view) = serde_json::from_str::<JournalView>(raw) else {
        return JournalObservation::Damaged;
    };
    if view.version != 1 || view.next_id == 0 {
        return JournalObservation::Damaged;
    }
    let mut previous: Option<u64> = None;
    let mut seen_ops = HashSet::new();
    for rec in &view.records {
        if rec.id == 0
            || previous.is_some_and(|id| id.checked_add(1) != Some(rec.id))
            || rec.files.is_empty()
            || rec.undone != rec.files.iter().all(|f| f.undone)
            || rec.undo_operations.len() > rec.files.iter().filter(|f| f.undone).count()
        {
            return JournalObservation::Damaged;
        }
        previous = Some(rec.id);
        // One operation can mark several files in one record, never two
        // records. Legacy records can coexist with individually bound calls.
        for id in rec.operation_id.iter().chain(&rec.undo_operations) {
            if !seen_ops.insert(id)
                || !Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == *id)
            {
                return JournalObservation::Damaged;
            }
        }
    }
    if previous.unwrap_or(0).checked_add(1) != Some(view.next_id) {
        return JournalObservation::Damaged;
    }
    JournalObservation::Loaded(view.records)
}

fn journal_conflicts(call: &Call, row: &LedgerEntry, state: Option<&JournalObservation>) -> bool {
    // An error with known effects remains partial when acknowledgement
    // failed. A completed mutation needs its own matching journal entry.
    let needs_record = row.status == EntryStatus::Allowed && !row.files_written.is_empty();
    let Some(JournalObservation::Loaded(records)) = state else {
        return needs_record;
    };
    let op_id = &call.operation.id;
    if let Some(rec) = records
        .iter()
        .find(|r| r.operation_id.as_ref() == Some(op_id))
    {
        let valid_journal_creator = !row.files_written.is_empty()
            && ((row.status == EntryStatus::Allowed && row.tool != "undo_last_edit")
                || row.tool == "run_command")
            && row
                .files_written
                .iter()
                .all(|w| !matches!(w.operation.as_str(), "partial_write" | "partial_remove"));
        if !valid_journal_creator
            || rec.tool != row.tool
            || rec.client_id != row.client_id
            || rec.files.len() != row.files_written.len()
        {
            return true;
        }
        let mut ledger_files: Vec<_> = row
            .files_written
            .iter()
            .map(|w| {
                (
                    norm_rel(&w.path),
                    w.before_sha256.as_deref(),
                    w.after_sha256.as_deref(),
                )
            })
            .collect();
        let mut journal_files: Vec<_> = rec
            .files
            .iter()
            .map(|f| {
                (
                    norm_rel(&f.path),
                    f.before_sha256.as_deref(),
                    f.after_sha256.as_deref(),
                )
            })
            .collect();
        ledger_files.sort();
        journal_files.sort();
        return ledger_files != journal_files;
    }

    if let Some(rec) = records.iter().find(|r| r.undo_operations.contains(op_id)) {
        if row.tool != "undo_last_edit" || row.files_written.is_empty() {
            return true;
        }
        // A single matching path cannot corroborate a multi-file restore.
        let reversed: HashSet<_> = rec
            .files
            .iter()
            .filter(|f| f.undone)
            .map(|f| {
                (
                    norm_rel(&f.path),
                    f.after_sha256.as_deref(),
                    f.before_sha256.as_deref(),
                )
            })
            .collect();
        return row.files_written.iter().any(|w| {
            !reversed.contains(&(
                norm_rel(&w.path),
                w.before_sha256.as_deref(),
                w.after_sha256.as_deref(),
            ))
        });
    }
    // Retention limits or old software can explain a missing binding.
    // Neither can establish the completion of this particular operation.
    needs_record
}

pub fn attach(id: &str, config: &ServerRuntimeConfig) -> Result<Arc<dyn Observer>> {
    let policy = WorkspacePolicy::new(&config.workspace_root)?
        .with_allowed_roots(config.allow_roots.clone())?;
    let local = Local::open(id, policy, false)?;
    ensure!(
        local.load()?.calls.len() < MAX_CALLS,
        "Task full. Start another observation."
    );
    Ok(Arc::new(local))
}

fn policy(scope: TaskRoots) -> Result<WorkspacePolicy> {
    Ok(WorkspacePolicy::new(scope.root)?.with_allowed_roots(scope.allow_roots)?)
}

pub fn run(action: TaskAction) -> Result<()> {
    let report = match action {
        TaskAction::Start { file, scope } => {
            let id = Uuid::new_v4().to_string();
            let local = Local::open(&id, policy(scope)?, true)?;
            let baseline = local.sample(&file)?;
            fs::DirBuilder::new().mode(0o700).create(&local.dir)?;
            private_dir(&local.dir)?;
            File::open(local.dir.parent().context("Missing task directory")?)?.sync_all()?;
            // Ordinary files remain observable when the narrower trial cannot be captured.
            let selection =
                crate::trial::linux::selection_key(&local.policy.workspace_root, &file, &baseline)
                    .ok();
            let trace = Trace {
                selection,
                revision: None,
                links: Vec::new(),
                schema: 1,
                id,
                roots: local.roots.clone(),
                file,
                baseline,
                clock: 0,
                calls: Vec::new(),
            };
            local.save(&trace)?;
            json!({"task":trace.id,"revision":trace.revision(),"linkable":trace.selection.is_some(),"file":trace.file,"baseline":trace.baseline,"roots":trace.roots,
                "coverage":"partial","authority_granted":false,"verified_behavior":false})
        }
        TaskAction::Revise {
            id,
            scope,
            revision,
        } => {
            let local = Local::open(&id, policy(scope)?, false)?;
            local.update(|trace| {
                ensure!(trace.revision() == revision, "Task revision changed");
                let next = revision.checked_add(1).context("Revision limit")?;
                trace.revision = Some(next);
                Ok(json!({"task":id,"revision":next,"authority_granted":false}))
            })?
        }
        TaskAction::Link {
            id,
            scope,
            trial,
            revision,
            trial_revision,
        } => {
            let local = Local::open(&id, policy(scope)?, false)?;
            local.link(Link {
                trial,
                revision,
                trial_revision,
            })?
        }
        TaskAction::Status { id, scope } => Local::open(&id, policy(scope)?, false)?.report()?,
    };
    println!("{report}");
    Ok(())
}
