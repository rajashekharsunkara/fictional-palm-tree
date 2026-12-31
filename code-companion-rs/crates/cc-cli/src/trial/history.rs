use super::{current_hash, Scope};
use anyhow::{ensure, Context, Result};
use cc_storage::{
    observation::{Operation, Outcome, Source, Task},
    sha256_hex, EntryStatus,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

const MAX_BYTES: u64 = 4 * 1024 * 1024;

pub(super) struct History {
    pub dir: PathBuf,
    pub id: String,
    pub output: String,
    pub baseline: String,
    pub source: Source,
}

impl History {
    pub fn read(&self) -> Result<Task> {
        let path = self.dir.join("task.json");
        ensure!(fs::symlink_metadata(&path)?.is_file(), "Missing task file");
        let mut bytes = Vec::new();
        File::open(path)?
            .take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= MAX_BYTES, "Oversized task record");
        let task = Task::decode(&bytes, &self.id, &self.output, &self.baseline)
            .map_err(|_| anyhow::anyhow!("Unreadable task record"))?;
        ensure!(task.source == self.source, "Task source mismatch");
        Ok(task)
    }

    // Writers hold the trial's exclusive lock. A crash may leave a temporary file
    // but readers only use the published record.
    pub fn save(&self, task: &Task) -> Result<()> {
        publish(&self.dir, &task.encode()?)
    }
}

// The caller coordinates writers with an exclusive lock on the private directory.
pub(crate) fn publish(dir: &Path, bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() as u64 <= MAX_BYTES, "Task record full");
    let tmp = dir.join(format!(".task-{}.tmp", Uuid::new_v4()));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut file = opts.open(&tmp)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, dir.join("task.json"))?;
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

pub(super) const MAX_OPERATIONS: usize = 2048;

pub(crate) struct Attempt {
    pub id: String,
    pub refusal: Option<String>,
}

// One slot per mutation. Reads, malformed keys and replays do not advance
// the slot. The previous reservation UUID survives undo and journal expiry.
pub(super) fn next_key(task: &Task) -> Result<String> {
    let previous = task
        .operations
        .iter()
        .rev()
        .find(|op| op.operation_key.is_some())
        .map(|op| &op.id);
    Ok(sha256_hex(&serde_json::to_vec(&(
        "trial-operation-v1",
        &task.id,
        &task.baseline,
        task.revision,
        previous,
    ))?))
}

#[cfg(target_os = "linux")]
fn verified_key(root: &Path, task: &Task, current: Option<&str>) -> Result<String> {
    use super::linux::{check_ledger, versions};
    ensure!(
        task.operations.len() < MAX_OPERATIONS && task.report(current)["history"] != "incomplete",
        "Incomplete or full trial"
    );
    versions::audit(root.parent().context("Missing trial")?)?;
    let log = root
        .join(cc_storage::STATE_DIR_NAME)
        .join(cc_storage::LOGS_DIR_NAME)
        .join(cc_storage::ACTIVITY_LOG_FILE);
    if !task.operations.is_empty()
        || !matches!(fs::symlink_metadata(log), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        check_ledger(root, task)?;
    }
    next_key(task)
}

#[cfg(not(target_os = "linux"))]
fn verified_key(_: &Path, _: &Task, _: Option<&str>) -> Result<String> {
    anyhow::bail!("Trials require Linux with openat2")
}

impl Scope {
    pub fn next_operation_key(&self, root: &Path) -> Result<String> {
        let task = self.history.as_ref().context("Missing trial")?.read()?;
        verified_key(root, &task, Some(&current_hash(root, &self.name)?))
    }

    // The trial gate and the exclusive session lock cover this decision,
    // publication of the reservation, dispatch and completion.
    fn reserve(
        &self,
        root: &Path,
        task: &Task,
        op: &mut Operation,
        supplied: Option<&serde_json::Value>,
    ) -> Option<String> {
        if !self.require_operation_key
            || !matches!(op.tool.as_str(), "write_file" | "undo_last_edit")
        {
            return None;
        }
        let Some(key) = supplied.and_then(|value| value.as_str()) else {
            return Some("Missing operation key. Inspect the trial before retrying.".into());
        };
        if let Some(old) = task
            .operations
            .iter()
            .find(|prior| prior.operation_key.as_deref() == Some(key))
        {
            op.reference = Some(old.id.clone());
            let reason = if old.arguments_sha256 == op.arguments_sha256 {
                "Operation key already used"
            } else {
                "Operation key conflicts with different arguments"
            };
            return Some(format!(
                "{reason}. Nothing repeated. Inspect attempt {} in trial status.",
                old.id
            ));
        }
        let Ok(expected) = verified_key(root, task, op.before.as_deref()) else {
            return Some("Trial evidence incomplete. Inspect the copy before resetting.".into());
        };
        if key != expected {
            return Some(
                "Stale or unrelated operation key. Inspect the trial before retrying.".into(),
            );
        }
        op.operation_key = Some(expected);
        None
    }

    pub fn begin(
        &self,
        root: &Path,
        session: &str,
        client: &str,
        tool: &str,
        args: &serde_json::Value,
        supplied: Option<&serde_json::Value>,
    ) -> Result<Option<Attempt>> {
        let Some(history) = &self.history else {
            return Ok(None);
        };
        let mut task = history.read()?;
        ensure!(
            task.operations.len() < MAX_OPERATIONS,
            "Task operation limit reached"
        );
        let before = current_hash(root, &self.name).ok();
        let expected = match tool {
            "write_file" => args["content"].as_str().map(|s| sha256_hex(s.as_bytes())),
            "undo_last_edit" => Some(self.baseline.clone()),
            _ => before.clone(),
        };
        let id = Uuid::new_v4().to_string();
        let mut operation = Operation {
            operation_key: None,
            reference: None,
            id: id.clone(),
            session: session.into(),
            client: client.into(),
            revision: task.revision,
            tool: if self.allows(tool) { tool } else { "other" }.into(),
            arguments_sha256: sha256_hex(&serde_json::to_vec(&(tool, args))?),
            started: chrono::Utc::now().to_rfc3339(),
            before,
            expected,
            outcome: None,
        };
        let refusal = self.reserve(root, &task, &mut operation, supplied);
        task.operations.push(operation);
        history.save(&task)?;
        Ok(Some(Attempt { id, refusal }))
    }

    pub fn finish(
        &self,
        root: &Path,
        id: &str,
        status: EntryStatus,
        ledger_hash: Option<String>,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<()> {
        let history = self.history.as_ref().context("Missing trial history")?;
        let mut task = history.read()?;
        let op = task
            .operations
            .last_mut()
            .context("Missing trial attempt")?;
        ensure!(
            op.id == id && op.revision == task.revision && op.outcome.is_none(),
            "Mismatched trial attempt"
        );
        op.outcome = Some(Outcome {
            cancellation_observed: Some(cancel.is_cancelled()),
            finish_revision: Some(task.revision),
            status,
            after: current_hash(root, &self.name).ok(),
            ledger_hash,
            finished: chrono::Utc::now().to_rfc3339(),
        });
        history.save(&task)
    }
}
