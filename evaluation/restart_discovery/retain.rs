//! Standalone Round 38 laboratory backend for two synthetic Linux fixtures only.
//! Compiled into disposable server copies, never linked into shipped crates.
//! Binds every private recovery record to a durable pre-mutation operation ID
//! verified in task.json before moving the live path, and never treats a visible
//! marker alone as durable completion.
#![allow(dead_code)]
use rustix::fs::{self as rx, Mode, OFlags, RenameFlags, ResolveFlags, CWD};
use rustix::process::{getegid, geteuid};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const LIMIT: usize = 1024 * 1024;
const MAX_STATE: usize = 16 * 1024 * 1024;
const SLOTS: usize = 8;
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn digest(bytes: &[u8]) -> io::Result<String> {
    Ok(cc_core::sha256_hex(
        std::str::from_utf8(bytes).map_err(io::Error::other)?,
    ))
}

fn require(ok: bool) -> io::Result<()> {
    if !ok {
        return Err(io::Error::other(
            "preservation unavailable, inspect private copies",
        ));
    }
    Ok(())
}

fn is_uuid(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if *ch != b'-' {
                return false;
            }
        } else if !matches!(*ch, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

fn directory(path: &Path) -> io::Result<File> {
    let fd = File::from(rx::openat2(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?);
    let m = fd.metadata()?;
    require(m.uid() == geteuid().as_raw() && m.mode() & 0o022 == 0)?;
    Ok(fd)
}

fn private_directory(path: &Path) -> io::Result<File> {
    let fd = directory(path)?;
    require(fd.metadata()?.mode() & 0o077 == 0)?;
    Ok(fd)
}

fn open(dir: &File, name: &str, flags: OFlags, mode: u32) -> io::Result<File> {
    Ok(rx::openat2(
        dir,
        name,
        flags | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::from_bits_truncate(mode),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?
    .into())
}

fn open_dir_at(dir: &File, name: &str) -> io::Result<File> {
    let fd = open(dir, name, OFlags::RDONLY | OFlags::DIRECTORY, 0)?;
    let m = fd.metadata()?;
    require(m.uid() == geteuid().as_raw() && m.mode() & 0o077 == 0)?;
    Ok(fd)
}

fn read_bounded_file(dir: &File, name: &str, limit: usize) -> io::Result<Vec<u8>> {
    let file = open(dir, name, OFlags::RDONLY, 0)?;
    let m = file.metadata()?;
    require(
        m.is_file()
            && m.nlink() == 1
            && m.len() <= limit as u64
            && m.uid() == geteuid().as_raw()
            && m.gid() == getegid().as_raw(),
    )?;
    let mut bytes = Vec::new();
    (&file).take((limit + 1) as u64).read_to_end(&mut bytes)?;
    let end = file.metadata()?;
    require(
        bytes.len() as u64 == m.len()
            && m.ctime() == end.ctime()
            && m.ctime_nsec() == end.ctime_nsec()
            && end.nlink() == 1,
    )?;
    Ok(bytes)
}

fn label(f: &File) -> io::Result<Vec<u8>> {
    let mut names = [0u8; 128];
    let count = rx::flistxattr(f, &mut names[..])?;
    if count == 0 {
        return Ok(Vec::new());
    }
    require(&names[..count] == b"security.selinux\0")?;
    let mut buf = [0u8; 512];
    let n = rx::fgetxattr(f, "security.selinux", &mut buf[..])?;
    Ok(buf[..n].to_vec())
}

fn identity(m: &Metadata) -> [u64; 5] {
    [
        m.dev(),
        m.ino(),
        m.uid().into(),
        m.gid().into(),
        m.mode().into(),
    ]
}

fn snapshot(f: &File) -> io::Result<Vec<u8>> {
    let m = f.metadata()?;
    require(
        m.is_file()
            && m.nlink() == 1
            && m.len() <= LIMIT as u64
            && m.uid() == geteuid().as_raw()
            && m.gid() == getegid().as_raw()
            && matches!(m.mode() & 0o7777, 0o600 | 0o640 | 0o644 | 0o700 | 0o755),
    )?;
    label(f)?;
    let mut bytes = Vec::new();
    f.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
    let end = f.metadata()?;
    require(
        bytes.len() as u64 == m.len()
            && m.ctime() == end.ctime()
            && m.ctime_nsec() == end.ctime_nsec()
            && end.nlink() == 1,
    )?;
    Ok(bytes)
}

fn prepare(dir: &File, name: &str, bytes: &[u8], mode: u32) -> io::Result<File> {
    require(bytes.len() <= LIMIT)?;
    let mut file = open(
        dir,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
        0o600,
    )?;
    file.write_all(bytes)?;
    rx::fchmod(&file, Mode::from_bits_truncate(mode))?;
    require(file.metadata()?.mode() & 0o7777 == mode)?;
    file.sync_all()?;
    Ok(file)
}

// Mirror task/linux.rs envelope schema so checksum verification matches byte for byte.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskSelection {
    file: String,
    source: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskLink {
    trial: String,
    revision: u64,
    trial_revision: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskOutcome {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cancellation_observed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    finish_revision: Option<u64>,
    status: String,
    after: Option<String>,
    ledger_hash: Option<String>,
    finished: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskOperation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operation_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reference: Option<String>,
    id: String,
    session: String,
    client: String,
    revision: u64,
    tool: String,
    arguments_sha256: String,
    started: String,
    before: Option<String>,
    expected: Option<String>,
    outcome: Option<TaskOutcome>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskCall {
    operation: TaskOperation,
    origin: String,
    begin: u64,
    end: Option<u64>,
    overlaps: bool,
    prior_gap: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskTrace {
    schema: u8,
    id: String,
    roots: Vec<String>,
    file: String,
    baseline: String,
    clock: u64,
    calls: Vec<TaskCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    selection: Option<TaskSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    links: Vec<TaskLink>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskEnvelope {
    trace: TaskTrace,
    checksum: String,
}

#[derive(Serialize, Deserialize)]
struct FileReadRow {
    path: String,
    start_line: Option<usize>,
    end_line: Option<usize>,
    content_sha256: String,
}

#[derive(Serialize, Deserialize)]
struct FileWriteRow {
    path: String,
    before_sha256: Option<String>,
    after_sha256: Option<String>,
    operation: String,
}

#[derive(Deserialize)]
struct LedgerRow {
    seq: u64,
    timestamp: String,
    session_id: String,
    client_id: String,
    tool: String,
    category: String,
    status: String,
    reason: Option<String>,
    files_read: Vec<FileReadRow>,
    files_written: Vec<FileWriteRow>,
    command_argv: Option<Vec<String>>,
    egress_url: Option<String>,
    secrets_scrubbed: usize,
    duration_ms: u64,
    prev_hash: String,
    entry_hash: String,
}

#[derive(Serialize)]
struct HashableLedgerRow<'a> {
    seq: u64,
    timestamp: &'a str,
    session_id: &'a str,
    client_id: &'a str,
    tool: &'a str,
    category: &'a str,
    status: &'a str,
    reason: &'a Option<String>,
    files_read: &'a [FileReadRow],
    files_written: &'a [FileWriteRow],
    command_argv: &'a Option<Vec<String>>,
    egress_url: &'a Option<String>,
    secrets_scrubbed: usize,
    duration_ms: u64,
    prev_hash: &'a str,
}

impl LedgerRow {
    fn compute_hash(&self) -> io::Result<String> {
        let payload = HashableLedgerRow {
            seq: self.seq,
            timestamp: &self.timestamp,
            session_id: &self.session_id,
            client_id: &self.client_id,
            tool: &self.tool,
            category: &self.category,
            status: &self.status,
            reason: &self.reason,
            files_read: &self.files_read,
            files_written: &self.files_written,
            command_argv: &self.command_argv,
            egress_url: &self.egress_url,
            secrets_scrubbed: self.secrets_scrubbed,
            duration_ms: self.duration_ms,
            prev_hash: &self.prev_hash,
        };
        let encoded = serde_json::to_string(&payload).map_err(io::Error::other)?;
        Ok(cc_core::sha256_hex(&encoded))
    }
}

#[derive(Deserialize)]
struct JournalFile {
    path: String,
    before_sha256: Option<String>,
    after_sha256: Option<String>,
    #[serde(default)]
    undone: bool,
}

#[derive(Deserialize)]
struct JournalRecord {
    id: u64,
    #[serde(default)]
    operation_id: Option<String>,
    #[serde(default)]
    undo_operations: Vec<String>,
    client_id: String,
    tool: String,
    files: Vec<JournalFile>,
}

#[derive(Deserialize)]
struct JournalDisk {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    records: Vec<JournalRecord>,
}

fn norm_rel(path: &str) -> String {
    path.replace('\\', "/")
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn config_dir(base: &Path) -> io::Result<PathBuf> {
    if let Some(cfg) = std::env::var_os("CODE_COMPANION_CONFIG_DIR") {
        let path = PathBuf::from(cfg);
        require(path.is_absolute() && path.canonicalize()? == path)?;
        return Ok(path);
    }
    Ok(base.join(".config").join("code-companion"))
}

fn verify_pre_mutation_task(base: &Path, task_id: &str, op_id: &str) -> io::Result<TaskTrace> {
    require(is_uuid(task_id) && is_uuid(op_id))?;
    let cfg = config_dir(base)?;
    let tasks_dir = private_directory(&cfg.join("tasks"))?;
    let task_dir = open_dir_at(&tasks_dir, task_id)?;
    let bytes = read_bounded_file(&task_dir, "task.json", 4 * 1024 * 1024)?;
    let env: TaskEnvelope = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    let serialized = serde_json::to_string(&env.trace).map_err(io::Error::other)?;
    require(
        env.trace.schema == 1
            && env.trace.id == task_id
            && cc_core::sha256_hex(&serialized) == env.checksum,
    )?;
    // Require that this exact operation ID is durably recorded as in-flight before mutation.
    let active = env.trace.calls.iter().any(|c| {
        c.operation.id == op_id && c.end.is_none() && c.operation.outcome.is_none()
    });
    require(active)?;
    Ok(env.trace)
}

fn load_verified_ledger(root: &Path) -> io::Result<HashMap<String, LedgerRow>> {
    let dir = directory(root)?;
    let bytes = read_bounded_file(&dir, ".code-companion/logs/activity.jsonl", MAX_STATE)?;
    let text = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
    let mut prev = GENESIS_HASH.to_string();
    let mut map = HashMap::new();
    for (idx, line) in text.lines().enumerate() {
        let row: LedgerRow = serde_json::from_str(line).map_err(io::Error::other)?;
        require(
            row.seq == idx as u64 + 1
                && row.prev_hash == prev
                && row.compute_hash()? == row.entry_hash,
        )?;
        prev = row.entry_hash.clone();
        map.insert(row.entry_hash.clone(), row);
    }
    Ok(map)
}

fn load_verified_journal(root: &Path) -> io::Result<Vec<JournalRecord>> {
    let dir = directory(root)?;
    let bytes = read_bounded_file(&dir, ".code-companion/undo_journal.json", MAX_STATE)?;
    let disk: JournalDisk = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    require(disk.version >= 1)?;
    let mut prev_id = 0u64;
    let mut seen_ops = BTreeSet::new();
    for rec in &disk.records {
        require(rec.id > prev_id)?;
        prev_id = rec.id;
        if let Some(op) = rec.operation_id.as_deref() {
            require(seen_ops.insert(op.to_string()))?;
        }
    }
    Ok(disk.records)
}

// A visible done marker alone cannot prove durable completion. Every prior record
// must also be durably settled across task.json, activity.jsonl and undo_journal.json.
fn verify_prior_settlement(
    trace: &TaskTrace,
    prior_id: &str,
    meta: &serde_json::Value,
    ledger: &HashMap<String, LedgerRow>,
    journal: &[JournalRecord],
) -> io::Result<()> {
    let call = trace
        .calls
        .iter()
        .find(|c| c.operation.id == prior_id)
        .ok_or_else(|| io::Error::other("missing task record for retained operation"))?;
    let outcome = call
        .operation
        .outcome
        .as_ref()
        .ok_or_else(|| io::Error::other("unresolved task outcome for retained operation"))?;
    require(
        call.end.is_some()
            && outcome.status == "allowed"
            && outcome.cancellation_observed == Some(false),
    )?;
    let ledger_hash = outcome
        .ledger_hash
        .as_deref()
        .ok_or_else(|| io::Error::other("missing ledger hash for retained operation"))?;
    let row = ledger
        .get(ledger_hash)
        .ok_or_else(|| io::Error::other("unmatched ledger entry for retained operation"))?;
    let name = meta["name"].as_str().ok_or(io::ErrorKind::InvalidData)?;
    let route = meta["route"].as_str().ok_or(io::ErrorKind::InvalidData)?;
    let before = meta["before"].as_str().ok_or(io::ErrorKind::InvalidData)?;
    let proposal = meta["proposal"].as_str();
    require(
        row.status == "allowed"
            && row.session_id == call.operation.session
            && row.client_id == call.operation.client
            && (call.operation.tool == "other" || row.tool == call.operation.tool)
            && row.files_written.len() == 1,
    )?;
    let fw = &row.files_written[0];
    require(
        norm_rel(&fw.path) == name
            && fw.before_sha256.as_deref() == Some(before)
            && fw.after_sha256.as_deref() == proposal,
    )?;

    if matches!(route, "write" | "replace") {
        let mut owned = journal
            .iter()
            .filter(|r| r.operation_id.as_deref() == Some(prior_id));
        let rec = owned
            .next()
            .ok_or_else(|| io::Error::other("missing undo journal binding for retained operation"))?;
        require(owned.next().is_none())?;
        require(
            rec.tool == row.tool
                && rec.client_id == row.client_id
                && rec.files.len() == 1
                && norm_rel(&rec.files[0].path) == name
                && rec.files[0].before_sha256.as_deref() == Some(before)
                && rec.files[0].after_sha256.as_deref() == proposal,
        )?;
    } else {
        let matched_undo = journal.iter().any(|rec| {
            rec.undo_operations.iter().any(|u| u == prior_id)
                && rec.files.iter().any(|f| {
                    f.undone
                        && norm_rel(&f.path) == name
                        && f.after_sha256.as_deref() == Some(before)
                        && f.before_sha256.as_deref() == proposal
                })
        });
        require(matched_undo)?;
    }
    Ok(())
}

fn verify_reverse_settlement(
    trace: &TaskTrace,
    current_op: &str,
    existing: &[String],
    ledger: &HashMap<String, LedgerRow>,
    journal: &[JournalRecord],
) -> io::Result<()> {
    // 1. Every prior mutating call on an existing synthetic file must still have its archive record.
    for call in &trace.calls {
        if call.operation.id == current_op {
            continue;
        }
        let Some(outcome) = call.operation.outcome.as_ref() else {
            return Err(io::Error::other("unresolved prior operation in task trace"));
        };
        if let Some(hash) = outcome.ledger_hash.as_deref() {
            let row = ledger
                .get(hash)
                .ok_or_else(|| io::Error::other("missing ledger entry for prior operation"))?;
            let expects_archive = matches!(
                row.tool.as_str(),
                "write_file" | "replace_lines" | "replace_content" | "replace_symbol" | "undo_last_edit"
            ) && row.files_written.iter().any(|w| {
                w.before_sha256.is_some()
                    && matches!(norm_rel(&w.path).as_str(), "target.txt" | "new.txt")
            });
            if expects_archive {
                require(existing.iter().any(|id| id == &call.operation.id))?;
            }
        }
    }

    // 2. Every operation-bound journal record must match a verified ledger entry that could create it.
    for rec in journal {
        let Some(rec_op) = rec.operation_id.as_deref() else {
            continue;
        };
        let call = trace
            .calls
            .iter()
            .find(|c| c.operation.id == rec_op)
            .ok_or_else(|| io::Error::other("journal record references unknown task operation"))?;
        let hash = call
            .operation
            .outcome
            .as_ref()
            .and_then(|o| o.ledger_hash.as_deref())
            .ok_or_else(|| io::Error::other("journal record lacks settled ledger hash"))?;
        let row = ledger
            .get(hash)
            .ok_or_else(|| io::Error::other("journal record ledger entry missing"))?;
        let valid_creator = !row.files_written.is_empty()
            && ((row.status == "allowed" && row.tool != "undo_last_edit")
                || row.tool == "run_command");
        require(
            valid_creator
                && rec.tool == row.tool
                && rec.client_id == row.client_id
                && rec.files.len() == row.files_written.len(),
        )?;
        let mut lf: Vec<_> = row
            .files_written
            .iter()
            .map(|w| (norm_rel(&w.path), w.before_sha256.as_deref(), w.after_sha256.as_deref()))
            .collect();
        let mut jf: Vec<_> = rec
            .files
            .iter()
            .map(|f| (norm_rel(&f.path), f.before_sha256.as_deref(), f.after_sha256.as_deref()))
            .collect();
        lf.sort();
        jf.sort();
        require(lf == jf)?;
    }
    Ok(())
}

// Only the timing build contains the pause body.
fn boundary(_name: &str) { /* PAUSE */
}

pub fn change(
    root: &Path,
    path: &Path,
    before: Option<&[u8]>,
    after: Option<&[u8]>,
    route: &str,
) -> io::Result<()> {
    let home = std::env::var_os("HOME").ok_or(io::ErrorKind::NotFound)?;
    let base = Path::new(&home);
    require(
        root == base.join("project")
            && path.parent() == Some(root)
            && base.is_absolute()
            && base.canonicalize()? == base,
    )?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    require(matches!(name, "target.txt" | "new.txt"))?;
    let _private = private_directory(base)?;
    let work = directory(root)?;

    /* PRE_MUTATION_BINDING_START */
    let (task_id, op_id) = cc_core::lab_op::current()
        .ok_or_else(|| io::Error::other("missing durable pre-mutation operation binding"))?;
    let _trace = verify_pre_mutation_task(base, &task_id, &op_id)?;
    /* PRE_MUTATION_BINDING_END */

    let home_store = base.join("retained");
    match rx::mkdirat(&_private, "retained", Mode::from_bits_truncate(0o700)) {
        Ok(()) => _private.sync_all()?,
        Err(rustix::io::Errno::EXIST) => (),
        Err(e) => return Err(e.into()),
    }
    let store = private_directory(&home_store)?;
    let sm = store.metadata()?;
    require(sm.dev() == work.metadata()?.dev())?;
    store.try_lock()?;

    /* ARCHIVE_AUDIT_START */
    let mut existing = Vec::new();
    for entry in fs::read_dir(&home_store)? {
        let entry = entry?;
        let raw_name = entry
            .file_name()
            .into_string()
            .map_err(|_| io::Error::other("invalid archive entry name"))?;
        existing.push(raw_name);
    }
    require(existing.len() < SLOTS && !existing.iter().any(|n| n == &op_id))?;

    if !existing.is_empty() {
        /* SETTLEMENT_LOAD_START */
        let ledger_map = load_verified_ledger(root)?;
        let journal_records = load_verified_journal(root)?;
        /* SETTLEMENT_LOAD_END */
        for prior_id in &existing {
            require(is_uuid(prior_id))?;
            let slot_dir = open_dir_at(&store, prior_id)?;
            let mut members = BTreeSet::new();
            for item in fs::read_dir(home_store.join(prior_id))? {
                let item = item?;
                let member = item
                    .file_name()
                    .into_string()
                    .map_err(|_| io::Error::other("invalid slot member"))?;
                members.insert(member);
            }
            let expected_members: BTreeSet<String> = ["done", "info", "old"]
                .into_iter()
                .map(String::from)
                .collect();
            require(members == expected_members)?;

            let info = snapshot(&open(&slot_dir, "info", OFlags::RDONLY, 0)?)?;
            let meta: serde_json::Value =
                serde_json::from_slice(&info).map_err(io::Error::other)?;
            let old = open(&slot_dir, "old", OFlags::RDONLY, 0)?;
            let bytes = snapshot(&old)?;
            let done_bytes = snapshot(&open(&slot_dir, "done", OFlags::RDONLY, 0)?)?;
            require(
                meta["schema"] == 1
                    && meta["operation"] == prior_id.as_str()
                    && meta["task"] == task_id.as_str()
                    && meta["identity"] == serde_json::json!(identity(&old.metadata()?))
                    && meta["before"] == digest(&bytes)?
                    && done_bytes == format!("ok:{prior_id}\n").as_bytes(),
            )?;
            /* SETTLEMENT_CHECK_START */
            verify_prior_settlement(&_trace, prior_id, &meta, &ledger_map, &journal_records)?;
            /* SETTLEMENT_CHECK_END */
        }
        /* SETTLEMENT_REVERSE_START */
        verify_reverse_settlement(&_trace, &op_id, &existing, &ledger_map, &journal_records)?;
        /* SETTLEMENT_REVERSE_END */
    }
    /* ARCHIVE_AUDIT_END */

    let Some(expected) = before else {
        // Creation never truncates an unobserved file. No displaced inode.
        let bytes = after.ok_or(io::ErrorKind::InvalidData)?;
        require(name == "new.txt" && route == "write" && bytes.len() <= LIMIT)?;
        let mut file = open(
            &work,
            name,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY,
            0o600,
        )?;
        file.write_all(bytes)?;
        file.sync_all()?;
        return work.sync_all();
    };

    let original = open(&work, name, OFlags::RDWR, 0)?;
    let stamp = original.metadata()?;
    require(snapshot(&original)? == expected)?;
    let permissions = stamp.mode() & 0o7777;
    let before_sha256 = digest(expected)?;
    let after_sha256 = after.map(digest).transpose()?;

    rx::mkdirat(&store, op_id.as_str(), Mode::from_bits_truncate(0o700))?;
    let slot = open_dir_at(&store, &op_id)?;
    let record = serde_json::json!({
        "schema": 1,
        "operation": op_id,
        "task": task_id,
        "name": name,
        "route": route,
        "identity": identity(&stamp),
        "before": before_sha256,
        "proposal": after_sha256,
    });
    prepare(&slot, "info", &serde_json::to_vec(&record)?, 0o600)?;
    if let Some(bytes) = after {
        let new = prepare(&slot, "new", bytes, permissions)?;
        require(label(&new)? == label(&original)? && new.metadata()?.gid() == stamp.gid())?;
    }
    slot.sync_all()?;
    store.sync_all()?;

    boundary(route);
    rx::renameat_with(&work, name, &slot, "old", RenameFlags::NOREPLACE)?;
    let install = (|| -> io::Result<()> {
        slot.sync_all()?;
        work.sync_all()?;
        boundary("detached");
        let moved = open(&slot, "old", OFlags::RDONLY, 0)?;
        require(identity(&moved.metadata()?) == identity(&stamp) && snapshot(&moved)? == expected)?;
        if after.is_some() {
            boundary("publish");
            rx::renameat_with(&slot, "new", &work, name, RenameFlags::NOREPLACE)?;
        }
        Ok(())
    })();
    if let Err(err) = install {
        boundary("rollback"); // A competing creation wins. The displaced file remains private.
        rx::renameat_with(&slot, "old", &work, name, RenameFlags::NOREPLACE)?;
        work.sync_all()?;
        slot.sync_all()?;
        return Err(err);
    }

    let finalize = (|| -> io::Result<()> {
        work.sync_all()?;
        slot.sync_all()?;
        boundary("installed");
        let mut done = open(
            &slot,
            "done",
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
            0o600,
        )?;
        boundary("marker");
        done.write_all(format!("ok:{op_id}\n").as_bytes())?;
        done.sync_all()?;
        boundary("dirsync");
        slot.sync_all()
    })();
    /* PUBLISHED_PROOF_START */
    finalize.map_err(|err| {
        io::Error::other(cc_core::error::PublishedChange {
            before_sha256,
            after_sha256,
            reason: err.to_string(),
        })
    })
    /* PUBLISHED_PROOF_END */
}
