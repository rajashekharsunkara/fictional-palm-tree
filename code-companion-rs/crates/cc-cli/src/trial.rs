//! An explicitly selected generated file is copied out of the project once.
//! The MCP workspace contains one ordinary file. Its parent holds the independent
//! baseline and is never registered as an allowed root.

use crate::cli::TrialAction;
pub(crate) mod history;
use history::History;

pub const OPERATION_KEY: &str = "code-companion/operation";

pub struct Scope {
    pub require_operation_key: bool,
    pub name: String,
    pub baseline: String,
    history: Option<History>,
    pub gate: tokio::sync::Mutex<()>,
}

impl Scope {
    pub fn allows(&self, name: &str) -> bool {
        matches!(name, "view_file" | "write_file" | "undo_last_edit")
    }

    pub fn validate(
        &self,
        root: &std::path::Path,
        name: &str,
        args: &serde_json::Value,
        handle: &crate::server::WorkspaceHandle,
    ) -> anyhow::Result<()> {
        let journal = &handle.undo_journal;
        anyhow::ensure!(
            self.allows(name) && args.get("file_path").and_then(|v| v.as_str()) == Some(&self.name),
            "Only the selected trial file is available"
        );
        let actual = current_hash(root, &self.name)?;
        if name == "write_file" {
            let text = args["content"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("Missing content"))?;
            anyhow::ensure!(
                text.len() <= 1024 * 1024
                    && !text.contains('\0')
                    && cc_core::contains_secret(text).is_empty(),
                "Refusing oversized, binary or sensitive trial content"
            );
            anyhow::ensure!(
                actual == self.baseline && journal.latest_pending_for_file(&self.name)?.is_none(),
                "The trial already changed. Undo or reset before making another proposal"
            );
        }
        if name == "undo_last_edit" {
            self.pending(handle, &actual)?;
        }
        Ok(())
    }

    fn pending(
        &self,
        handle: &crate::server::WorkspaceHandle,
        actual: &str,
    ) -> anyhow::Result<u64> {
        let (record, file) = handle
            .undo_journal
            .latest_pending_for_file(&self.name)?
            .ok_or_else(|| anyhow::anyhow!("No pending trial edit"))?;
        anyhow::ensure!(
            record.tool == "write_file"
                && record.client_id == "default"
                && record.files.len() == 1
                && file.before_sha256.as_deref() == Some(&self.baseline),
            "Incomplete trial history"
        );
        anyhow::ensure!(
            file.after_sha256.as_deref() == Some(actual),
            "Trial file was modified externally"
        );
        anyhow::ensure!(
            handle.checkpoints.matches_root_file(
                &record.checkpoint_id,
                &self.name,
                &self.baseline
            )?,
            "Trial checkpoint does not match original"
        );
        Ok(record.id)
    }

    pub fn write(
        &self,
        root: &std::path::Path,
        content: &str,
        writes: &mut Vec<cc_storage::FileWriteRecord>,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> anyhow::Result<()> {
        if let Some(err) =
            cc_tools::editor::validate_file_syntax(root, content, &root.join(&self.name))
        {
            anyhow::bail!("Syntax validation failed. File was NOT saved. {err}");
        }
        replace(
            root,
            &self.name,
            &self.baseline,
            content.as_bytes(),
            writes,
            "write_file",
            cancel,
        )
    }

    pub fn undo(
        &self,
        root: &std::path::Path,
        handle: &crate::server::WorkspaceHandle,
        writes: &mut Vec<cc_storage::FileWriteRecord>,
        cancel: &tokio_util::sync::CancellationToken,
        operation_id: Option<&str>,
    ) -> anyhow::Result<()> {
        let expected = current_hash(root, &self.name)?;
        let record = self.pending(handle, &expected)?;
        let original = read_file(
            root.parent()
                .ok_or_else(|| anyhow::anyhow!("Missing trial"))?,
            "original",
        )?;
        anyhow::ensure!(
            cc_storage::sha256_hex(&original) == self.baseline,
            "Trial original changed"
        );
        replace(
            root, &self.name, &expected, &original, writes, "undo", cancel,
        )?;
        anyhow::ensure!(
            handle
                .undo_journal
                .mark_file_undone_for_operation(record, &self.name, operation_id)?,
            "Trial undo could not be recorded"
        );
        Ok(())
    }

    pub fn confirm(
        &self,
        root: &std::path::Path,
        name: &str,
        expected: &str,
        handle: &crate::server::WorkspaceHandle,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            current_hash(root, &self.name)? == expected,
            "Unexpected trial bytes"
        );
        if name == "write_file" {
            // A successful write must also be recoverable through the persisted journal.
            self.validate(
                root,
                "undo_last_edit",
                &serde_json::json!({"file_path":self.name}),
                handle,
            )?;
        } else {
            anyhow::ensure!(
                handle
                    .undo_journal
                    .latest_pending_for_file(&self.name)?
                    .is_none(),
                "Trial journal still has a pending edit"
            );
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
use self::linux::{current_hash, read_file, versions::replace};

#[cfg(not(target_os = "linux"))]
fn read_file(_: &std::path::Path, _: &str) -> anyhow::Result<Vec<u8>> {
    anyhow::bail!("Trials require Linux with openat2")
}

#[cfg(not(target_os = "linux"))]
fn replace(
    _: &std::path::Path,
    _: &str,
    _: &str,
    _: &[u8],
    _: &mut Vec<cc_storage::FileWriteRecord>,
    _: &str,
    _: &tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    anyhow::bail!("Trials require Linux with openat2")
}

#[cfg(not(target_os = "linux"))]
fn current_hash(_: &std::path::Path, _: &str) -> anyhow::Result<String> {
    anyhow::bail!("Trials require Linux with openat2")
}

#[cfg(not(target_os = "linux"))]
pub async fn run(_action: TrialAction) -> anyhow::Result<()> {
    anyhow::bail!("Single-output trials require Linux with openat2. Use a Linux host or WSL2.")
}

#[cfg(target_os = "linux")]
pub use self::linux::run;

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use super::*;
    mod goal;
    mod source;
    pub(super) mod versions;
    use crate::cli::{ProfileArg, ToolProfileArg};
    use crate::server::{CodeCompanionServer, ServerRuntimeConfig};
    use anyhow::{ensure, Context, Result};
    use cc_core::{contains_secret, default_config_dir, WorkspacePolicy};
    use cc_storage::observation::{Source, Task};
    use cc_storage::sha256_hex;
    use rmcp::ServiceExt;
    use rustix::fs::{openat2, Mode, OFlags, ResolveFlags, CWD};
    use serde::{Deserialize, Serialize};
    use std::fs::{self, File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use uuid::Uuid;

    const LIMIT: u64 = 1024 * 1024;

    pub(super) fn current_hash(root: &Path, name: &str) -> Result<String> {
        private_dir(root)?;
        Ok(sha256_hex(&read_file(root, name)?))
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Capture {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        require_operation_key: bool,
        id: String,
        output: String,
        bytes: usize,
        sha256: String,
        #[serde(default)]
        source: Option<Source>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selection: Option<Selection>,
    }

    fn validate_name(output: &str) -> Result<&str> {
        ensure!(
            output.starts_with("dist/") || output.starts_with("build/"),
            "Select a single file under dist/ or build/"
        );
        for part in output.split('/') {
            ensure!(
                !part.is_empty()
                    && !part.starts_with(['.', '-'])
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
                "Expected a plain relative output path"
            );
            ensure!(
                !matches!(part, "node_modules" | "target" | "venv" | "__pycache__"),
                "Nested dependency and cache directories are not eligible"
            );
        }
        let path = Path::new(output);
        ensure!(
            matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("js" | "mjs" | "css" | "html" | "txt")
            ),
            "Unsupported trial file type"
        );
        Ok(output.rsplit('/').next().unwrap())
    }

    pub(crate) fn read_file(root: &Path, relative: &str) -> Result<Vec<u8>> {
        Ok(read_selected(root, relative)?.0)
    }

    fn read_selected(root: &Path, relative: &str) -> Result<(Vec<u8>, fs::Metadata)> {
        let (bytes, metadata) = read_stamped(root, relative, LIMIT)?;
        let text = std::str::from_utf8(&bytes)?;
        ensure!(
            !text.contains('\0') && contains_secret(text).is_empty(),
            "Sensitive or binary content refused"
        );
        Ok((bytes, metadata))
    }

    pub(crate) fn read_bounded(root: &Path, relative: &str, limit: u64) -> Result<Vec<u8>> {
        Ok(read_stamped(root, relative, limit)?.0)
    }

    fn read_stamped(root: &Path, relative: &str, limit: u64) -> Result<(Vec<u8>, fs::Metadata)> {
        let dir = openat2(
            CWD,
            root,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        read_at(&File::from(dir), relative, limit)
    }

    fn read_at(dir: &File, relative: &str, limit: u64) -> Result<(Vec<u8>, fs::Metadata)> {
        let fd = openat2(
            dir,
            relative,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )?;
        let file = File::from(fd);
        let before = file.metadata()?;
        ensure!(
            before.is_file() && before.nlink() == 1 && before.len() <= limit,
            "Expected one non-linked regular file within the size limit"
        );
        let mut bytes = Vec::new();
        (&file).take(limit + 1).read_to_end(&mut bytes)?;
        let after = file.metadata()?;
        ensure!(
            bytes.len() as u64 == before.len()
                && after.nlink() == 1
                && (before.ctime(), before.ctime_nsec()) == (after.ctime(), after.ctime_nsec()),
            "File changed during capture"
        );
        Ok((bytes, after))
    }

    // Inspection must not bootstrap a new ledger or repair a damaged one.
    pub(super) fn check_ledger(work: &Path, task: &Task) -> Result<()> {
        let path = format!(
            "{}/{}/{}",
            cc_storage::STATE_DIR_NAME,
            cc_storage::LOGS_DIR_NAME,
            cc_storage::ACTIVITY_LOG_FILE
        );
        let bytes = read_bounded(work, &path, 16 * LIMIT)?;
        let mut lines = std::str::from_utf8(&bytes)?.lines();
        let mut previous = cc_storage::GENESIS_HASH.to_owned();
        for (i, op) in task.operations.iter().enumerate() {
            let entry: cc_storage::LedgerEntry =
                serde_json::from_str(lines.next().context("Missing ledger entry")?)?;
            let outcome = op.outcome.as_ref().context("Interrupted operation")?;
            ensure!(
                entry.seq == i as u64 + 1
                    && entry.prev_hash == previous
                    && entry.compute_hash() == entry.entry_hash
                    && outcome.ledger_hash.as_ref() == Some(&entry.entry_hash)
                    && op.session == entry.session_id
                    && op.client == entry.client_id
                    && outcome.status == entry.status,
                "Ledger mismatch"
            );
            previous = entry.entry_hash;
        }
        ensure!(lines.next().is_none(), "Extra ledger entry");
        Ok(())
    }

    pub(crate) fn private_dir(path: &Path) -> Result<()> {
        let meta = fs::symlink_metadata(path)?;
        ensure!(
            meta.is_dir()
                && meta.mode() & 0o077 == 0
                && meta.uid() == rustix::process::geteuid().as_raw()
                && path.canonicalize()? == path,
            "Expected a private owner-only directory with no links"
        );
        Ok(())
    }

    fn store() -> Result<PathBuf> {
        Ok(private_config()?.join("trials"))
    }

    pub(crate) fn private_config() -> Result<PathBuf> {
        let config = default_config_dir()?;
        ensure!(
            config.is_absolute()
                && config
                    .components()
                    .all(|c| !matches!(c, std::path::Component::ParentDir)),
            "An absolute config directory is required"
        );
        for ancestor in config.ancestors() {
            match fs::symlink_metadata(ancestor) {
                Ok(meta) => {
                    ensure!(meta.is_dir(), "Linked trial storage is not allowed");
                    reject_repo(ancestor)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(config)
    }

    pub(crate) fn reject_repo(path: &Path) -> Result<()> {
        match fs::symlink_metadata(path.join(".git")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
            Ok(_) => anyhow::bail!(
                "Trial storage and selected output cannot cross repository boundaries"
            ),
        }
    }

    fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    }

    fn create(
        output: String,
        bytes: Vec<u8>,
        source: Option<Source>,
        selection: Option<Selection>,
        parent: Option<String>,
        require_operation_key: bool,
    ) -> Result<()> {
        ensure!(
            !require_operation_key || source.is_some(),
            "Operation keys require a trial history"
        );
        let name = validate_name(&output)?.to_owned();
        let base = store()?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&base)?;
        private_dir(&base)?;
        let id = Uuid::new_v4().to_string();
        let dir = base.join(&id);
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let work = dir.join("work");
        fs::DirBuilder::new().mode(0o700).create(&work)?;
        write_new(&dir.join("original"), &bytes)?;
        write_new(&work.join(&name), &bytes)?;
        ensure!(
            read_file(&dir, "original")? == bytes && read_file(&work, &name)? == bytes,
            "Trial copy verification failed"
        );
        let record = Capture {
            require_operation_key,
            id,
            output,
            bytes: bytes.len(),
            sha256: sha256_hex(&bytes),
            source,
            selection,
        };
        if let Some(history) = history(&dir, &record) {
            history.save(&Task {
                version: 1,
                id: record.id.clone(),
                parent,
                revision: 1,
                output: record.output.clone(),
                baseline: record.sha256.clone(),
                source: history.source.clone(),
                local_note: None,
                note_state: None,
                operations: Vec::new(),
            })?;
        }
        // Publish the record last. A partial creation cannot be resumed.
        write_new(&dir.join("capture.json"), &serde_json::to_vec(&record)?)?;
        File::open(work)?.sync_all()?;
        File::open(&dir)?.sync_all()?;
        File::open(base)?.sync_all()?;
        println!(
            "{}",
            serde_json::json!({"capture":record, "file":name, "directory":dir,
            "coverage":"selected file only", "verified_behavior":false})
        );
        Ok(())
    }

    fn load(id: &str) -> Result<(PathBuf, Capture, Vec<u8>)> {
        ensure!(Uuid::parse_str(id)?.to_string() == id, "Invalid trial ID");
        let base = store()?;
        private_dir(&base)?;
        let dir = base.join(id);
        private_dir(&dir)?;
        let meta: Capture = serde_json::from_slice(&read_file(&dir, "capture.json")?)?;
        validate_name(&meta.output)?;
        let bytes = read_file(&dir, "original")?;
        ensure!(
            meta.id == id && bytes.len() == meta.bytes && sha256_hex(&bytes) == meta.sha256,
            "Trial identity or baseline mismatch"
        );
        Ok((dir, meta, bytes))
    }

    fn history(dir: &Path, meta: &Capture) -> Option<History> {
        Some(History {
            dir: dir.to_owned(),
            id: meta.id.clone(),
            source: meta.source.clone()?,
            output: meta.output.clone(),
            baseline: meta.sha256.clone(),
        })
    }

    fn inspect(root: PathBuf, output: &str) -> Result<(Vec<u8>, Source)> {
        let (bytes, source, _) = inspect_selection(root, output)?;
        Ok((bytes, source))
    }

    #[derive(Serialize, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Selection {
        file: String,
        source: String,
    }

    impl Selection {
        fn file_key(output: &str, bytes: &[u8], meta: &fs::Metadata) -> Result<String> {
            Ok(sha256_hex(&serde_json::to_vec(&(
                output,
                meta.dev(),
                meta.ino(),
                meta.ctime(),
                meta.ctime_nsec(),
                sha256_hex(bytes),
            ))?))
        }

        pub(crate) fn recheck_file(&self, root: &Path, output: &str) -> Result<()> {
            let (bytes, meta) = read_selected(root, output)?;
            ensure!(
                Self::file_key(output, &bytes, &meta)? == self.file,
                "Selected file changed"
            );
            Ok(())
        }
    }

    fn inspect_selection(
        root: PathBuf,
        output: &str,
    ) -> Result<(Vec<u8>, Source, Option<Selection>)> {
        validate_name(output)?;
        let root = root.canonicalize()?;
        let policy = WorkspacePolicy::new(&root)?;
        ensure!(
            policy.resolve_safe_path(output, false)? == root.join(output),
            "Trial output aliases another path"
        );
        let base = store()?;
        ensure!(
            !base.starts_with(&root) && !root.starts_with(&base),
            "Trial storage must be outside the project"
        );
        for ancestor in Path::new(output).ancestors().skip(1) {
            if !ancestor.as_os_str().is_empty() {
                reject_repo(&root.join(ancestor))?;
            }
        }
        let (bytes, first) = read_selected(&root, output)?;
        let source = source::observe(&root, output, &bytes)?;
        ensure!(
            source::observe(&root, output, &bytes)? == source,
            "Source state changed during capture"
        );
        let (current, last) = read_selected(&root, output)?;
        let stamp = |m: &fs::Metadata| (m.dev(), m.ino(), m.ctime(), m.ctime_nsec());
        ensure!(
            bytes == current && stamp(&first) == stamp(&last),
            "Selected file changed during capture"
        );
        let key = if source.git == "unavailable" {
            None
        } else {
            Some(Selection {
                file: Selection::file_key(output, &bytes, &first)?,
                source: sha256_hex(&serde_json::to_vec(&source)?),
            })
        };
        Ok((bytes, source, key))
    }

    // Only the selected output, never trial text, goals or permissions.
    pub(crate) fn selection_key(root: &Path, output: &str, baseline: &str) -> Result<Selection> {
        let (bytes, _, selection) = inspect_selection(root.to_owned(), output)?;
        ensure!(sha256_hex(&bytes) == baseline, "Selected bytes changed");
        selection.context("Selection has no reliable Git observation")
    }

    // Caller retains this lock through publication. An active trial cannot be linked.
    pub(crate) fn lock_matching_trial(
        id: &str,
        revision: u64,
        key: &Selection,
        root_key: &str,
        output: &str,
        baseline: &str,
    ) -> Result<File> {
        let (dir, meta, _) = load(id)?;
        let lock = File::open(&dir)?;
        lock.try_lock()
            .context("Close the trial session before linking")?;
        versions::audit(&dir).context("Incomplete trial history")?;
        let task = history(&dir, &meta)
            .context("Missing trial history")?
            .read()?;
        ensure!(
            meta.output == output
                && meta.sha256 == baseline
                && task.source.workspace == root_key
                && meta.selection.as_ref() == Some(key),
            "Trial and task starting states differ"
        );
        ensure!(task.revision == revision, "Trial revision changed");
        let work = dir.join("work");
        let current = current_hash(&work, validate_name(output)?)?;
        ensure!(
            task.report(Some(&current))["history"] != "incomplete"
                && task
                    .operations
                    .iter()
                    .all(|op| op.finished_in_revision_without_cancellation()),
            "Incomplete trial history"
        );
        let log = work
            .join(cc_storage::STATE_DIR_NAME)
            .join(cc_storage::LOGS_DIR_NAME)
            .join(cc_storage::ACTIVITY_LOG_FILE);
        if !task.operations.is_empty()
            || !matches!(fs::symlink_metadata(log),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
        {
            check_ledger(&work, &task)?;
        }
        Ok(lock)
    }

    pub async fn run(action: TrialAction) -> Result<()> {
        match action {
            TrialAction::Create {
                root,
                output,
                require_operation_key,
            } => {
                let (bytes, source, selection) = inspect_selection(root, &output)?;
                create(
                    output,
                    bytes,
                    Some(source),
                    selection,
                    None,
                    require_operation_key,
                )
            }
            TrialAction::Reset { id } => {
                let (_, meta, bytes) = load(&id)?;
                create(
                    meta.output,
                    bytes,
                    meta.source,
                    meta.selection,
                    Some(id),
                    meta.require_operation_key,
                )
            }
            TrialAction::Status { id, root } => {
                let (dir, meta, _) = load(&id)?;
                let lock = File::open(&dir)?;
                lock.try_lock()
                    .context("Close the trial session before inspection")?;
                let history = history(&dir, &meta).context("Legacy capture has no task history")?;
                let task = history.read()?;
                let current = current_hash(&dir.join("work"), validate_name(&meta.output)?).ok();
                let mut report = task.report(current.as_deref());
                let work = dir.join("work");
                let log = work
                    .join(cc_storage::STATE_DIR_NAME)
                    .join(cc_storage::LOGS_DIR_NAME)
                    .join(cc_storage::ACTIVITY_LOG_FILE);
                let absent = matches!(fs::symlink_metadata(log), Err(e) if e.kind()==std::io::ErrorKind::NotFound);
                let ledger = if task.operations.is_empty() && absent {
                    "no_calls_recorded"
                } else if check_ledger(&work, &task).is_ok() {
                    "matched"
                } else {
                    report["history"] = "incomplete".into();
                    "unconfirmed"
                };
                report["ledger"] = ledger.into();
                if versions::audit(&dir).is_err() {
                    report["history"] = "incomplete".into();
                    report["recovery"] =
                        "Inspect retained files in versions before resetting".into();
                }
                if meta.require_operation_key {
                    report["requires_operation_key"] = true.into();
                    if report["history"] != "incomplete"
                        && task.operations.len() < history::MAX_OPERATIONS
                    {
                        report["next_operation_key"] = history::next_key(&task)?.into();
                    }
                }
                report["source_now"] = match root {
                    None => "not_checked",
                    Some(root) => match inspect(root, &meta.output) {
                        Err(_) => "unavailable",
                        Ok((bytes, source)) => {
                            ensure!(
                                source.workspace == task.source.workspace,
                                "Different original folder"
                            );
                            if sha256_hex(&bytes) != task.baseline || source != task.source {
                                "changed"
                            } else if source.git == "unavailable" {
                                "git_unavailable"
                            } else {
                                "same_selected_state"
                            }
                        }
                    },
                }
                .into();
                println!("{report}");
                Ok(())
            }
            TrialAction::Goal { id, root, clear } => {
                let (dir, meta, _) = load(&id)?;
                goal::update(&dir, &meta, root, clear)
            }
            TrialAction::Serve { id } => {
                let (dir, meta, _) = load(&id)?;
                let lock = File::open(&dir)?;
                lock.try_lock()
                    .context("Cannot acquire exclusive trial session")?;
                versions::audit(&dir)
                    .context("Inspect retained files in versions and use trial reset")?;
                let name = validate_name(&meta.output)?.to_owned();
                let work = dir.join("work");
                private_dir(&work)?;
                read_file(&work, &name)?;
                for entry in fs::read_dir(&work)? {
                    let entry = entry?;
                    if entry.file_name() != name.as_str() {
                        ensure!(
                            entry.file_name() == ".code-companion" && entry.file_type()?.is_dir(),
                            "Unexpected file in trial workspace"
                        );
                    }
                }
                let mut server = CodeCompanionServer::new(ServerRuntimeConfig {
                    workspace_root: work,
                    profile: ProfileArg::Edit,
                    tool_profile: ToolProfileArg::Coding,
                    allow_interpreters: false,
                    allow_roots: vec![],
                    strict_domains: true,
                    allow_domains: vec![],
                    allow_localhost: false,
                    browser_allow_localhost: false,
                    browser_allow_external: false,
                    bound_http_port: None,
                    allow_network: false,
                    unsafe_no_sandbox: false,
                })?;
                ensure!(
                    !meta.require_operation_key || meta.source.is_some(),
                    "Missing trial history"
                );
                server.trial = Some(std::sync::Arc::new(Scope {
                    require_operation_key: meta.require_operation_key,
                    name,
                    history: history(&dir, &meta),
                    baseline: meta.sha256,
                    gate: tokio::sync::Mutex::new(()),
                }));
                server
                    .serve(rmcp::transport::stdio())
                    .await?
                    .waiting()
                    .await?;
                Ok(())
            }
        }
    }
}
