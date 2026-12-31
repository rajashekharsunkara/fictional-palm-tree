//! Only for single-file trials. The session lock serializes our calls, but
//! unrelated editors do not take that lock. Never truncate a path or rename
//! over an occupied name, even during recovery.
use super::*;
use rustix::fs::{renameat_with, RenameFlags};

const MAX_VERSIONS: usize = 2048;
const MAX_BYTES: usize = 64 * 1024 * 1024;
// A hyphenated UUID, dash, hexadecimal SHA-256 and newline.
const ENTRY_BYTES: usize = 36 + 1 + 64 + 1;
const INDEX: &str = "versions.log";

fn directory(path: &Path) -> Result<File> {
    private_dir(path)?;
    Ok(openat2(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?
    .into())
}

// Old open file descriptions can receive writes even after a successful
// rename. Retain each displaced inode outside the served workspace.
pub(in crate::trial) fn audit(trial: &Path) -> Result<(usize, usize)> {
    let path = trial.join("versions");
    let present = |p: &Path| -> Result<bool> {
        match fs::symlink_metadata(p) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    };
    if !present(&path)? && !present(&trial.join(INDEX))? {
        return Ok((0, 0)); // Unused and legacy trials have no archive.
    }
    let saved = directory(&path)?;
    let log = read_bounded(trial, INDEX, (MAX_VERSIONS * ENTRY_BYTES) as u64)?;
    ensure!(log.ends_with(b"\n"), "Incomplete version index");
    let mut remaining = std::str::from_utf8(&log)?
        .lines()
        .collect::<std::collections::BTreeSet<_>>();
    let count = remaining.len();
    ensure!(
        count <= MAX_VERSIONS && log.len() == count * ENTRY_BYTES,
        "Invalid version index"
    );
    let mut total = 0;
    for entry in fs::read_dir(path)? {
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("Invalid trial version"))?;
        ensure!(remaining.remove(name.as_str()), "Unfinished trial write");
        let (id, hash) = name.rsplit_once('-').context("Missing trial digest")?;
        ensure!(
            Uuid::parse_str(id)?.to_string() == id,
            "Invalid trial version"
        );
        let (bytes, _) = read_at(&saved, &name, LIMIT)?;
        ensure!(
            sha256_hex(&bytes) == hash,
            "A retained trial version changed"
        );
        total += bytes.len();
        ensure!(total <= MAX_BYTES, "Oversized trial archive");
    }
    ensure!(remaining.is_empty(), "Missing trial version");
    Ok((count, total))
}

// Record the expected displaced file before moving anything. A torn append,
// missing entry or extra prepared file leaves the archive visibly incomplete.
fn reserve(trial: &Path, old: &str) -> Result<()> {
    let parent = directory(trial)?;
    let mut log = File::from(openat2(
        &parent,
        INDEX,
        OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::from_bits_truncate(0o600),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?);
    let metadata = log.metadata()?;
    ensure!(
        metadata.is_file() && metadata.nlink() == 1,
        "Invalid trial index"
    );
    writeln!(log, "{old}")?;
    log.sync_all()?;
    parent.sync_all()?;
    Ok(())
}

fn install(
    work: &File,
    saved: &File,
    name: &str,
    old: &str,
    staged: &str,
    check: impl Fn() -> Result<()>,
) -> Result<()> {
    renameat_with(work, name, saved, old, RenameFlags::NOREPLACE)?;
    let result = (|| -> Result<()> {
        saved.sync_all()?;
        work.sync_all()?;
        check()?;
        renameat_with(saved, staged, work, name, RenameFlags::NOREPLACE)?;
        Ok(())
    })();
    if let Err(err) = result {
        // If a second editor filled the gap the old file stays in versions.
        renameat_with(saved, old, work, name, RenameFlags::NOREPLACE)
            .context("Displaced file retained in versions")?;
        work.sync_all()?;
        saved.sync_all()?;
        return Err(err);
    }
    Ok(())
}

pub(in crate::trial) fn replace(
    root: &Path,
    name: &str,
    expected: &str,
    bytes: &[u8],
    writes: &mut Vec<cc_storage::FileWriteRecord>,
    operation: &str,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<()> {
    let trial = root.parent().context("Missing private trial")?;
    let versions = trial.join("versions");
    let work = directory(root)?;
    let (count, total) = audit(trial)?;
    ensure!(count < MAX_VERSIONS, "Trial version limit reached");
    let (previous, stamp) = read_at(&work, name, LIMIT)?;
    ensure!(
        sha256_hex(&previous) == expected,
        "Trial changed before replacement"
    );

    ensure!(
        total + previous.len() <= MAX_BYTES,
        "Trial version storage full"
    );
    // Once reservation starts complete the whole publication protocol. An
    // interrupted pair cannot safely be replayed or rolled back on demand.
    ensure!(!cancel.is_cancelled(), "Cancelled before trial reservation");
    if count == 0 {
        fs::DirBuilder::new().mode(0o700).create(&versions)?;
    }
    let saved = directory(&versions)?;
    let id = Uuid::new_v4();
    let old = format!("{id}-{expected}");
    reserve(trial, &old)?;
    let staged = format!("prepared-{id}");
    let mut new_file = File::from(openat2(
        &saved,
        staged.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o600),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )?);
    new_file.write_all(bytes)?;
    new_file.sync_all()?;
    saved.sync_all()?;

    let check = || -> Result<()> {
        let (moved, actual) = read_at(&saved, &old, LIMIT)?;
        ensure!(
            (stamp.dev(), stamp.ino()) == (actual.dev(), actual.ino()) && moved == previous,
            "Independent change to trial file"
        );
        Ok(())
    };
    // On interruption or conflict keep the prepared file as well. An
    // incomplete pair must never be accepted as clean evidence.
    install(&work, &saved, name, &old, &staged, check)?;
    let after = sha256_hex(bytes);
    writes.push(cc_storage::FileWriteRecord {
        path: name.to_owned(),
        before_sha256: Some(expected.to_owned()),
        after_sha256: Some(after.clone()),
        operation: operation.to_owned(),
    });
    work.sync_all()?;
    saved.sync_all()?;
    check()?;
    ensure!(
        current_hash(root, name)? == after,
        "Trial changed during replacement"
    );
    Ok(())
}
