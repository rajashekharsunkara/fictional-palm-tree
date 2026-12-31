//! Atomic, retention-backed file publication boundary for Linux.
//!
//! Replaces direct in-place `fs::write` / `fs::remove_file` / `checkout-index`
//! mutations with:
//! - `O_CREAT | O_EXCL` via `openat2(BENEATH | NO_SYMLINKS | NO_XDEV)` for new files.
//! - Single atomic `renameat2(RENAME_EXCHANGE)` for existing-file replacements
//!   (no transient `ENOENT` window for concurrent non-`O_CREAT` opens).
//! - `renameat2(RENAME_NOREPLACE)` private displacement for removals (never
//!   unlinking a potentially shared inode).
//! - Post-swap identity, mode, byte, and privacy verification with rollback that
//!   checks BOTH the live path (`stage_stamp` + `after_bytes`) AND Round 42's
//!   `sealed_by_us` + pinned-identity + `0400` mode recheck before `fchmod`.
//! - `0400` inode sealing (blocking `/proc/self/fd` read-to-write upgrades),
//!   1 MiB per-file / 4 MiB aggregate byte-block quotas, non-destructive
//!   `F_SETLEASE` active-writer probing, and excluded-data/secret privacy.
//!
//! Non-Linux targets fall back explicitly without claiming atomic exchange.
#![allow(dead_code)]

#[cfg(target_os = "linux")]
use std::cell::RefCell;
use std::path::Path;
use std::io;

#[cfg(target_os = "linux")]
thread_local! {
    static CURRENT_OP: RefCell<Option<(String, String)>> = const { RefCell::new(None) };
}

/// Scoped guard binding the active observed `(task_id, operation_id)` for the current thread.
pub struct OpGuard(Option<(String, String)>);

impl Drop for OpGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        CURRENT_OP.with(|slot| *slot.borrow_mut() = self.0.take());
    }
}

/// Binds an observed `(task_id, operation_id)` for the duration of the returned guard.
pub fn enter_op(pair: Option<(String, String)>) -> OpGuard {
    #[cfg(target_os = "linux")]
    {
        CURRENT_OP.with(|slot| OpGuard(slot.replace(pair)))
    }
    #[cfg(not(target_os = "linux"))]
    {
        OpGuard(pair)
    }
}

/// Returns the currently bound `(task_id, operation_id)`, if any.
pub fn current_op() -> Option<(String, String)> {
    #[cfg(target_os = "linux")]
    {
        CURRENT_OP.with(|slot| slot.borrow().clone())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Publishes a file replacement, creation, or removal through the guarded boundary.
pub fn replace_or_remove(
    root: &Path,
    path: &Path,
    before: Option<&[u8]>,
    after: Option<&[u8]>,
    route: &str,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::replace_or_remove(root, path, before, after, route)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (root, before, route);
        match after {
            Some(bytes) => std::fs::write(path, bytes),
            None => std::fs::remove_file(path),
        }
    }
}

/// Reports whether this platform implements atomic `RENAME_EXCHANGE` publication.
pub fn supports_atomic_exchange() -> bool {
    cfg!(target_os = "linux")
}

#[cfg(target_os = "linux")]
mod linux {
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeSet, HashMap};
    use std::ffi::{CStr, CString};
    use std::fs::{self, File, Metadata};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, Path, PathBuf};

    const MAX_FILE_BYTES: u64 = 1024 * 1024;
    const MAX_ARCHIVE_BYTES: u64 = 4 * 1024 * 1024;
    const MAX_STATE: usize = 16 * 1024 * 1024;
    const SLOTS: usize = 8;
    const SEALED_MODE: u32 = 0o400;
    const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    const SYS_OPENAT2: libc::c_long = libc::SYS_openat2;
    const SYS_RENAMEAT2: libc::c_long = libc::SYS_renameat2;
    const RESOLVE_NO_XDEV: u64 = 0x01;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;
    const RENAME_NOREPLACE: libc::c_uint = 1;
    const RENAME_EXCHANGE: libc::c_uint = 2;
    const F_SETLEASE: libc::c_int = 1024;

    /* PRIVACY_FLAG_START */
    const ENFORCE_PRIVACY: bool = true;
    /* PRIVACY_FLAG_END */

    const EXCLUDED_DIR_COMPONENTS: &[&str] = &[
        ".git",
        ".code-companion",
        ".claude",
        ".codex",
        ".cursor",
        ".gemini",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "dist",
        "build",
    ];

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    fn cstr_path(path: &Path) -> io::Result<CString> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
    }

    fn cstr_name(name: &str) -> io::Result<CString> {
        CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))
    }

    fn openat2_raw(dirfd: RawFd, target: &CStr, flags: libc::c_int, mode: u32, resolve: u64) -> io::Result<File> {
        let how = OpenHow {
            flags: (flags | libc::O_CLOEXEC) as u64,
            mode: mode as u64,
            resolve,
        };
        let fd = unsafe {
            libc::syscall(
                SYS_OPENAT2,
                dirfd,
                target.as_ptr(),
                &how as *const OpenHow,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from(OwnedFd::from_raw_fd(fd as RawFd)) })
    }

    fn renameat2_at(
        olddir: &File,
        oldname: &str,
        newdir: &File,
        newname: &str,
        flags: libc::c_uint,
    ) -> io::Result<()> {
        let old_c = cstr_name(oldname)?;
        let new_c = cstr_name(newname)?;
        let rc = unsafe {
            libc::syscall(
                SYS_RENAMEAT2,
                olddir.as_raw_fd(),
                old_c.as_ptr(),
                newdir.as_raw_fd(),
                new_c.as_ptr(),
                flags,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn mkdirat_private(dir: &File, name: &str, mode: u32) -> io::Result<()> {
        let name_c = cstr_name(name)?;
        let rc = unsafe { libc::mkdirat(dir.as_raw_fd(), name_c.as_ptr(), mode as libc::mode_t) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn unlinkat_name(dir: &File, name: &str) -> io::Result<()> {
        let name_c = cstr_name(name)?;
        let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), name_c.as_ptr(), 0) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn fchmod_mode(file: &File, mode: u32) -> io::Result<()> {
        let rc = unsafe { libc::fchmod(file.as_raw_fd(), (mode & 0o7777) as libc::mode_t) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn has_entry_nofollow(dir: &File, name: &str) -> io::Result<bool> {
        let name_c = cstr_name(name)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                name_c.as_ptr(),
                &mut st as *mut libc::stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            Ok(false)
        } else {
            Err(err)
        }
    }

    fn try_flock_exclusive(file: &File) -> io::Result<()> {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn digest_bytes(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn require(ok: bool) -> io::Result<()> {
        if !ok {
            return Err(io::Error::other(
                "preservation unavailable, inspect private copies",
            ));
        }
        Ok(())
    }

    fn effective_bytes(m: &Metadata) -> u64 {
        m.len().max(m.blocks().saturating_mul(512))
    }

    fn euid_raw() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn egid_raw() -> u32 {
        unsafe { libc::getegid() }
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

    fn norm_rel(path: &str) -> String {
        path.replace('\\', "/")
            .split('/')
            .filter(|seg| !seg.is_empty() && *seg != ".")
            .collect::<Vec<_>>()
            .join("/")
    }

    fn is_statically_excluded_rel(rel: &str) -> bool {
        if rel.is_empty() {
            return true;
        }
        let parts: Vec<&str> = rel.split('/').collect();
        for seg in &parts {
            if seg.is_empty() || *seg == "." || *seg == ".." || seg.starts_with('-') {
                return true;
            }
            let lower = seg.to_ascii_lowercase();
            if EXCLUDED_DIR_COMPONENTS.contains(&lower.as_str()) {
                return true;
            }
        }
        let leaf = parts[parts.len() - 1];
        if leaf.to_ascii_lowercase().ends_with(".pyc") {
            return true;
        }
        crate::is_protected_secret_filename(leaf)
    }

    fn validate_clean_text(bytes: &[u8]) -> io::Result<&str> {
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(io::Error::other(
                "Refused: file exceeds per-file private recovery limit",
            ));
        }
        if bytes.contains(&0) {
            return Err(io::Error::other(
                "Refused: excluded or binary content cannot enter private recovery",
            ));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| {
            io::Error::other("Refused: non-UTF-8 content cannot enter private recovery")
        })?;
        if ENFORCE_PRIVACY && !crate::contains_secret(text).is_empty() {
            return Err(io::Error::other(
                "Refused: excluded or secret-bearing content cannot enter private recovery",
            ));
        }
        Ok(text)
    }

    fn probe_no_writer(f: &File) -> io::Result<()> {
        unsafe { libc::signal(libc::SIGIO, libc::SIG_IGN) };
        if unsafe { libc::fcntl(f.as_raw_fd(), F_SETLEASE, libc::F_RDLCK) } != 0 {
            let err = io::Error::last_os_error();
            return Err(io::Error::other(if err.raw_os_error() == Some(libc::EAGAIN) {
                "Refused: a retained file still has an active open writer".to_string()
            } else {
                format!("Refused: unable to verify open writers on retained file ({err})")
            }));
        }
        unsafe { libc::fcntl(f.as_raw_fd(), F_SETLEASE, libc::F_UNLCK) };
        Ok(())
    }

    fn open_dir_root(path: &Path) -> io::Result<File> {
        let p = cstr_path(path)?;
        let fd = openat2_raw(
            libc::AT_FDCWD,
            &p,
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
            RESOLVE_NO_SYMLINKS,
        )?;
        let m = fd.metadata()?;
        require(m.uid() == euid_raw() && m.mode() & 0o002 == 0)?;
        Ok(fd)
    }

    fn private_directory(path: &Path) -> io::Result<File> {
        let fd = open_dir_root(path)?;
        require(fd.metadata()?.mode() & 0o077 == 0)?;
        Ok(fd)
    }

    fn open_beneath(dir: &File, name: &str, flags: libc::c_int, mode: u32) -> io::Result<File> {
        let name_c = cstr_name(name)?;
        openat2_raw(
            dir.as_raw_fd(),
            &name_c,
            flags | libc::O_NONBLOCK,
            mode,
            RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV,
        )
    }

    fn open_dir_at(dir: &File, name: &str) -> io::Result<File> {
        let fd = open_beneath(dir, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let m = fd.metadata()?;
        require(m.uid() == euid_raw() && m.mode() & 0o077 == 0)?;
        Ok(fd)
    }

    fn open_eligible_parent(
        root_fd: &File,
        root: &Path,
        path: &Path,
        enforce_excluded: bool,
    ) -> io::Result<(File, String, String)> {
        let rel = path
            .strip_prefix(root)
            .map_err(|_| io::Error::other("Refused: target path escapes workspace root"))?;
        let mut parts = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    let s = seg
                        .to_str()
                        .ok_or_else(|| io::Error::other("Refused: non-UTF-8 workspace path"))?;
                    if s.is_empty() || s.starts_with('-') {
                        return Err(io::Error::other("Refused: invalid workspace path component"));
                    }
                    parts.push(s.to_string());
                }
                _ => {
                    return Err(io::Error::other(
                        "Refused: non-canonical workspace relative path",
                    ));
                }
            }
        }
        let leaf = parts
            .pop()
            .ok_or_else(|| io::Error::other("Refused: target cannot be workspace root"))?;
        let full_rel = if parts.is_empty() {
            leaf.clone()
        } else {
            format!("{}/{leaf}", parts.join("/"))
        };
        if enforce_excluded && ENFORCE_PRIVACY && is_statically_excluded_rel(&full_rel) {
            return Err(io::Error::other(
                "Refused: excluded or sensitive path cannot enter private recovery",
            ));
        }

        let mut cur = open_beneath(root_fd, ".", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        for seg in &parts {
            let next = open_beneath(&cur, seg, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
            let m = next.metadata()?;
            require(m.uid() == euid_raw() && m.mode() & 0o002 == 0)?;
            if enforce_excluded && ENFORCE_PRIVACY && has_entry_nofollow(&next, ".git")? {
                return Err(io::Error::other(
                    "Refused: excluded nested git repository cannot enter private recovery",
                ));
            }
            cur = next;
        }
        Ok((cur, leaf, full_rel))
    }

    fn read_bounded_file(dir: &File, name: &str, limit: usize) -> io::Result<Vec<u8>> {
        let file = open_beneath(dir, name, libc::O_RDONLY, 0)?;
        let m = file.metadata()?;
        require(
            m.is_file()
                && m.nlink() == 1
                && m.len() <= limit as u64
                && m.uid() == euid_raw()
                && m.gid() == egid_raw(),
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
        let mut names = [0u8; 256];
        let count = unsafe {
            libc::flistxattr(
                f.as_raw_fd(),
                names.as_mut_ptr() as *mut libc::c_char,
                names.len(),
            )
        };
        if count < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.raw_os_error(),
                Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::ENODATA)
            ) {
                return Ok(Vec::new());
            }
            return Err(err);
        }
        if count == 0 {
            return Ok(Vec::new());
        }
        require(&names[..count as usize] == b"security.selinux\0")?;
        let key = CString::new("security.selinux").expect("static key");
        let mut buf = [0u8; 512];
        let n = unsafe {
            libc::fgetxattr(
                f.as_raw_fd(),
                key.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(buf[..n as usize].to_vec())
    }

    fn inode_identity(m: &Metadata) -> [u64; 4] {
        [m.dev(), m.ino(), m.uid().into(), m.gid().into()]
    }

    fn read_stable_bytes(f: &File, max_bytes: u64) -> io::Result<(Vec<u8>, Metadata)> {
        let m = f.metadata()?;
        require(
            m.is_file()
                && m.nlink() == 1
                && m.len() <= max_bytes
                && effective_bytes(&m) <= max_bytes
                && m.uid() == euid_raw()
                && m.gid() == egid_raw(),
        )?;
        label(f)?;
        let mut bytes = Vec::new();
        f.take(max_bytes + 1).read_to_end(&mut bytes)?;
        let end = f.metadata()?;
        require(
            bytes.len() as u64 == m.len()
                && m.ctime() == end.ctime()
                && m.ctime_nsec() == end.ctime_nsec()
                && end.nlink() == 1,
        )?;
        Ok((bytes, m))
    }

    fn snapshot_live(f: &File) -> io::Result<(Vec<u8>, Metadata)> {
        let (bytes, m) = read_stable_bytes(f, MAX_FILE_BYTES)?;
        require(m.mode() & 0o200 != 0 && m.mode() & 0o7002 == 0)?;
        Ok((bytes, m))
    }

    fn prepare_file(dir: &File, name: &str, bytes: &[u8], mode: u32) -> io::Result<File> {
        require(bytes.len() as u64 <= MAX_FILE_BYTES)?;
        let mut file = open_beneath(
            dir,
            name,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        file.write_all(bytes)?;
        fchmod_mode(&file, mode)?;
        require(file.metadata()?.mode() & 0o7777 == (mode & 0o7777))?;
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
            Ok(crate::sha256_hex(&encoded))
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
                && crate::sha256_hex(&serialized) == env.checksum,
        )?;
        let active = env.trace.calls.iter().any(|c| {
            c.operation.id == op_id && c.end.is_none() && c.operation.outcome.is_none()
        });
        require(active)?;
        Ok(env.trace)
    }

    fn load_verified_ledger(root: &Path) -> io::Result<HashMap<String, LedgerRow>> {
        let dir = open_dir_root(root)?;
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
        let dir = open_dir_root(root)?;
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
        let path = meta["path"].as_str().ok_or(io::ErrorKind::InvalidData)?;
        let route = meta["route"].as_str().ok_or(io::ErrorKind::InvalidData)?;
        let before = meta["before"].as_str().ok_or(io::ErrorKind::InvalidData)?;
        let proposal = meta["proposal"].as_str();
        require(
            row.status == "allowed"
                && row.session_id == call.operation.session
                && row.client_id == call.operation.client
                && (call.operation.tool == "other" || row.tool == call.operation.tool),
        )?;
        let fw = row
            .files_written
            .iter()
            .find(|w| norm_rel(&w.path) == path)
            .ok_or_else(|| io::Error::other("missing ledger file entry for retained operation"))?;
        require(
            fw.before_sha256.as_deref() == Some(before)
                && fw.after_sha256.as_deref() == proposal,
        )?;

        if matches!(route, "write" | "replace") {
            let mut owned = journal
                .iter()
                .filter(|r| r.operation_id.as_deref() == Some(prior_id));
            let rec = owned.next().ok_or_else(|| {
                io::Error::other("missing undo journal binding for retained operation")
            })?;
            require(owned.next().is_none())?;
            require(
                rec.tool == row.tool
                    && rec.client_id == row.client_id
                    && rec.files.len() == 1
                    && norm_rel(&rec.files[0].path) == path
                    && rec.files[0].before_sha256.as_deref() == Some(before)
                    && rec.files[0].after_sha256.as_deref() == proposal,
            )?;
        } else if !matches!(route, "batch_restore" | "batch_remove") {
            let matched_undo = journal.iter().any(|rec| {
                rec.undo_operations.iter().any(|u| u == prior_id)
                    && rec.files.iter().any(|f| {
                        f.undone
                            && norm_rel(&f.path) == path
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
                    "write_file"
                        | "replace_lines"
                        | "replace_content"
                        | "replace_symbol"
                        | "undo_last_edit"
                ) && row.files_written.iter().any(|w| {
                    w.before_sha256.is_some()
                        && (!ENFORCE_PRIVACY || !is_statically_excluded_rel(&norm_rel(&w.path)))
                });
                if expects_archive {
                    require(existing.iter().any(|id| id == &call.operation.id))?;
                }
            }
        }

        for rec in journal {
            let Some(rec_op) = rec.operation_id.as_deref() else {
                continue;
            };
            let call = trace
                .calls
                .iter()
                .find(|c| c.operation.id == rec_op)
                .ok_or_else(|| {
                    io::Error::other("journal record references unknown task operation")
                })?;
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
                .map(|w| {
                    (
                        norm_rel(&w.path),
                        w.before_sha256.as_deref(),
                        w.after_sha256.as_deref(),
                    )
                })
                .collect();
            let mut jf: Vec<_> = rec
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
            lf.sort();
            jf.sort();
            require(lf == jf)?;
        }
        Ok(())
    }

    // Only the probe build contains the pause body.
    fn boundary(_name: &str) { /* PAUSE */
    }

    fn resolve_store_base(root: &Path) -> io::Result<(PathBuf, PathBuf)> {
        if let Some(other) = std::env::var_os("LAB_OTHER_FS") {
            let other_base = PathBuf::from(other);
            let home = std::env::var_os("HOME").ok_or(io::ErrorKind::NotFound)?;
            return Ok((PathBuf::from(home), other_base));
        }
        if let Some(home) = std::env::var_os("HOME") {
            let base = PathBuf::from(home);
            if base.is_absolute()
                && base.canonicalize().ok().as_deref() == Some(base.as_path())
                && root.starts_with(&base)
                && private_directory(&base).is_ok()
            {
                return Ok((base.clone(), base));
            }
        }
        let home = std::env::var_os("HOME").ok_or(io::ErrorKind::NotFound)?;
        let cc_dir = root.join(".code-companion");
        fs::create_dir_all(&cc_dir)?;
        fchmod_dir_private(&cc_dir)?;
        Ok((PathBuf::from(home), cc_dir))
    }

    fn fchmod_dir_private(path: &Path) -> io::Result<()> {
        let fd = open_dir_root(path)?;
        fchmod_mode(&fd, 0o700)?;
        fd.sync_all()
    }

    /// Clean non-observed publication path (used by unit tests and CLI/MCP without --observe-task).
    /// Still uses O_CREAT|O_EXCL for creation and atomic RENAME_EXCHANGE + post-swap verification
    /// for regular single-link files on filesystems supporting renameat2.
    fn publish_unobserved(
        root: &Path,
        path: &Path,
        before: Option<&[u8]>,
        after: Option<&[u8]>,
    ) -> io::Result<()> {
        let Ok(work_root) = open_dir_root(root) else {
            return match after {
                Some(bytes) => fs::write(path, bytes),
                None => fs::remove_file(path),
            };
        };
        let Ok((parent_fd, leaf, _)) = open_eligible_parent(&work_root, root, path, false) else {
            return match after {
                Some(bytes) => fs::write(path, bytes),
                None => fs::remove_file(path),
            };
        };

        let Some(expected) = before else {
            let bytes = after.ok_or(io::ErrorKind::InvalidData)?;
            let mut file = open_beneath(
                &parent_fd,
                &leaf,
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                0o600,
            )?;
            file.write_all(bytes)?;
            file.sync_all()?;
            return parent_fd.sync_all();
        };

        let Some(after_bytes) = after else {
            return match unlinkat_name(&parent_fd, &leaf) {
                Ok(()) => parent_fd.sync_all(),
                Err(e) => Err(e),
            };
        };

        let Ok(original) = open_beneath(&parent_fd, &leaf, libc::O_RDONLY, 0) else {
            return fs::write(path, after_bytes);
        };
        let Ok(meta) = original.metadata() else {
            return fs::write(path, after_bytes);
        };
        if !meta.is_file() || meta.nlink() != 1 || meta.uid() != euid_raw() || meta.gid() != egid_raw() || meta.len() > MAX_FILE_BYTES {
            return fs::write(path, after_bytes);
        }
        let permissions = meta.mode() & 0o7777;
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| io::Error::other(e.to_string()))?;
        let stage_name = format!(".cc-stage-{}", hex::encode(nonce));
        let stage = prepare_file(&parent_fd, &stage_name, after_bytes, permissions)?;
        let stage_stamp = inode_identity(&stage.metadata()?);
        let orig_stamp = inode_identity(&meta);

        match renameat2_at(&parent_fd, &leaf, &parent_fd, &stage_name, RENAME_EXCHANGE) {
            Ok(()) => {
                let check = (|| -> io::Result<()> {
                    let moved = open_beneath(&parent_fd, &stage_name, libc::O_RDONLY, 0)?;
                    let (moved_bytes, moved_meta) = read_stable_bytes(&moved, MAX_FILE_BYTES)?;
                    if inode_identity(&moved_meta) != orig_stamp || moved_bytes != expected {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "Refused: file changed concurrently before atomic exchange",
                        ));
                    }
                    Ok(())
                })();
                if let Err(err) = check {
                    let live_ok = open_beneath(&parent_fd, &leaf, libc::O_RDONLY, 0)
                        .and_then(|f| read_stable_bytes(&f, MAX_FILE_BYTES))
                        .is_ok_and(|(b, m)| inode_identity(&m) == stage_stamp && b == after_bytes);
                    if live_ok {
                        let _ = renameat2_at(&parent_fd, &leaf, &parent_fd, &stage_name, RENAME_EXCHANGE);
                    }
                    let _ = unlinkat_name(&parent_fd, &stage_name);
                    let _ = parent_fd.sync_all();
                    return Err(err);
                }
                let _ = unlinkat_name(&parent_fd, &stage_name);
                parent_fd.sync_all()
            }
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
                ) =>
            {
                let _ = unlinkat_name(&parent_fd, &stage_name);
                fs::write(path, after_bytes)
            }
            Err(e) => {
                let _ = unlinkat_name(&parent_fd, &stage_name);
                Err(e)
            }
        }
    }

    pub fn replace_or_remove(
        root: &Path,
        path: &Path,
        before: Option<&[u8]>,
        after: Option<&[u8]>,
        route: &str,
    ) -> io::Result<()> {
        let Some((task_id, op_id)) = crate::publish::current_op() else {
            return publish_unobserved(root, path, before, after);
        };

        let (base, store_base) = resolve_store_base(root)?;
        let work_root = open_dir_root(root)?;
        let (parent_fd, leaf, rel) = open_eligible_parent(&work_root, root, path, true)?;

        if let Some(after_bytes) = after {
            validate_clean_text(after_bytes)?;
        }

        let trace = verify_pre_mutation_task(&base, &task_id, &op_id)?;

        let store_parent = private_directory(&store_base)?;
        let home_store = store_base.join("retained");
        match mkdirat_private(&store_parent, "retained", 0o700) {
            Ok(()) => store_parent.sync_all()?,
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => (),
            Err(e) => return Err(e),
        }
        let store = private_directory(&home_store)?;
        require(store.metadata()?.dev() == work_root.metadata()?.dev())?;
        try_flock_exclusive(&store)?;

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

        let mut used_bytes: u64 = 0;
        if !existing.is_empty() {
            let ledger_map = load_verified_ledger(root)?;
            let journal_records = load_verified_journal(root)?;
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

                let info_fd = open_beneath(&slot_dir, "info", libc::O_RDONLY, 0)?;
                let info_meta = info_fd.metadata()?;
                let info_bytes = read_bounded_file(&slot_dir, "info", 8192)?;
                used_bytes = used_bytes.saturating_add(effective_bytes(&info_meta));
                let meta: serde_json::Value =
                    serde_json::from_slice(&info_bytes).map_err(io::Error::other)?;
                let meta_path = meta["path"].as_str().ok_or(io::ErrorKind::InvalidData)?;
                if ENFORCE_PRIVACY {
                    require(!is_statically_excluded_rel(meta_path))?;
                }

                let done_fd = open_beneath(&slot_dir, "done", libc::O_RDONLY, 0)?;
                let done_meta = done_fd.metadata()?;
                let done_bytes = read_bounded_file(&slot_dir, "done", 256)?;
                used_bytes = used_bytes.saturating_add(effective_bytes(&done_meta));

                let old = open_beneath(&slot_dir, "old", libc::O_RDONLY, 0)?;
                let old_meta = old.metadata()?;
                /* AUDIT_SEAL_START */
                require(old_meta.mode() & 0o7777 == SEALED_MODE)?;
                /* AUDIT_SEAL_END */
                /* AUDIT_WRITER_START */
                probe_no_writer(&old)?;
                /* AUDIT_WRITER_END */
                /* AUDIT_QUOTA_START */
                require(
                    old_meta.len() <= MAX_FILE_BYTES
                        && effective_bytes(&old_meta) <= MAX_FILE_BYTES,
                )?;
                /* AUDIT_QUOTA_END */
                let (old_bytes, _) = read_stable_bytes(&old, MAX_FILE_BYTES)?;
                used_bytes = used_bytes.saturating_add(effective_bytes(&old_meta));
                validate_clean_text(&old_bytes)?;
                require(
                    (meta["schema"] == 2 || meta["schema"] == 3)
                        && meta["operation"] == prior_id.as_str()
                        && meta["task"] == task_id.as_str()
                        && meta["sealed_mode"] == SEALED_MODE
                        && meta["identity"] == serde_json::json!(inode_identity(&old_meta))
                        && meta["before"] == digest_bytes(&old_bytes)
                        && done_bytes == format!("ok:{prior_id}\n").as_bytes(),
                )?;
                verify_prior_settlement(&trace, prior_id, &meta, &ledger_map, &journal_records)?;
            }
            verify_reverse_settlement(&trace, &op_id, &existing, &ledger_map, &journal_records)?;
        }

        let incoming_bytes = before
            .map_or(0, |b| b.len() as u64)
            .saturating_add(after.map_or(0, |a| a.len() as u64))
            .saturating_add(4096);
        /* TOTAL_QUOTA_START */
        if used_bytes.saturating_add(incoming_bytes) > MAX_ARCHIVE_BYTES {
            return Err(io::Error::other(
                "Refused: private recovery archive byte quota exceeded",
            ));
        }
        /* TOTAL_QUOTA_END */

        let Some(expected) = before else {
            // New file creation never truncates or overwrites a competing file.
            let bytes = after.ok_or(io::ErrorKind::InvalidData)?;
            require(matches!(route, "write" | "batch_restore"))?;
            validate_clean_text(bytes)?;
            let mut file = open_beneath(
                &parent_fd,
                leaf.as_str(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                0o600,
            )?;
            file.write_all(bytes)?;
            file.sync_all()?;
            return parent_fd.sync_all();
        };

        let original = open_beneath(&parent_fd, leaf.as_str(), libc::O_RDONLY, 0)?;
        let (orig_bytes, stamp) = snapshot_live(&original)?;
        validate_clean_text(&orig_bytes)?;
        require(orig_bytes == expected)?;
        let permissions = stamp.mode() & 0o7777;
        let before_sha256 = digest_bytes(expected);
        let after_sha256 = after.map(digest_bytes);
        let is_exchange = after.is_some();
        let method = if is_exchange {
            "rename_exchange"
        } else {
            "rename_noreplace"
        };

        mkdirat_private(&store, op_id.as_str(), 0o700)?;
        let slot = open_dir_at(&store, &op_id)?;
        let record = serde_json::json!({
            "schema": 3,
            "method": method,
            "operation": op_id,
            "task": task_id,
            "path": rel,
            "route": route,
            "identity": inode_identity(&stamp),
            "original_mode": permissions,
            "sealed_mode": SEALED_MODE,
            "before": before_sha256,
            "before_bytes": expected.len(),
            "proposal": after_sha256,
        });
        prepare_file(&slot, "info", &serde_json::to_vec(&record)?, 0o600)?;

        let stage_stamp = if let Some(bytes) = after {
            let staged = prepare_file(&slot, "stage", bytes, permissions)?;
            let smeta = staged.metadata()?;
            require(label(&staged)? == label(&original)? && smeta.gid() == stamp.gid())?;
            Some(inode_identity(&smeta))
        } else {
            None
        };
        slot.sync_all()?;
        store.sync_all()?;

        boundary(route);

        let mut sealed_by_us = false;
        let (displaced_exists, exchanged_live) = if let Some(after_bytes) = after {
            // Single atomic syscall: swaps parent/leaf (old) <-> slot/stage (new) with zero ENOENT window.
            renameat2_at(&parent_fd, leaf.as_str(), &slot, "stage", RENAME_EXCHANGE)?;
            // Move the displaced old inode to slot/old inside the private 0700 slot.
            let move_res = renameat2_at(&slot, "stage", &slot, "old", RENAME_NOREPLACE);
            if let Err(err) = move_res {
                let displaced_name = if has_entry_nofollow(&slot, "old")? {
                    "old"
                } else {
                    "stage"
                };
                rollback_exchange(
                    &parent_fd,
                    &leaf,
                    &slot,
                    displaced_name,
                    &original,
                    &stamp,
                    permissions,
                    stage_stamp.as_ref(),
                    after_bytes,
                    sealed_by_us,
                );
                let _ = parent_fd.sync_all();
                let _ = slot.sync_all();
                return Err(err);
            }
            (true, true)
        } else {
            /* NO_UNLINK_REMOVE_START */
            // Never unlink a potentially shared inode; displace privately without replacement.
            renameat2_at(&parent_fd, leaf.as_str(), &slot, "old", RENAME_NOREPLACE)?;
            (true, false)
            /* NO_UNLINK_REMOVE_END */
        };

        let install = (|| -> io::Result<()> {
            if !displaced_exists {
                return Ok(());
            }
            slot.sync_all()?;
            parent_fd.sync_all()?;
            boundary("detached");
            let moved = open_beneath(&slot, "old", libc::O_RDONLY, 0)?;
            let (moved_bytes, moved_meta) = snapshot_live(&moved)?;
            /* POST_CHECK_START */
            validate_clean_text(&moved_bytes)?;
            require(
                inode_identity(&moved_meta) == inode_identity(&stamp)
                    && (moved_meta.mode() & 0o7777) == permissions
                    && moved_bytes == expected,
            )?;
            /* POST_CHECK_END */
            /* SEAL_INODE_START */
            // Seal displaced inode 0400 so pre-existing O_RDONLY/O_PATH descriptors
            // cannot reopen /proc/self/fd/<n> for writing after displacement.
            fchmod_mode(&moved, SEALED_MODE)?;
            sealed_by_us = true;
            require(moved.metadata()?.mode() & 0o7777 == SEALED_MODE)?;
            /* SEAL_INODE_END */
            boundary("post_seal");
            Ok(())
        })();

        if let Err(err) = install {
            boundary("rollback");
            if exchanged_live {
                rollback_exchange(
                    &parent_fd,
                    &leaf,
                    &slot,
                    "old",
                    &original,
                    &stamp,
                    permissions,
                    stage_stamp.as_ref(),
                    after.unwrap_or(&[]),
                    sealed_by_us,
                );
            } else if displaced_exists {
                rollback_remove(&parent_fd, &leaf, &slot, &original, &stamp, permissions, sealed_by_us);
            }
            let _ = parent_fd.sync_all();
            let _ = slot.sync_all();
            return Err(err);
        }

        let finalize = (|| -> io::Result<()> {
            parent_fd.sync_all()?;
            slot.sync_all()?;
            boundary("installed");
            let mut done = open_beneath(
                &slot,
                "done",
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )?;
            boundary("marker");
            done.write_all(format!("ok:{op_id}\n").as_bytes())?;
            done.sync_all()?;
            boundary("dirsync");
            slot.sync_all()
        })();
        finalize.map_err(|err| {
            io::Error::other(crate::error::PublishedChange {
                before_sha256,
                after_sha256,
                reason: err.to_string(),
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn rollback_exchange(
        parent_fd: &File,
        leaf: &str,
        slot: &File,
        displaced_name: &str,
        original: &File,
        stamp: &Metadata,
        permissions: u32,
        stage_stamp: Option<&[u64; 4]>,
        after_bytes: &[u8],
        sealed_by_us: bool,
    ) {
        /* LIVE_RECHECK_START */
        let live_still_ours = match (stage_stamp, open_beneath(parent_fd, leaf, libc::O_RDONLY, 0)) {
            (Some(expected_stage), Ok(live_fd)) => {
                read_stable_bytes(&live_fd, MAX_FILE_BYTES)
                    .is_ok_and(|(bytes, meta)| {
                        &inode_identity(&meta) == expected_stage && bytes == after_bytes
                    })
            }
            _ => false,
        };
        /* LIVE_RECHECK_END */

        if !live_still_ours {
            // Competing after-path write or delete won the live path: never clobber it.
            // Keep the displaced file safely inside slot/displaced_name.
            return;
        }
        if renameat2_at(parent_fd, leaf, slot, displaced_name, RENAME_EXCHANGE).is_ok() {
            restore_seal_if_ours(original, stamp, permissions, sealed_by_us);
            // Only unlink the staged proposal file now sitting at slot/displaced_name
            // if its identity matches our own unaccepted staged inode.
            let ours = open_beneath(slot, displaced_name, libc::O_RDONLY, 0)
                .and_then(|f| f.metadata())
                .is_ok_and(|m| stage_stamp == Some(&inode_identity(&m)));
            if ours {
                let _ = unlinkat_name(slot, displaced_name);
            }
        }
    }

    fn rollback_remove(
        parent_fd: &File,
        leaf: &str,
        slot: &File,
        original: &File,
        stamp: &Metadata,
        permissions: u32,
        sealed_by_us: bool,
    ) {
        if renameat2_at(slot, "old", parent_fd, leaf, RENAME_NOREPLACE).is_ok() {
            restore_seal_if_ours(original, stamp, permissions, sealed_by_us);
        }
    }

    fn restore_seal_if_ours(original: &File, stamp: &Metadata, permissions: u32, sealed_by_us: bool) {
        /* GUARDED_MODE_START */
        // Round 42 fix: only undo our own 0400 seal, after rechecking pinned identity and current mode.
        if !sealed_by_us {
            return;
        }
        let Ok(current) = original.metadata() else {
            return;
        };
        if inode_identity(&current) != inode_identity(stamp) {
            return;
        }
        if (current.mode() & 0o7777) != SEALED_MODE {
            return;
        }
        boundary("pre_fchmod_restore");
        let _ = fchmod_mode(original, permissions);
        let _ = original.sync_all();
        /* GUARDED_MODE_END */
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn unobserved_exchange_replaces_and_creates_exclusively() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("a.txt");
        let created = dir.path().join("new.txt");

        // Exclusive create succeeds once and refuses to overwrite a competing file.
        replace_or_remove(dir.path(), &created, None, Some(b"first\n"), "write").unwrap();
        assert_eq!(fs::read(&created).unwrap(), b"first\n");
        let err = replace_or_remove(dir.path(), &created, None, Some(b"clobber\n"), "write");
        assert!(err.is_err());
        assert_eq!(fs::read(&created).unwrap(), b"first\n");

        // Exchange updates matching bytes and refuses stale expected bytes.
        fs::write(&target, b"v1\n").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        replace_or_remove(dir.path(), &target, Some(b"v1\n"), Some(b"v2\n"), "write").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v2\n");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
            0o640
        );

        let stale = replace_or_remove(dir.path(), &target, Some(b"v1\n"), Some(b"v3\n"), "write");
        assert!(stale.is_err());
        assert_eq!(fs::read(&target).unwrap(), b"v2\n");
    }

    #[test]
    fn unobserved_exchange_leaves_no_staging_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("clean.txt");
        fs::write(&target, b"alpha\n").unwrap();
        replace_or_remove(dir.path(), &target, Some(b"alpha\n"), Some(b"beta\n"), "replace").unwrap();
        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["clean.txt"]);
    }
}
