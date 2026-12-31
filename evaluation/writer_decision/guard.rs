//! Disposable Round 40 product-candidate lease guard for ordinary workspace paths.
//! Compiled only into temporary copies under evaluation/writer_decision, never
//! linked into shipped crates. Unlike Round 38/39 retain.rs, this candidate
//! handles arbitrary workspace-relative paths without retaining a private archive.
#![allow(dead_code)]

use rustix::fs::{self as rx, AtFlags, Mode, OFlags, RenameFlags, ResolveFlags, CWD};
use rustix::process::{getegid, geteuid};
use std::fs::{File, Metadata};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const LIMIT: usize = 1024 * 1024;
const F_SETLEASE: libc::c_int = 1024;
const F_GETLEASE: libc::c_int = 1025;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct Lease<'a> {
    file: &'a File,
    active: bool,
}

impl<'a> Lease<'a> {
    fn take(file: &'a File, rel: &str) -> io::Result<Self> {
        /* TAKE_LEASE_START */
        // Default SIGIO disposition terminates the process on a kernel lease break.
        unsafe { libc::signal(libc::SIGIO, libc::SIG_IGN) };
        if unsafe { libc::fcntl(file.as_raw_fd(), F_SETLEASE, libc::F_RDLCK) } != 0 {
            let err = io::Error::last_os_error();
            return Err(match err.raw_os_error() {
                Some(libc::EAGAIN) => io::Error::other(format!(
                    "Refused: '{rel}' is open for writing in another editor or process. Close or finish saving the open writer before retrying. No change attempted."
                )),
                Some(libc::EACCES | libc::EPERM) => io::Error::other(format!(
                    "Refused: active-writer lease unavailable for '{rel}' (file owner or permission mismatch). No change attempted."
                )),
                _ => io::Error::other(format!(
                    "Refused: active-writer lease unsupported for '{rel}' on this filesystem or file metadata ({err}). No change attempted."
                )),
            });
        }
        Ok(Self { file, active: true })
        /* TAKE_LEASE_END */
    }

    fn intact(&self) -> bool {
        /* INTACT_START */
        if !self.active {
            return true;
        }
        unsafe { libc::fcntl(self.file.as_raw_fd(), F_GETLEASE) == libc::F_RDLCK }
        /* INTACT_END */
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if self.active {
            unsafe { libc::fcntl(self.file.as_raw_fd(), F_SETLEASE, libc::F_UNLCK) };
            self.active = false;
        }
    }
}

fn boundary(_name: &str) {
    /* PAUSE */
}

fn open_dir(path: &Path) -> io::Result<File> {
    let fd = File::from(rx::openat2(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?);
    let m = fd.metadata()?;
    if m.uid() != geteuid().as_raw() || m.mode() & 0o002 != 0 {
        return Err(io::Error::other(
            "Refused: workspace directory owner or permission check failed. No change attempted.",
        ));
    }
    Ok(fd)
}

fn open_beneath(dir: &File, name: &Path, flags: OFlags, mode: u32) -> io::Result<File> {
    Ok(rx::openat2(
        dir,
        name,
        flags | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::from_bits_truncate(mode),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )?
    .into())
}

fn open_staging(root_fd: &File) -> io::Result<File> {
    match rx::mkdirat(root_fd, ".code-companion", Mode::from_bits_truncate(0o700)) {
        Ok(()) => root_fd.sync_all()?,
        Err(rustix::io::Errno::EXIST) => (),
        Err(e) => return Err(e.into()),
    }
    let state_fd = open_beneath(
        root_fd,
        Path::new(".code-companion"),
        OFlags::RDONLY | OFlags::DIRECTORY,
        0,
    )?;
    let sm = state_fd.metadata()?;
    if sm.uid() != geteuid().as_raw() || sm.mode() & 0o002 != 0 {
        return Err(io::Error::other(
            "Refused: workspace state directory owner or permission check failed. No change attempted.",
        ));
    }
    match rx::mkdirat(&state_fd, "staging", Mode::from_bits_truncate(0o700)) {
        Ok(()) => state_fd.sync_all()?,
        Err(rustix::io::Errno::EXIST) => (),
        Err(e) => return Err(e.into()),
    }
    let staging = open_beneath(
        &state_fd,
        Path::new("staging"),
        OFlags::RDONLY | OFlags::DIRECTORY,
        0,
    )?;
    let st_meta = staging.metadata()?;
    if st_meta.uid() != geteuid().as_raw()
        || st_meta.mode() & 0o077 != 0
        || st_meta.dev() != root_fd.metadata()?.dev()
    {
        return Err(io::Error::other(
            "Refused: staging directory privacy or same-filesystem check failed. No change attempted.",
        ));
    }
    Ok(staging)
}

fn validate_rel_path(root: &Path, path: &Path) -> io::Result<(PathBuf, String, String)> {
    let rel = path.strip_prefix(root).map_err(|_| {
        io::Error::other("Refused: target path escapes workspace root. No change attempted.")
    })?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    io::Error::other("Refused: non-UTF-8 workspace path. No change attempted.")
                })?;
                if s.is_empty()
                    || s.starts_with('-')
                    || s == ".git"
                    || s == ".code-companion"
                {
                    return Err(io::Error::other(
                        "Refused: protected or invalid path component. No change attempted.",
                    ));
                }
                parts.push(s.to_string());
            }
            _ => {
                return Err(io::Error::other(
                    "Refused: non-canonical relative path component. No change attempted.",
                ));
            }
        }
    }
    let leaf = parts.pop().ok_or_else(|| {
        io::Error::other("Refused: target path cannot be the workspace root. No change attempted.")
    })?;
    let parent_rel: PathBuf = parts.iter().collect();
    let display = if parts.is_empty() {
        leaf.clone()
    } else {
        format!("{}/{leaf}", parts.join("/"))
    };
    Ok((parent_rel, leaf, display))
}

fn label(f: &File) -> io::Result<Vec<u8>> {
    let mut names = [0u8; 256];
    let count = match rx::flistxattr(f, &mut names[..]) {
        Ok(n) => n,
        Err(rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::NOSYS | rustix::io::Errno::NODATA) => {
            return Ok(Vec::new());
        }
        Err(e) => return Err(e.into()),
    };
    if count == 0 {
        return Ok(Vec::new());
    }
    if &names[..count] != b"security.selinux\0" {
        return Err(io::Error::other("unsupported extended attributes"));
    }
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

fn read_stable(f: &File, rel: &str) -> io::Result<(Vec<u8>, Metadata)> {
    let m = f.metadata()?;
    if m.uid() != geteuid().as_raw() || m.gid() != getegid().as_raw() {
        return Err(io::Error::other(format!(
            "Refused: active-writer lease unavailable for '{rel}' (file owner or permission mismatch). No change attempted."
        )));
    }
    if !m.is_file()
        || m.nlink() != 1
        || m.len() > LIMIT as u64
        || m.mode() & 0o7002 != 0
        || label(f).is_err()
    {
        return Err(io::Error::other(format!(
            "Refused: active-writer lease unsupported for '{rel}' on this filesystem or file metadata. No change attempted."
        )));
    }
    let mut bytes = Vec::new();
    f.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
    let end = f.metadata()?;
    if bytes.len() as u64 != m.len()
        || m.ctime() != end.ctime()
        || m.ctime_nsec() != end.ctime_nsec()
        || end.nlink() != 1
    {
        return Err(io::Error::other(format!(
            "Refused: '{rel}' changed while reading before mutation. No change attempted."
        )));
    }
    Ok((bytes, m))
}

fn stage_replacement(
    staging: &File,
    name: &str,
    bytes: &[u8],
    mode: u32,
    expected_label: &[u8],
    expected_gid: u32,
    rel: &str,
) -> io::Result<()> {
    if bytes.len() > LIMIT {
        return Err(io::Error::other(format!(
            "Refused: replacement for '{rel}' exceeds size limit. No change attempted."
        )));
    }
    let mut file = open_beneath(
        staging,
        Path::new(name),
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
        0o600,
    )?;
    file.write_all(bytes)?;
    rx::fchmod(&file, Mode::from_bits_truncate(mode))?;
    let meta = file.metadata()?;
    let new_label = label(&file).unwrap_or_default();
    if meta.mode() & 0o7777 != mode || meta.gid() != expected_gid || new_label != expected_label {
        drop(file);
        let _ = rx::unlinkat(staging, name, AtFlags::empty());
        return Err(io::Error::other(format!(
            "Refused: active-writer lease unsupported for '{rel}' on this filesystem or file metadata. No change attempted."
        )));
    }
    file.sync_all()?;
    staging.sync_all()?;
    Ok(())
}

pub fn change(
    root: &Path,
    path: &Path,
    before: Option<&[u8]>,
    after: Option<&[u8]>,
    route: &str,
) -> io::Result<()> {
    let (parent_rel, leaf, rel) = validate_rel_path(root, path)?;
    let root_fd = open_dir(root)?;
    let parent_fd = if parent_rel.as_os_str().is_empty() {
        open_dir(root)?
    } else {
        let fd = open_beneath(
            &root_fd,
            &parent_rel,
            OFlags::RDONLY | OFlags::DIRECTORY,
            0,
        )?;
        let pm = fd.metadata()?;
        if pm.uid() != geteuid().as_raw() || pm.mode() & 0o002 != 0 {
            return Err(io::Error::other(format!(
                "Refused: parent directory owner or permission check failed for '{rel}'. No change attempted."
            )));
        }
        fd
    };

    let Some(expected) = before else {
        // New file creation never truncates an existing file.
        let bytes = after.ok_or_else(|| {
            io::Error::other(format!(
                "Refused: missing content for new file '{rel}'. No change attempted."
            ))
        })?;
        if bytes.len() > LIMIT {
            return Err(io::Error::other(format!(
                "Refused: '{rel}' exceeds size limit. No change attempted."
            )));
        }
        let mut file = open_beneath(
            &parent_fd,
            Path::new(&leaf),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            0o644,
        )?;
        file.write_all(bytes)?;
        file.sync_all()?;
        return parent_fd.sync_all();
    };

    let original = open_beneath(&parent_fd, Path::new(&leaf), OFlags::RDONLY, 0).map_err(|err| {
        if err.raw_os_error() == Some(libc::EXDEV) {
            io::Error::other(format!(
                "Refused: active-writer lease unsupported for '{rel}' on this filesystem or file metadata ({err}). No change attempted."
            ))
        } else {
            err
        }
    })?;

    // Acquire read lease before reading or staging so active writers or
    // non-owner files are refused directly by the kernel.
    let lease = Lease::take(&original, &rel)?;
    let (actual_bytes, stamp) = read_stable(&original, &rel)?;
    if actual_bytes != expected {
        return Err(io::Error::other(format!(
            "Refused: '{rel}' changed before mutation. No change attempted."
        )));
    }
    let orig_label = label(&original).map_err(|_| {
        io::Error::other(format!(
            "Refused: active-writer lease unsupported for '{rel}' on this filesystem or file metadata. No change attempted."
        ))
    })?;
    let permissions = stamp.mode() & 0o7777;

    /* SELF_BREAK_HOOK */

    let staging = open_staging(&root_fd)?;
    let tag = format!("{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
    let hold_name = format!("hold-{tag}");
    let new_name = format!("new-{tag}");

    if let Some(bytes) = after {
        stage_replacement(
            &staging,
            &new_name,
            bytes,
            permissions,
            &orig_label,
            stamp.gid(),
            &rel,
        )?;
    }

    boundary(route);
    if !lease.intact() {
        if after.is_some() {
            let _ = rx::unlinkat(&staging, new_name.as_str(), AtFlags::empty());
            let _ = staging.sync_all();
        }
        return Err(io::Error::other(format!(
            "Refused: '{rel}' was opened for writing during the operation. The change was rolled back."
        )));
    }

    // Move 1: displace existing path without replacing anything.
    rx::renameat_with(
        &parent_fd,
        leaf.as_str(),
        &staging,
        hold_name.as_str(),
        RenameFlags::NOREPLACE,
    )?;

    let install = (|| -> io::Result<()> {
        staging.sync_all()?;
        parent_fd.sync_all()?;
        // Verify displaced inode still matches expected identity and bytes
        // (catches atomic-rename editors that replaced the path before Move 1).
        let moved = open_beneath(&staging, Path::new(&hold_name), OFlags::RDONLY, 0)?;
        let (moved_bytes, moved_meta) = read_stable(&moved, &rel)?;
        if identity(&moved_meta) != identity(&stamp) || moved_bytes != expected {
            return Err(io::Error::other(format!(
                "Refused: '{rel}' changed concurrently during replacement. No change published."
            )));
        }
        if after.is_some() {
            boundary("publish");
            rx::renameat_with(
                &staging,
                new_name.as_str(),
                &parent_fd,
                leaf.as_str(),
                RenameFlags::NOREPLACE,
            )?;
        }
        Ok(())
    })();

    if let Err(err) = install {
        // Restore displaced file only if the name is still free (never clobber
        // a competing creation or atomic rename).
        if rx::renameat_with(
            &staging,
            hold_name.as_str(),
            &parent_fd,
            leaf.as_str(),
            RenameFlags::NOREPLACE,
        )
        .is_err()
        {
            let _ = rx::unlinkat(&staging, hold_name.as_str(), AtFlags::empty());
        }
        if after.is_some() {
            let _ = rx::unlinkat(&staging, new_name.as_str(), AtFlags::empty());
        }
        let _ = parent_fd.sync_all();
        let _ = staging.sync_all();
        return Err(if err.to_string().contains("Refused:") {
            err
        } else {
            io::Error::other(format!(
                "Refused: '{rel}' changed concurrently during replacement. No change published."
            ))
        });
    }

    if !lease.intact() {
        // A writer is blocked in break_lease on the displaced inode. Put the
        // original path back before releasing the lease.
        if after.is_some() {
            rx::renameat_with(
                &parent_fd,
                leaf.as_str(),
                &staging,
                new_name.as_str(),
                RenameFlags::NOREPLACE,
            )?;
        }
        rx::renameat_with(
            &staging,
            hold_name.as_str(),
            &parent_fd,
            leaf.as_str(),
            RenameFlags::NOREPLACE,
        )?;
        if after.is_some() {
            let _ = rx::unlinkat(&staging, new_name.as_str(), AtFlags::empty());
        }
        parent_fd.sync_all()?;
        staging.sync_all()?;
        return Err(io::Error::other(format!(
            "Refused: '{rel}' was opened for writing during the operation. The change was rolled back."
        )));
    }

    boundary("installed");
    parent_fd.sync_all()?;
    drop(lease);
    rx::unlinkat(&staging, hold_name.as_str(), AtFlags::empty())?;
    staging.sync_all()?;
    Ok(())
}
