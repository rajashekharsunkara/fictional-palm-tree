//! Laboratory backend for two synthetic Linux fixtures only. Compiled into
//! disposable server copies, never linked into the shipped crates.
use rustix::fs::{self as rx, Mode, OFlags, RenameFlags, ResolveFlags, CWD};
use rustix::process::{getegid, geteuid};
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const LIMIT: usize = 1024 * 1024;
const SLOTS: usize = 8;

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
    let private = directory(base)?;
    require(private.metadata()?.mode() & 0o077 == 0)?;
    let work = directory(root)?;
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
    let home_store = base.join("retained");
    match rx::mkdirat(&private, "retained", Mode::from_bits_truncate(0o700)) {
        Ok(()) => private.sync_all()?,
        Err(rustix::io::Errno::EXIST) => (),
        Err(e) => return Err(e.into()),
    }
    let store = directory(&home_store)?;
    let sm = store.metadata()?;
    require(sm.mode() & 0o077 == 0 && sm.dev() == stamp.dev())?;
    store.try_lock()?;
    let count = fs::read_dir(&home_store)?.take(SLOTS).count();
    require(count < SLOTS)?;
    // A partial operation or independently modified displaced file freezes
    // further mutations. No garbage collection of open or unknown versions.
    for i in 0..count {
        let prefix = format!("{i}/");
        let info = snapshot(&open(&store, &format!("{prefix}info"), OFlags::RDONLY, 0)?)?;
        let meta: serde_json::Value = serde_json::from_slice(&info)?;
        let old = open(&store, &format!("{prefix}old"), OFlags::RDONLY, 0)?;
        let bytes = snapshot(&old)?;
        require(
            meta["identity"] == serde_json::json!(identity(&old.metadata()?))
                && meta["before"] == digest(&bytes)?
                && snapshot(&open(&store, &format!("{prefix}done"), OFlags::RDONLY, 0)?)? == b"ok",
        )?;
    }
    let id = count.to_string();
    rx::mkdirat(&store, id.as_str(), Mode::from_bits_truncate(0o700))?;
    let slot = open(&store, &id, OFlags::RDONLY | OFlags::DIRECTORY, 0)?;
    let record = serde_json::json!({"name":name,"route":route,
        "identity":identity(&stamp),"before":digest(expected)?,
        "proposal":after.map(digest).transpose()?});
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
        // A competing creation wins. The displaced file remains private.
        rx::renameat_with(&slot, "old", &work, name, RenameFlags::NOREPLACE)?;
        work.sync_all()?;
        slot.sync_all()?;
        return Err(err);
    }
    boundary("installed");
    work.sync_all()?;
    slot.sync_all()?;
    prepare(&slot, "done", b"ok", 0o600)?;
    slot.sync_all()
}
