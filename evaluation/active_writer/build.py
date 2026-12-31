"""Round 39 laboratory builds: one layer over the Round 38 probe backend.

`unleased` is the unchanged Round 38 probe. `lease` takes a read lease on the
displaced inode before any mutation. `lease-nodetect` takes the lease but never
checks whether a writer broke it, so only the acquisition refusal remains.
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("r38_build", HERE.parent / "restart_discovery/build.py")
r38 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r38)

LEASE_HELPERS = r'''// Round 39 laboratory lease guard. A read lease on a file fails with EAGAIN while
// any process holds it open for writing and is broken by the next writer's open.
const F_SETLEASE: libc::c_int = 1024;
const F_GETLEASE: libc::c_int = 1025;
const REFUSED_WRITER: &str = "Refused: another process has this file open for writing. No change attempted.";
const REFUSED_BROKEN: &str = "Refused: a writer opened the file during the operation. The change was rolled back.";

struct Lease<'a>(&'a File);

impl<'a> Lease<'a> {
    fn take(file: &'a File) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        // The default action for the lease-break signal terminates the process.
        unsafe { libc::signal(libc::SIGIO, libc::SIG_IGN) };
        if unsafe { libc::fcntl(file.as_raw_fd(), F_SETLEASE, libc::F_RDLCK) } != 0 {
            let err = io::Error::last_os_error();
            return Err(io::Error::other(if err.raw_os_error() == Some(libc::EAGAIN) {
                REFUSED_WRITER.to_string()
            } else {
                format!("Refused: file lease unavailable ({err}). No change attempted.")
            }));
        }
        Ok(Self(file))
    }

    fn intact(&self) -> bool {
        use std::os::fd::AsRawFd;
        /* DETECT */
        unsafe { libc::fcntl(self.0.as_raw_fd(), F_GETLEASE) == libc::F_RDLCK }
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        unsafe { libc::fcntl(self.0.as_raw_fd(), F_SETLEASE, libc::F_UNLCK) };
    }
}

// Nothing was displaced, so remove the prepared record instead of freezing the archive.
fn discard_slot(store: &File, slot: &File, op_id: &str, staged: bool) -> io::Result<()> {
    rx::unlinkat(slot, "info", rx::AtFlags::empty())?;
    if staged {
        rx::unlinkat(slot, "new", rx::AtFlags::empty())?;
    }
    slot.sync_all()?;
    rx::unlinkat(store, op_id, rx::AtFlags::REMOVEDIR)?;
    store.sync_all()
}

// Only the timing build contains the pause body.'''

BEFORE_MOVE = '''    boundary(route);
    if !lease.intact() {
        // A writer opened the file after the lease. Nothing has moved yet.
        discard_slot(&store, &slot, &op_id, after.is_some())?;
        return Err(io::Error::other(REFUSED_BROKEN));
    }
    rx::renameat_with(&work, name, &slot, "old", RenameFlags::NOREPLACE)?;'''

AFTER_INSTALL = '''    if !lease.intact() {
        // A writer is blocked on the displaced inode. Put the path back before
        // releasing the lease so its save lands where the owner expects it.
        if after.is_some() {
            rx::renameat_with(&work, name, &slot, "new", RenameFlags::NOREPLACE)?;
        }
        rx::renameat_with(&slot, "old", &work, name, RenameFlags::NOREPLACE)?;
        work.sync_all()?;
        slot.sync_all()?;
        discard_slot(&store, &slot, &op_id, after.is_some())?;
        return Err(io::Error::other(REFUSED_BROKEN));
    }
    drop(lease);
    let finalize = (|| -> io::Result<()> {'''


def patch(mode, text):
    helpers = LEASE_HELPERS
    if mode == "lease-nodetect":
        helpers = helpers.replace(
            "/* DETECT */", "return true;"
        )
    text = r38.replace_once(text, "// Only the timing build contains the pause body.", helpers, "helpers")
    text = r38.replace_once(
        text,
        "    let original = open(&work, name, OFlags::RDWR, 0)?;",
        "    let original = open(&work, name, OFlags::RDONLY, 0)?;\n    let lease = Lease::take(&original)?;",
        "original",
    )
    text = r38.replace_once(
        text,
        '    boundary(route);\n    rx::renameat_with(&work, name, &slot, "old", RenameFlags::NOREPLACE)?;',
        BEFORE_MOVE,
        "before-move",
    )
    return r38.replace_once(
        text, "    let finalize = (|| -> io::Result<()> {", AFTER_INSTALL, "after-install"
    )


def build(mode, output):
    if mode not in {"unleased", "lease", "lease-nodetect"}:
        raise ValueError(mode)
    base = r38.instrument

    def layered(_, src):
        base("probe", src)
        if mode == "unleased":
            return
        for crate in ("cc-tools", "cc-storage"):
            path = src / crate / "src/retain.rs"
            path.write_text(patch(mode, path.read_text()))

    r38.instrument = layered
    r38.compile_copy("probe", output)


if __name__ == "__main__":
    build(sys.argv[1], Path(sys.argv[2]).resolve())
