"""Stage Round 51 unchanged then overlay an external witness in a new private copy."""

from pathlib import Path
import subprocess
import shutil
import sys

here = Path(__file__).resolve().parent
prior = here.parent / "unfinished_recovery"
lab = Path(
    subprocess.check_output(
        [sys.executable, "-B", prior / "stage.py"], text=True
    ).strip()
)
print(lab, flush=True)
work = lab / "code-companion-rs"
subprocess.run(
    ["git", "apply", "--whitespace=error", prior / "recovery.patch"],
    cwd=work,
    check=True,
)
src = work / "crates/cc-storage/src/operations.rs"
folder = src.with_suffix("")
folder.mkdir()
shutil.copyfile(here / "anchor.rs", folder / "anchor.rs")
shutil.copyfile(
    prior / "transitions.rs", work / "crates/cc-storage/examples/transitions.rs"
)
s = src.read_text()


def replace(before, after):
    global s
    if s.count(before) != 1:
        raise ValueError(before)
    s = s.replace(before, after)


replace(
    "use chrono::Utc;", "mod anchor;\nuse anchor::{Anchor, Locks};\nuse chrono::Utc;"
)
replace(
    "fn guard(&self, exclusive: bool) -> Result<FileLockGuard, StorageError> {",
    """fn guard(&self, exclusive: bool) -> Result<Locks, StorageError> {
        let anchor = Anchor::acquire(&self.workspace_root, exclusive)?;""",
)
replace(
    "Ok(FileLockGuard { file })", "Ok(Locks { local: FileLockGuard { file }, anchor })"
)
replace("guard: &FileLockGuard", "guard: &Locks")
replace("guard: &mut FileLockGuard", "guard: &mut Locks")
replace(
    "let size = guard.file.metadata()?.len();",
    "let size = guard.local.file.metadata()?.len();",
)
replace("guard.file.read_at", "guard.local.file.read_at")
replace(
    "return Ok(OperationsDisk {",
    "guard.anchor.verify(None)?;\n                return Ok(OperationsDisk {",
)
replace(
    "let disk: OperationsDisk = serde_json::from_slice(&raw)?;",
    """guard.anchor.verify(Some(&expected))?;
        let disk: OperationsDisk = serde_json::from_slice(&raw)?;""",
)
replace(
    """        guard
            .file
            .write_all(&Sha256::digest(serialized.as_bytes()))?;
        guard.file.sync_all()?;""",
    """        let digest = Sha256::digest(serialized.as_bytes());
        guard.local.file.write_all(&digest)?;
        guard.local.file.sync_all()?;
        guard.anchor.publish(&digest)?;""",
)
mode = sys.argv[1] if len(sys.argv) > 1 else "candidate"
if mode == "probe":
    # SIGSTOP is available only in this separate, disposable comparison.
    for text, phase in [
        ("file.sync_data()?;", "file"),
        ("File::open(parent)?.sync_all()?;", "directory"),
        ("guard.local.file.sync_all()?;", "local"),
        ("guard.anchor.publish(&digest)?;", "external"),
    ]:
        replace(
            text,
            text
            + """
        if std::env::var("CC53_STOP").ok().as_deref() == Some("%s") {
            unsafe { libc::raise(libc::SIGSTOP); }
        }"""
            % phase,
        )
elif mode != "candidate":
    raise ValueError(mode)
src.write_text(s)
subprocess.run(["rustfmt", "--edition", "2021", src], check=True)
