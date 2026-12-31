"""Exercise the Round 40 candidate guard across filesystems, mounts, file owners, and metadata.

Tests:
1. btrfs (/var/tmp): clean edit + undo, open handle refused, closed-fd writable mmap refused.
2. tmpfs (/tmp): clean edit + undo, open handle refused.
3. Kernel overlayfs (unshare -Ur -m): clean edit, same-mount writer refused, underlying upperdir
   writer BLIND SPOT reproduced (F_SETLEASE succeeds while host upperdir fd is open O_RDWR and
   the underlying writer's save is lost from the merged view).
4. FUSE fuse-overlayfs (unshare -Ur -m): clean edit, same-mount writer refused, underlying
   upperdir writer BLIND SPOT reproduced.
5. Same-mount other file owner (unshare -U -m --map-users/--map-groups): owned file editable,
   other-UID regular file fails F_SETLEASE with EACCES (13) and candidate refuses cleanly.
6. Unsupported filesystem & metadata: same-owner procfs (/proc/self/comm) fails F_SETLEASE with
   EINVAL (22); hard-linked file (nlink=2) and bind-mounted file (NO_XDEV) refused cleanly.
"""
import errno
import fcntl
import json
import mmap
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "stage0"))
from baseline import StdioMcpClient, digest as file_digest

BEFORE = "initial line of equal length 01.\n"
AFTER = "proposed edit of equal length 2.\n"
OTHER = "independent writer save bytes 9.\n"
assert len(BEFORE) == len(AFTER) == len(OTHER)


def logs(root):
    ledger = root / ".code-companion/logs/activity.jsonl"
    return [json.loads(line) for line in ledger.read_text().splitlines()] if ledger.exists() else []


def base_env(home_dir):
    env = {k: os.environ[k] for k in ("PATH", "USER", "LANG") if k in os.environ}
    env["HOME"] = str(home_dir)
    env["CODE_COMPANION_CONFIG_DIR"] = str(home_dir / "private")
    return env


def test_local_fs(binary, fs_name, parent_dir, check_mmap=False):
    with tempfile.TemporaryDirectory(prefix=f"r40-{fs_name}-", dir=parent_dir) as tmp:
        base = Path(tmp).resolve()
        base.chmod(0o700)
        project = base / "project"
        project.mkdir(mode=0o700)
        (base / "private").mkdir(mode=0o700)
        note = project / "note.txt"
        note.write_text(BEFORE)
        env = base_env(base)

        # Clean edit and post-restart undo.
        with StdioMcpClient(binary, project, env) as c:
            msg, err = c.call_tool("write_file", {"file_path": "note.txt", "content": AFTER})
            if err or note.read_text() != AFTER:
                raise AssertionError(f"{fs_name} clean write failed: {msg}")
        with StdioMcpClient(binary, project, env) as c:
            msg, err = c.call_tool("undo_last_edit", {"file_path": "note.txt"})
            if err or note.read_text() != BEFORE:
                raise AssertionError(f"{fs_name} restart undo failed: {msg}")

        # Open handle refused.
        orig_ino = note.stat().st_ino
        with StdioMcpClient(binary, project, env) as c, note.open("r+b", buffering=0) as w:
            before_logs = len(logs(project))
            msg, err = c.call_tool("write_file", {"file_path": "note.txt", "content": AFTER})
            if not err or "open for writing in another editor or process" not in msg:
                raise AssertionError(f"{fs_name} handle not refused cleanly: {msg}")
            if note.stat().st_ino != orig_ino or logs(project)[before_logs]["files_written"]:
                raise AssertionError(f"{fs_name} handle refusal mutated state")
            w.seek(0)
            w.write(OTHER.encode())
            w.truncate()
        if note.read_text() != OTHER:
            raise AssertionError(f"{fs_name} handle save lost")

        result = {
            "filesystem": fs_name,
            "clean_edit_and_undo": True,
            "open_handle_refused": True,
        }

        if check_mmap:
            note.write_text(BEFORE)
            orig_ino = note.stat().st_ino
            fd = os.open(note, os.O_RDWR)
            mm = mmap.mmap(fd, len(BEFORE), access=mmap.ACCESS_WRITE)
            os.close(fd)
            try:
                with StdioMcpClient(binary, project, env) as c:
                    msg, err = c.call_tool("write_file", {"file_path": "note.txt", "content": AFTER})
                    if not err or "open for writing in another editor or process" not in msg:
                        raise AssertionError(f"{fs_name} mmap not refused cleanly: {msg}")
                    if note.stat().st_ino != orig_ino:
                        raise AssertionError(f"{fs_name} mmap refusal replaced inode")
                    mm[:len(OTHER)] = OTHER.encode()
                    mm.flush()
            finally:
                mm.close()
            if note.read_text() != OTHER:
                raise AssertionError(f"{fs_name} mmap save lost")
            result["closed_fd_mmap_refused"] = True

        return result


def test_overlay(binary, kind):
    assert kind in ("overlayfs", "fuse-overlayfs")
    stage0 = str(HERE.parent / "stage0")
    with tempfile.TemporaryDirectory(prefix=f"r40-{kind}-", dir="/tmp") as tmp:
        child = f"""
import json, os, subprocess, sys
from pathlib import Path
sys.path.insert(0, {stage0!r})
from baseline import StdioMcpClient

base = Path({tmp!r}).resolve()
for sub in ("lower", "upper", "work", "merged", "home", "home/private"):
    p = base / sub
    p.mkdir(parents=True, exist_ok=True)
    p.chmod(0o700)
(base / "upper/note.txt").write_text({BEFORE!r})

merged = base / "merged"
if {kind!r} == "overlayfs":
    subprocess.check_call([
        "mount", "-t", "overlay", "overlay",
        "-o", f"lowerdir={{base}}/lower,upperdir={{base}}/upper,workdir={{base}}/work",
        str(merged),
    ])
else:
    subprocess.check_call([
        "fuse-overlayfs",
        "-o", f"lowerdir={{base}}/lower,upperdir={{base}}/upper,workdir={{base}}/work",
        str(merged),
    ])

try:
    env = {{k: os.environ[k] for k in ("PATH", "USER", "LANG") if k in os.environ}}
    env["HOME"] = str(base / "home")
    env["CODE_COMPANION_CONFIG_DIR"] = str(base / "home/private")
    mfile = merged / "note.txt"
    ufile = base / "upper/note.txt"

    # 1. Clean edit through overlay mount.
    with StdioMcpClient(Path({str(binary)!r}), merged, env) as c:
        msg, err = c.call_tool("write_file", {{"file_path": "note.txt", "content": {AFTER!r}}})
        assert not err and mfile.read_text() == {AFTER!r}, f"clean edit failed: {{msg}}"

    # 2. Same-mount open writer through overlay mount -> refused.
    mfile.write_text({BEFORE!r})
    with StdioMcpClient(Path({str(binary)!r}), merged, env) as c, mfile.open("r+b", buffering=0) as w:
        msg, err = c.call_tool("write_file", {{"file_path": "note.txt", "content": {AFTER!r}}})
        assert err and "open for writing in another editor or process" in msg, f"same-mount not refused: {{msg}}"
        w.seek(0); w.write({OTHER!r}.encode()); w.truncate()
    assert mfile.read_text() == {OTHER!r}, "same-mount save lost"

    # 3. Underlying upperdir open writer while MCP server edits merged/ -> BLIND SPOT!
    mfile.write_text({BEFORE!r})
    with StdioMcpClient(Path({str(binary)!r}), merged, env) as c, ufile.open("r+b", buffering=0) as uw:
        msg, err = c.call_tool("write_file", {{"file_path": "note.txt", "content": {AFTER!r}}})
        uw.seek(0); uw.write({OTHER!r}.encode()); uw.truncate(); os.fsync(uw.fileno())
    live_after = mfile.read_text()
    print(json.dumps({{
        "filesystem": {kind!r},
        "clean_edit": True,
        "same_mount_writer_refused": True,
        "underlying_writer_edit_refused": bool(err),
        "underlying_writer_save_visible_in_merged": live_after == {OTHER!r},
        "blind_spot_reproduced": (not err) and (live_after == {AFTER!r}),
    }}))
finally:
    if {kind!r} == "overlayfs":
        subprocess.call(["umount", str(merged)])
    else:
        subprocess.call(["fusermount3", "-u", str(merged)])
"""
        proc = subprocess.run(
            ["unshare", "-Ur", "-m", sys.executable, "-B", "-c", child],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise AssertionError(f"{kind} failed:\nstdout={proc.stdout}\nstderr={proc.stderr}")
        res = json.loads(proc.stdout.strip())
        if not res["blind_spot_reproduced"]:
            raise AssertionError(f"{kind} did not reproduce expected blind spot: {res}")
        return res


def test_other_owner(binary):
    stage0 = str(HERE.parent / "stage0")
    uid, gid = os.getuid(), os.getgid()
    with tempfile.TemporaryDirectory(prefix="r40-owner-", dir="/tmp") as tmp:
        child = f"""
import errno, fcntl, json, os, subprocess, sys
from pathlib import Path
sys.path.insert(0, {stage0!r})
from baseline import StdioMcpClient

mnt = Path({tmp!r}).resolve()
subprocess.check_call(["mount", "-t", "tmpfs", "tmpfs", str(mnt)])
mnt.chmod(0o755)
bin_exec = mnt / "code-companion"
bin_exec.write_bytes(b"")
subprocess.check_call(["mount", "--bind", {str(binary)!r}, str(bin_exec)])
proj = mnt / "project"
home = mnt / "home"
priv = home / "private"
proj.mkdir(mode=0o700)
home.mkdir(mode=0o700)
priv.mkdir(mode=0o700)

foreign = proj / "foreign.txt"
owned = proj / "owned.txt"
foreign.write_text({BEFORE!r})
owned.write_text({BEFORE!r})
foreign.chmod(0o644)
owned.chmod(0o644)
os.chown(foreign, 1, 1)
os.chown(owned, 2, 2)
os.chown(proj, 2, 2)
os.chown(home, 2, 2)
os.chown(priv, 2, 2)

os.setgroups([])
os.setresgid(2, 2, 2)
os.setresuid(2, 2, 2)

fd = os.open(foreign, os.O_RDONLY)
st = os.fstat(fd)
raw_errno = None
try:
    fcntl.fcntl(fd, 1024, fcntl.F_RDLCK)
except OSError as exc:
    raw_errno = exc.errno
finally:
    os.close(fd)

assert raw_errno == errno.EACCES, f"expected EACCES (13), got {{raw_errno}}"

env = {{k: os.environ[k] for k in ("PATH", "LANG") if k in os.environ}}
env["HOME"] = str(home)
env["CODE_COMPANION_CONFIG_DIR"] = str(priv)

orig_ino = foreign.stat().st_ino
with StdioMcpClient(bin_exec, proj, env) as c:
    ok_msg, ok_err = c.call_tool("write_file", {{"file_path": "owned.txt", "content": {AFTER!r}}})
    assert not ok_err and owned.read_text() == {AFTER!r}, f"owned write failed: {{ok_msg}}"

    msg, err = c.call_tool("write_file", {{"file_path": "foreign.txt", "content": {AFTER!r}}})
    assert err and "owner or permission mismatch" in msg, f"other owner not refused cleanly: {{msg}}"

ledger_rows = [json.loads(line) for line in (proj / ".code-companion/logs/activity.jsonl").read_text().splitlines()]
foreign_entry = ledger_rows[-1]
assert foreign.read_text() == {BEFORE!r} and foreign.stat().st_ino == orig_ino
assert foreign_entry["files_written"] == []
print(json.dumps({{
    "case": "other-owner-same-mount",
    "process_euid": os.geteuid(),
    "project_uid": proj.stat().st_uid,
    "file_uid": st.st_uid,
    "kernel_setlease_errno": raw_errno,
    "kernel_setlease_name": errno.errorcode[raw_errno],
    "owned_file_edit_succeeded": True,
    "foreign_file_refused": True,
    "foreign_file_preserved": True,
}}))
"""
        proc = subprocess.run(
            [
                "unshare", "-U", "-m",
                f"--map-users=0:{uid}:1", "--map-users=1:524288:2",
                f"--map-groups=0:{gid}:1", "--map-groups=1:524288:2",
                sys.executable, "-B", "-c", child,
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise AssertionError(f"other-owner failed:\nstdout={proc.stdout}\nstderr={proc.stderr}")
        return json.loads(proc.stdout.strip())


def test_unsupported_and_metadata(binary):
    # 1. Same-owner procfs (/proc/self/comm) -> EINVAL (22).
    fd = os.open("/proc/self/comm", os.O_RDONLY)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid():
            raise AssertionError("proc/self/comm not owned by current user")
        proc_errno = None
        try:
            fcntl.fcntl(fd, 1024, fcntl.F_RDLCK)
        except OSError as exc:
            proc_errno = exc.errno
    finally:
        os.close(fd)
    if proc_errno != errno.EINVAL:
        raise AssertionError(f"expected EINVAL on procfs, got {proc_errno}")

    # 2. Hard-linked workspace file (nlink == 2) -> refused without detaching sibling link.
    with tempfile.TemporaryDirectory(prefix="r40-hardlink-", dir="/var/tmp") as tmp:
        base = Path(tmp).resolve()
        base.chmod(0o700)
        project = base / "project"
        project.mkdir(mode=0o700)
        (base / "private").mkdir(mode=0o700)
        note = project / "note.txt"
        sibling = project / "sibling.txt"
        note.write_text(BEFORE)
        os.link(note, sibling)
        orig_ino = note.stat().st_ino
        with StdioMcpClient(binary, project, base_env(base)) as c:
            msg, err = c.call_tool("write_file", {"file_path": "note.txt", "content": AFTER})
        if not err or "filesystem or file metadata" not in msg:
            raise AssertionError(f"hardlink not refused cleanly: {msg}")
        if (note.stat().st_ino != orig_ino or sibling.stat().st_ino != orig_ino
                or note.stat().st_nlink != 2 or note.read_text() != BEFORE
                or logs(project)[-1]["files_written"]):
            raise AssertionError("hardlink refusal mutated state")

    # 3. Bind-mounted file crossing mount boundary inside workspace -> refused (EXDEV).
    stage0 = str(HERE.parent / "stage0")
    with tempfile.TemporaryDirectory(prefix="r40-xdev-", dir="/tmp") as tmp:
        child = f"""
import json, os, subprocess, sys
from pathlib import Path
sys.path.insert(0, {stage0!r})
from baseline import StdioMcpClient

base = Path({tmp!r}).resolve()
proj = base / "project"
ext = base / "external"
home = base / "home"
priv = home / "private"
for p in (proj, ext, home, priv):
    p.mkdir(parents=True, exist_ok=True)
    p.chmod(0o700)

subprocess.check_call(["mount", "-t", "tmpfs", "tmpfs", str(ext)])
try:
    src = ext / "mounted.txt"
    src.write_text({BEFORE!r})
    dst = proj / "mounted.txt"
    dst.write_text("")
    subprocess.check_call(["mount", "--bind", str(src), str(dst)])
    try:
        env = {{k: os.environ[k] for k in ("PATH", "USER", "LANG") if k in os.environ}}
        env["HOME"] = str(home)
        env["CODE_COMPANION_CONFIG_DIR"] = str(priv)
        with StdioMcpClient(Path({str(binary)!r}), proj, env) as c:
            msg, err = c.call_tool("write_file", {{"file_path": "mounted.txt", "content": {AFTER!r}}})
        assert err and "filesystem or file metadata" in msg, f"bind-mount not refused cleanly: {{msg}}"
        assert dst.read_text() == {BEFORE!r}
        rows = [json.loads(line) for line in (proj / ".code-companion/logs/activity.jsonl").read_text().splitlines()]
        assert rows[-1]["files_written"] == []
        print(json.dumps({{"mount_crossing_refused": True, "original_preserved": True}}))
    finally:
        subprocess.call(["umount", str(dst)])
finally:
    subprocess.call(["umount", str(ext)])
"""
        proc = subprocess.run(
            ["unshare", "-Ur", "-m", sys.executable, "-B", "-c", child],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise AssertionError(f"bind-mount xdev failed:\nstdout={proc.stdout}\nstderr={proc.stderr}")
        xdev_res = json.loads(proc.stdout.strip())

    return {
        "procfs_same_owner_errno": proc_errno,
        "procfs_same_owner_name": errno.errorcode[proc_errno],
        "hardlink_nlink2_refused": True,
        "hardlink_preserved": True,
        **xdev_res,
    }


def main():
    binary = Path(os.environ["STAGE1_BIN"]).resolve()
    report = {
        "binary": file_digest(binary),
        "btrfs": test_local_fs(binary, "btrfs", "/var/tmp", check_mmap=True),
        "tmpfs": test_local_fs(binary, "tmpfs", "/tmp", check_mmap=False),
        "overlayfs": test_overlay(binary, "overlayfs"),
        "fuse_overlayfs": test_overlay(binary, "fuse-overlayfs"),
        "other_owner": test_other_owner(binary),
        "unsupported_and_metadata": test_unsupported_and_metadata(binary),
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
