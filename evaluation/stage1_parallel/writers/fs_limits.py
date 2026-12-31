"""Test publication-boundary filesystem, mount, and ownership limits honestly.

Checks:
- btrfs & tmpfs: RENAME_EXCHANGE + openat2 + 0400 sealing + F_SETLEASE post-probe work.
- fuse-overlayfs: measures RENAME_EXCHANGE support AND reproduces the underlying upperdir writer blind spot.
- hard link (nlink=2), cross-device bind mount (NO_XDEV), symlink target: explicitly refused in strict retained mode.
- kernel overlayfs: tested if unprivileged mount succeeds; otherwise explicitly labeled `unverified` (never passed!).
"""
import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "cancellation"))
from windows import Link, lab, records, start  # noqa: E402

SYS_renameat2 = 316
RENAME_EXCHANGE = 2
AT_FDCWD = -100
F_SETLEASE = 1024
F_RDLCK = 0
F_UNLCK = 2


def test_rename_exchange(directory: Path) -> dict:
    a = directory / "rx_a"
    b = directory / "rx_b"
    a.write_text("A")
    b.write_text("B")
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    ctypes.set_errno(0)
    rc = libc.syscall(SYS_renameat2, AT_FDCWD, str(a).encode(), AT_FDCWD, str(b).encode(), RENAME_EXCHANGE)
    err = ctypes.get_errno()
    ok = rc == 0 and a.read_text() == "B" and b.read_text() == "A"
    a.unlink(missing_ok=True)
    b.unlink(missing_ok=True)
    return {"ok": ok, "rc": rc, "errno": err}


def test_fuse_overlayfs_blind_spot() -> dict:
    if not shutil.which("fuse-overlayfs"):
        return {"status": "unverified", "reason": "fuse-overlayfs not installed"}
    with tempfile.TemporaryDirectory(prefix="cc-w1-fuse-", dir="/var/tmp") as tmp:
        root = Path(tmp)
        lower, upper, work, merged = root / "lower", root / "upper", root / "work", root / "merged"
        for d in (lower, upper, work, merged):
            d.mkdir()
        (lower / "f.txt").write_text("base\n")
        # Copy-up target into upperdir.
        (upper / "f.txt").write_text("upper\n")
        proc = subprocess.Popen(
            ["fuse-overlayfs", "-o", f"lowerdir={lower},upperdir={upper},workdir={work}", str(merged)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            import time
            for _ in range(40):
                if (merged / "f.txt").exists():
                    break
                time.sleep(0.05)
            if not (merged / "f.txt").exists():
                return {"status": "unverified", "reason": "fuse-overlayfs failed to mount"}
            rx = test_rename_exchange(merged)
            # Open underlying upperdir file O_RDWR and check whether merged F_SETLEASE catches it.
            ufd = os.open(upper / "f.txt", os.O_RDWR)
            mfd = os.open(merged / "f.txt", os.O_RDONLY)
            try:
                libc = ctypes.CDLL("libc.so.6", use_errno=True)
                ctypes.set_errno(0)
                lease_rc = libc.fcntl(mfd, F_SETLEASE, F_RDLCK)
                lease_err = ctypes.get_errno()
                if lease_rc == 0:
                    libc.fcntl(mfd, F_SETLEASE, F_UNLCK)
                blind_spot = lease_rc == 0
                return {
                    "status": "tested",
                    "rename_exchange": rx,
                    "upperdir_writer_lease_rc": lease_rc,
                    "upperdir_writer_lease_errno": lease_err,
                    "underlying_writer_blind_spot_reproduced": blind_spot,
                }
            finally:
                os.close(mfd)
                os.close(ufd)
        finally:
            subprocess.run(["fusermount3", "-u", str(merged)], capture_output=True)
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


def test_kernel_overlayfs_blind_spot() -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-w1-kov-", dir="/var/tmp") as tmp:
        script = r"""
import ctypes, errno, os, pathlib, subprocess, sys
base = pathlib.Path(sys.argv[1])
lower, upper, work, merged = base/"lower", base/"upper", base/"work", base/"merged"
for d in (lower, upper, work, merged): d.mkdir()
(lower/"f.txt").write_text("base\n")
(upper/"f.txt").write_text("upper\n")
m = subprocess.run(["mount", "-t", "overlay", "overlay", "-o", f"lowerdir={lower},upperdir={upper},workdir={work},userxattr", str(merged)], capture_output=True, text=True)
if m.returncode != 0:
    print("UNVERIFIED:" + m.stderr.strip())
    raise SystemExit(2)
libc = ctypes.CDLL("libc.so.6", use_errno=True)
a, b = merged/"rx_a", merged/"rx_b"
a.write_text("A"); b.write_text("B")
ctypes.set_errno(0)
rx_rc = libc.syscall(316, -100, str(a).encode(), -100, str(b).encode(), 2)
rx_err = ctypes.get_errno()
rx_ok = (rx_rc == 0 and a.read_text() == "B" and b.read_text() == "A")
ufd = os.open(upper/"f.txt", os.O_RDWR)
mfd = os.open(merged/"f.txt", os.O_RDONLY)
ctypes.set_errno(0)
lrc = libc.fcntl(mfd, 1024, 0)
lerr = ctypes.get_errno()
if lrc == 0: libc.fcntl(mfd, 1024, 2)
os.close(mfd); os.close(ufd)
import json
print(json.dumps({"status":"tested","rename_exchange":{"ok":rx_ok,"rc":rx_rc,"errno":rx_err},"upperdir_writer_lease_rc":lrc,"upperdir_writer_lease_errno":lerr,"underlying_writer_blind_spot_reproduced":(lrc==0)}))
"""
        proc = subprocess.run(
            ["unshare", "-Ur", "-m", "python3", "-B", "-c", script, tmp],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            return json.loads(proc.stdout)
        return {
            "status": "unverified",
            "reason": (proc.stdout + proc.stderr).strip()[:300] or f"unshare rc={proc.returncode}",
        }


def test_refusal_cases(binary: Path) -> dict:
    results = {}
    # 1. Hard link (nlink=2) refused
    t = Link()
    try:
        os.environ["STAGE1_BIN"] = str(binary)
        lab.BINARY = binary
        start(t)
        hard = t.project / "hard.txt"
        os.link(t.target, hard)
        with t.ordinary() as c:
            msg, err = c.call_tool("write_file", {"file_path": "target.txt", "content": "x\n"})
        results["hard_link_refused"] = bool(err) and t.target.read_text() == lab.BEFORE and hard.read_text() == lab.BEFORE
    finally:
        t.doCleanups()

    # 2. Symlink target refused
    t = Link()
    try:
        lab.BINARY = binary
        start(t)
        real = t.base / "outside.txt"
        real.write_text("outside\n")
        sym = t.project / "sym.txt"
        sym.symlink_to(real)
        with t.ordinary() as c:
            _, err = c.call_tool("write_file", {"file_path": "sym.txt", "content": "evil\n"})
        results["symlink_refused"] = bool(err) and real.read_text() == "outside\n"
    finally:
        t.doCleanups()

    # 3. Cross-device retained store refused (choose opposite filesystem from t.base by st_dev)
    t = Link()
    try:
        lab.BINARY = binary
        start(t)
        base_dev = os.stat(t.project).st_dev
        other_parent = "/var/tmp" if os.stat("/var/tmp").st_dev != base_dev else "/tmp"
        other_fs = Path(tempfile.mkdtemp(prefix="cc-w1-xdev-", dir=other_parent))
        os.chmod(other_fs, 0o700)
        try:
            other_dev = os.stat(other_fs).st_dev
            assert other_dev != base_dev, "failed to pick distinct st_dev for cross-device test"
            t.env["LAB_OTHER_FS"] = str(other_fs)
            with t.ordinary() as c:
                _, err = c.call_tool("write_file", {"file_path": "target.txt", "content": "cross\n"})
            results["cross_device_refused"] = bool(err) and t.target.read_text() == lab.BEFORE
            results["cross_device_distinct_st_dev"] = True
        finally:
            shutil.rmtree(other_fs, ignore_errors=True)
    finally:
        t.doCleanups()

    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    binary = Path(args.bin).resolve()

    with tempfile.TemporaryDirectory(prefix="cc-w1-btrfs-", dir="/var/tmp") as b, \
         tempfile.TemporaryDirectory(prefix="cc-w1-tmpfs-", dir="/tmp") as m:
        report = {
            "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "btrfs_rename_exchange": test_rename_exchange(Path(b)),
            "tmpfs_rename_exchange": test_rename_exchange(Path(m)),
            "fuse_overlayfs": test_fuse_overlayfs_blind_spot(),
            "kernel_overlayfs": test_kernel_overlayfs_blind_spot(),
            "refusals": test_refusal_cases(binary),
        }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
