"""Offline extraction in a disposable fixture only. Never restore into a project."""
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

LIMIT = 1024 * 1024


def check(ok):
    if not ok:
        raise ValueError("unknown or unstable recovery data")


def extract(base, slot):
    check(base.is_absolute() and base.resolve() == base and slot in tuple(map(str, range(8))))
    with ExitStack() as stack:
        def directory(parent, name):
            fd = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY, dir_fd=parent)
            stack.callback(os.close, fd)
            m = os.fstat(fd)
            check(m.st_uid == os.geteuid() and m.st_mode & 0o077 == 0)
            return fd

        def read(parent, name, size):
            fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, fd)
            m = os.fstat(fd)
            check(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_size <= size
                  and m.st_uid == os.geteuid() and m.st_gid == os.getegid())
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(size + 1)
            check(len(data) == m.st_size and os.fstat(fd).st_ctime_ns == m.st_ctime_ns)
            return m, data

        root = directory(None, base)
        vault = directory(root, "retained")
        fcntl.flock(vault, fcntl.LOCK_EX | fcntl.LOCK_NB)
        source = directory(vault, slot)
        meta = json.loads(read(source, "info", 4096)[1])
        check(meta["name"] in ("target.txt", "new.txt"))
        old, data = read(source, "old", LIMIT)
        check(meta["identity"] == [old.st_dev, old.st_ino, old.st_uid, old.st_gid, old.st_mode])
        complete = False
        try:
            check(read(source, "done", 2)[1] == b"ok")
            complete = True
        except FileNotFoundError:
            pass  # An interrupted operation is explicitly reported as incomplete.
        try:
            os.mkdir("exports", mode=0o700, dir_fd=root)
            os.fsync(root)
        except FileExistsError:
            pass
        dest = directory(root, "exports")
        temporary = f".pending-{slot}"
        output = f"{slot}.txt"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dest)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            check(read(source, "old", LIMIT)[1] == data)
            os.link(temporary, output, src_dir_fd=dest, dst_dir_fd=dest, follow_symlinks=False)
        finally:
            os.unlink(temporary, dir_fd=dest)
        os.fsync(dest)
        digest = hashlib.sha256(data).hexdigest()
        return {"slot": int(slot), "complete": complete, "changed": digest != meta["before"],
                "sha256": digest, "workspace_modified": False}


if __name__ == "__main__":
    try:
        print(json.dumps(extract(Path(sys.argv[1]), sys.argv[2])))
    except (ValueError, KeyError, OSError, TypeError):
        sys.exit("Extraction refused. Keep the originals and inspect the private folder.")
