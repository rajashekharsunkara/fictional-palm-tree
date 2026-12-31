"""Offline slot-free discovery & verified extraction for Agent 1 retained slots (schema 2/3).

Usage:
  python3 -B evaluation/stage1_parallel/writers/discover.py inspect <base>
  python3 -B evaluation/stage1_parallel/writers/discover.py extract <base> <op_id> [--out-dir <dir>]
"""
import argparse
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

GENESIS = "0" * 64
MAX_FILE_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 4 * 1024 * 1024
SEALED_MODE = 0o400
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

EXCLUDED_DIRS = {
    ".git", ".code-companion", ".claude", ".codex", ".cursor", ".gemini",
    ".venv", "venv", "node_modules", "target", "__pycache__",
    ".pytest_cache", ".ruff_cache", ".mypy_cache", "dist", "build",
}
ALLOWED_ENV_TEMPLATES = {".env.example", ".env.sample", ".env.template", ".env.dist"}
SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"cc_[0-9a-f]{24,}"),
]

F_SETLEASE = 1024
F_RDLCK = 0
F_UNLCK = 2


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def effective_bytes(st: os.stat_result) -> int:
    return max(st.st_size, st.st_blocks * 512)


def is_excluded_rel(rel: str) -> bool:
    parts = [p for p in rel.replace("\\", "/").split("/") if p and p != "."]
    if not parts:
        return True
    for seg in parts:
        if seg in (".", "..") or seg.startswith("-") or seg.lower() in EXCLUDED_DIRS:
            return True
    leaf = parts[-1].lower()
    if leaf.endswith(".pyc"):
        return True
    if leaf == ".env":
        return True
    if leaf.startswith(".env.") and leaf not in ALLOWED_ENV_TEMPLATES:
        return True
    if any(leaf.endswith(ext) for ext in (".pem", ".key", ".p12", ".pfx")):
        return True
    if any(leaf.startswith(pfx) for pfx in ("id_rsa", "id_ed25519", "id_ecdsa")):
        return True
    if leaf in {".npmrc", ".pypirc", ".netrc", ".git-credentials", "credentials.json", "creds.json"}:
        return True
    if leaf.endswith(".json") and ("service-account" in leaf or "client_secret" in leaf):
        return True
    return False


def has_secret_text(text: str) -> bool:
    return any(p.search(text) for p in SECRET_PATTERNS)


def probe_writer_open(fd: int) -> tuple[bool, str | None]:
    rc = fcntl.fcntl(fd, F_SETLEASE, F_RDLCK)
    if rc == 0:
        fcntl.fcntl(fd, F_SETLEASE, F_UNLCK)
        return False, None
    return True, "unexpected lease return"


def check_writer_open(path: Path) -> tuple[bool, str | None]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        ctypes.set_errno(0)
        rc = libc.fcntl(fd, F_SETLEASE, F_RDLCK)
        if rc != 0:
            err = ctypes.get_errno()
            if err == errno.EAGAIN:
                return True, "active open writer (EAGAIN)"
            return True, f"lease probe failed (errno={err})"
        libc.fcntl(fd, F_SETLEASE, F_UNLCK)
        return False, None
    finally:
        os.close(fd)


def read_private_json(path: Path, limit: int) -> dict:
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > limit:
        raise ValueError(f"invalid metadata file: {path.name}")
    if st.st_uid != os.geteuid() or (st.st_mode & 0o002):
        raise ValueError(f"insecure metadata file: {path.name}")
    return json.loads(path.read_text())


def find_store(base: Path) -> Path:
    return base / "retained"


def inspect_store(base: Path, allow_flags: dict | None = None) -> dict:
    flags = allow_flags or {}
    store = find_store(base)
    if not store.exists():
        return {"present": False, "operations": [], "total_bytes": 0, "quota_exceeded": False}
    st = os.lstat(store)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or (st.st_mode & 0o077):
        raise ValueError("retained store is not a private 0700 directory")

    ops = []
    total_bytes = 0
    for entry in sorted(store.iterdir(), key=lambda p: p.name):
        op_id = entry.name
        if not UUID_RE.match(op_id):
            ops.append({"operation": op_id, "valid": False, "reason": "non-uuid slot"})
            continue
        members = {p.name for p in entry.iterdir()}
        has_done = "done" in members
        info = read_private_json(entry / "info", 8192)
        total_bytes += effective_bytes(os.lstat(entry / "info"))
        if has_done:
            total_bytes += effective_bytes(os.lstat(entry / "done"))
        done_ok = has_done and (entry / "done").read_text() == f"ok:{op_id}\n"
        old_path = entry / "old"
        if not old_path.exists():
            ops.append({
                "operation": op_id,
                "schema": info.get("schema"),
                "method": info.get("method"),
                "path": info.get("path"),
                "route": info.get("route"),
                "settled": False,
                "sealed": False,
                "writer_open": False,
                "oversized": False,
                "privacy_blocked": False,
                "displaced_changed": None,
                "extractable": False,
                "reason": "missing displaced old file",
            })
            continue
        ost = os.lstat(old_path)
        if not stat.S_ISREG(ost.st_mode) or ost.st_uid != os.geteuid():
            raise ValueError("invalid old inode")
        eff = effective_bytes(ost)
        total_bytes += eff
        mode = stat.S_IMODE(ost.st_mode)
        sealed = mode == SEALED_MODE
        oversized = ost.st_size > MAX_FILE_BYTES or eff > MAX_FILE_BYTES
        writer_open, writer_reason = check_writer_open(old_path)
        privacy_blocked = is_excluded_rel(info.get("path", ""))
        displaced_changed = None
        if not oversized:
            data = old_path.read_bytes()
            if b"\x00" in data:
                privacy_blocked = True
            else:
                try:
                    text = data.decode("utf-8")
                    if has_secret_text(text):
                        privacy_blocked = True
                except UnicodeDecodeError:
                    privacy_blocked = True
            displaced_changed = sha256_hex(data) != info.get("before")
        ident = [ost.st_dev, ost.st_ino, ost.st_uid, ost.st_gid]
        ident_ok = ident == info.get("identity")
        extractable = (
            done_ok
            and ident_ok
            and (sealed or flags.get("allow_unsealed"))
            and (not writer_open or flags.get("allow_open_writer"))
            and (not oversized or flags.get("allow_oversized"))
            and (not privacy_blocked or flags.get("allow_privacy_blocked"))
        )
        ops.append({
            "operation": op_id,
            "schema": info.get("schema"),
            "method": info.get("method"),
            "path": info.get("path"),
            "route": info.get("route"),
            "mode": oct(mode),
            "identity_ok": ident_ok,
            "settled": done_ok,
            "status": "completed" if done_ok else "incomplete",
            "sealed": sealed,
            "writer_open": writer_open,
            "writer_reason": writer_reason,
            "oversized": oversized,
            "effective_bytes": eff,
            "privacy_blocked": privacy_blocked,
            "displaced_changed": displaced_changed,
            "extractable": extractable,
        })
    return {
        "present": True,
        "total_bytes": total_bytes,
        "quota_exceeded": total_bytes > MAX_ARCHIVE_BYTES,
        "operations": ops,
    }


def extract_op(base: Path, op_id: str, out_dir: Path | None = None, allow_flags: dict | None = None) -> dict:
    if not UUID_RE.match(op_id):
        raise ValueError("invalid operation id")
    report = inspect_store(base, allow_flags=allow_flags)
    matches = [o for o in report["operations"] if o.get("operation") == op_id]
    if len(matches) != 1:
        raise ValueError(f"operation {op_id} not found")
    op = matches[0]
    if not op["extractable"]:
        raise ValueError(f"refusing extraction for {op_id}: {json.dumps(op, sort_keys=True)}")
    old_path = find_store(base) / op_id / "old"
    data = old_path.read_bytes()
    exports = out_dir or (base / "exports")
    exports.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(exports, 0o700)
    dest = exports / f"{op_id}.txt"
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write during extraction")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)
    return {
        "operation": op_id,
        "exported_sha256": sha256_hex(data),
        "bytes": len(data),
        "settled": op["settled"],
        "status": op["status"],
        "changed": op["displaced_changed"],
        "sealed": op["sealed"],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("cmd", choices=("inspect", "extract"))
    parser.add_argument("base")
    parser.add_argument("op_id", nargs="?")
    parser.add_argument("--out-dir")
    parser.add_argument("--faulty-allow-unsealed", action="store_true")
    parser.add_argument("--faulty-allow-open-writer", action="store_true")
    parser.add_argument("--faulty-allow-oversized", action="store_true")
    parser.add_argument("--faulty-allow-privacy-blocked", action="store_true")
    args = parser.parse_args()
    flags = {
        "allow_unsealed": args.faulty_allow_unsealed,
        "allow_open_writer": args.faulty_allow_open_writer,
        "allow_oversized": args.faulty_allow_oversized,
        "allow_privacy_blocked": args.faulty_allow_privacy_blocked,
    }
    base = Path(args.base).resolve()
    try:
        if args.cmd == "inspect":
            out = inspect_store(base, allow_flags=flags)
        else:
            if not args.op_id:
                raise ValueError("extract requires op_id")
            out_dir = Path(args.out_dir).resolve() if args.out_dir else None
            out = extract_op(base, args.op_id, out_dir=out_dir, allow_flags=flags)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}))
        raise SystemExit(1)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
