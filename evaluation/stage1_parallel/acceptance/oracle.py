"""Independent filesystem, Git, permission, cache, and log oracle.

Uses only Python stdlib and scrubbed git subprocess calls. Imports nothing
from code-companion-rs or product helpers.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
from typing import Any


STATE_DIR_NAME = ".code-companion"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def file_stat(path: Path) -> dict[str, Any]:
    st = os.lstat(path)
    info: dict[str, Any] = {
        "mode": oct(stat.S_IMODE(st.st_mode)),
        "mode_int": stat.S_IMODE(st.st_mode),
        "dev": st.st_dev,
        "ino": st.st_ino,
        "size": st.st_size,
        "is_symlink": stat.S_ISLNK(st.st_mode),
        "is_dir": stat.S_ISDIR(st.st_mode),
        "is_file": stat.S_ISREG(st.st_mode),
    }
    if info["is_symlink"]:
        info["target"] = os.readlink(path)
    elif info["is_file"]:
        info["sha256"] = sha256_file(path)
    return info


def snapshot_tree(root: Path, *, exclude_state: bool = True, exclude_git: bool = True) -> dict[str, dict[str, Any]]:
    """Capture every path under root independently (bytes, mode, dev, ino, symlinks)."""
    result: dict[str, dict[str, Any]] = {}
    if not root.exists():
        return result
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dp = Path(dirpath)
        keep_dirs: list[str] = []
        for d in sorted(dirnames):
            if exclude_state and d == STATE_DIR_NAME:
                continue
            if exclude_git and d == ".git":
                continue
            full = dp / d
            if full.is_symlink():
                rel = full.relative_to(root).as_posix()
                result[rel] = file_stat(full)
                continue
            keep_dirs.append(d)
        dirnames[:] = keep_dirs
        for name in sorted(filenames):
            full = dp / name
            rel = full.relative_to(root).as_posix()
            result[rel] = file_stat(full)
    return result


def diff_snapshots(before: dict[str, dict[str, Any]], after: dict[str, dict[str, Any]]) -> dict[str, list[str]]:
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(
        k
        for k in set(before) & set(after)
        if before[k].get("sha256") != after[k].get("sha256")
        or before[k].get("mode") != after[k].get("mode")
        or before[k].get("is_symlink") != after[k].get("is_symlink")
        or before[k].get("target") != after[k].get("target")
    )
    return {"added": added, "removed": removed, "changed": changed}


def snapshot_bytes_only(snap: dict[str, dict[str, Any]]) -> dict[str, str | None]:
    return {k: v.get("sha256") for k, v in snap.items() if v.get("is_file") or v.get("is_symlink")}


def snapshot_git(root: Path, env: dict[str, str] | None = None) -> dict[str, Any]:
    git_entry = root / ".git"
    if not git_entry.exists() and not git_entry.is_symlink():
        return {"has_git": False, "head": None, "index_sha256": None, "staged": None, "status": None}
    clean_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": env.get("HOME", "/nonexistent") if env else "/nonexistent",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
    }
    git_prefix = [
        "git",
        "-c", "core.fsmonitor=false",
        "-c", "core.hooksPath=/dev/null",
        "-c", "protocol.file.allow=never",
    ]
    head_p = subprocess.run(
        [*git_prefix, "rev-parse", "HEAD"],
        cwd=str(root), env=clean_env, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False, timeout=15,
    )
    stage_p = subprocess.run(
        [*git_prefix, "ls-files", "--stage"],
        cwd=str(root), env=clean_env, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False, timeout=15,
    )
    status_p = subprocess.run(
        [*git_prefix, "status", "--porcelain=v1"],
        cwd=str(root), env=clean_env, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False, timeout=15,
    )
    index_path = root / ".git" / "index"
    return {
        "has_git": True,
        "head": head_p.stdout.strip() if head_p.returncode == 0 else None,
        "index_sha256": sha256_file(index_path) if index_path.is_file() else None,
        "staged": stage_p.stdout.splitlines() if stage_p.returncode == 0 else None,
        "status": status_p.stdout.splitlines() if status_p.returncode == 0 else None,
    }


def read_activity_ledger(root: Path) -> dict[str, Any]:
    path = root / STATE_DIR_NAME / "logs" / "activity.jsonl"
    if not path.exists():
        return {"exists": False, "count": 0, "valid_chain": None, "entries": [], "error": None}
    raw_lines = [ln for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    entries: list[dict[str, Any]] = []
    prev_hash = "0" * 64
    valid = True
    error: str | None = None
    for idx, line in enumerate(raw_lines):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            valid = False
            error = f"line {idx}: invalid json: {exc}"
            break
        entries.append(entry)
        recorded_prev = entry.get("prev_hash")
        recorded_hash = entry.get("entry_hash")
        if recorded_prev is not None and recorded_prev != prev_hash:
            valid = False
            error = f"line {idx}: prev_hash mismatch"
        if recorded_hash is None:
            valid = False
            error = f"line {idx}: missing entry_hash"
        else:
            prev_hash = recorded_hash
    return {"exists": True, "count": len(entries), "valid_chain": valid, "entries": entries, "error": error}


def read_undo_journal(root: Path) -> dict[str, Any]:
    path = root / STATE_DIR_NAME / "undo_journal.json"
    if not path.exists():
        return {"exists": False, "records": [], "raw": None, "error": None}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {"exists": True, "records": data.get("records", []), "raw": data, "error": None}
    except Exception as exc:
        return {"exists": True, "records": [], "raw": None, "error": str(exc)}


def detect_unobserved_changes(
    before: dict[str, dict[str, Any]],
    after: dict[str, dict[str, Any]],
    ledger: dict[str, Any],
) -> dict[str, Any]:
    """Compare raw filesystem changes against recorded activity.jsonl writes."""
    diff = diff_snapshots(before, after)
    all_fs_changed = set(diff["added"]) | set(diff["removed"]) | set(diff["changed"])
    recorded_paths: set[str] = set()
    for entry in ledger.get("entries", []):
        for fw in entry.get("files_written") or []:
            p = fw.get("path")
            if isinstance(p, str):
                recorded_paths.add(p.replace("\\", "/").lstrip("./"))
    unobserved = sorted(all_fs_changed - recorded_paths)
    return {
        "fs_diff": diff,
        "recorded_paths": sorted(recorded_paths),
        "unobserved_changed_paths": unobserved,
        "ledger_exists": ledger["exists"],
        "ledger_valid_chain": ledger["valid_chain"],
    }


def check_owner_only(path: Path, *, is_dir: bool) -> dict[str, Any]:
    if not path.exists() and not path.is_symlink():
        return {"exists": False, "mode": None, "owner_only": False, "expected": "0o700" if is_dir else "0o600"}
    st = os.lstat(path)
    mode = stat.S_IMODE(st.st_mode)
    is_symlink = stat.S_ISLNK(st.st_mode)
    expected_ok = (not is_symlink) and ((mode & 0o077) == 0) and (st.st_uid == os.geteuid())
    return {
        "exists": True,
        "mode": oct(mode),
        "uid_matches": st.st_uid == os.geteuid(),
        "is_symlink": is_symlink,
        "owner_only": expected_ok,
        "expected_max_perm": "0o700" if is_dir else "0o600",
    }


def find_leaks(texts: list[tuple[str, str]], secrets: list[str]) -> list[dict[str, str]]:
    hits: list[dict[str, str]] = []
    for label, content in texts:
        for secret in secrets:
            if secret and secret in content:
                hits.append({"source": label, "secret_sha256_prefix": sha256_bytes(secret.encode())[:12]})
    return hits


def assert_no_ancestor_git(path: Path) -> None:
    cur = path.resolve()
    for anc in (cur, *cur.parents):
        if (anc / ".git").exists():
            raise AssertionError(f"Disposable fixture sits inside a .git ancestor: {anc}")
