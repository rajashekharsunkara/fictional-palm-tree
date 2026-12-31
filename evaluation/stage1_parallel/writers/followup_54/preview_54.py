"""Exercise isolated preview (`trial create` + `trial serve`) on all failing direct-edit inputs.

Covers:
  - Original 9 failing direct-edit inputs (6 `before` + 3 `after-handle` unlink routes).
  - Held-handle `write`, `replace`, `undo` after ack (`O_RDWR` open before `trial serve`).
  - `mmap(MAP_SHARED)` writer on the original file across `trial serve` edit + undo.

Proves original bytes, inode identity, link count, and independent save survive live at the
original path in every case, while direct-edit failures stay visibly red in their own reports.
"""
import argparse
import hashlib
import json
import mmap
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
WRITERS = HERE.parent
sys.path.insert(0, str(WRITERS))
import preview_compare as pc  # noqa: E402

LATER = b"later independent editor save\n"
MMAP_PAYLOAD = b"MMAP-SAVED-DATA!\n"


def sha_bytes(b: bytes | None) -> str | None:
    return hashlib.sha256(b).hexdigest() if b is not None else None


def run_held_preview(binary: Path, route: str, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-w54-prev-", dir=os.environ.get("TMPDIR", "/var/tmp")) as tmp:
        base = Path(tmp)
        os.chmod(base, 0o700)
        home = base / "home"
        home.mkdir(mode=0o700)
        project = base / "project"
        (project / "dist").mkdir(parents=True)
        basename = "new.txt" if route in ("delete", "remove") else "target.txt"
        rel = f"dist/{basename}"
        orig_file = project / rel
        orig_file.write_text(pc.AFTER if route in ("delete", "remove") else pc.BEFORE)
        sibling = project / "keep.txt"
        sibling.write_text("unrelated\n")

        env = dict(
            os.environ,
            HOME=str(home),
            CODE_COMPANION_CONFIG_DIR=str(home / ".config/code-companion"),
            TMPDIR=str(base),
            TRIAL_TEST_WORKERS=str(workers),
        )
        created = pc.run_cli(binary, env, "trial", "create", "--root", str(project), "--output", rel)
        trial_id = created["capture"]["id"]
        trial_dir = Path(created["directory"])
        trial_file = trial_dir / "work" / created["file"]

        with orig_file.open("r+b", buffering=0) as editor:
            orig_st = os.fstat(editor.fileno())
            with pc.Client([str(binary), "trial", "serve", trial_id], cwd=trial_dir / "work", env=env) as c:
                if route in ("undo", "delete"):
                    _, se = c.call_tool("write_file", {"file_path": created["file"], "content": pc.AFTER})
                    if se:
                        raise AssertionError(f"trial setup write failed: {route}")
                if route == "write":
                    _, err = c.call_tool("write_file", {"file_path": created["file"], "content": pc.AFTER})
                elif route == "replace":
                    _, err = c.call_tool(
                        "replace_lines",
                        {"file_path": created["file"], "start_line": 1, "end_line": 1, "replacement_content": pc.AFTER},
                    )
                elif route in ("undo", "delete"):
                    _, err = c.call_tool("undo_last_edit", {"file_path": created["file"]})
                else:
                    _, err = c.call_tool("write_file", {"file_path": created["file"], "content": pc.AFTER})

            if route in ("restart", "remove"):
                with pc.Client([str(binary), "trial", "serve", trial_id], cwd=trial_dir / "work", env=env) as c2:
                    _, err = c2.call_tool("undo_last_edit", {"file_path": created["file"]})

            # Independent save after MCP ack through already-open handle.
            editor.seek(0)
            editor.write(LATER)
            editor.truncate()
            os.fsync(editor.fileno())
            ed_st = os.fstat(editor.fileno())
            same_inode = os.path.samestat(ed_st, orig_file.stat())
            nlink = ed_st.st_nlink

        orig_after = orig_file.read_bytes()
        sibling_after = sibling.read_text()
        ok = (orig_after == LATER) and same_inode and (nlink == 1) and (sibling_after == "unrelated\n")
        return {
            "id": f"preview_held_{route}",
            "route": route,
            "kind": "held_handle_after_ack",
            "same_inode": same_inode,
            "orig_ino": orig_st.st_ino,
            "after_ino": orig_file.stat().st_ino,
            "links_before_close": nlink,
            "live_after_close": orig_after == LATER,
            "original_after_sha256": sha_bytes(orig_after),
            "expected_later_sha256": sha_bytes(LATER),
            "sibling_intact": sibling_after == "unrelated\n",
            "trial_error": bool(err),
            "trial_mutated_independently": trial_file.exists() and (trial_file.read_bytes() != orig_after),
            "classification": "live_preserved" if ok else "destructive_loss",
            "passed": ok,
        }


def run_mmap_preview(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-w54-pmmap-", dir=os.environ.get("TMPDIR", "/var/tmp")) as tmp:
        base = Path(tmp)
        os.chmod(base, 0o700)
        home = base / "home"
        home.mkdir(mode=0o700)
        project = base / "project"
        (project / "dist").mkdir(parents=True)
        rel = "dist/target.txt"
        orig_file = project / rel
        orig_file.write_bytes(b"0123456789abcdef\n")
        env = dict(
            os.environ,
            HOME=str(home),
            CODE_COMPANION_CONFIG_DIR=str(home / ".config/code-companion"),
            TMPDIR=str(base),
            TRIAL_TEST_WORKERS=str(workers),
        )
        created = pc.run_cli(binary, env, "trial", "create", "--root", str(project), "--output", rel)
        trial_id = created["capture"]["id"]
        trial_dir = Path(created["directory"])
        with orig_file.open("r+b", buffering=0) as f:
            mm = mmap.mmap(f.fileno(), len(MMAP_PAYLOAD), access=mmap.ACCESS_WRITE)
            try:
                with pc.Client([str(binary), "trial", "serve", trial_id], cwd=trial_dir / "work", env=env) as c:
                    _, err = c.call_tool("write_file", {"file_path": created["file"], "content": "AI-REPLACED-TXT!\n"})
                mm.seek(0)
                mm.write(MMAP_PAYLOAD)
                mm.flush()
                nlink = os.fstat(f.fileno()).st_nlink
                same_inode = os.path.samestat(os.fstat(f.fileno()), orig_file.stat())
            finally:
                mm.close()
        live = orig_file.read_bytes()
        ok = (not err) and (live == MMAP_PAYLOAD) and same_inode and (nlink == 1)
        return {
            "id": "preview_mmap_shared_writer",
            "kind": "mmap_shared_writer",
            "same_inode": same_inode,
            "links_before_close": nlink,
            "live_matches_mmap": live == MMAP_PAYLOAD,
            "original_after_sha256": sha_bytes(live),
            "classification": "live_preserved" if ok else "destructive_loss",
            "passed": ok,
        }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bin", required=True)
    p.add_argument("--label", required=True)
    p.add_argument("--workers", type=int, required=True)
    p.add_argument("--out", required=True)
    args = p.parse_args()

    binary = Path(args.bin).resolve()
    os.environ["TRIAL_TEST_WORKERS"] = str(args.workers)
    os.environ["TOKIO_WORKER_THREADS"] = str(args.workers)
    cases = [pc.run_one(binary, route, when, args.workers) for route, when in pc.CASES]
    for route in ("write", "replace", "undo", "restart", "delete", "remove"):
        cases.append(run_held_preview(binary, route, args.workers))
    cases.append(run_mmap_preview(binary, args.workers))

    passed = sum(1 for c in cases if c["passed"])
    counts = {}
    for c in cases:
        k = c.get("classification", "live_preserved" if c["passed"] else "destructive_loss")
        counts[k] = counts.get(k, 0) + 1
    report = {
        "suite": "isolated_preview_54",
        "label": args.label,
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "workers": args.workers,
        "total": len(cases),
        "passed": passed,
        "failed": len(cases) - passed,
        "classifications": counts,
        "cases": cases,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"label": args.label, "workers": args.workers, "passed": passed, "total": len(cases), "counts": counts}))
    if passed != len(cases):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
