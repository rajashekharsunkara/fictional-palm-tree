"""Detailed held-handle reproduction wrapper (does not modify parallel_review/held.py).

Records actual MCP response, fixture SHA-256 digests, inode identities, link counts,
visible bytes after independent save and close, retained copy check, and 5-bucket
classification:
  - live_preserved
  - displaced_recoverable
  - destructive_loss
  - early_refusal
  - unreached_barrier
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

EVAL = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(EVAL / "cancellation"))
import windows as w  # noqa: E402

LATER = b"later independent editor save\n"


def sha_bytes(data: bytes | None) -> str | None:
    return hashlib.sha256(data).hexdigest() if data is not None else None


def inode_id(st: os.stat_result) -> list[int]:
    return [st.st_dev, st.st_ino, st.st_uid, st.st_gid]


def find_retained_match(base: Path, target_bytes: bytes) -> dict | None:
    retained = base / "retained"
    if not retained.is_dir():
        return None
    for slot in sorted(retained.iterdir()):
        old_p = slot / "old"
        if old_p.is_file():
            try:
                data = old_p.read_bytes()
            except OSError:
                continue
            if data == target_bytes:
                st = old_p.stat()
                return {
                    "slot": slot.name,
                    "mode": oct(st.st_mode & 0o7777),
                    "nlink": st.st_nlink,
                    "inode": inode_id(st),
                    "sha256": sha_bytes(data),
                }
    return None


def run_case(observed: bool, route: str = "write") -> dict:
    t = w.Link()
    try:
        w.start(t)
        created = route in ("delete", "remove")
        target = t.project / "new.txt" if created else t.target
        if route in ("restart", "remove"):
            with t.ordinary() as init:
                _, init_err = init.call_tool(
                    "write_file", {"file_path": target.name, "content": w.lab.AFTER}
                )
                if init_err:
                    return {
                        "observed": observed,
                        "route": route,
                        "classification": "unreached_barrier",
                        "setup_error": True,
                    }
        elif route == "delete":
            # Create new.txt via the same server session so before_content is None.
            pass
        before_bytes = target.read_bytes() if target.exists() else None
        if route == "delete":
            client = (
                t.ordinary()
                if observed
                else w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env)
            )
            with client as server:
                _, setup_err = server.call_tool(
                    "write_file", {"file_path": target.name, "content": w.lab.AFTER}
                )
                if setup_err:
                    return {
                        "observed": observed,
                        "route": route,
                        "classification": "unreached_barrier",
                        "setup_error": True,
                    }
                before_bytes = target.read_bytes()
                with target.open("r+b", buffering=0) as editor:
                    orig_st = os.fstat(editor.fileno())
                    resp_text, is_error = server.call_tool(
                        "undo_last_edit", {"file_path": target.name}
                    )
                    expected_after = None
                    live_after_ack = target.read_bytes() if target.exists() else None
                    live_st_after_ack = target.stat() if target.exists() else None
                    editor.seek(0)
                    written = editor.write(LATER)
                    editor.truncate()
                    os.fsync(editor.fileno())
                    editor.seek(0)
                    readback = editor.read()
                    save_ok = (written == len(LATER)) and (readback == LATER)
                    ed_st = os.fstat(editor.fileno())
                    live_st_before_close = target.stat() if target.exists() else None
                    same_inode = (
                        live_st_before_close is not None
                        and os.path.samestat(ed_st, live_st_before_close)
                    )
                    links_before_close = ed_st.st_nlink
        else:
            with target.open("r+b", buffering=0) as editor:
                orig_st = os.fstat(editor.fileno())
                client = (
                    t.ordinary()
                    if observed
                    else w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env)
                )
                with client as server:
                    if route == "write":
                        resp_text, is_error = server.call_tool(
                            "write_file", {"file_path": target.name, "content": w.lab.AFTER}
                        )
                        expected_after = w.lab.AFTER.encode()
                    elif route == "replace":
                        resp_text, is_error = server.call_tool(
                            "replace_lines",
                            {
                                "file_path": target.name,
                                "start_line": 1,
                                "end_line": 1,
                                "replacement_content": w.lab.AFTER,
                            },
                        )
                        expected_after = w.lab.AFTER.encode()
                    elif route == "undo":
                        _, setup_err = server.call_tool(
                            "write_file", {"file_path": target.name, "content": w.lab.AFTER}
                        )
                        if setup_err:
                            return {
                                "observed": observed,
                                "route": route,
                                "classification": "unreached_barrier",
                                "setup_error": True,
                            }
                        before_bytes = target.read_bytes()
                        resp_text, is_error = server.call_tool(
                            "undo_last_edit", {"file_path": target.name}
                        )
                        expected_after = w.lab.BEFORE.encode()
                    elif route == "restart":
                        resp_text, is_error = server.call_tool(
                            "undo_last_edit", {"file_path": target.name}
                        )
                        expected_after = w.lab.BEFORE.encode()
                    elif route == "remove":
                        resp_text, is_error = server.call_tool(
                            "undo_last_edit", {"file_path": target.name}
                        )
                        expected_after = None
                    else:
                        raise ValueError(f"unsupported route: {route}")

                    live_after_ack = target.read_bytes() if target.exists() else None
                    live_st_after_ack = target.stat() if target.exists() else None

                    # Perform independent editor save through the already-open handle.
                    editor.seek(0)
                    written = editor.write(LATER)
                    editor.truncate()
                    os.fsync(editor.fileno())
                    editor.seek(0)
                    readback = editor.read()
                    save_ok = (written == len(LATER)) and (readback == LATER)
                    ed_st = os.fstat(editor.fileno())
                    live_st_before_close = target.stat() if target.exists() else None
                    same_inode = (
                        live_st_before_close is not None
                        and os.path.samestat(ed_st, live_st_before_close)
                    )
                    links_before_close = ed_st.st_nlink

        live_after_close = target.read_bytes() if target.exists() else None
        live_st_after_close = target.stat() if target.exists() else None
        retained_match = find_retained_match(t.base, LATER)
        # Also inspect default-mode store if present in HOME/retained
        home_env = t.env.get("HOME")
        if retained_match is None and home_env and Path(home_env) != t.base:
            retained_match = find_retained_match(Path(home_env), LATER)
        if retained_match is None:
            retained_match = find_retained_match(t.project / ".code-companion", LATER)

        if is_error:
            if live_after_close == LATER:
                cls = "early_refusal"
            elif retained_match is not None:
                cls = "displaced_recoverable"
            else:
                cls = "destructive_loss"
        elif live_after_close == LATER:
            cls = "live_preserved"
        elif retained_match is not None and links_before_close > 0:
            cls = "displaced_recoverable"
        elif links_before_close > 0 and not same_inode:
            # Linked elsewhere (not in t.base/retained or unreadable) — still check path
            cls = "displaced_recoverable"
        else:
            cls = "destructive_loss"

        return {
            "observed": observed,
            "route": route,
            "mcp_is_error": bool(is_error),
            "mcp_response_excerpt": (resp_text or "")[:160],
            "mcp_response_sha256": sha_bytes((resp_text or "").encode()),
            "before_sha256": sha_bytes(before_bytes),
            "expected_after_sha256": sha_bytes(expected_after),
            "live_after_ack_sha256": sha_bytes(live_after_ack),
            "live_after_ack_matches_expected": live_after_ack == expected_after,
            "later_sha256": sha_bytes(LATER),
            "save_fsynced": save_ok,
            "orig_inode": inode_id(orig_st),
            "live_inode_after_ack": inode_id(live_st_after_ack) if live_st_after_ack else None,
            "editor_inode_before_close": inode_id(ed_st),
            "live_inode_after_close": inode_id(live_st_after_close) if live_st_after_close else None,
            "links_before_close": links_before_close,
            "same_inode": same_inode,
            "live_after_close_sha256": sha_bytes(live_after_close),
            "live_after_close": live_after_close == LATER,
            "retained_match": retained_match,
            "classification": cls,
        }
    finally:
        t.doCleanups()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bin", required=True)
    p.add_argument("--label", required=True)
    p.add_argument("--workers", type=int, required=True)
    p.add_argument("--routes", default="write")
    p.add_argument("--out", required=True)
    args = p.parse_args()

    os.environ["STAGE1_BIN"] = str(Path(args.bin).resolve())
    os.environ["TRIAL_TEST_WORKERS"] = str(args.workers)
    w.lab.BINARY = Path(args.bin).resolve()

    routes = [r.strip() for r in args.routes.split(",") if r.strip()]
    cases = []
    for route in routes:
        for observed in (False, True):
            cases.append(run_case(observed, route))

    counts = {}
    for c in cases:
        k = c["classification"]
        counts[k] = counts.get(k, 0) + 1

    report = {
        "label": args.label,
        "binary_sha256": w.lab.digest(w.lab.BINARY),
        "workers": args.workers,
        "worker_env": os.environ["TRIAL_TEST_WORKERS"],
        "counts": counts,
        "cases": cases,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"label": args.label, "workers": args.workers, "counts": counts, "live_ok": sum(c.get("live_after_close", False) for c in cases), "total": len(cases)}))
    if not all(c.get("live_after_close", False) for c in cases):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
