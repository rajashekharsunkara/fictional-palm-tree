"""Round 40 active-writer schedules on general nested workspace paths.

Six routes by five timings (30 schedules) against the product-candidate lease guard:
- handle: editor holds an open r+b descriptor before the MCP call.
- mmap-write: editor holds a writable MAP_SHARED mapping with its fd already closed.
- open-at-pause: editor opens r+b between staging and displacement (blocks in break_lease).
- atomic-rename: editor writes a temp sibling and replaces the path before displacement.
- after-path: editor saves through the path after publication.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import mmap
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "stage0"))
from baseline import StdioMcpClient, digest as file_digest

ROUTES = ("write", "replace", "undo", "restart", "delete", "remove")
REOPEN = ("restart", "remove")
CREATED = ("delete", "remove")
TIMINGS = ("handle", "mmap-write", "open-at-pause", "atomic-rename", "after-path")

# Equal 36-byte valid Python lines so mmap-write mutates in place without resizing.
BEFORE = "VALUE = 100  # initial nested file.\n"
AFTER = "VALUE = 200  # proposed AI change..\n"
OTHER = "VALUE = 999  # independent save....\n"
assert len(BEFORE) == len(AFTER) == len(OTHER) == 36

EXPECTED_REASON = {
    "handle": "open for writing in another editor or process",
    "mmap-write": "open for writing in another editor or process",
    "open-at-pause": "opened for writing during the operation",
    "atomic-rename": "changed concurrently during replacement",
}


def read_text(path):
    return path.read_text() if path.exists() else None


def logs(root):
    ledger = root / ".code-companion/logs/activity.jsonl"
    return [json.loads(line) for line in ledger.read_text().splitlines()] if ledger.exists() else []


def records(root):
    p = root / ".code-companion/undo_journal.json"
    return json.loads(p.read_text())["records"] if p.exists() else []


def send(client, tool, args, req_id=90):
    client._send({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    })


def receive(client, req_id=90):
    reply = json.loads(client._lines.get(timeout=15))
    if reply.get("id") != req_id or "result" not in reply:
        raise AssertionError(f"unexpected reply: {reply}")
    return reply["result"]


def write_handle(handle):
    handle.seek(0)
    handle.write(OTHER.encode())
    handle.truncate()
    os.fsync(handle.fileno())
    handle.seek(0)
    if handle.read() != OTHER.encode():
        raise AssertionError("independent save did not reach open file")


def wait_for_pause_or_reply(client, entered, point):
    deadline = time.monotonic() + 10
    while True:
        if entered.exists() and entered.read_text() == point:
            return None
        if not client._lines.empty():
            reply = receive(client)
            text = reply.get("content", [{}])[0].get("text", "")
            raise AssertionError(f"premature reply before pause ({point}): {text}")
        if time.monotonic() >= deadline:
            raise AssertionError(f"missing pause event ({point})")
        time.sleep(0.01)


def args_for(route, rel_path):
    if route == "write":
        return "write_file", {"file_path": rel_path, "content": AFTER}
    if route == "replace":
        return "replace_lines", {
            "file_path": rel_path,
            "start_line": 1,
            "end_line": 1,
            "replacement_content": AFTER.rstrip("\n"),
        }
    return "undo_last_edit", {"file_path": rel_path}


def run_schedule(binary, route, timing, workers):
    with tempfile.TemporaryDirectory(prefix="r40-sched-") as tmp:
        base = Path(tmp).resolve()
        base.chmod(0o700)
        project = base / "project"
        (project / "src").mkdir(parents=True)
        (project / "src/.keep").write_text("keep\n")
        module = project / "src/module.py"
        module.write_text(BEFORE)
        created = project / "src/created.py"

        cfg = base / "private"
        cfg.mkdir(mode=0o700)
        env = {k: os.environ[k] for k in ("PATH", "USER", "LANG") if k in os.environ}
        env.update(
            HOME=str(base),
            CODE_COMPANION_CONFIG_DIR=str(cfg),
            TOKIO_WORKER_THREADS=str(workers),
        )
        task_proc = subprocess.run(
            [str(binary), "task", "start", "--root", str(project), "--file", "src/module.py"],
            env=env,
            cwd=base,
            capture_output=True,
            text=True,
            check=True,
        )
        task_id = json.loads(task_proc.stdout)["task"]
        launch = base / "launch"
        launch.write_text(f'#!/bin/sh\nexec "{binary}" "$@" --observe-task "{task_id}"\n')
        launch.chmod(0o700)

        target = created if route in CREATED else module
        rel = target.relative_to(project).as_posix()
        tool, args = args_for(route, rel)

        if route in REOPEN:
            with StdioMcpClient(launch, project, env) as initial:
                msg, err = initial.call_tool("write_file", {"file_path": rel, "content": AFTER})
                if err or read_text(target) != AFTER:
                    raise AssertionError(f"setup write failed: {msg}")

        probe_env = dict(env, TRIAL_PROBE=str(base))
        late = None
        atomic_inode = None
        with StdioMcpClient(launch, project, probe_env) as client:
            if route in ("undo", "delete"):
                msg, err = client.call_tool("write_file", {"file_path": rel, "content": AFTER})
                if err or read_text(target) != AFTER:
                    raise AssertionError(f"same-session setup write failed: {msg}")

            seen = read_text(target)
            expected_seen = AFTER if tool == "undo_last_edit" else BEFORE
            if seen != expected_seen:
                raise AssertionError(f"unexpected starting bytes: {seen!r}")

            journal_before = records(project)
            entry_index = len(logs(project))
            orig_inode = target.stat().st_ino

            if timing == "handle":
                with target.open("r+b", buffering=0) as writer:
                    send(client, tool, args)
                    reply = receive(client)
                    if read_text(target) != seen:
                        raise AssertionError("refusal changed the file")
                    write_handle(writer)
            elif timing == "mmap-write":
                fd = os.open(target, os.O_RDWR)
                mm = mmap.mmap(fd, len(seen), access=mmap.ACCESS_WRITE)
                os.close(fd)
                try:
                    send(client, tool, args)
                    reply = receive(client)
                    if read_text(target) != seen:
                        raise AssertionError("refusal changed the file")
                    mm[:len(OTHER)] = OTHER.encode()
                    mm.flush()
                finally:
                    mm.close()
            else:
                point = "installed" if timing == "after-path" else route
                (base / "armed").write_text(point)
                send(client, tool, args)
                wait_for_pause_or_reply(client, base / "entered", point)

                if timing == "open-at-pause":
                    go = threading.Event()

                    def open_late():
                        with target.open("r+b", buffering=0) as writer:
                            go.wait(15)
                            write_handle(writer)

                    late = threading.Thread(target=open_late)
                    late.start()
                    time.sleep(0.25)
                elif timing == "atomic-rename":
                    tmp_sib = target.parent / f".{target.name}.swp"
                    tmp_sib.write_text(OTHER)
                    atomic_inode = tmp_sib.stat().st_ino
                    os.replace(tmp_sib, target)
                else:
                    target.write_text(OTHER)

                (base / "resume").touch()
                reply = receive(client)
                if late is not None:
                    go.set()
                    late.join(15)
                    if late.is_alive():
                        raise AssertionError("late writer never finished")

        if read_text(target) != OTHER:
            raise AssertionError("independent save lost")

        refused = bool(reply.get("isError"))
        reply_text = reply.get("content", [{}])[0].get("text", "")
        staging = project / ".code-companion/staging"
        leftovers = sorted(p.name for p in staging.iterdir()) if staging.exists() else []
        if leftovers:
            raise AssertionError(f"staging files left behind: {leftovers}")

        if timing != "after-path":
            if not refused:
                raise AssertionError("unsafe operation accepted")
            if EXPECTED_REASON[timing] not in reply_text:
                raise AssertionError(f"wrong refusal message: {reply_text!r}")
            entry = logs(project)[entry_index]
            if entry["files_written"]:
                raise AssertionError("refusal recorded a write")
            if entry["status"] == "allowed":
                raise AssertionError("refusal logged as allowed")
            if records(project) != journal_before:
                raise AssertionError("refusal changed the undo journal")
            expected_ino = atomic_inode if timing == "atomic-rename" else orig_inode
            if target.stat().st_ino != expected_ino:
                raise AssertionError("expected inode was not preserved")
        else:
            if refused:
                raise AssertionError(f"after-path operation unexpectedly failed: {reply_text!r}")

        with StdioMcpClient(launch, project, env) as next_client:
            next_client.call_tool("undo_last_edit", {"file_path": rel})
        if read_text(target) != OTHER:
            raise AssertionError("recovery overwrote the independent save")

        return {
            "route": route,
            "timing": timing,
            "path": rel,
            "refused": refused,
            "preserved": True,
            "survives_recovery": True,
        }


def main():
    binary = Path(os.environ["STAGE1_BIN"]).resolve()
    workers = int(os.environ.get("TRIAL_TEST_WORKERS", "4"))
    items = [(timing, route) for timing in TIMINGS for route in ROUTES]
    passed, failed = [], []

    def one(pair):
        timing, route = pair
        try:
            return ("ok", run_schedule(binary, route, timing, workers))
        except AssertionError as exc:
            return ("fail", {"route": route, "timing": timing, "assertion": str(exc)[:240]})

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for kind, row in pool.map(one, items):
            (passed if kind == "ok" else failed).append(row)

    print(json.dumps({
        "binary": file_digest(binary),
        "workers": workers,
        "total": len(items),
        "passed": passed,
        "failed": failed,
    }, indent=2))
    if failed:
        raise AssertionError(f"{len(failed)} failed schedules")


if __name__ == "__main__":
    main()
