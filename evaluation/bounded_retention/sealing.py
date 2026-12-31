"""Round 41 sealing & /proc/self/fd read-to-write upgrade protection suite (18 checks).

Tests across 6 ordinary routes on nested workspace paths:
- 12 route x descriptor checks: pre-displacement O_RDONLY and O_PATH descriptors
  cannot reopen /proc/self/fd/<n> with O_WRONLY or O_RDWR (EACCES), and direct
  open(retained/<op>/old, O_WRONLY) fails with EACCES.
- 4 permission-preservation checks (0600, 0640, 0644, 0755): live file keeps
  original mode while displaced retained/<op>/old is sealed 0400.
- 2 rollback-mode checks: pre-publish rollback restores original mode (0755) on
  the live file; competing-arrival rollback keeps retained old sealed 0400.
"""
from concurrent.futures import ThreadPoolExecutor
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "stage0"))
from baseline import StdioMcpClient, digest as file_digest

ROUTES = ("write", "replace", "undo", "restart", "delete", "remove")
REOPEN = ("restart", "remove")
CREATED = ("delete", "remove")
BEFORE = "VALUE = 100  # initial nested file.\n"
AFTER = "VALUE = 200  # proposed AI change..\n"
OTHER = "VALUE = 999  # competing creation..\n"


def setup_workspace(binary, workers, tmp):
    base = Path(tmp).resolve()
    base.chmod(0o700)
    project = base / "project"
    (project / "src").mkdir(parents=True)
    (project / "pkg/sub").mkdir(parents=True)
    (project / "src/.keep").write_text("keep\n")
    (project / "pkg/sub/.keep").write_text("keep\n")
    app = project / "src/app.py"
    app.write_text(BEFORE)
    app.chmod(0o644)
    cfg = base / "private"
    cfg.mkdir(mode=0o700)
    env = {k: os.environ[k] for k in ("PATH", "USER", "LANG") if k in os.environ}
    env.update(
        HOME=str(base),
        CODE_COMPANION_CONFIG_DIR=str(cfg),
        TOKIO_WORKER_THREADS=str(workers),
    )
    proc = subprocess.run(
        [str(binary), "task", "start", "--root", str(project), "--file", "src/app.py"],
        env=env,
        cwd=base,
        capture_output=True,
        text=True,
        check=True,
    )
    task_id = json.loads(proc.stdout)["task"]
    launch = base / "launch"
    launch.write_text(f'#!/bin/sh\nexec "{binary}" "$@" --observe-task "{task_id}"\n')
    launch.chmod(0o700)
    return base, project, env, launch


def discover(base, *args, ok=True):
    proc = subprocess.run(
        [sys.executable, "-B", str(HERE / "discover.py"), *args, str(base)],
        capture_output=True,
        text=True,
    )
    if (proc.returncode == 0) != ok:
        raise AssertionError(f"discover {args} rc={proc.returncode} stderr={proc.stderr}")
    return json.loads(proc.stdout) if ok else proc.stderr


def args_for(route, rel):
    if route == "write":
        return "write_file", {"file_path": rel, "content": AFTER}
    if route == "replace":
        return "replace_lines", {
            "file_path": rel,
            "start_line": 1,
            "end_line": 1,
            "replacement_content": AFTER.rstrip("\n"),
        }
    return "undo_last_edit", {"file_path": rel}


def check_fd_reopen(binary, route, fd_kind, workers):
    with tempfile.TemporaryDirectory(prefix="r41-seal-") as tmp:
        base, project, env, launch = setup_workspace(binary, workers, tmp)
        target = project / ("pkg/sub/created.py" if route in CREATED else "src/app.py")
        rel = target.relative_to(project).as_posix()
        tool, args = args_for(route, rel)

        if route in REOPEN:
            with StdioMcpClient(launch, project, env) as initial:
                msg, err = initial.call_tool("write_file", {"file_path": rel, "content": AFTER})
                if err:
                    raise AssertionError(f"setup write failed: {msg}")

        with StdioMcpClient(launch, project, env) as client:
            if route in ("undo", "delete"):
                msg, err = client.call_tool("write_file", {"file_path": rel, "content": AFTER})
                if err:
                    raise AssertionError(f"same-session setup write failed: {msg}")

            retained = base / "retained"
            before_slots = set(p.name for p in retained.iterdir()) if retained.exists() else set()
            open_flag = os.O_PATH if fd_kind == "O_PATH" else os.O_RDONLY
            held_fd = os.open(target, open_flag)
            try:
                msg, err = client.call_tool(tool, args)
                if err:
                    raise AssertionError(f"{route} unexpectedly failed: {msg}")
                after_slots = set(p.name for p in retained.iterdir())
                new_slots = sorted(after_slots - before_slots)
                if len(new_slots) != 1:
                    raise AssertionError(f"expected 1 new archive slot, got {new_slots}")
                op_id = new_slots[0]
                old_path = retained / op_id / "old"

                # Attempt /proc/self/fd read-to-write upgrade FIRST so unsealed controls
                # prove the kernel actually permits the upgrade without 0400 sealing.
                for flag_name, wflag in (("O_WRONLY", os.O_WRONLY), ("O_RDWR", os.O_RDWR)):
                    try:
                        bad = os.open(f"/proc/self/fd/{held_fd}", wflag)
                        os.close(bad)
                        raise AssertionError(f"/proc/self/fd {fd_kind}->{flag_name} upgrade succeeded")
                    except OSError as exc:
                        if exc.errno != errno.EACCES:
                            raise AssertionError(f"expected EACCES on {fd_kind}->{flag_name}, got {exc}")

                # Direct open of retained/<op>/old for writing must also fail EACCES.
                try:
                    bad = os.open(old_path, os.O_WRONLY)
                    os.close(bad)
                    raise AssertionError("direct O_WRONLY on retained old succeeded")
                except OSError as exc:
                    if exc.errno != errno.EACCES:
                        raise AssertionError(f"expected EACCES on direct O_WRONLY, got {exc}")

                old_mode = old_path.stat().st_mode & 0o7777
                if old_mode != 0o400:
                    raise AssertionError(f"displaced file not sealed 0400: {oct(old_mode)}")
            finally:
                os.close(held_fd)

        report = discover(base, "inspect")
        op = next(o for o in report["operations"] if o["operation"] == op_id)
        if not (op["sealed"] and op["extractable"] and not op["writer_open"] and op["path"] == rel):
            raise AssertionError(f"unexpected inspect record: {op}")
        return {"kind": "fd_reopen", "route": route, "fd_kind": fd_kind, "path": rel, "sealed": True}


def check_mode_preserved(binary, mode, workers):
    with tempfile.TemporaryDirectory(prefix="r41-mode-") as tmp:
        base, project, env, launch = setup_workspace(binary, workers, tmp)
        target = project / "src/app.py"
        target.chmod(mode)
        with StdioMcpClient(launch, project, env) as client:
            msg, err = client.call_tool("write_file", {"file_path": "src/app.py", "content": AFTER})
            if err:
                raise AssertionError(f"write failed for mode {oct(mode)}: {msg}")
        live_mode = target.stat().st_mode & 0o7777
        if live_mode != mode:
            raise AssertionError(f"live mode changed: expected {oct(mode)}, got {oct(live_mode)}")
        report = discover(base, "inspect")
        op = next(o for o in report["operations"] if o["path"] == "src/app.py")
        old_path = base / "retained" / op["operation"] / "old"
        if (old_path.stat().st_mode & 0o7777) != 0o400:
            raise AssertionError(f"retained old not sealed 0400 for mode {oct(mode)}")
        if op["original_mode"] != mode:
            raise AssertionError(f"info original_mode mismatch: {op}")
        return {"kind": "mode_preserved", "mode": oct(mode), "sealed": True}


def check_rollback_mode(binary, competing, workers):
    with tempfile.TemporaryDirectory(prefix="r41-rb-") as tmp:
        base, project, env, launch = setup_workspace(binary, workers, tmp)
        target = project / "src/app.py"
        target.chmod(0o755)
        probe_env = dict(env, TRIAL_PROBE=str(base))
        point = "publish" if competing else "write"
        (base / "armed").write_text(point)
        with StdioMcpClient(launch, project, probe_env) as client:
            client._send({
                "jsonrpc": "2.0",
                "id": 90,
                "method": "tools/call",
                "params": {"name": "write_file", "arguments": {"file_path": "src/app.py", "content": AFTER}},
            })
            entered = base / "entered"
            deadline = time.monotonic() + 10
            while not (entered.exists() and entered.read_text() == point):
                if time.monotonic() >= deadline:
                    raise AssertionError(f"missing pause event {point}")
                time.sleep(0.01)
            if competing:
                # Competitor fills target between Move 1 and Move 2 so Move 2 fails and old stays in slot.
                target.write_text(OTHER)
                target.chmod(0o644)
            else:
                # Replace inode with identical bytes before Move 1 so post-move identity check triggers rollback.
                swap = base / "swap.py"
                swap.write_text(BEFORE)
                swap.chmod(0o755)
                swap.replace(target)
            (base / "resume").touch()
            reply = json.loads(client._lines.get(timeout=15))["result"]
            if not reply.get("isError"):
                raise AssertionError("rollback scenario unexpectedly succeeded")

        if competing:
            slots = list((base / "retained").iterdir())
            if len(slots) != 1:
                raise AssertionError(f"expected 1 retained slot after competing arrival, got {slots}")
            old_path = slots[0] / "old"
            if (old_path.stat().st_mode & 0o7777) != 0o400:
                raise AssertionError("retained old after competing arrival was not kept sealed 0400")
            if target.read_text() != OTHER:
                raise AssertionError("competing arrival bytes lost")
        else:
            if (target.stat().st_mode & 0o7777) != 0o755:
                raise AssertionError(
                    f"normal rollback failed to restore original 0755 mode: {oct(target.stat().st_mode & 0o7777)}"
                )
            if target.read_text() != BEFORE:
                raise AssertionError("normal rollback corrupted live bytes")
        return {"kind": "rollback_mode", "competing": competing, "ok": True}


def main():
    binary = Path(os.environ["STAGE1_BIN"]).resolve()
    workers = int(os.environ.get("TRIAL_TEST_WORKERS", "4"))
    tasks = []
    for route in ROUTES:
        for fd_kind in ("O_RDONLY", "O_PATH"):
            tasks.append(("fd", route, fd_kind))
    for mode in (0o600, 0o640, 0o644, 0o755):
        tasks.append(("mode", mode, None))
    tasks.append(("rb", False, None))
    tasks.append(("rb", True, None))

    def run_one(item):
        kind, a, b = item
        try:
            if kind == "fd":
                return ("ok", check_fd_reopen(binary, a, b, workers))
            if kind == "mode":
                return ("ok", check_mode_preserved(binary, a, workers))
            return ("ok", check_rollback_mode(binary, a, workers))
        except AssertionError as exc:
            return ("fail", {"kind": kind, "arg": str(a), "sub": str(b), "assertion": str(exc)[:240]})

    passed, failed = [], []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for status, row in pool.map(run_one, tasks):
            (passed if status == "ok" else failed).append(row)

    print(json.dumps({
        "binary": file_digest(binary),
        "workers": workers,
        "total": len(tasks),
        "passed": passed,
        "failed": failed,
    }, indent=2))
    if failed:
        raise AssertionError(f"{len(failed)} failed sealing checks")


if __name__ == "__main__":
    main()
