"""Block only our temporary trial's locks and observe failures in real server processes."""

import fcntl
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from live import BIN, StdioMcpClient, check, digest

BEFORE = "owner text\n"
AFTER = "proposal\n"
NAME = "example.txt"
ARGS = {"file_path": NAME}


def wait_for_lock(lock, proc):
    # Wait until the kernel confirms a blocked acquisition on this exact inode.
    st = os.fstat(lock.fileno())
    ident = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        check(proc.poll() is None, "server exited before contention")
        if any("-> FLOCK" in line and ident in line.split()
               for line in Path("/proc/locks").read_text().splitlines()):
            return
        time.sleep(0.01)
    raise TimeoutError("No waiter on the injected lock")


def failed_edit(client, file, fault):
    state = file.parent / ".code-companion"
    journal = state / "undo_journal.json"
    cp_lock = state / "checkpoints.lock"
    edit = dict(ARGS, content=AFTER)
    if fault == "checkpoint":
        cp_lock.mkdir()
        msg, error = client.call_tool("write_file", edit)
        check(error and "No edit attempted" in msg, "missing checkpoint accepted")
        check(file.read_text() == BEFORE and not journal.exists(), "edited without checkpoint")
        return "capture refused before write"

    with cp_lock.open("xb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        # Send without waiting. We need the server blocked mid-call, and the
        # crash case must observe EOF without any successful reply.
        client._send({"jsonrpc": "2.0", "id": 42, "method": "tools/call",
                      "params": {"name": "write_file", "arguments": edit}})
        wait_for_lock(lock, client._proc)
        if fault == "append":
            # Validation already read the journal. Prevent the subsequent append.
            journal.mkdir()
            fcntl.flock(lock, fcntl.LOCK_UN)
            reply = json.loads(client._lines.get(timeout=30))
            check(reply["id"] == 42 and reply["result"].get("isError") is True
                  and "Recovery could not be verified" in reply["result"]["content"][0]["text"],
                  "false success on append failure")
            journal.rmdir()
            return "write reported uncertain"
        check(fault == "crash", "unknown fault")
        with (state / "undo_journal.json.lock").open("rb") as second:
            fcntl.flock(second, fcntl.LOCK_EX)
            fcntl.flock(lock, fcntl.LOCK_UN)
            wait_for_lock(second, client._proc)
            check(file.read_text() == AFTER and not journal.exists(), "missed crash window")
            client._proc.kill()
            check(client._proc.wait(timeout=5) == -9, "server was not killed")
            check(client._lines.get(timeout=5) is None, "unexpected response before crash")
            return "killed after write before journal append"


def exercise(binary, root, fault):
    env = {"HOME": str(root), "PATH": os.environ["PATH"], "TRIAL_BIN": str(binary),
           "CODE_COMPANION_CONFIG_DIR": str(root / "cfg")}
    owner = root / "owner"
    output = owner / "build" / NAME
    output.parent.mkdir(parents=True)
    output.write_text(BEFORE)
    launcher = root / "launch"
    launcher.write_text('#!/bin/sh\nexec "$TRIAL_BIN" trial serve "$TRIAL_ID"\n')
    launcher.chmod(0o700)

    def invoke(*args):
        data = json.loads(subprocess.check_output(
            [binary, "trial", *args], cwd=root, env=env, timeout=10))
        return data["capture"]["id"], Path(data["directory"]) / "work" / NAME

    trial, file = invoke("create", "--root", owner, "--output", f"build/{NAME}")
    env["TRIAL_ID"] = trial
    with StdioMcpClient(launcher, root, env) as client:
        result = failed_edit(client, file, fault)
    if fault != "checkpoint":
        check(file.read_text() == AFTER, "proposal lost")
        with StdioMcpClient(launcher, root, env) as client:
            msg, error = client.call_tool("undo_last_edit", ARGS)
            check(error and "No pending trial edit" in msg, "undo guessed missing history")
            msg, error = client.call_tool("write_file", dict(ARGS, content="overwrite"))
            check(error and "already changed" in msg, "overwrote unrecorded change")
    new, fresh = invoke("reset", trial)
    check(new != trial and fresh.read_text() == BEFORE, "failed independent reset")
    check(file.read_text() == (BEFORE if fault == "checkpoint" else AFTER), "old trial changed")
    check(output.read_text() == BEFORE and not (owner / ".code-companion").exists(), "source changed")
    return {"event": result, "preserved_original_and_trial": True, "reset": True}


def run(binary):
    report = {"binary": digest(binary)}
    for fault in ("checkpoint", "append", "crash"):
        with tempfile.TemporaryDirectory() as folder:
            report[fault] = exercise(binary, Path(folder), fault)
    return report


if __name__ == "__main__":
    print(json.dumps(run(BIN), indent=2))
