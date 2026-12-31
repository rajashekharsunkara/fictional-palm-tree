"""A real sandboxed command completes after its workspace changes."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "stage0"))
from baseline import BIN, StdioMcpClient, check, digest

BINARY = Path(os.environ.get("TASK_BIN", BIN)).resolve()
PROBE = """from pathlib import Path
import time

def test_command():
    Path('ready').touch()
    expiry = time.monotonic() + 10
    while not Path('resume').exists():
        assert time.monotonic() < expiry
        time.sleep(0.01)
    Path('target.txt').write_text('command result')
"""


def setup(base):
    a, b = base / "a", base / "b"
    a.mkdir()
    b.mkdir()
    (a / "test_probe.py").write_text(PROBE)
    (a / "target.txt").write_text("first")
    (b / "target.txt").write_text("second")
    env = {k: os.environ[k] for k in ("PATH", "HOME", "USER", "LANG") if k in os.environ}
    env.update(CODE_COMPANION_CONFIG_DIR=str(base / "private"), TASK_BIN=str(BINARY), EXTRA=str(b))
    launch = base / "launch"
    launch.write_text('#!/bin/sh\nif test -n "$TASK_ID"; then set -- "$@" --observe-task "$TASK_ID"; fi\n'
                      'exec "$TASK_BIN" "$@" --allow-root "$EXTRA"\n')
    launch.chmod(0o700)
    return a, b, env, launch


def enter(client, a):
    client._send({"jsonrpc": "2.0", "id": 90, "method": "tools/call",
                  "params": {"name": "run_command", "arguments": {"command": "pytest -q"}}})
    expiry = time.monotonic() + 10
    while not (a / "ready").exists():
        check(client._proc.poll() is None, "server died")
        if not client._lines.empty():
            raise RuntimeError(client._lines.get())
        check(time.monotonic() < expiry, "command never entered")
        time.sleep(.01)


def release(client, a):
    (a / "resume").touch()
    reply = json.loads(client._lines.get(timeout=15))
    check(reply["id"] == 90 and "1 passed" in reply["result"]["content"][0]["text"], "pytest failed")


def logs(root):
    ledger = root / ".code-companion/logs/activity.jsonl"
    return [json.loads(line) for line in ledger.read_text().splitlines()] if ledger.exists() else []


def journal(root):
    path = root / ".code-companion/undo_journal.json"
    return [r["tool"] for r in json.loads(path.read_text())["records"]] if path.exists() else []


def exercise(base):
    a, b, env, launch = setup(base)
    with StdioMcpClient(launch, a, env) as client:
        enter(client, a)
        _, err = client.call_tool("switch_workspace", {"folder_path": str(b)})
        check(not err, "cannot switch")
        reply, err = client.call_tool("get_current_workspace", {})
        check(not err and str(b) in reply, "new call did not use B")
        release(client, a)
    evidence = {r.name: {"target": (r / "target.txt").read_text(),
                         "activity": [e["tool"] for e in logs(r)], "undo": journal(r)}
                for r in (a, b)}
    print(json.dumps(dict(binary=digest(BINARY), **evidence), indent=2), flush=True)
    check(evidence["a"]["target"] == "command result" and evidence["b"]["target"] == "second", "wrong file")
    for kind in ("activity", "undo"):
        check("run_command" in evidence["a"][kind] and "run_command" not in evidence["b"][kind],
              f"command {kind} attributed to wrong project")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as parent:
        exercise(Path(parent))
