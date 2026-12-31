"""Independent CLI reproduction of the existing dirty-baseline regression. Red is red."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from baseline import BIN, check, init_sample_repo, run_git


def reproduce(tmp):
    ws = tmp / "workspace"
    ws.mkdir()
    init_sample_repo(ws)
    env = dict(os.environ, CODE_COMPANION_CONFIG_DIR=str(tmp / "config"))

    def call(*args):
        return subprocess.run(
            [BIN, *args, "--root", ws],
            env=env,
            cwd=ws,
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=True,
            timeout=120,
        )

    note = ws / "draft.py"
    owner = "def draft():\n    breakpoint()\n    return 42\n"
    note.write_text(owner)
    (ws / "app.py").write_text((ws / "app.py").read_text() + "\n# local work\n")
    sid = ["--session-id", "owner"]
    check(call("hook", "session-start", *sid).returncode == 0, "start")
    first = call("hook", "run-stop", *sid)
    check(first.returncode == 0 and "Verification passed" in first.stdout, "owner edit blamed")
    state = json.loads((ws / ".code-companion/gate_state.json").read_text())
    base = state["baseline_commit"]
    check(run_git(ws, ["show", base + ":draft.py"]) == owner.strip(), "lost initial content")
    note.write_text(owner + "\ndef bad():\n    breakpoint()\n")
    cli = call("verify", "--format", "json", "--base", base, "--run-tests")
    data = json.loads(cli.stdout)
    issues = [
        [x["status"], f["severity"], f["file"], f["line"]]
        for x in data["checks"]
        for f in x["findings"]
        if f["rule"] == "debug_breakpoint"
    ]
    stop = call("hook", "run-stop", *sid)
    result = {
        "owner_stop": first.returncode,
        "changed_lines": data["lines_added"],
        "new_breakpoints": issues,
        "pytest": [r["status"] for r in data["reruns"] if r["tool"] == "pytest"],
        "verify_exit": cli.returncode,
        "stop_exit": stop.returncode,
        "expected_stop_exit": 2,
        "verification_passed": "Verification passed" in stop.stdout + stop.stderr,
    }
    print(json.dumps(result, indent=2))
    check(
        result["pytest"] == ["passed"] and len(issues) == 1 and issues[0][2:] == ["draft.py", 6],
        "expected one diagnostic on the new line and real test execution",
    )
    return int(stop.returncode != 2 or result["verification_passed"])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as root:
        sys.exit(reproduce(Path(root)))
