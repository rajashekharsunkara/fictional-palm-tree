"""Observe ordinary work on the pinned public application with an existing local edit."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

from switch import BINARY, StdioMcpClient, check, digest
from development import SPEC, fingerprint, manifest, prepare


def exercise(root):
    project = root / "app"
    prepare(Path(os.environ["TODOMVC_CHECKOUT"]), project)
    baseline = manifest(project)
    selected = "src/template.js"
    protected = "dist/template.js"
    check(baseline[selected] != baseline[protected], "missing initial owner difference")
    env = {k: os.environ[k] for k in ("HOME", "PATH", "LANG", "USER") if k in os.environ}
    env.update(CODE_COMPANION_CONFIG_DIR=str(root / "private"), TASK_BIN=str(BINARY))

    def task(*args):
        return json.loads(subprocess.check_output([BINARY, "task", *args, "--root", project],
                                                  env=env, timeout=15, cwd=root))

    env["TASK_ID"] = task("start", "--file", selected)["task"]
    launch = root / "launch"
    launch.write_text('#!/bin/sh\nexec "$TASK_BIN" "$@" --observe-task "$TASK_ID"\n')
    launch.chmod(0o700)
    args = {"file_path": selected}
    target = project / selected
    proposed = target.read_text() + "\n// local observation exercise\n"
    with StdioMcpClient(launch, project, env) as client:
        check(not client.call_tool("view_file", args)[1], "view failed")
        check(not client.call_tool("write_file", dict(args, content=proposed))[1], "edit failed")
        check(target.read_text() == proposed, "missing proposal")
        check(digest(project / protected) == baseline[protected], "lost owner change")
        candidate = digest(target)
    with StdioMcpClient(launch, project, env) as client:
        check(not client.call_tool("undo_last_edit", args)[1], "restart undo failed")
    result = task("status", env["TASK_ID"])
    after = {k: v for k, v in manifest(project).items() if not k.startswith(".code-companion/")}
    check(after == baseline, "project changed")
    ops = result["calls"]
    check(len(ops) == 3 and all(c["ledger_matched"] for c in ops), "missing evidence")
    check(len({c["operation"]["session"] for c in ops}) == 2, "missing session")
    check([c["operation"]["outcome"]["after"] for c in ops] ==
          [baseline[selected], candidate, baseline[selected]], "unexpected effects")
    return dict(binary=digest(BINARY), revision=SPEC["revision"], selected=selected,
                files=len(after), owner_before=fingerprint(baseline), owner_after=fingerprint(after),
                sessions=2, ledger_matches=len(ops), effects=[c["selected_effect"] for c in ops],
                verified_behavior=result["verified_behavior"], coverage=result["coverage"])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as base:
        print(json.dumps(exercise(Path(base)), indent=2))
