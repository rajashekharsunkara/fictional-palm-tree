"""Independent Linux exercise. Run only the two known, pinned TodoMVC files with Node."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "stage0"))
from baseline import BIN, HERE, StdioMcpClient, check, digest
from development import counter, fingerprint, manifest, prepare, SPEC

OUTPUT = "dist/template.js"
SOURCE = "src/template.js"


def exercise(checkout, root):
    original = root / "owner"
    prepare(checkout, original)
    spec = json.loads((HERE / "evidence/development.json").read_text())
    initial = manifest(original)
    check(fingerprint(initial) == spec["owner"], "unrecognized owner files")
    env = {k: os.environ[k] for k in ("HOME", "LANG", "PATH", "USER") if k in os.environ}
    env["CODE_COMPANION_CONFIG_DIR"] = str(root / "config")
    env["TRIAL_BIN"] = str(BIN)
    # The frozen client normally adds --root. Pass only our explicit ID to the trial server.
    launcher = root / "launch"
    launcher.write_text('#!/bin/sh\nexec "$TRIAL_BIN" trial serve "$TRIAL_ID"\n')
    launcher.chmod(0o700)

    def capture(*args):
        raw = subprocess.check_output([BIN, "trial", *args], cwd=root, env=env, timeout=30)
        info = json.loads(raw)
        check(info["verified_behavior"] is False and info["coverage"] == "selected file only", "claim")
        meta = info["capture"]
        check(meta["output"] == OUTPUT and meta["sha256"] == initial[OUTPUT], "wrong baseline")
        work = Path(info["directory"]) / "work"
        check(work == root / "config" / "trials" / meta["id"] / "work", "unexpected trial location")
        check(manifest(work) == {"template.js": initial[OUTPUT]}, "incorrect selection")
        return meta["id"], work / "template.js"

    def intact():
        check(manifest(original) == initial, "changed owner files")
        check(not (original / ".code-companion").exists(), "owner state created")

    def observe(file, candidate):
        key = SOURCE if candidate else OUTPUT
        check(digest(file) == initial[key], "unexpected bytes, refusing execution")
        values = counter(file)
        check(values == spec["observed"][int(candidate)], "unexpected behavior")
        return values

    trial, file = capture("create", "--root", original, "--output", OUTPUT)
    intact()
    env["TRIAL_ID"] = trial
    result = dict(binary=digest(BIN), revision=SPEC["revision"], owner=fingerprint(initial),
                  owner_files=len(initial), selected=OUTPUT, original=observe(file, False))
    args = {"file_path": file.name}
    edit = dict(args, content=(original / SOURCE).read_text())
    for conflict in (False, True):
        with StdioMcpClient(launcher, file.parent, env) as client:
            _, error = client.call_tool("write_file", edit)
            check(not error, "proposal failed")
            result["candidate"] = observe(file, True)
            intact()
        if conflict:
            with file.open("ab") as f:
                f.write(b"\n// later independent owner edit\n")
            later = digest(file)
        with StdioMcpClient(launcher, file.parent, env) as client:
            msg, error = client.call_tool("undo_last_edit", args)
            if conflict:
                check(error and "modified externally" in msg and digest(file) == later, "lost later work")
                result["later_change_preserved"] = later
            else:
                check(not error, "restart undo failed")
                result["after_restart_undo"] = observe(file, False)
        intact()

    fresh_id, fresh = capture("reset", trial)
    check(fresh_id != trial and digest(file) == later, "reset replaced previous copy")
    result["after_reset"] = observe(fresh, False)
    intact()
    result["owner_after"] = fingerprint(manifest(original))
    result["server_processes"] = 4
    return result


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(Path(sys.argv[1]).resolve(), Path(tmp)), indent=2))
