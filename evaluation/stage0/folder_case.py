"""Measure coverage boundaries in disposable folders with no external code execution."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from baseline import BIN, run_git
from development import prepare, manifest


def observe(root, checkout):
    results = {}

    def call(ws, label, *args):
        start = time.monotonic()
        p = subprocess.run(
            [BIN, *args, "--root", ws],
            cwd=ws,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=120,
            env=dict(os.environ, CODE_COMPANION_CONFIG_DIR=str(root / "cfg")),
        )
        results[label] = {"exit": p.returncode, "ms": round((time.monotonic() - start) * 1000, 3)}
        return p.stdout + p.stderr

    plain = root / "plain"
    prepare(checkout, plain)
    initial = manifest(plain)
    text = call(plain, "plain_start", "hook", "session-start", "--session-id", "copy")
    results["no_baseline"] = "baseline not recorded" in text
    text = call(plain, "plain_static", "verify", "--format", "json")
    results["git_required"] = "git" in text.lower()
    call(plain, "checkpoint", "checkpoint", "create", "owner")
    for name in ("src/template.js", "dist/template.js"):
        (plain / name).write_text("// changed in a disposable copy\n")
    call(plain, "restore", "checkpoint", "restore")
    after = {k: v for k, v in manifest(plain).items() if not k.startswith(".code-companion/")}
    results["lost_or_changed"] = sorted(
        k for k in initial.keys() | after.keys() if initial.get(k) != after.get(k)
    )
    results["original_git_created"] = (plain / ".git").exists()
    results["owner_output_restored"] = initial["dist/template.js"] == after.get("dist/template.js")
    results["output_still_trial_bytes"] = (
        plain / "dist/template.js"
    ).read_text() == "// changed in a disposable copy\n"
    results["source_restored"] = initial["src/template.js"] == after.get("src/template.js")

    ws = root / "no-runner"
    ws.mkdir()
    run_git(ws, ["init"])
    (ws / "notes.txt").write_text("first\n")
    run_git(ws, ["add", "."])
    run_git(
        ws, ["-c", "user.name=Stage0", "-c", "user.email=stage0@example.invalid", "commit", "-qm", "base"]
    )
    sid = ["--session-id", "unsupported"]
    call(ws, "start", "hook", "session-start", *sid)
    state = ws / ".code-companion/gate_state.json"
    before = json.loads(state.read_text())
    (ws / "notes.txt").write_text("second\n")
    text = call(ws, "stop", "hook", "run-stop", *sid)
    after = json.loads(state.read_text())
    results["unverified"] = "not verified" in text.lower() and "Verification passed" not in text
    results["unchanged_baseline"] = before["baseline_commit"] == after["baseline_commit"]
    results["clean_passes"] = after["total_clean_passes"]
    print(json.dumps(results, indent=2))
    return int(
        bool(results["lost_or_changed"])
        or results["original_git_created"]
        or any(results[k]["exit"] != 0 for k in ("plain_start", "checkpoint", "restore", "start", "stop"))
        or results["plain_static"]["exit"] == 0
        or not results["no_baseline"]
        or not results["git_required"]
        or not results["unverified"]
        or not results["unchanged_baseline"]
        or results["clean_passes"] != 0
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        sys.exit(observe(Path(tmp), Path(sys.argv[1]).resolve()))
