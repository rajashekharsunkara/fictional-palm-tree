"""Negative controls for private disposable workspaces, built from a temporary source copy."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from exercise import Work

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[1] / "code-companion-rs"


def replace(path, site, replacement):
    source = path.read_text()
    if source.count(site) != 1:
        raise ValueError(site)
    path.write_text(source.replace(site, replacement))


def controls(work):
    for f in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(SOURCE / f, work / f)
    shutil.copytree(SOURCE / "crates", work / "crates")
    dest = work / "target/debug"
    dest.mkdir(parents=True)
    for folder in ("deps", "build", ".fingerprint"):
        subprocess.run(["cp", "-a", "--reflink=always", SOURCE / "target/debug" / folder,
                        dest / folder], check=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"))
    server = work / "crates/cc-cli/src/server.rs"
    local = server.parent / "task/linux.rs"
    replace(server, ".get(client_id)\n                .cloned()\n                .unwrap_or_else(|| self.initial_root.clone())",
            ".get(client_id).cloned().unwrap_or_else(|| session_root.read().unwrap().clone())")
    replace(server, "call.bound_root = Some(origin.clone());", "call.bound_root = None;")
    replace(server, "let files_written = match (before_digests, snapshot_workspace_digests(root))",
            "let files_written = match (before_digests, Ok::<_,std::io::Error>(snapshot_workspace_digests(root).unwrap_or_default()))")
    replace(local, "trace.roots == self.roots", "true")
    replace(local, "reject_repo(&root.join(parent))?;", "let _ = parent;")
    replace(local, "sha256_hex(&serde_json::to_vec(&trace)?) == checksum", "true")
    replace(local, "entry.compute_hash() == entry.entry_hash", "true")
    replace(local, '"observation_gap_recorded":gap_recorded', '"observation_gap_recorded":false')
    replace(local, '"delivery":"unknown","authority_granted":false', '"delivery":"unknown","authority_granted":true')
    replace(local, "let prior_gap = before.is_none() || before.as_ref() != trace.last_sample();",
            "let prior_gap = false;")
    replace(local, "pending.overlaps = true;", "pending.overlaps = false;")
    replace(local, "overlaps = true;", "overlaps = false;")
    test = subprocess.run(["cargo", "test", "--offline", "--locked", "-p", "cc-cli", "--bin", "code-companion"],
                          cwd=work, env=env, capture_output=True, text=True)
    name = "a_new_authenticated_client_starts_at_the_initial_root_even_on_a_reused_session"
    if test.returncode != 101 or f"{name} ... FAILED" not in test.stdout or "1 failed;" not in test.stdout:
        raise RuntimeError(test.stderr[-1000:] + test.stdout[-1400:])
    print("Caught reused-session fallback in", name)
    subprocess.run(["cargo", "build", "--locked", "--offline", "-p", "cc-cli"],
                   cwd=work, env=env, check=True)
    env["TASK_BIN"] = str(dest / "code-companion")
    race = subprocess.run([sys.executable, "-B", HERE / "switch.py"], cwd=work, env=env, capture_output=True, text=True)
    if race.returncode != 1 or "command activity attributed to wrong project" not in race.stderr:
        raise RuntimeError(race.stdout + race.stderr)
    print("Caught late result in wrong workspace")
    print(race.stdout.strip())
    cases = subprocess.run([sys.executable, "-B", HERE / "exercise.py"], cwd=work, env=env, capture_output=True, text=True)
    failed = set(re.findall(r"^FAIL: (test_\w+) ", cases.stderr, re.M))
    expected = set(unittest.defaultTestLoader.getTestCaseNames(Work))
    if cases.returncode != 1 or failed != expected or "ERROR:" in cases.stderr or not expected:
        raise RuntimeError(cases.stderr[-2600:] + str(expected - failed))
    for line in cases.stderr.splitlines():
        if line.startswith(("FAIL: ", "AssertionError:", "FAILED (")):
            print(line[:170])
    print(f"Caught all {len(failed)} workspace cases by assertion")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="workspace-controls-", dir=SOURCE / "target") as tmp:
        controls(Path(tmp))
