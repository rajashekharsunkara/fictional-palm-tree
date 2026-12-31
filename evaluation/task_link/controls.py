"""Exercise the same association checks on one disposable build with grouped defects."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from links import Link

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[1] / "code-companion-rs"


def replace(path, site, replacement):
    source = path.read_text()
    if source.count(site) != 1:
        raise ValueError(site)
    path.write_text(source.replace(site, replacement))


def controls(work):
    for filename in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(SOURCE / filename, work / filename)
    shutil.copytree(SOURCE / "crates", work / "crates")
    dest = work / "target/debug"
    dest.mkdir(parents=True)
    for folder in ("deps", "build", ".fingerprint"):
        subprocess.run(["cp", "-a", "--reflink=always", SOURCE / "target/debug" / folder,
                        dest / folder], check=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"))
    src = work / "crates/cc-cli/src"
    trial = src / "trial.rs"
    task = src / "task/linux.rs"
    link = src / "task/linux/link.rs"
    # Simulate matching by bytes alone, losing project, file and index identity.
    replace(trial, "task.source.workspace == root_key", "true")
    replace(trial, "meta.selection.as_ref() == Some(key)",
            "(meta.selection.is_none() || meta.selection.as_ref() == Some(key))")
    replace(trial, "source: sha256_hex(&serde_json::to_vec(&source)?),", "source: String::new(),")
    replace(trial, "meta.dev(),\n                meta.ino(),\n                meta.ctime(),\n                meta.ctime_nsec(),", "")
    # Do not disable any command, file access or sandbox protection.
    replace(trial, 'lock.try_lock()\n            .context("Close the trial session before linking")?;', "")
    replace(trial, 'task.report(Some(&current))["history"] != "incomplete"', "true")
    replace(trial, "task.revision == revision", "true")
    replace(task, "trace.revision() == revision", "true")
    replace(task, "consistent &= matched", "consistent &= true")
    replace(link, "last.revision != link.revision", "true")
    replace(link, "!self.gap_recorded() && self.observed_calls(&initial).1", "true")
    subprocess.run(["cargo", "build", "--locked", "--offline", "-p", "cc-cli"], cwd=work, env=env, check=True)
    env["STAGE1_BIN"] = str(dest / "code-companion")
    cases = subprocess.run([sys.executable, "-B", HERE / "links.py"], cwd=work, env=env,
                           capture_output=True, text=True)
    failed = set(re.findall(r"^FAIL: (test_\w+) ", cases.stderr, re.M))
    expected = set(unittest.defaultTestLoader.getTestCaseNames(Link))
    if cases.returncode != 1 or failed != expected or "ERROR:" in cases.stderr or not expected:
        raise RuntimeError(cases.stderr[-2800:] + str(expected - failed))
    print("Faulty", cases.stdout.splitlines()[0])
    for line in cases.stderr.splitlines():
        if line.startswith(("FAIL: ", "AssertionError:", "FAILED (")):
            print(line[:160])
    print(f"Caught all {len(failed)} cases by assertion")
    legacy = subprocess.run([sys.executable, "-B", HERE / "compatibility.py", SOURCE / "target/round30/code-companion"],
                            env=env, cwd=work, text=True, capture_output=True)
    if legacy.returncode != 1 or "AssertionError: Linked with missing capture evidence" not in legacy.stderr:
        raise RuntimeError(legacy.stdout + legacy.stderr)
    print("Caught acceptance of a trial missing its original file identity")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="link-controls-", dir=SOURCE / "target") as tmp:
        controls(Path(tmp))
