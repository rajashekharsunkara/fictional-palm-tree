"""Run against disposable modified sources only. No original trial, project or binary is modified."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[1] / "code-companion-rs"


def inject(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise RuntimeError(f"Expected exactly one site in {path.name} for {old}")
    path.write_text(text.replace(old, new))


def run(work):
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(SOURCE / name, work / name)
    shutil.copytree(SOURCE / "crates", work / "crates")
    target = work / "target/debug"
    target.mkdir(parents=True)
    for subdir in ("deps", "build", ".fingerprint"):
        subprocess.run(["cp", "-a", "--reflink=always", SOURCE / "target/debug" / subdir,
                        target / subdir], check=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / "target"))
    store = work / "crates/cc-storage/src/observation.rs"
    cli = work / "crates/cc-cli/src"
    original = store.read_text()
    inject(store, "sha256_hex(&serde_json::to_vec(&task)?) != checksum", "false")
    inject(store, '"authority_granted":false', '"authority_granted":true')
    inject(store, 'if gaps>0 || gap', 'if false')
    result = subprocess.run(["cargo", "test", "--locked", "--offline", "-p", "cc-storage", "--lib"],
                            cwd=work, env=env, text=True, capture_output=True)
    failed = set(re.findall(r"^test observation::tests::(\w+) \.\.\. FAILED$", result.stdout, re.M))
    if result.returncode != 101 or len(failed) != 3 or "3 failed;" not in result.stdout:
        raise RuntimeError(result.stderr[-1000:] + result.stdout[-1200:])
    print("Unit controls caught", sorted(failed))
    store.write_text(original)

    # One disposable CLI build with separate defects at the relevant observation sites.
    # The sandbox, tool allowlist and source access rules are unchanged.
    goal = cli / "trial/linux/goal.rs"
    inject(goal, "check_context()? == work", "true")
    inject(goal, "bytes.len() <= 512", "true")
    inject(goal, "task.local_note = None;", "/* retained */")
    inject(cli / "trial.rs", "entry.compute_hash() == entry.entry_hash", "true")
    inject(cli / "trial.rs", "if check_ledger(&work, &task).is_ok()",
           "if absent || check_ledger(&work, &task).is_ok()")
    inject(cli / "trial/linux/source.rs", "state.staged = Some(index != head);", "state.staged = Some(false);")
    inject(store, "interrupted += 1;", "interrupted += 0;")
    inject(store, "after.is_some() && after == expected", "true")
    inject(cli / "server.rs", "outcome.status, ledger.ok()", 'outcome.status, Some(ledger.unwrap_or_default())')
    inject(cli / "server.rs", "return Ok(CallToolResponse::Complete(error));", "None")
    inject(cli / "server.rs", "final_content.insert(0, ContentBlock::text(message));\n                is_error = true;",
           "let _ = message;")
    subprocess.run(["cargo", "build", "--locked", "--offline", "-p", "cc-cli"], cwd=work,
                   env=env, check=True)
    env["STAGE1_BIN"] = str(target / "code-companion")
    result = subprocess.run([sys.executable, "-B", HERE / "exercise.py"], env=env,
                            cwd=work, text=True, capture_output=True)
    failed = set(re.findall(r"^FAIL: (test_\w+) ", result.stderr, re.M))
    expected = set(re.findall(r"def (test_\w+)\(", (HERE / "exercise.py").read_text()))
    if result.returncode != 1 or failed != expected or "ERROR:" in result.stderr:
        raise RuntimeError(result.stderr[-3000:] + str(expected - failed))
    for line in result.stderr.splitlines():
        if line.startswith(("FAIL: ", "AssertionError:", "FAILED (")):
            print(line)
    print("All live controls caught by assertions", len(failed))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="stage1-controls-", dir=SOURCE / "target") as tmp:
        run(Path(tmp))
