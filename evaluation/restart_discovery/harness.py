"""Run the complete Rust MCP integration file against saved Round 37 and current release."""
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2] / "code-companion-rs"

folder = Path(sys.argv[1]).resolve()
env_base = dict(os.environ)
env_base.setdefault("CC", "/usr/bin/gcc")
env_base.setdefault("CXX", "/usr/bin/g++")

artifacts = subprocess.check_output(
    ["cargo", "test", "--workspace", "--locked", "--offline", "--no-run", "--message-format=json"],
    cwd=ROOT,
    env=env_base,
    text=True,
)
deps = {}
for line in artifacts.splitlines():
    entry = json.loads(line)
    if entry["reason"] == "compiler-artifact" and entry["profile"]["debuginfo"] == 2:
        for output in entry["filenames"]:
            if output.endswith(".rlib"):
                deps[entry["target"]["name"]] = output

args = [
    "rustc",
    "--test",
    "--edition=2021",
    "crates/cc-cli/tests/integration_tests.rs",
    "-L",
    "dependency=target/debug/deps",
    "-o",
    folder / "stdio-tests",
]
for crate in ["cc_core", "cc_storage", "serde_json", "tempfile", "reqwest", "tokio"]:
    args.extend(["--extern", f"{crate}={deps[crate]}"])

for name, binary in [
    ("prior", ROOT / "target/round37/code-companion"),
    ("release", ROOT / "target/release/code-companion"),
]:
    print(name, flush=True)
    env = {**env_base, "CARGO_BIN_EXE_code-companion": str(binary)}
    subprocess.run(args, cwd=ROOT, check=True, env=env)
    result = subprocess.run([folder / "stdio-tests"], capture_output=True, text=True)
    print(result.stdout, flush=True)
    if name == "prior":
        if (
            result.returncode != 101
            or "11 passed; 2 failed" not in result.stdout
            or "undo_journal_binds_each_attempt_to_its_observed_operation_across_identical_edits ... FAILED"
            not in result.stdout
            or "conflicting_or_damaged_undo_journal_downgrades_observed_completion_to_unknown ... FAILED"
            not in result.stdout
        ):
            raise AssertionError("Expected both new Round 38 tests to fail against Round 37 binary")
    else:
        result.check_returncode()
        if "13 passed; 0 failed" not in result.stdout:
            raise AssertionError("Incomplete release checks")
