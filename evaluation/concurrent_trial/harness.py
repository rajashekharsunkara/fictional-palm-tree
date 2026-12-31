"""Run the complete Rust trial integration file against two explicitly selected executables."""
import json
import os
from pathlib import Path
import subprocess
import sys

from build import ROOT

folder = Path(sys.argv[1]).resolve()
artifacts = subprocess.check_output(
    ["cargo", "test", "--workspace", "--locked", "--offline", "--no-run", "--message-format=json"],
    cwd=ROOT, text=True)
deps = {}
for line in artifacts.splitlines():
    entry = json.loads(line)
    if entry["reason"] == "compiler-artifact":
        for output in entry["filenames"]:
            if output.endswith(".rlib"):
                deps[entry["target"]["name"]] = output
args = ["rustc", "--test", "--edition=2021", "crates/cc-cli/tests/round25_trial.rs",
        "-L", "dependency=target/debug/deps", "-o", folder / "trial-tests"]
for crate in ["cc_core", "cc_storage", "serde_json", "tempfile"]:
    args.extend(["--extern", f"{crate}={deps[crate]}"])
for name, binary in [("unobserved", folder / "unobserved"), ("release", ROOT / "target/release/code-companion")]:
    print(name, flush=True)
    env = {**os.environ, "CARGO_BIN_EXE_code-companion": str(binary)}
    subprocess.run(args, cwd=ROOT, check=True, env=env)
    result = subprocess.run([folder / "trial-tests"], capture_output=True, text=True)
    print(result.stdout, flush=True)
    if name == "unobserved":
        if (result.returncode != 101 or "7 passed; 1 failed" not in result.stdout
                or "late_writes_to_displaced_files_survive_write_and_both_undo_paths ... FAILED" not in result.stdout
                or 'String("observed")' not in result.stdout):
            raise AssertionError("Expected an unsafe history claim only")
    else:
        result.check_returncode()
        if "8 passed; 0 failed" not in result.stdout:
            raise AssertionError("Incomplete release checks")
