"""Run the complete Rust MCP integration file against two explicitly selected executables."""
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2] / 'code-companion-rs'

folder = Path(sys.argv[1]).resolve()
artifacts = subprocess.check_output(
    ["cargo", "test", "--workspace", "--locked", "--offline", "--no-run", "--message-format=json"],
    cwd=ROOT, text=True)
deps = {}
for line in artifacts.splitlines():
    entry = json.loads(line)
    if entry["reason"] == "compiler-artifact" and entry["profile"]["debuginfo"] == 2:
        for output in entry["filenames"]:
            if output.endswith(".rlib"):
                deps[entry["target"]["name"]] = output
args = ["rustc", "--test", "--edition=2021", "crates/cc-cli/tests/round34_retry.rs",
        "-L", "dependency=target/debug/deps", "-o", folder / "stdio-tests"]
for crate in ["serde_json", "tempfile"]:
    args.extend(["--extern", f"{crate}={deps[crate]}"])
for name, binary in [("faulty", folder / "faulty"), ("release", ROOT / "target/release/code-companion")]:
    print(name, flush=True)
    env = {**os.environ, "CARGO_BIN_EXE_code-companion": str(binary)}
    subprocess.run(args, cwd=ROOT, check=True, env=env)
    result = subprocess.run([folder / "stdio-tests"], capture_output=True, text=True)
    print(result.stdout, flush=True)
    if name == "faulty":
        if (result.returncode != 101 or "0 passed; 1 failed" not in result.stdout
                or "left: Bool(false)" not in result.stdout
                or "guarded_trial_rejects_stale_operation_after_restart_and_undo ... FAILED" not in result.stdout):
            raise AssertionError("Expected only the new operation key test to fail")
    else:
        result.check_returncode()
        if "1 passed; 0 failed" not in result.stdout:
            raise AssertionError("Incomplete release checks")
