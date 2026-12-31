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
args = ["rustc", "--test", "--edition=2021", "crates/cc-cli/tests/integration_tests.rs",
        "-L", "dependency=target/debug/deps", "-o", folder / "stdio-tests"]
for crate in ["cc_core", "cc_storage", "serde_json", "tempfile", "reqwest", "tokio"]:
    args.extend(["--extern", f"{crate}={deps[crate]}"])
for name, binary in [("prior", ROOT / "target/round34/code-companion"), ("release", ROOT / "target/release/code-companion")]:
    print(name, flush=True)
    env = {**os.environ, "CARGO_BIN_EXE_code-companion": str(binary)}
    subprocess.run(args, cwd=ROOT, check=True, env=env)
    result = subprocess.run([folder / "stdio-tests"], capture_output=True, text=True)
    print(result.stdout, flush=True)
    if name == "prior":
        if (result.returncode != 101 or "stale_undo_cannot_consume_a_newer_edit_with_the_same_bytes ... FAILED" not in result.stdout or "6 passed; 2 failed" not in result.stdout
                or "ordinary_workspace_busy_refuses_mutation_and_keeps_undo ... FAILED" not in result.stdout):
            raise AssertionError("Expected only the two new concurrency tests to fail")
    else:
        result.check_returncode()
        if "8 passed; 0 failed" not in result.stdout:
            raise AssertionError("Incomplete release checks")
