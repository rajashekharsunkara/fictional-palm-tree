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
for name, binary in [("prior", ROOT / "target/round36/code-companion"), ("release", ROOT / "target/release/code-companion")]:
    print(name, flush=True)
    env = {**os.environ, "CARGO_BIN_EXE_code-companion": str(binary)}
    subprocess.run(args, cwd=ROOT, check=True, env=env)
    result = subprocess.run([folder / "stdio-tests"], capture_output=True, text=True)
    print(result.stdout, flush=True)
    if name == "prior":
        if (result.returncode != 101 or "9 passed; 2 failed" not in result.stdout
                or "failed_journal_append_reports_the_write_and_preserves_local_recovery ... FAILED" not in result.stdout
                or "missing earlier restore" not in result.stdout
                or "missing partial error" not in result.stdout):
            raise AssertionError("Expected the new journal test to catch a false success")
    else:
        result.check_returncode()
        if "11 passed; 0 failed" not in result.stdout:
            raise AssertionError("Incomplete release checks")
