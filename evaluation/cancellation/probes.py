"""Temporary builds for negative controls and a deterministic lost reply."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "concurrent_trial"))
import build as lab

HERE = Path(__file__).resolve().parent


def modify(mode, src):
    server = src / "cc-cli/src/server.rs"
    if mode == "faulty":
        lab.inject(server, "call.request_cancel = context.ct;", "call.request_cancel = CancellationToken::new();")
        lab.inject(src / "cc-storage/src/observation.rs",
                   "end.finish_revision == Some(self.revision) && end.cancellation_observed == Some(false)",
                   "true")
    elif mode == "reply":
        lab.pause(server, "let result = if is_error {", "recorded")
    else:
        raise ValueError(mode)


def compile_copy(mode, output):
    lab.instrument = modify
    with tempfile.TemporaryDirectory(dir=lab.ROOT / "target", prefix="cancel-test-") as temp:
        lab.build(mode, Path(temp), output)


def check(folder):
    expected = {
        "windows": "5 incorrect or unrecorded outcomes",
        "undo": "7 unsafe or unrecorded undos",
        "commands": "2 incorrect or unrecorded commands",
        "association": "3 unsafe or unrecorded associations",
        "legacy": "Missing evidence treated as current",
    }
    results = {}
    for script, failure in expected.items():
        proc = subprocess.run([sys.executable, "-B", HERE / f"{script}.py"], capture_output=True,
                              env=dict(os.environ, STAGE1_BIN=str(folder / "faulty")), text=True)
        if proc.returncode != 1 or not proc.stderr.rstrip().endswith("AssertionError: " + failure):
            raise AssertionError((script, proc.stderr, proc.stdout))
        results[script] = dict(assertion=failure, report=json.loads(proc.stdout))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    out = Path(sys.argv[2]).resolve()
    if sys.argv[1] == "check":
        check(out)
    else:
        compile_copy(sys.argv[1], out / sys.argv[1])
