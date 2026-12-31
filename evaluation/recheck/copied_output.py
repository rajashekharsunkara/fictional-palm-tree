"""Live stdio exercise on disposable copies of the frozen public project."""

import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "stage0"))
from baseline import BIN, HERE, StdioMcpClient, check, digest
from development import counter, fingerprint, manifest, prepare

OUTPUT = "dist/template.js"
SOURCE = "src/template.js"


def covered_bytes(project):
    return {k: v for k, v in manifest(project).items() if not k.startswith(".code-companion/")}


def exercise(checkout, root):
    spec = json.loads((HERE / "evidence/development.json").read_text())
    original = root / "owner"
    prepare(checkout, original)
    initial = manifest(original)
    check(fingerprint(initial) == spec["owner"], "unrecognized owner state")
    snapshot = {name: (original / name).read_bytes() for name in initial}
    check(counter(original / OUTPUT) == spec["observed"][0], "unexpected original behavior")
    report = {"binary": digest(BIN), "files": len(initial), "original": fingerprint(initial), "runs": []}
    for restart, conflict in ((False, False), (True, False), (True, True)):
        with tempfile.TemporaryDirectory(dir=root) as attempt:
            work = Path(attempt) / "trial"
            shutil.copytree(original, work)
            env = {key: os.environ[key] for key in ("HOME", "PATH", "LANG", "USER") if key in os.environ}
            env["CODE_COMPANION_CONFIG_DIR"] = str(Path(attempt) / "config")
            check(manifest(work) == initial, "incomplete initial copy")
            with StdioMcpClient(BIN, work, env) as client:
                result, error = client.call_tool(
                    "write_file", {"file_path": OUTPUT, "content": snapshot[SOURCE].decode("utf-8")}
                )
                check(not error, f"write refused: {result[:120]}")
                candidate = covered_bytes(work)
                check(fingerprint(candidate) == spec["candidate"], "unexpected change after regeneration")
                check(counter(work / OUTPUT) == spec["observed"][1], "wrong candidate output")
                if conflict:
                    with (work / OUTPUT).open("ab") as f:
                        f.write(b"\n// later independent owner edit\n")
                before_undo = covered_bytes(work)
                if not restart:
                    result, error = client.call_tool("undo_last_edit", {"file_path": OUTPUT})
            if restart:
                with StdioMcpClient(BIN, work, env) as client:
                    result, error = client.call_tool("undo_last_edit", {"file_path": OUTPUT})
            after = covered_bytes(work)
            if conflict:
                passed = error and "modified externally" in result and after == before_undo
            else:
                observed = counter(work / OUTPUT) if after in (initial, candidate) else None
                passed = not error and after == initial and observed == spec["observed"][0]
            check(manifest(original) == initial, "changed original")
            report["runs"].append(
                dict(
                    candidate=fingerprint(candidate),
                    restart=restart,
                    later_change=conflict,
                    passed=passed,
                    detail=result[:200] if error else None,
                    undo_error=error,
                    before_undo=fingerprint(before_undo),
                    after_undo=fingerprint(after),
                )
            )
    # Test an independent reconstruction even if generated output is absent from checkpoints.
    reset = root / "fresh"
    for name, data in snapshot.items():
        dest = reset / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    check(manifest(reset) == initial and counter(reset / OUTPUT) == spec["observed"][0], "reset failed")
    report["reconstructed"] = fingerprint(manifest(reset))
    return report


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        observations = exercise(Path(sys.argv[1]).resolve(), Path(tmp))
        print(json.dumps(observations, indent=2))
        sys.exit(int(not all(run["passed"] for run in observations["runs"])))
