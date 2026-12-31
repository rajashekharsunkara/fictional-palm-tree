"""Negative controls for Round 41: faulty builds and faulty extractor must fail by exact assertions."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "stage0"))
from baseline import StdioMcpClient
sys.path.insert(0, str(HERE))
import privacy
import quotas

folder = Path(sys.argv[1]).resolve()


def run_suite_control(script, mode, expected_min_failures, required_substrings):
    proc = subprocess.run(
        [sys.executable, "-B", str(HERE / script)],
        text=True,
        capture_output=True,
        env=dict(os.environ, STAGE1_BIN=str(folder / mode), TRIAL_TEST_WORKERS="4"),
    )
    (folder / f"ctrl-{mode}-{script}.json").write_text(proc.stdout)
    if proc.returncode != 1:
        raise AssertionError((mode, script, proc.returncode, proc.stderr[-800:]))
    report = json.loads(proc.stdout)
    failed = report["failed"]
    if len(failed) < expected_min_failures:
        raise AssertionError((mode, script, len(failed), expected_min_failures, failed))
    joined = "\n".join(f["assertion"] for f in failed)
    for sub in required_substrings:
        if sub not in joined:
            raise AssertionError((mode, script, f"missing expected failure signature {sub!r}", joined))
    return {
        "binary": report["binary"],
        "exit": proc.returncode,
        "passed": len(report["passed"]),
        "failed": len(failed),
        "signatures_matched": list(required_substrings),
    }


def test_faulty_discover(probe_bin):
    """Verify discover.py --faulty-control erroneously exports open-writer, oversized, unsealed, and secret files."""
    caught = {}

    # 1. Open writer & oversized file.
    with tempfile.TemporaryDirectory(prefix="r41-fdisc-q-") as tmp:
        base, project, env, launch = quotas.setup_base(probe_bin, tmp)
        p = project / "src/f.txt"
        p.write_text("before\n")
        with p.open("r+b", buffering=0) as w:
            with StdioMcpClient(launch, project, env) as c:
                assert not c.call_tool("write_file", {"file_path": "src/f.txt", "content": "after\n"})[1]
            op_id = next((base / "retained").iterdir()).name
            # Strict extractor refuses while writer is open; faulty extractor exports anyway.
            quotas.extract_op(base, op_id, ok=False, faulty=False)
            quotas.extract_op(base, op_id, ok=True, faulty=True)
            caught["open_writer_exported_by_faulty"] = True
            # Grow past 1 MiB and close.
            w.seek(0)
            w.write(b"x" * (1024 * 1024 + 4096))
            os.fsync(w.fileno())
        (base / "exports" / f"{op_id}.txt").unlink()
        quotas.extract_op(base, op_id, ok=False, faulty=False)
        quotas.extract_op(base, op_id, ok=True, faulty=True)
        caught["oversized_exported_by_faulty"] = True

    # 2. Unsealed 0644 file & post-displacement secret-tainted file.
    with tempfile.TemporaryDirectory(prefix="r41-fdisc-p-") as tmp:
        base, project, env, launch = privacy.setup_base(probe_bin, tmp)
        p = project / "src/s.py"
        p.write_text('TOKEN = "clean"\n')
        with p.open("r+b", buffering=0) as w:
            with StdioMcpClient(launch, project, env) as c:
                assert not c.call_tool("write_file", {"file_path": "src/s.py", "content": 'TOKEN = "next"\n'})[1]
            op_id = next((base / "retained").iterdir()).name
            w.seek(0)
            w.write(f'TOKEN = "{privacy.GH_SECRET}"\n'.encode())
            w.truncate()
            os.fsync(w.fileno())
        # Strict refuses secret-tainted; faulty exports it.
        quotas.extract_op(base, op_id, ok=False, faulty=False)
        quotas.extract_op(base, op_id, ok=True, faulty=True)
        caught["secret_tainted_exported_by_faulty"] = True

        # Unseal a clean operation and verify strict refuses unsealed while faulty exports it.
        p2 = project / "src/u.py"
        p2.write_text("U = 1\n")
    with tempfile.TemporaryDirectory(prefix="r41-fdisc-u-") as tmp:
        base, project, env, launch = privacy.setup_base(probe_bin, tmp)
        p = project / "src/u.py"
        p.write_text("U = 1\n")
        with StdioMcpClient(launch, project, env) as c:
            assert not c.call_tool("write_file", {"file_path": "src/u.py", "content": "U = 2\n"})[1]
        op_id = next((base / "retained").iterdir()).name
        (base / "retained" / op_id / "old").chmod(0o644)
        quotas.extract_op(base, op_id, ok=False, faulty=False)
        quotas.extract_op(base, op_id, ok=True, faulty=True)
        caught["unsealed_exported_by_faulty"] = True

    return caught


def main():
    report = {
        "unsealed": run_suite_control(
            "sealing.py",
            "unsealed",
            17,
            [
                "/proc/self/fd O_RDONLY->O_WRONLY upgrade succeeded",
                "/proc/self/fd O_PATH->O_WRONLY upgrade succeeded",
                "not sealed 0400",
            ],
        ),
        "unbounded": run_suite_control(
            "quotas.py",
            "unbounded",
            2,
            [
                "5th 900 KiB edit exceeded 4 MiB archive byte quota",
                "server accepted edit while retained file still had open writer",
            ],
        ),
        "leaky": run_suite_control(
            "privacy.py",
            "leaky",
            11,
            [
                "excluded path dist/bundle.js was accepted",
                "excluded path vendor/subrepo/lib.py was accepted",
                "excluded path src/compiled.pyc was accepted",
                "secret content (before_aws) was accepted",
                "secret content (after_github) was accepted",
            ],
        ),
        "faulty_discover": test_faulty_discover(folder / "probe"),
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
