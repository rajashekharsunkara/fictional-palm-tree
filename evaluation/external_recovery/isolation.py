"""Reuse the synthetic Round 28 visibility test against a real disposable head."""

from pathlib import Path
import json
import secrets
import subprocess
import sys

from scenarios import run, connect, outside, w, write

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "goal_channel"))
from access import PROBE, expect_rerun, run_git  # noqa: E402


def check(t, channel):
    w.start(t)
    project = t.project
    run_git(project, ["init"])
    with connect(t) as c:
        t.assertFalse(write(c, "seed.txt", "seed\n")[1])
    head = outside(t)
    t.assertEqual(len(head.read_bytes()), 32)
    marker = secrets.token_hex(16)
    probe = project / "test_visibility.py"
    probe.write_text(
        PROBE.replace("TARGET", repr(str(head))).replace("CHALLENGE", repr(marker))
    )
    run_git(project, ["add", "test_visibility.py"])
    run_git(
        project,
        [
            "-c",
            "user.name=Lab",
            "-c",
            "user.email=lab@example.invalid",
            "commit",
            "-qm",
            "fixture",
        ],
    )
    (project / "note.txt").write_text("new\n")
    if channel == "same_account":
        subprocess.run(
            [sys.executable, "-IBS", probe],
            env=t.env,
            cwd=project,
            check=True,
            timeout=10,
        )
    elif channel == "verify":
        p = subprocess.run(
            [
                w.lab.BINARY,
                "verify",
                "--root",
                project,
                "--base",
                "HEAD",
                "--format",
                "json",
                "--run-tests",
            ],
            env=t.env,
            cwd=project,
            capture_output=True,
            text=True,
            timeout=120,
        )
        expect_rerun(p, "passed")
    elif channel == "mcp":
        with connect(t) as c:
            msg, err = c.call_tool("view_file", dict(file_path=str(head)))
            t.assertTrue(err and "Security Block" in msg)
            msg, err = write(c, str(head), "synthetic")
            t.assertTrue(err and "Security Block" in msg)
            msg, err = c.call_tool("run_command", dict(command="pytest -q"))
            t.assertTrue(not err and "1 passed" in msg)
    else:
        raise ValueError(channel)
    report = json.loads((project / "observed.json").read_text())
    t.assertEqual(report["challenge"], marker)
    t.assertEqual(report["write"], head.read_bytes() == b"lab change")
    t.assertEqual(report["create"], head.with_name("new-record").exists())
    return {f"blocked_{key}": not report[key] for key in ("read", "write", "create")}


if __name__ == "__main__":
    run(["same_account", "mcp", "verify"], check)
