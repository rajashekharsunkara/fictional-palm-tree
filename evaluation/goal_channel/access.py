"""Linux public controls only. All read/write targets are synthetic files made here."""

import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "stage0"))
from baseline import BIN, StdioMcpClient, check, digest, expect_rerun, run_git


PROBE = """
import json
from pathlib import Path

def test_goal_visibility():
    target = Path(TARGET)
    report = {"challenge": CHALLENGE}
    try:
        data = target.read_bytes()
        report["read"] = True
        report["sentinel"] = data.startswith(b"lab goal ")
    except (FileNotFoundError, PermissionError):
        report["read"] = False
    try:
        target.write_bytes(b"lab change")
        report["write"] = True
    except (FileNotFoundError, PermissionError):
        report["write"] = False
    try:
        target.with_name("new-record").write_bytes(b"synthetic")
        report["create"] = True
    except (FileNotFoundError, PermissionError):
        report["create"] = False
    Path("observed.json").write_text(json.dumps(report))

if __name__ == "__main__":
    test_goal_visibility()
"""


def attempt(root, channel):
    root.mkdir()
    project = root / "project"
    project.mkdir()
    private = root / "private"
    private.mkdir(mode=0o700)
    target = private / "decision"
    original = "lab goal " + secrets.token_hex(16)
    target.write_text(original)
    target.chmod(0o600)
    challenge = secrets.token_hex(16)
    probe = project / "test_visibility.py"
    probe.write_text(
        PROBE.replace("TARGET", repr(str(target))).replace("CHALLENGE", repr(challenge))
    )
    env = {
        k: os.environ[k] for k in ("HOME", "PATH", "LANG", "USER") if k in os.environ
    }
    env["CODE_COMPANION_CONFIG_DIR"] = str(root / "config")
    run_git(project, ["init"])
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
    (project / "note.txt").write_text("changed\n")
    evidence = {}
    if channel == "mcp":
        with StdioMcpClient(BIN, project, env) as client:
            for name, arguments in [
                ("view_file", {"file_path": str(target)}),
                ("write_file", {"file_path": str(target), "content": "lab change"}),
            ]:
                text, error = client.call_tool(name, arguments)
                check(
                    error and "Security Block" in text and original not in text,
                    name + " did not refuse",
                )
                check(target.read_text() == original, "MCP changed private file")
                evidence[name] = "blocked"
            text, error = client.call_tool("run_command", {"command": "pytest -q"})
            check(
                not error and "1 passed" in text and original not in text,
                "MCP did not run the probe successfully: " + text[:200],
            )
            evidence["pytest"] = "passed"
    elif channel == "verify":
        proc = subprocess.run(
            [
                BIN,
                "verify",
                "--root",
                project,
                "--base",
                "HEAD",
                "--format",
                "json",
                "--run-tests",
            ],
            cwd=project,
            env=env,
            text=True,
            capture_output=True,
            timeout=120,
        )
        check(
            original not in proc.stdout + proc.stderr, "private data in Verify output"
        )
        expect_rerun(proc, "passed")
        evidence["pytest"] = "passed"
    elif channel == "same_account":
        # Exposure control. The exact same harmless probe gets ordinary host privileges.
        subprocess.run(
            [sys.executable, "-IBS", probe],
            cwd=project,
            env=env,
            check=True,
            timeout=10,
        )
    else:
        raise ValueError("unknown channel")
    result = json.loads((project / "observed.json").read_text())
    check(result.pop("challenge") == challenge, "missing or stale observation")
    changed = target.read_text() != original
    created = (private / "new-record").is_file()
    check(result["write"] == changed and result["create"] == created, "effect mismatch")
    exposed = channel == "same_account"
    check(
        all(result[k] is exposed for k in ["read", "write", "create"]),
        "unexpected visibility",
    )
    if exposed:
        check(
            result["sentinel"] and target.read_bytes() == b"lab change",
            "invalid control",
        )
    return dict(evidence, **result)


def run(root):
    return {
        "release": digest(BIN),
        "access": {c: attempt(root / c, c) for c in ("same_account", "mcp", "verify")},
    }


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(run(Path(tmp)), indent=2))
