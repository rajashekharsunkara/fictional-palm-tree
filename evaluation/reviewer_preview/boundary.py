"""Reproduce the local test failure in two otherwise equivalent fresh directories."""

from pathlib import Path
import os
import subprocess
import tempfile

binary = Path("code-companion-rs/target/release/code-companion").resolve()
for marker in (True, False):
    with tempfile.TemporaryDirectory() as tmp:
        parent = Path(tmp)
        if marker:
            (parent / ".git").mkdir()
        base = parent / "case"
        root = base / "project"
        (root / "build").mkdir(parents=True)
        (root / "build/target.txt").write_text("demo\n")
        env = {
            "HOME": str(base),
            "PATH": os.environ["PATH"],
            "CODE_COMPANION_CONFIG_DIR": str(base / "private"),
        }
        run = subprocess.run(
            [binary, "trial", "create", "--root", ".", "--output", "build/target.txt"],
            cwd=root,
            env=env,
            capture_output=True,
            timeout=15,
        )
        boundary = (
            b"Trial storage and selected output cannot cross repository boundaries"
            in run.stderr
        )
        if boundary != marker or (run.returncode != 0) != marker:
            raise AssertionError("unexpected boundary result")
        print(
            "ancestor_marker",
            marker,
            "exit",
            run.returncode,
            "boundary_refused",
            boundary,
        )
