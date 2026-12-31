"""Build the other lab's candidate and an independent example in a fresh temporary folder."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "capture_gaps"))
from build import prepare_disposable_workspace  # noqa: E402

with tempfile.TemporaryDirectory(dir="/var/tmp") as folder:
    work = Path(folder)
    env = prepare_disposable_workspace("candidate", work)
    examples = work / "crates/cc-storage/examples"
    examples.mkdir(exist_ok=True)
    shutil.copyfile(here / "rollover.rs", examples / "rollover.rs")
    raise SystemExit(
        subprocess.run(
            [
                "cargo",
                "run",
                "--offline",
                "--locked",
                "-p",
                "cc-storage",
                "--example",
                "rollover",
            ],
            cwd=work,
            env=env,
        ).returncode
    )
