"""Use a preserved, hash-checked local Round 30 build to test actual older records."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from links import lab


def run(base, prior):
    expected = "8cd224c82007131d294fb2d1539755729528b87373ecad161f37b38894e0ee19"
    if lab.digest(prior) != expected:
        raise ValueError("Expected the recorded Round 30 release build")
    project = base / "app"
    (project / "dist").mkdir(parents=True)
    file = "dist/old.txt"
    (project / file).write_text("initial text")
    env = dict(HOME=str(base), PATH=os.environ["PATH"], CODE_COMPANION_CONFIG_DIR=str(base / "private"))

    def cli(binary, *args, refused=False):
        proc = subprocess.run([binary, *args, "--root", project], cwd=base, env=env,
                              capture_output=True, stdin=subprocess.DEVNULL, timeout=15)
        if refused and proc.returncode == 0:
            raise AssertionError("Linked with missing capture evidence")
        if not refused and proc.returncode != 0:
            raise ValueError(proc.stderr)
        if not refused:
            return json.loads(proc.stdout)

    task = cli(prior, "task", "start", "--file", file)["task"]
    trial = cli(prior, "trial", "create", "--output", file)["capture"]["id"]
    old_status = cli(lab.BINARY, "task", "status", task)
    trial_status = cli(lab.BINARY, "trial", "status", trial)
    if old_status["link"] is not None or trial_status["source_now"] != "same_selected_state":
        raise ValueError("Older records were misinterpreted")
    new_task = cli(lab.BINARY, "task", "start", "--file", file)["task"]
    new_trial = cli(lab.BINARY, "trial", "create", "--output", file)["capture"]["id"]
    for left, right in [(task, trial), (new_task, trial), (task, new_trial)]:
        cli(lab.BINARY, "task", "link", left, "--revision", "1", "--trial", right,
            "--trial-revision", "1", refused=True)
        if cli(lab.BINARY, "task", "status", left)["link"] is not None:
            raise ValueError("Unexpected association")
    if (project / file).read_text() != "initial text":
        raise ValueError("Changed original")
    print(json.dumps(dict(prior=expected, current=lab.digest(lab.BINARY), readable=2,
                          incomplete_pairs_refused=3, original_preserved=True), indent=2))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        run(Path(temp), Path(sys.argv[1]).resolve())
