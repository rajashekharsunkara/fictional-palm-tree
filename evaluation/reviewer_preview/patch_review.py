"""Check independent application, then ordered pairs, without touching the working tree."""

from pathlib import Path
import subprocess
import json
import shutil
import tempfile

root = Path(__file__).resolve().parents[2]
patches = {
    lab: next((root / "evaluation" / lab / "evidence").glob("*.patch"))
    for lab in ("undo_binding", "provider_fixes", "stop_evidence", "scripted_replay")
}


def apply(directory, name, check):
    args = ["git", "apply", "-p2" if name == "undo_binding" else "-p1"]
    if check:
        args.append("--check")
    result = subprocess.run(
        [*args, str(patches[name])], cwd=directory, capture_output=True, text=True
    )
    if result.returncode and "patch does not apply" not in result.stderr:
        raise RuntimeError(result.stderr[:220])
    return sorted(
        {
            line.split(": ")[1]
            for line in result.stderr.splitlines()
            if line.endswith("patch does not apply")
        }
    )


def main():
    report = {}
    for first in patches:
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(root / "code-companion-rs" / "crates", Path(tmp) / "crates")
            if apply(tmp, first, False):
                raise AssertionError(first)
            report[first] = {
                second: apply(tmp, second, True)
                for second in patches
                if second != first
            }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
