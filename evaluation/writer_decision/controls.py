"""Negative controls for Round 40: faulty builds must fail schedules.py by exact assertions."""
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
folder = Path(sys.argv[1]).resolve()

EXPECTED = {
    # Opening the leased file in place for writing conflicts with our own read lease.
    # On handle/mmap-write, undo and restart fail on their setup write to existing src/module.py
    # (2 + 2 = 4), while open-at-pause, atomic-rename, and after-path all fail (6 + 6 + 6 = 18).
    "self-break": {
        ("handle", "Self-break conflict"): 2,
        ("mmap-write", "Self-break conflict"): 2,
        ("open-at-pause", "Self-break conflict"): 6,
        ("atomic-rename", "Self-break conflict"): 6,
        ("after-path", "Self-break conflict"): 6,
    },
    # Removing F_SETLEASE leaves open handles, closed-fd mmaps, and mid-op opens unprotected,
    # while atomic-rename is still caught independently by the post-move inode identity check.
    "no-lease": {
        ("handle", "refusal changed the file"): 6,
        ("mmap-write", "refusal changed the file"): 6,
        ("open-at-pause", "independent save lost"): 6,
    },
    # Skipping F_GETLEASE break checks keeps acquisition refusals (handle, mmap-write)
    # but loses all six mid-operation opens into the unlinked displaced inode.
    "no-break-check": {
        ("open-at-pause", "independent save lost"): 6,
    },
}


def run_control(mode, expected):
    proc = subprocess.run(
        [sys.executable, "-B", str(HERE / "schedules.py")],
        text=True,
        capture_output=True,
        env=dict(os.environ, STAGE1_BIN=str(folder / mode), TRIAL_TEST_WORKERS="4"),
    )
    (folder / f"schedules-{mode}.json").write_text(proc.stdout)
    total = sum(expected.values())
    if proc.returncode != 1 or not proc.stderr.rstrip().endswith(f"AssertionError: {total} failed schedules"):
        raise AssertionError((mode, proc.returncode, proc.stderr[-1200:]))
    report = json.loads(proc.stdout)
    if len(report["passed"]) + len(report["failed"]) != 30:
        raise AssertionError(f"missing schedules for {mode}")
    seen = Counter()
    for item in report["failed"]:
        reason = next(
            (sig for (timing, sig) in expected if timing == item["timing"] and sig in item["assertion"]),
            None,
        )
        if reason is None:
            raise AssertionError((mode, item))
        seen[(item["timing"], reason)] += 1
    if seen != Counter(expected):
        raise AssertionError((mode, seen, expected))
    return {
        "binary": report["binary"],
        "exit": proc.returncode,
        "passed": len(report["passed"]),
        "failed": len(report["failed"]),
        "detected": {f"{t}: {sig}": n for (t, sig), n in seen.items()},
    }


def main():
    print(json.dumps({mode: run_control(mode, exp) for mode, exp in EXPECTED.items()}, indent=2))


if __name__ == "__main__":
    main()
