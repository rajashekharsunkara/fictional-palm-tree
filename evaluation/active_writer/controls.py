"""Run the matrix against builds with one protection removed. Every signature must match exactly."""
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
folder = Path(sys.argv[1]).resolve()

EXPECTED = {
    # No lease at all: an open writer is never noticed and a later save lands in the displaced file.
    "unleased": {("handle", "refusal changed the file"): 6,
                 ("open-at-pause", "independent save lost"): 6},
    # Lease taken but never checked for a break: only the refusal at acquisition remains.
    "lease-nodetect": {("open-at-pause", "independent save lost"): 6},
}


def run(mode, expected):
    proc = subprocess.run([sys.executable, "-B", HERE / "matrix.py"], text=True, capture_output=True,
                          env=dict(os.environ, STAGE1_BIN=str(folder / mode)))
    (folder / f"matrix-{mode}.json").write_text(proc.stdout)
    total = sum(expected.values())
    if proc.returncode != 1 or not proc.stderr.rstrip().endswith(f"AssertionError: {total} failed schedules"):
        raise AssertionError((mode, proc.returncode, proc.stderr[-900:]))
    report = json.loads(proc.stdout)
    if len(report["passed"]) + len(report["failed"]) != 18:
        raise AssertionError("Missing schedule")
    seen = Counter()
    for item in report["failed"]:
        reason = next((r for (timing, r) in expected if timing == item["timing"] and r in item["assertion"]), None)
        if reason is None:
            raise AssertionError(item)
        seen[(item["timing"], reason)] += 1
    if seen != Counter(expected):
        raise AssertionError((mode, seen, expected))
    return dict(binary=report["binary"], exit=proc.returncode, passed=len(report["passed"]),
                detected={f"{t}: {r}": n for (t, r), n in seen.items()})


if __name__ == "__main__":
    print(json.dumps({mode: run(mode, exp) for mode, exp in EXPECTED.items()}, indent=2))
