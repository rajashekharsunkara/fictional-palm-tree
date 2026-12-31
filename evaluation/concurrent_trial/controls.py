"""Verify every deliberately faulty binary fails for the intended reason."""
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def run(folder, mode, site, expected, label="unsafe outcomes"):
    script = ["late.py"] if site == "late" else ["races.py", site]
    result = subprocess.run([sys.executable, "-B", *script], cwd=HERE, capture_output=True,
                            env=dict(os.environ, STAGE1_BIN=str(folder / mode)), text=True)
    if result.returncode != 1 or not result.stderr.rstrip().endswith(f"AssertionError: {expected} {label}"):
        raise AssertionError((mode, site, result.stderr, result.stdout))
    data = json.loads(result.stdout)
    rows = data["cases"]
    if site == "late":
        lost = [r for r in rows if not r["refused"] and r["link"] == "matched_start"
                and r["history"] == "observed" and not r["journal_unchanged"]]
    else:
        lost = [r for r in rows if r["scenario"] != "kill" and r["ledger"] == "allowed"
                and not r["error"] and not r["journal_unchanged"]]
    if len(lost) != expected or not all(r["owner_intact" if site != "late" else "original_intact"] for r in rows):
        raise AssertionError((mode, site, rows))
    return dict(mode=mode, site=site, failed_as_expected=len(lost), binary=data["binary"], cases=rows)


if __name__ == "__main__":
    binaries = Path(sys.argv[1]).resolve()
    print(json.dumps([
        run(binaries, "before", "before", 6),
        run(binaries, "unverified", "detach", 9),
        run(binaries, "unverified", "publish", 3),
        run(binaries, "overwrite", "publish", 9),
        run(binaries, "unobserved", "late", 6, "unsafe recoveries"),
    ], indent=2))
