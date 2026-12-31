"""Check every failure signature. Never treat a crash as a negative control."""
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
folder = Path(sys.argv[1]).resolve()


def run(mode, expected):
    result = subprocess.run([sys.executable, "-B", here / "operations.py"], text=True,
                            capture_output=True, env=dict(os.environ, STAGE1_BIN=str(folder / mode)))
    (folder / f"{mode}.json").write_text(result.stdout)
    if result.returncode != 1 or not result.stderr.rstrip().endswith(
            f"AssertionError: {sum(expected.values())} failed outcomes"):
        raise AssertionError(result.stderr[-900:])
    report = json.loads(result.stdout)
    outcomes = report["passed"] + report["failed"]
    if len({(item["route"], item["scenario"]) for item in outcomes}) != 36:
        raise AssertionError("Missing test")
    errors = Counter()
    for item in report["failed"]:
        if mode == "rollback-fault":
            if item["scenario"] != "compete" or "rollback replaced competitor" not in item["assertion"]:
                raise AssertionError(item)
            errors["competing path overwritten"] += 1
        else:
            receipt = item["scenario"] in ("installed", "drift")
            reason = "publication receipt count" if receipt else "creation bypassed incomplete archive"
            if reason not in item["assertion"]:
                raise AssertionError(item)
            errors[reason] += 1
    if errors != expected:
        raise AssertionError(errors)
    return dict(binary=report["binary"], exit=result.returncode, passed=len(report["passed"]),
                detected=errors)


if __name__ == "__main__":
    print(json.dumps({
        "disabled": run("disabled", {"publication receipt count": 12,
                                     "creation bypassed incomplete archive": 24}),
        "rollback": run("rollback-fault", {"competing path overwritten": 6})
    }, indent=2))
