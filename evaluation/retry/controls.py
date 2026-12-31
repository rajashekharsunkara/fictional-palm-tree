"""Require real replay failures and distinguish them from test setup errors."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
folder = Path(sys.argv[1]).resolve()


def run(name, script, *args):
    binary = folder / name
    proc = subprocess.run([sys.executable, "-B", HERE / script, *args],
                          env=dict(os.environ, STAGE1_BIN=str(binary)),
                          text=True, capture_output=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    if (proc.returncode != 1 or digest not in proc.stdout):
        raise AssertionError((name, script, proc.returncode, proc.stderr[-1000:]))
    return proc, digest


def replays(name, mode):
    proc, digest = run(name, "lost.py", mode)
    data = json.loads(proc.stdout)
    if (not proc.stderr.rstrip().endswith("AssertionError: 5 unsafe retries")
            or data["binary"] != digest or len(data["cases"]) != 5
            or not all(item["reply_lost"] and item["new_session"] and item["first_preserved"]
                       and item["ledger"] == "allowed" and not item["no_writes"]
                       and not item["refused"] and not item["bytes_preserved"]
                       and not item["journal_preserved"] for item in data["cases"])):
        raise AssertionError((name, proc.stderr, data))
    return data


def regressions():
    proc, digest = run("faulty", "checks.py")
    failures = re.findall(r"^FAIL: (\w+) \(__main__\.(?:Guarded|Ordinary)\.", proc.stderr, re.M)
    passed = re.findall(r"^test_\w+ \(links\.Link\..* ... ok$", proc.stderr, re.M)
    errors = re.findall(r"^AssertionError: (.+)$", proc.stderr, re.M)
    if (len(set(failures)) != 12 or len(passed) != 12 or len(errors) != 12
            or "Ran 24 tests" not in proc.stderr or "FAILED (failures=12)" not in proc.stderr):
        raise AssertionError(proc.stderr)
    return dict(binary=digest, failures=dict(zip(failures, errors, strict=True)),
                link_cases_passed=len(passed))


if __name__ == "__main__":
    print(json.dumps(dict(before=replays("before", "prior"), disabled=replays("faulty", "guarded"),
                          regressions=regressions()), indent=2))
