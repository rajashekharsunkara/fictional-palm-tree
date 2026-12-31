"""Disposable guest driver, run by init.py."""

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, "/evaluation/round42_review")
sys.path.insert(0, "/evaluation/protected_confirmation")
import identity
from audit import exercise, lab
from identity import require, child, WORKER
import registry


def under(uid, fn):
    left, right = os.pipe()

    def task():
        os.close(left)
        data = json.dumps(fn()).encode()
        require(len(data) < 4096, "pipe limit")
        os.write(right, data)

    pid = child(uid, task)
    os.close(right)
    data = os.read(left, 4096)
    os.close(left)
    require(os.waitpid(pid, 0)[1] == 0, "participant failed")
    return json.loads(data)


def main():
    require(os.getpid() == 1, "guest only")
    workers = int(Path("/etc/workers").read_text())
    os.environ["TRIAL_TEST_WORKERS"] = str(workers)
    os.chdir("/run")
    scope, changed = under(WORKER, lambda: exercise(identity.real_task))
    rows = identity.exercise_identities(scope, changed)
    require(len(rows) == 19 and sum("disabled" in x for x in rows) == 17, "prior cases")
    data = dict(
        workers=workers,
        binary=lab.digest(lab.BINARY),
        identities=rows,
        enrollment=registry.run(under),
        owner_proven=False,
        authority_granted=False,
    )
    print("LAB_RESULT " + json.dumps(data, separators=(",", ":")), flush=True)
