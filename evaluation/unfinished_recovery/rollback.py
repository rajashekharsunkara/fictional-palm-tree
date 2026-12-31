"""Adverse boundary. Can a shared failure domain detect its own rollback?"""

import json
import sys
import os
from faults51 import w, barrier, kill, write, connect, snapshot


def exercise(t):
    w.start(t)
    state = t.project / ".code-companion"
    journal = state / "operations.json"
    lock = state / "operations.json.lock"
    with connect(t) as c:
        t.assertFalse(write(c, "seed.txt", "seed\n")[1])
    old = (journal.read_bytes(), lock.read_bytes())
    with connect(t) as c:
        barrier(t, c, t.target, "after", lambda: kill(c))
    pending = json.loads(journal.read_text())["records"][-1]
    t.assertEqual(pending["state"], "in_progress")
    t.target.write_text("later save\n")
    snap = snapshot(t.target)
    journal.write_bytes(old[0])
    lock.write_bytes(old[1])
    with connect(t) as c:
        _, err = write(c, "new.txt", "unwanted\n")
    t.assertEqual(snapshot(t.target), snap)
    return dict(
        binary=w.lab.digest(w.lab.BINARY),
        workers=int(os.environ["TRIAL_TEST_WORKERS"]),
        refused=err,
        new_write=(t.project / "new.txt").exists(),
        unfinished_found=any(
            r["operation_id"] == pending["operation_id"]
            for r in json.loads(journal.read_text())["records"]
        ),
        later_save_preserved=True,
    )


if __name__ == "__main__":
    t = w.Link()
    try:
        row = exercise(t)
        print(json.dumps(row))
        if not row["unfinished_found"] and (not row["refused"] or row["new_write"]):
            sys.exit("joint rollback undetected")
    finally:
        t.doCleanups()
