"""Kill while blocked on finalizing a write with both an undo entry and an allowed ledger row."""

import json
import os
import sys
import fcntl

from faults51 import w, barrier, kill, snapshot


def run(t, save):
    w.start(t)
    state = t.project / ".code-companion"
    journal = state / "operations.json"
    with t.ordinary() as c, (state / "operations.json.lock").open("ab") as final:
        barrier(t, c, t.target, "after", lambda: fcntl.flock(final, fcntl.LOCK_EX))
        w.lab.wait_for_lock(final, c._proc)
        kill(c)
    t.assertEqual(len(w.records(t.project)), 1)
    rows = w.logs(t.project)
    t.assertEqual(len(rows), 1)
    t.assertEqual(rows[0]["status"], "allowed")
    op = json.loads(journal.read_text())["records"][0]
    t.assertEqual(op["state"], "in_progress")
    if save != "none":
        tmp = t.target.with_suffix(".independent")
        tmp.write_text(w.lab.AFTER if save == "equal" else "independent\n")
        tmp.replace(t.target)
    snap = snapshot(t.target)
    with t.ordinary() as c:
        t.assertFalse(c.call_tool("view_file", dict(file_path=t.target.name))[1])
        report = t.status()
        t.assertEqual(report["calls"][0]["completion"], "incomplete")
        t.assertIsNone(report["calls"][0]["operation"]["outcome"])
        t.assertEqual(report["calls"][0]["operation"]["id"], op["operation_id"])
        t.assertEqual(snapshot(t.target), snap)
        msg, err = c.call_tool("undo_last_edit", dict(file_path=t.target.name))
    t.assertEqual(json.loads(journal.read_text())["records"][0]["state"], "incomplete")
    return dict(
        save=save,
        completion="incomplete",
        ledger="allowed",
        undo_refused=err,
        explained="incomplete" in msg,
        unchanged=snapshot(t.target) == snap,
        still_pending=not w.records(t.project)[0]["undone"],
    )


if __name__ == "__main__":
    rows = []
    for save in ("none", "equal", "different"):
        t = w.Link()
        try:
            rows.append(run(t, save))
        finally:
            t.doCleanups()
    print(
        json.dumps(
            dict(
                binary=w.lab.digest(w.lab.BINARY),
                workers=int(os.environ["TRIAL_TEST_WORKERS"]),
                rows=rows,
            ),
            indent=2,
        )
    )
    if not all(
        r["undo_refused"] and r["explained"] and r["unchanged"] and r["still_pending"]
        for r in rows
    ):
        sys.exit("unsafe or unexplained undo")
