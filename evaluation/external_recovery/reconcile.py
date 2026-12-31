"""A lab operator restores the exact withheld history. No production recovery path."""

import json
import os
import sys
from scenarios import w, write, connect, barrier, kill, outside, snapshot, run


def check(t, kind):
    w.start(t)
    state = t.project / ".code-companion"
    journal = state / "operations.json"
    lock = state / "operations.json.lock"
    head = outside(t)
    with connect(t) as c:
        t.assertFalse(write(c, "seed.txt", "seed\n")[1])
    seed = journal.read_bytes(), lock.read_bytes()
    with connect(t) as c:
        barrier(t, c, t.target, "after", lambda: kill(c))
    pending = journal.read_bytes(), lock.read_bytes()
    op = json.loads(pending[0])["records"][-1]
    t.assertEqual(op["state"], "in_progress")
    t.target.write_text("later independent save\n")
    snap = snapshot(t.target)
    saved = head.read_bytes() if head.exists() else None
    journal.write_bytes(seed[0])
    lock.write_bytes(seed[1])
    with connect(t) as stale:
        msg, err = write(stale, "blocked.txt", "blocked\n")
        if not err:
            return dict(
                refused_stale=False, independent_safe=snapshot(t.target) == snap
            )
        t.assertIn("unavailable", msg)
        t.assertIsNotNone(saved)
        # Simulate the separate operator returning the withheld bytes in two steps.
        index = 0 if kind == "journal_first" else 1
        pair = (journal, lock)
        pair[index].write_bytes(pending[index])
        with connect(t) as partial:
            t.assertTrue(write(partial, "half.txt", "blocked\n")[1])
        pair[1 - index].write_bytes(pending[1 - index])
        t.assertEqual(head.read_bytes(), saved)
        t.assertTrue(write(stale, "cached.txt", "blocked\n")[1])
    with connect(t) as fresh:
        records = json.loads(journal.read_text())["records"]
        recovered = [r for r in records if r["operation_id"] == op["operation_id"]]
        t.assertEqual(len(recovered), 1)
        t.assertEqual(recovered[0]["state"], "incomplete")
        t.assertTrue(recovered[0]["interrupted_on_restart"])
        t.assertFalse(write(fresh, "new.txt", "safe\n")[1])
        message, refused = fresh.call_tool(
            "undo_last_edit", dict(file_path=t.target.name)
        )
    with connect(t) as again:
        t.assertFalse(again.call_tool("view_file", {"file_path": t.target.name})[1])
    target_rows = [
        r
        for r in json.loads(journal.read_text())["records"]
        if r["operation_id"] == op["operation_id"]
    ]
    return dict(
        refused_stale=True,
        unrelated_work_resumed=(t.project / "new.txt").read_text() == "safe\n",
        no_unconfirmed_write=all(
            not (t.project / name).exists()
            for name in ("blocked.txt", "half.txt", "cached.txt")
        ),
        preserved_incomplete=target_rows == recovered,
        independent_safe=snapshot(t.target) == snap,
        stale_undo_refused=refused and "incomplete" in message,
        no_replay=not any(
            f["path"] == t.target.name
            for row in w.logs(t.project)
            for f in row["files_written"]
        ),
    )


if __name__ == "__main__":
    if not os.environ.get("STAGE1_BIN"):
        sys.exit("choose an explicit binary")
    run(["journal_first", "checksum_first"], check)
