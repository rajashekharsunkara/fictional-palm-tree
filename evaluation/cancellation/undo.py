"""Cancel before undo validation or once the undo has reached the ledger."""
import fcntl
import json

from windows import Link, cancel, lab, logs, records, revise, send, start


def run(t, trial, restart, boundary):
    start(t)
    x = t.trial
    if trial:
        x.create()
    root, file = (x.work, x.file) if trial else (t.project, t.target)
    connect = x.client if trial else t.ordinary
    args = {"file_path": file.name}
    edit = dict(args, content=lab.AFTER)
    if restart:
        with connect() as initial:
            t.assertFalse(initial.call_tool("write_file", edit)[1])
    before = boundary == "before"
    lock = root / ".code-companion" / ("undo_journal.json.lock" if before else "logs/activity.jsonl.lock")
    with connect() as c:
        if not restart:
            t.assertFalse(c.call_tool("write_file", edit)[1])
        t.assertEqual(file.read_text(), lab.AFTER)
        t.assertFalse(records(root)[0]["undone"])
        with lock.open("ab") as barrier:
            fcntl.flock(barrier, fcntl.LOCK_EX)
            send(c, "undo_last_edit", args)
            lab.wait_for_lock(barrier, c._proc)
            t.assertEqual(file.read_text(), lab.AFTER if before else lab.BEFORE)
            if not trial:
                revise(t)
            cancel(c)
            fcntl.flock(barrier, fcntl.LOCK_UN)
        c._proc.stdin.close()
        t.assertEqual(c._proc.wait(timeout=10), 0)
        t.assertIsNone(c._lines.get(timeout=5))
    if trial:
        x.cli("goal", x.id, "--clear")
        report = x.status()
        first, undo = report["operations"]
        t.assertEqual(x.output.read_text(), lab.BEFORE)
    else:
        report = t.status()
        first, undo = [r["operation"] for r in report["calls"]]
    t.assertEqual(first["session"] != undo["session"], restart)
    t.assertEqual(undo["revision"], 1)
    t.assertNotEqual(first["id"], undo["id"])
    end = undo["outcome"]
    t.assertEqual(end["after"], lab.digest(file))
    t.assertEqual(report["delivery"], "unknown")
    entry = logs(root)[-1]
    t.assertEqual(entry["tool"], "undo_last_edit")
    t.assertEqual((entry["entry_hash"], entry["status"]), (end["ledger_hash"], end["status"]))
    t.assertIn(file.read_text(), (lab.BEFORE, lab.AFTER))
    undone = file.read_text() == lab.BEFORE
    t.assertEqual(records(root)[0]["undone"], undone)
    t.assertEqual(len(entry["files_written"]), int(undone))
    return dict(trial=trial, restart=restart, boundary=boundary, undone=undone,
                cancelled=end.get("cancellation_observed"), finish=end.get("finish_revision"),
                status=end["status"], history=report.get("history"), matched=True)


if __name__ == "__main__":
    rows = []
    # Ordinary in-memory undo has no journal lookup before its effect.
    for trial, restart in [(True, False), (True, True), (False, True), (False, False)]:
        boundaries = ["before", "after"] if trial or restart else ["after"]
        for boundary in boundaries:
            fixture = Link()
            try:
                rows.append(run(fixture, trial, restart, boundary))
            finally:
                fixture.doCleanups()
    print(json.dumps({"binary": lab.digest(lab.BINARY), "undo": rows}, indent=2), flush=True)
    bad = [r for r in rows if r["undone"] != (r["boundary"] == "after")
           or r["cancelled"] is not True or r["finish"] != (1 if r["trial"] else 3)
           or r["status"] != ("allowed" if r["boundary"] == "after" else "error")
           or (r["trial"] and r["history"] != "incomplete")]
    if bad:
        raise AssertionError(f"{len(bad)} unsafe or unrecorded undos")
