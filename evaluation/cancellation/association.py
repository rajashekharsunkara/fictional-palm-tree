"""A matching file and valid ledger row alone cannot settle cancelled or stale work."""
import fcntl
import json
import os
import subprocess

from windows import Link, REQUEST, cancel, lab, logs, revise, send


def run(t, trial, event):
    t.setUp()
    t.env["TOKIO_WORKER_THREADS"] = os.environ.get("TRIAL_TEST_WORKERS", "4")
    t.start()
    x = t.trial
    root = x.work if trial else t.project
    args = lab.ARGS if trial else {"file_path": "build/" + lab.NAME}
    connect = x.client if trial else t.ordinary
    if event == "cancel":
        t.link()
    with connect() as c, (root / ".code-companion/logs/activity.jsonl.lock").open("ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        send(c, "view_file", args)
        lab.wait_for_lock(lock, c._proc)
        if event == "cancel":
            cancel(c)
        elif event == "revise":
            revise(t)
        fcntl.flock(lock, fcntl.LOCK_UN)
        if event != "cancel":
            reply = json.loads(c._lines.get(timeout=10))
            t.assertEqual(reply["id"], REQUEST)
            t.assertFalse(reply["result"].get("isError"))
        c._proc.stdin.close()
        t.assertEqual(c._proc.wait(timeout=10), 0)
        t.assertIsNone(c._lines.get(timeout=5))
    op = x.status()["operations"][0] if trial else t.status()["calls"][0]["operation"]
    row, = logs(root)
    t.assertEqual(op["outcome"]["ledger_hash"], row["entry_hash"])
    t.assertEqual(op["outcome"]["status"], "allowed")  # read completed before ledger contention
    t.assertEqual(op["before"], op["outcome"]["after"])
    t.assertEqual(op["revision"], 1)
    t.assertEqual(x.output.read_text(), lab.BEFORE)
    if event == "cancel":
        previous = t.status()["link"]["state"]
        revise(t)
    else:
        previous = None
    before = t.record.read_bytes()
    revision = t.status()["revision"]
    p = subprocess.run([lab.BINARY, "task", "link", t.id, "--root", t.project, "--trial", x.id,
                        "--revision", str(revision), "--trial-revision", "1"],
                       env=t.env, cwd=t.base, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
    if p.returncode:
        t.assertEqual(before, t.record.read_bytes())
        t.assertIn(b"history" if not trial else b"incomplete", p.stderr)
    else:
        t.assertEqual(t.status()["link"]["state"], "matched_start")
    return dict(trial=trial, event=event, existing=previous, linked=p.returncode == 0,
                cancelled=op["outcome"].get("cancellation_observed"),
                finish=op["outcome"].get("finish_revision"), file_unchanged=True, ledger_matched=True)


if __name__ == "__main__":
    rows = []
    for event, trial in [("cancel", True), ("cancel", False), ("revise", False),
                         ("clean", True), ("clean", False)]:
        fixture = Link()
        try:
            rows.append(run(fixture, trial, event))
        finally:
            fixture.doCleanups()
    print(json.dumps({"binary": lab.digest(lab.BINARY), "links": rows}, indent=2), flush=True)
    bad = [r for r in rows if r["linked"] != (r["event"] == "clean")
           or r["existing"] != ("unresolved" if r["event"] == "cancel" else None)
           or r["cancelled"] != (r["event"] == "cancel")
           or r["finish"] != (3 if r["event"] == "revise" else 1)]
    if bad:
        raise AssertionError(f"{len(bad)} unsafe or unrecorded associations")
