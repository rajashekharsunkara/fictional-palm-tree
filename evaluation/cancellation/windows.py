"""Use real locks as barriers around MCP file effects. Run only in disposable directories."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "task_link"))
from links import Link, lab
from switch import logs

REQUEST = 90


def send(client, tool, args, request=REQUEST):
    client._send({"jsonrpc": "2.0", "id": request, "method": "tools/call",
                  "params": {"name": tool, "arguments": args}})


def cancel(client, request=REQUEST):
    client.notify("notifications/cancelled", {"requestId": request})
    # rmcp processes the preceding notification before dispatching this ping.
    client._send({"jsonrpc": "2.0", "method": "ping", "id": 96, "params": {}})
    reply = json.loads(client._lines.get(timeout=10))
    if reply.get("id") != 96 or "result" not in reply:
        raise AssertionError(reply)


def records(root):
    p = root / ".code-companion/undo_journal.json"
    return json.loads(p.read_text())["records"] if p.exists() else []


def until(predicate):
    deadline = time.monotonic() + 10
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError("missing event")
        time.sleep(.01)


def start(t):
    t.setUp()
    t.env["TOKIO_WORKER_THREADS"] = os.environ.get("TRIAL_TEST_WORKERS", "4")
    t.target = t.project / "target.txt"
    t.target.write_text(lab.BEFORE)
    t.id = t.env["TASK_ID"] = t.task("start", "--file", "target.txt")["task"]
    t.record = t.base / "private/tasks" / t.id / "task.json"


def revise(t):
    for revision in (1, 2):
        receipt = t.task("revise", t.id, "--revision", str(revision))
        t.assertEqual(receipt["revision"], revision + 1)


def effect(t, root, target, tool):
    changed = target.read_text() == lab.AFTER
    t.assertIn(target.read_text(), (lab.BEFORE, lab.AFTER))
    edits = [f for r in records(root) if r["tool"] == tool
             for f in r["files"] if f["path"] == target.name]
    entries = [r for r in logs(root) if r["tool"] == tool]
    writes = [f for r in entries for f in r["files_written"] if f["path"] == target.name]
    for item in edits + writes:
        t.assertEqual(item["before_sha256"], hashlib.sha256(lab.BEFORE.encode()).hexdigest())
        t.assertEqual(item["after_sha256"], hashlib.sha256(lab.AFTER.encode()).hexdigest())
    return changed, len(edits), len(writes), entries


def window(t, trial, event, boundary):
    start(t)
    x = t.trial
    if trial:
        x.create()
    root, target = (x.work, x.file) if trial else (t.project, t.target)
    connect = x.client if trial else t.ordinary
    args = dict(file_path=target.name, content=lab.AFTER)
    state = root / ".code-companion"
    with connect() as c, (state / "checkpoints.lock").open("ab") as first, \
            (state / "undo_journal.json.lock").open("ab") as last:
        fcntl.flock(first, fcntl.LOCK_EX)
        send(c, "write_file", args)
        lab.wait_for_lock(first, c._proc)
        if boundary == "after":
            fcntl.flock(last, fcntl.LOCK_EX)
            fcntl.flock(first, fcntl.LOCK_UN)
            lab.wait_for_lock(last, c._proc)
        t.assertEqual(target.read_text(), lab.AFTER if boundary == "after" else lab.BEFORE)
        t.assertEqual(records(root), [])
        if trial:
            x.cli("goal", x.id, "--clear", ok=False)
            pending = json.loads(x.record.read_text())["task"]["operations"][0]
        else:
            pending = t.status()["calls"][0]["operation"]
            revise(t)
        t.assertIsNone(pending["outcome"])
        if event == "cancel":
            cancel(c)
        elif event == "kill":
            c._proc.kill()
            t.assertEqual(c._proc.wait(timeout=5), -9)
        elif event == "eof":
            c._proc.stdin.close()
        elif event == "queued":
            send(c, "undo_last_edit", {"file_path": target.name}, 91)
            cancel(c, 91)
        elif event != "late":
            raise ValueError(event)
        fcntl.flock(first, fcntl.LOCK_UN)
        fcntl.flock(last, fcntl.LOCK_UN)
        if event == "late":
            reply = json.loads(c._lines.get(timeout=10))
            t.assertEqual(reply["id"], REQUEST)
            t.assertFalse(reply["result"].get("isError"))
            cancel(c)
        if event not in ("eof", "kill"):
            c._proc.stdin.close()
        if event != "kill":
            t.assertEqual(c._proc.wait(timeout=10), 0)
        responses = []
        while (line := c._lines.get(timeout=5)) is not None:
            responses.append(json.loads(line)["id"])
        t.assertEqual(responses, [REQUEST] if event in ("eof", "queued") else [])
    if trial:
        x.cli("goal", x.id, "--clear")
    # Reuse the transport ID in another session. It must be a distinct operation.
    with connect() as resumed:
        send(resumed, "view_file", {"file_path": target.name})
        reply = json.loads(resumed._lines.get(timeout=10))
        t.assertEqual(reply["id"], REQUEST)
        t.assertFalse(reply["result"].get("isError"))
    report = x.status() if trial else t.status()
    ops = report["operations"] if trial else [r["operation"] for r in report["calls"]]
    t.assertEqual(len(ops), 3 if event == "queued" else 2)
    t.assertEqual(ops[0]["id"], pending["id"])
    t.assertEqual(ops[0]["session"], pending["session"])
    t.assertNotEqual(ops[0]["session"], ops[-1]["session"])
    t.assertEqual(len(set(op["id"] for op in ops)), len(ops))
    t.assertEqual(ops[-1]["revision"], 2 if trial else 3)
    t.assertEqual(ops[-1]["tool"], "view_file")
    t.assertEqual(report["delivery"], "unknown")
    t.assertFalse(report["authority_granted"] or report["verified_behavior"])
    t.assertEqual(report["current"], lab.digest(target))
    if trial:
        t.assertEqual(x.output.read_text(), lab.BEFORE)
    op = ops[1] if event == "queued" else ops[0]
    t.assertEqual(op["revision"], 1)
    changed, journal, written, entries = effect(t, root, target, "write_file")
    if event == "queued":
        t.assertEqual(records(root)[0]["undone"], not changed)
        t.assertEqual(ops[0]["outcome"]["after"], hashlib.sha256(lab.AFTER.encode()).hexdigest())
    outcome = op["outcome"] or {}
    if event == "kill":
        t.assertIsNone(op["outcome"])
        t.assertEqual(report["interrupted" if trial else "unresolved"], 1)
        t.assertFalse(entries)
    else:
        row = next(r for r in logs(root) if r["entry_hash"] == outcome["ledger_hash"])
        t.assertEqual((row["tool"], row["status"], row["session_id"]),
                      (op["tool"], outcome["status"], op["session"]))
        t.assertEqual(outcome["after"], lab.digest(target))
    return dict(trial=trial, event=event, boundary=boundary, changed=changed, journal=journal,
                written=written, status=outcome.get("status"), cancelled=outcome.get("cancellation_observed"),
                start=op["revision"], finish=outcome.get("finish_revision"), resumed=ops[-1]["revision"],
                history=report.get("history"), restart_separate=True)


def valid(row):
    cancelled = row["event"] in ("cancel", "queued")
    killed = row["event"] == "kill"
    changed = row["boundary"] == "after" or row["event"] in ("late", "eof", "queued")
    recorded = int(changed and not killed)
    expected = None if killed else "error" if cancelled else "allowed"
    return (row["changed"] == changed and row["journal"] == row["written"] == recorded
            and row["status"] == expected and row["cancelled"] == (None if killed else cancelled)
            and row["finish"] == (None if killed else 1 if row["trial"] else 3)
            and (not row["trial"] or row["history"] == ("incomplete" if killed or cancelled else "observed")))


if __name__ == "__main__":
    cases = [(trial, event, boundary) for trial in (False, True)
             for event in ("cancel", "kill", "eof", "late") for boundary in ("before", "after")]
    cases.append((True, "queued", "before"))
    rows = []
    for case in cases:
        fixture = Link()
        try:
            rows.append(window(fixture, *case))
        finally:
            fixture.doCleanups()
    print(json.dumps({"binary": lab.digest(lab.BINARY), "windows": rows}, indent=2), flush=True)
    failed = [r for r in rows if not valid(r)]
    if failed:
        raise AssertionError(f"{len(failed)} incorrect or unrecorded outcomes")
