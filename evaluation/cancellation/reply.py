"""Lose the reply after a durable finish, then inspect from a different revision."""
import json
import os
from pathlib import Path

from windows import Link, REQUEST, lab, logs, records, revise, send, start, until


def run(t, trial):
    start(t)
    x = t.trial
    if trial:
        x.create()
    root, target = (x.work, x.file) if trial else (t.project, t.target)
    connect = x.client if trial else t.ordinary
    t.env["TRIAL_PROBE"] = str(t.base)
    args = {"file_path": target.name}
    write = dict(args, content=lab.AFTER)
    with connect() as c:
        (t.base / "armed").touch()
        send(c, "write_file", write)
        entered = t.base / "entered"
        until(lambda: entered.is_file() and entered.read_text() == "recorded")
        t.assertEqual(target.read_text(), lab.AFTER)
        t.assertEqual(len(records(root)), 1)
        t.assertEqual(len(logs(root)), 1)
        if trial:
            completed = json.loads(x.record.read_text())["task"]["operations"][0]
        else:
            completed = t.status()["calls"][0]["operation"]
            revise(t)
        t.assertEqual(completed["outcome"]["finish_revision"], 1)
        c._proc.kill()
        t.assertEqual(c._proc.wait(timeout=5), -9)
        t.assertIsNone(c._lines.get(timeout=5))
    if trial:
        x.cli("goal", x.id, "--clear")
    del t.env["TRIAL_PROBE"]
    with connect() as resumed:
        send(resumed, "view_file", args)
        reply = json.loads(resumed._lines.get(timeout=10))
        t.assertEqual(reply["id"], REQUEST)
        t.assertIn(lab.AFTER.strip(), reply["result"]["content"][0]["text"])
        if trial:
            for attempt in [write, dict(args, content="different requested bytes")]:
                message, error = resumed.call_tool("write_file", attempt)
                t.assertTrue(error and "already changed" in message)
    state = x.status() if trial else t.status()
    ops = state["operations"] if trial else [call["operation"] for call in state["calls"]]
    t.assertEqual(state["delivery"], "unknown")
    t.assertFalse(state["verified_behavior"] or state["authority_granted"])
    t.assertEqual(ops[0]["id"], completed["id"])
    t.assertEqual(ops[0]["outcome"], completed["outcome"])
    t.assertEqual(ops[0]["revision"], 1)
    t.assertNotEqual(ops[0]["session"], ops[1]["session"])
    t.assertEqual(len(set(op["id"] for op in ops)), len(ops))
    t.assertEqual([op["revision"] for op in ops[1:]], [2] * 3 if trial else [3])
    if trial:
        t.assertEqual(ops[0]["arguments_sha256"], ops[2]["arguments_sha256"])
        t.assertNotEqual(ops[0]["arguments_sha256"], ops[3]["arguments_sha256"])
        t.assertEqual([op["outcome"]["status"] for op in ops[2:]], ["blocked", "blocked"])
        t.assertEqual(x.output.read_text(), lab.BEFORE)
    t.assertEqual(target.read_text(), lab.AFTER)
    t.assertEqual(len(records(root)), 1)
    t.assertEqual(sum(len(row["files_written"]) for row in logs(root)), 1)
    return dict(trial=trial, reply_received=False, durable_finish=True, first_revision=1,
                resumed=state["revision"], delivery=state["delivery"], journal_entries=1,
                repeated_trial_writes_blocked=2 if trial else 0)


if __name__ == "__main__":
    rows = []
    for mode in (False, True):
        fixture = Link()
        try:
            rows.append(run(fixture, mode))
        finally:
            fixture.doCleanups()
    print(json.dumps({"binary": lab.digest(Path(os.environ["STAGE1_BIN"])), "lost": rows}, indent=2))
