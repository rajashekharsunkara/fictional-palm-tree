"""Stop real isolated commands on either side of an effect, or let them finish late."""
import json
import time

from windows import Link, cancel, effect, lab, logs, records, revise, start, until
from switch import PROBE, enter


def run(t, event, boundary):
    start(t)
    # This is the same public pytest barrier used by the workspace-switch test.
    line = "    Path('target.txt').write_text('command result')"
    source = PROBE.replace(line, "")
    write = f"    Path('target.txt').write_text({lab.AFTER!r})"
    if boundary == "after":
        source = source.replace("    Path('ready')", write + "\n    Path('ready')")
    else:
        source += write + "\n"
    (t.project / "test_probe.py").write_text(source)
    with t.ordinary() as client:
        enter(client, t.project)
        active = t.status()["calls"][0]["operation"]
        t.assertIsNone(active["outcome"])
        t.assertEqual(t.target.read_text(), lab.AFTER if boundary == "after" else lab.BEFORE)
        revise(t)
        t.assertFalse(client.call_tool("get_current_workspace", {})[1])
        if event == "cancel":
            cancel(client)
            # Require a terminal observation before allowing the fixture to write again.
            # Release on failure too, so the baseline can show its real downstream effect.
            deadline = time.monotonic() + 3
            while not logs_for_command(t) and time.monotonic() < deadline:
                time.sleep(.01)
        stopped = bool(logs_for_command(t))
        (t.project / "resume").touch()
        until(lambda: len(logs_for_command(t)) == 1)
        if event == "finish":
            reply = json.loads(client._lines.get(timeout=10))
            t.assertEqual(reply["id"], 90)
            t.assertIn("1 passed", reply["result"]["content"][0]["text"])
            cancel(client)
        client._proc.stdin.close()
        t.assertEqual(client._proc.wait(timeout=10), 0)
        t.assertIsNone(client._lines.get(timeout=5))
    report = t.status()
    first, second = report["calls"]
    op = first["operation"]
    t.assertEqual(op["id"], active["id"])
    t.assertEqual((op["revision"], second["operation"]["revision"]), (1, 3))
    t.assertEqual(op["session"], second["operation"]["session"])
    t.assertNotEqual(op["id"], second["operation"]["id"])
    t.assertTrue(all(c["overlaps"] and c["ledger_matched"] for c in report["calls"]))
    t.assertLess(second["end"], first["end"])
    t.assertEqual(report["delivery"], "unknown")
    t.assertFalse(report["authority_granted"] or report["verified_behavior"])
    changed, journal, written, entries = effect(t, t.project, t.target, "run_command")
    row, = entries
    end = op["outcome"]
    t.assertEqual((row["entry_hash"], row["status"]), (end["ledger_hash"], end["status"]))
    t.assertEqual(end["after"], lab.digest(t.target))
    # A stopped process can leave real effects. Exercise recovery rather than
    # merely checking the presence of a journal row.
    with t.ordinary() as fresh:
        _, error = fresh.call_tool("undo_last_edit", {"file_path": "target.txt"})
        t.assertEqual(error, not changed)
    t.assertEqual(t.target.read_text(), lab.BEFORE)
    edits = [f for r in records(t.project) for f in r["files"] if f["path"] == "target.txt"]
    t.assertEqual([f["undone"] for f in edits], [True] if changed else [])
    again = t.status()["calls"]
    t.assertEqual(again[0]["operation"], op)
    t.assertEqual(again[-1]["operation"]["revision"], 3)
    t.assertNotEqual(again[-1]["operation"]["session"], op["session"])
    return dict(event=event, boundary=boundary, stopped_before_release=stopped, changed=changed,
                recovery="restored" if changed else "nothing to undo",
                journal=journal, written=written, status=end["status"], cancelled=end.get("cancellation_observed"),
                start=op["revision"], finish=end.get("finish_revision"), out_of_order=True)


def logs_for_command(t):
    return [r for r in logs(t.project) if r["tool"] == "run_command"]


def valid(row):
    stopped = row["event"] == "cancel"
    changed = row["boundary"] == "after" or not stopped
    return (row["stopped_before_release"] == row["cancelled"] == stopped and row["finish"] == 3
            and row["status"] == ("error" if stopped else "allowed")
            and row["changed"] == changed and row["journal"] == row["written"] == int(changed))


if __name__ == "__main__":
    rows = []
    for event in ("cancel", "finish"):
        for boundary in ("before", "after"):
            fixture = Link()
            try:
                rows.append(run(fixture, event, boundary))
            finally:
                fixture.doCleanups()
    print(json.dumps({"binary": lab.digest(lab.BINARY), "commands": rows}, indent=2), flush=True)
    failures = [r for r in rows if not valid(r)]
    if failures:
        raise AssertionError(f"{len(failures)} incorrect or unrecorded commands")
