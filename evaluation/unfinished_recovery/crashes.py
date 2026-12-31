"""Crash six MCP servers, rotate with a seventh already attached, reopen at each boundary."""

from contextlib import ExitStack
import fcntl
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cancellation"))
import windows as w  # noqa: E402


def snapshot(p):
    st = p.stat()
    return (w.lab.digest(p), st.st_ino, st.st_mtime_ns, st.st_ctime_ns)


def barrier(t, c, path, boundary, action):
    state = t.project / ".code-companion"
    with (
        (state / "checkpoints.lock").open("ab") as first,
        (state / "undo_journal.json.lock").open("ab") as last,
    ):
        fcntl.flock(first, fcntl.LOCK_EX)
        w.send(c, "write_file", dict(file_path=path.name, content=w.lab.AFTER))
        w.lab.wait_for_lock(first, c._proc)
        if boundary == "after":
            fcntl.flock(last, fcntl.LOCK_EX)
            fcntl.flock(first, fcntl.LOCK_UN)
            w.lab.wait_for_lock(last, c._proc)
        t.assertEqual(
            path.read_text(), w.lab.AFTER if boundary == "after" else w.lab.BEFORE
        )
        action()


def crash(t, c, path, boundary, save):
    def kill():
        c._proc.kill()
        t.assertEqual(c._proc.wait(timeout=5), -9)

    barrier(t, c, path, boundary, kill)
    t.assertEqual(w.records(t.project), [])
    op = t.status()["calls"][0]["operation"]
    t.assertIsNone(op["outcome"])
    if save != "none":
        dest = path if save == "inplace" else path.with_suffix(".tmp")
        dest.write_text("independent later edit\n")
        if dest != path:
            dest.replace(path)
    return (t.id, path, op["id"], snapshot(path), boundary, save)


def run(t, kind):
    w.start(t)
    journal = t.project / ".code-companion/operations.json"
    rows = []
    with ExitStack() as stack:
        peer = stack.enter_context(w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env))
        pending = []
        for boundary in ("before", "after"):
            for save in ("none", "inplace", "replace"):
                path = t.project / f"{boundary}-{save}.txt"
                path.write_text(w.lab.BEFORE)
                t.id = t.env["TASK_ID"] = t.task("start", "--file", path.name)["task"]
                pending.append(
                    (t.id, stack.enter_context(t.ordinary()), path, boundary, save)
                )
        victims = []
        for t.id, c, path, boundary, save in pending:
            victims.append(crash(t, c, path, boundary, save))
        ids = {v[2] for v in victims}
        t.assertEqual(len(ids), 6)

        def retained(expected):
            if kind == "release":
                t.assertFalse(journal.exists())
            else:
                records = json.loads(journal.read_text())["records"]
                t.assertLessEqual(len(records), 500)
                found = {
                    r["operation_id"]: r for r in records if r["operation_id"] in ids
                }
                t.assertEqual(len(found), 6)
                for _, p, oid, *_ in victims:
                    t.assertEqual(found[oid]["state"], expected)
                    t.assertEqual(found[oid]["target_paths"], [p.name])
                    t.assertEqual(
                        found[oid]["interrupted_on_restart"], expected == "incomplete"
                    )

        retained("in_progress")
        for i in range(1, 502):
            value = f"other change {i}\n"
            _, err = peer.call_tool(
                "write_file", dict(file_path="churn.txt", content=value)
            )
            t.assertFalse(err)
            t.assertEqual((t.project / "churn.txt").read_text(), value)
            if i % 100 == 0:
                print(f"peer edits {i}", file=sys.stderr, flush=True)
            if i >= 499:
                retained("in_progress" if i == 499 else "incomplete")
                undo = w.records(t.project)
                t.assertEqual(len(undo), min(500, i))
                t.assertTrue(
                    all(f["path"] == "churn.txt" for rec in undo for f in rec["files"])
                )
                for tid, path, oid, snap, boundary, save in victims:
                    t.id = t.env["TASK_ID"] = tid
                    with t.ordinary() as resumed:
                        t.assertFalse(
                            resumed.call_tool("view_file", dict(file_path=path.name))[1]
                        )
                    report = t.status()
                    t.assertEqual(report["unresolved"], 1)
                    t.assertFalse(
                        report["authority_granted"] or report["verified_behavior"]
                    )
                    t.assertEqual(report["current"], snap[0])
                    t.assertEqual(len(report["calls"]), i - 497)
                    first = report["calls"][0]
                    t.assertEqual(first["operation"]["id"], oid)
                    t.assertIsNone(first["operation"]["outcome"])
                    t.assertFalse(first["ledger_matched"])
                    t.assertEqual(
                        first["completion"],
                        "unknown" if kind == "release" else "incomplete",
                    )
                    t.assertEqual(snapshot(path), snap)
                    rows.append(
                        dict(
                            later=i,
                            boundary=boundary,
                            save=save,
                            completion=first["completion"],
                            unchanged=True,
                        )
                    )
                retained("incomplete")
        with w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env) as reopened:
            for _, path, _, snap, *_ in victims:
                msg, err = reopened.call_tool(
                    "undo_last_edit", dict(file_path=path.name)
                )
                t.assertTrue(err)
                if kind != "release":
                    t.assertIn("incomplete", msg)
                t.assertEqual(snapshot(path), snap)
        retained("incomplete")
        t.assertEqual(
            len([r for r in w.logs(t.project) if r["tool"] == "write_file"]), 501
        )
    return rows


if __name__ == "__main__":
    fixture = w.Link()
    try:
        print(
            json.dumps(
                dict(
                    binary=w.lab.digest(w.lab.BINARY),
                    workers=int(os.environ["TRIAL_TEST_WORKERS"]),
                    kind=sys.argv[1],
                    rows=run(fixture, sys.argv[1]),
                ),
                indent=2,
            )
        )
    finally:
        fixture.doCleanups()
