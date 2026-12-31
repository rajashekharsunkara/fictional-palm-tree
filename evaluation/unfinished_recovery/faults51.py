"""Same strict oracle on both builds. Output contains only classifications and booleans."""

import json
import os
import sys

from crashes import barrier, snapshot, w


def connect(t):
    return w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env)


def kill(c):
    c._proc.kill()
    if c._proc.wait(timeout=5) != -9:
        raise AssertionError("kill did not reach the intended server")


def write(c, name, content):
    return c.call_tool("write_file", dict(file_path=name, content=content))


def finish(t, journal):
    saved = t.base / "saved"

    def unavailable():
        journal.rename(saved)
        journal.mkdir()

    with t.ordinary() as c:
        barrier(t, c, t.target, "after", unavailable)
        result = json.loads(c._lines.get(timeout=10))["result"]
    t.assertEqual(t.target.read_text(), w.lab.AFTER)
    journal.rmdir()
    saved.rename(journal)
    t.target.write_text("independent\n")
    snap = snapshot(t.target)
    with t.ordinary() as c:
        t.assertFalse(c.call_tool("view_file", {"file_path": t.target.name})[1])
    row = t.status()["calls"][0]
    meta = result.get("_meta", {})
    t.assertEqual(snapshot(t.target), snap)
    return dict(
        error=bool(result.get("isError")),
        partial=meta.get("code-companion/completion") == "partial",
        unrecoverable=meta.get("code-companion/recoverable") is False,
        visible="Effects uncertain" in result["content"][0]["text"],
        unresolved=row["completion"] == "incomplete"
        and row["operation"]["outcome"] is None,
        retained=json.loads(journal.read_text())["records"][0]["state"] == "incomplete",
    )


def check(t, case):
    w.start(t)
    state = t.project / ".code-companion"
    journal = state / "operations.json"
    lock = state / "operations.json.lock"
    sessions = state / "op_sessions"
    if case == "finish":
        return finish(t, journal)
    if case == "capacity":
        with connect(t) as c:
            for _ in range(499):
                t.assertTrue(
                    c.call_tool("undo_last_edit", {"file_path": t.target.name})[1]
                )
            t.assertEqual(len(json.loads(journal.read_text())["records"]), 499)
    else:
        with connect(t) as c:
            t.assertFalse(write(c, "seed.txt", "initial\n")[1])
            if case.startswith("same"):
                t.target.write_text("original\n")
                t.assertFalse(write(c, t.target.name, w.lab.BEFORE)[1])
    old = journal.read_bytes()
    with connect(t) as c:
        barrier(t, c, t.target, "after", lambda: kill(c))
    pending = journal.read_bytes()
    orphan = json.loads(pending)["records"][-1]
    t.assertEqual(orphan["state"], "in_progress")
    t.target.write_text(w.lab.BEFORE if case.startswith("same") else "independent\n")
    snap = snapshot(t.target)
    if case == "missing":
        journal.unlink()
    elif case == "empty":
        journal.write_bytes(b"")
    elif case == "object":
        journal.write_bytes(b"{}")
    elif case == "malformed":
        journal.write_bytes(b"{")
    elif case == "rollback":
        journal.write_bytes(old)
    elif case == "directory":
        journal.rename(t.base / "saved")
        journal.mkdir()
    elif case == "symlink":
        other = t.base / "outside"
        journal.rename(other)
        journal.symlink_to(other)
    elif case == "lost_lock":
        lock.unlink()
    elif case == "lost_liveness":
        (sessions / (orphan["session_id"] + ".lock")).unlink()
    elif case == "unavailable":
        sessions.rename(t.base / "saved")
        sessions.write_bytes(b"")
    elif case not in ("capacity", "same_file", "same_batch"):
        raise ValueError(case)
    with connect(t) as c:
        if case.startswith("same"):
            msg, err = c.call_tool(
                "undo_last_edit",
                {"file_path": t.target.name} if case == "same_file" else {},
            )
        else:
            msg, err = write(c, "new.txt", "unwanted\n")
        t.assertFalse(c.call_tool("view_file", {"file_path": t.target.name})[1])
    result = dict(
        refused=err,
        reported=any(
            word in msg.lower() for word in ("incomplete", "unavailable", "full")
        ),
        independent_safe=snapshot(t.target) == snap,
        no_new_write=not (t.project / "new.txt").exists(),
    )
    if case == "symlink":
        result["link_intact"] = journal.is_symlink() and other.read_bytes() == pending
    if case == "capacity":
        rows = json.loads(journal.read_text())["records"]
        result["retained"] = len(rows) == 500 and [r["operation_id"] for r in rows] == [
            r["operation_id"] for r in json.loads(pending)["records"]
        ]
        result["incomplete"] = rows[-1]["state"] == "incomplete"
    return result


if __name__ == "__main__":
    failed = 0
    for case in (
        "missing",
        "empty",
        "object",
        "malformed",
        "rollback",
        "directory",
        "symlink",
        "lost_lock",
        "lost_liveness",
        "unavailable",
        "finish",
        "same_file",
        "same_batch",
        "capacity",
    ):
        t = w.Link()
        try:
            observed = check(t, case)
            passed = all(observed.values())
            failed += int(not passed)
            print(
                json.dumps(
                    dict(
                        binary=w.lab.digest(w.lab.BINARY),
                        workers=int(os.environ["TRIAL_TEST_WORKERS"]),
                        case=case,
                        passed=passed,
                        checks=observed,
                    )
                ),
                flush=True,
            )
        finally:
            t.doCleanups()
    if failed:
        sys.exit(f"{failed} failed")
