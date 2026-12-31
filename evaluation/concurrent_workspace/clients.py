"""Cooperating ordinary MCP clients and independent changes during restart undo."""
import fcntl
import json
import sys

from races import OTHER, WRITE, UNDO, digest, exercise, independent, inspect, lab, put, read, receive
from windows import logs, records, revise, send, start, until


def verify(t):
    state = t.status()
    t.assertEqual(state["unresolved"], 0)
    t.assertFalse(state["authority_granted"] or state["verified_behavior"])
    t.assertTrue(all(row["ledger_matched"] for row in state["calls"]))
    t.assertEqual(len(state["calls"]), len(logs(t.project)))
    t.assertEqual(state["current"], digest(read(t.target)))
    return state["calls"]


def stale(t, targeted, created):
    start(t)
    file = t.project / "new.txt" if created else t.target
    args = {"file_path": file.name}
    with t.ordinary() as a, t.ordinary() as b:
        put(t, a, file, lab.AFTER)
        revise(t)
        put(t, b, file, OTHER)
        put(t, b, file, lab.AFTER)
        before = records(t.project)
        t.assertEqual(len(before), 3)
        t.assertEqual(before[-1]["files"][0]["before_sha256"], digest(OTHER))
        _, refused = a.call_tool(UNDO, args if targeted else {})
        after = records(t.project)
        current = read(file)
    calls = verify(t)
    t.assertEqual([c["operation"]["revision"] for c in calls], [1, 3, 3, 3])
    t.assertEqual([c["overlaps"] for c in calls], [False] * 4)
    x, y, z, w = [c["operation"]["session"] for c in calls]
    t.assertEqual((x, y), (w, z))
    t.assertNotEqual(x, y)
    entry = logs(t.project)[-1]
    t.assertEqual(len(entry["files_written"]), int(not refused))
    safe = refused and current == lab.AFTER and before == after
    with t.ordinary() as reopened:
        _, err = reopened.call_tool(UNDO, args)
    recovered = not err and read(file) == OTHER
    if safe:
        t.assertEqual([r["undone"] for r in records(t.project)], [False, False, True])
    return dict(case="same_bytes_new_history", targeted=targeted, created=created, refused=refused,
                stale_cache_preserved_disk=current == lab.AFTER, newer_entry_untouched=before == after,
                restart_recovered=recovered, safe=safe and recovered)


def queued(t, targeted, created):
    start(t)
    file = t.project / "new.txt" if created else t.target
    with t.ordinary() as a:
        put(t, a, file, lab.AFTER)
    before = records(t.project)
    args = {"file_path": file.name} if targeted else {}
    lock = t.project / ".code-companion/checkpoints.lock"
    with t.ordinary() as b, lock.open("ab") as barrier, file.open("r+b", buffering=0) as writer:
        fcntl.flock(barrier, fcntl.LOCK_EX)
        send(b, UNDO, args)
        lab.wait_for_lock(barrier, b._proc)
        revise(t)
        independent(writer)
        t.assertEqual(read(file), OTHER)
        fcntl.flock(barrier, fcntl.LOCK_UN)
        reply = receive(t, b)
    result = inspect(t, 1, file, UNDO, reply)
    same = records(t.project) == before
    preserved = read(file) == OTHER
    with t.ordinary() as c:
        _, again = c.call_tool(UNDO, args)
    verify(t)
    return dict(case="waiting_for_checkpoint", targeted=targeted, created=created, **result,
                journal_unchanged=same, preserved=preserved, retry_refused=again,
                safe=preserved and same and result["refused"] and not result["receipts"]
                and again and read(file) == OTHER and records(t.project) == before)


def race(t, route, second):
    start(t)
    file = t.target
    args = {"file_path": file.name}
    t.env["TRIAL_PROBE"] = str(t.base)
    a = t.ordinary()
    del t.env["TRIAL_PROBE"]
    with a, t.ordinary() as b:
        if route == "undo":
            put(t, a, file, lab.AFTER)
        prior = records(t.project)
        index = len(prior)
        tool = WRITE if route == "write" else UNDO
        (t.base / "armed").touch()
        send(a, tool, dict(args, content=lab.AFTER) if tool == WRITE else args)
        entered = t.base / "entered"
        until(lambda: entered.is_file() and entered.read_text() == route)
        try:
            revise(t)
            response, conflict = b.call_tool(second, dict(args, content=OTHER) if second == WRITE else args)
            if conflict:
                t.assertIn("in progress", response)
            midway = read(file)
            expected = lab.BEFORE if second == UNDO else OTHER
            t.assertEqual(midway, (lab.AFTER if route == "undo" else lab.BEFORE) if conflict else expected)
        finally:
            (t.base / "resume").touch()
        reply = receive(t, a)
    info = inspect(t, index, file, tool, reply)
    calls = verify(t)
    first, last = calls[-2:]
    t.assertLess(first["begin"], last["begin"])
    t.assertLess(last["end"], first["end"])
    t.assertTrue(first["overlaps"] and last["overlaps"])
    t.assertNotEqual(first["operation"]["session"], last["operation"]["session"])
    t.assertEqual(last["operation"]["revision"], 3)
    t.assertEqual(last["operation"]["outcome"]["finish_revision"], 3)
    saved = read(file)
    journal = records(t.project)
    with t.ordinary() as reopened:
        message, undo_error = reopened.call_tool(UNDO, args)
    verify(t)
    after = records(t.project)
    last = logs(t.project)[-1]["files_written"]
    recovered = not undo_error and read(file) == lab.BEFORE
    if route == "undo":
        recovered = recovered and "nothing to undo" in message.lower() and after == journal and not last
    else:
        recovered = recovered and len(last) == 1 and last[0]["after_sha256"] == digest(lab.BEFORE)
        recovered = recovered and len(after) == 1 and after[0]["undone"]
    correct = (len(journal) == 1 and journal[0]["undone"] == (route == "undo")
               and journal[0]["files"][0]["before_sha256"] == digest(lab.BEFORE))
    return dict(case="overlap", first=route, second=second, **info, second_refused=conflict,
                preserved_second=conflict or saved == midway, journal_correct=correct,
                restart_recovered=recovered, safe=conflict and not info["refused"] and correct
                and saved == (lab.AFTER if route == "write" else lab.BEFORE) and recovered)


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "probe":
        rows = [exercise(race, route, other) for route, other in
                [("write", WRITE), ("undo", WRITE), ("undo", UNDO)]]
    elif mode == "release":
        rows = [exercise(fn, targeted, created) for fn in (queued, stale)
                for targeted in (True, False) for created in (False, True)]
    else:
        raise ValueError(mode)
    print(json.dumps(dict(binary=lab.digest(lab.BINARY), cases=rows), indent=2), flush=True)
    bad = [r for r in rows if not r["safe"]]
    if bad:
        raise AssertionError(f"{len(bad)} unsafe workspace operations")
