"""Linux ordinary workspace races, driven over real stdio in disposable projects."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cancellation"))
from windows import Link, lab, logs, records, revise, send, start, until

OTHER = "independent owner change\n"
WRITE = "write_file"
UNDO = "undo_last_edit"
ROUTES = ("write", "replace", "undo", "restart", "delete", "remove")
REOPEN = ("restart", "remove")
CREATED = ("delete", "remove")


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest() if text is not None else None


def read(file):
    return file.read_text() if file.exists() else None


def receive(t, client):
    response = json.loads(client._lines.get(timeout=15))
    t.assertEqual(response["id"], 90)
    t.assertIn("result", response)
    return response["result"]


def put(t, client, file, content):
    reply = client.call_tool(WRITE, dict(file_path=file.name, content=content))
    t.assertFalse(reply[1], reply)
    t.assertEqual(read(file), content)


def independent(handle):
    handle.seek(0)
    handle.write(OTHER.encode())
    handle.truncate()
    os.fsync(handle.fileno())
    handle.seek(0)
    if handle.read() != OTHER.encode():
        raise AssertionError("independent save did not reach the open file")


def args_for(route, file):
    args = {"file_path": file.name}
    if route == "write":
        return WRITE, dict(args, content=lab.AFTER)
    if route == "replace":
        return "replace_lines", dict(args, start_line=1, end_line=1, replacement_content=lab.AFTER)
    return UNDO, args


def inspect(t, index, file, tool, reply):
    status = t.status()
    t.assertFalse(status["authority_granted"] or status["verified_behavior"])
    t.assertEqual(status["authorship"], "unknown")
    t.assertEqual(status["unresolved"], 0)
    calls = status["calls"]
    rows = logs(t.project)
    t.assertEqual(len(calls), len(rows))
    t.assertTrue(all(c["ledger_matched"] for c in calls))
    call = calls[index]
    op = call["operation"]
    end = op["outcome"]
    t.assertEqual((op["tool"], op["revision"], end["finish_revision"]), (tool, 1, 3))
    t.assertEqual(end["after"], digest(read(t.target)))
    entry, = [r for r in rows if r["entry_hash"] == end["ledger_hash"]]
    t.assertEqual((entry["tool"], entry["session_id"], entry["status"]),
                  (tool, op["session"], end["status"]))
    t.assertEqual(bool(reply.get("isError")), entry["status"] != "allowed")
    writes = entry["files_written"]
    t.assertTrue(all(w["path"] == file.name for w in writes))
    return dict(refused=bool(reply.get("isError")), receipts=len(writes),
                receipt_matches_disk=all(w["after_sha256"] == digest(read(file)) for w in writes),
                overlaps=call["overlaps"], revision=op["revision"], finished=end["finish_revision"],
                ledger_matched=call["ledger_matched"])


def run(t, route, when):
    start(t)
    file = t.project / "new.txt" if route in CREATED else t.target
    tool, args = args_for(route, file)
    if route in REOPEN:
        with t.ordinary() as initial:
            put(t, initial, file, lab.AFTER)
    if when == "before":
        t.env["TRIAL_PROBE"] = str(t.base)
    with t.ordinary() as c:
        if route in ("undo", "delete"):
            put(t, c, file, lab.AFTER)
        seen = read(file)
        journal = records(t.project)
        index = len(t.status()["calls"])
        t.assertEqual(seen, lab.AFTER if tool == UNDO else lab.BEFORE)
        path = t.project / ".code-companion/logs/activity.jsonl.lock"
        with file.open("r+b", buffering=0) as writer, path.open("ab") as lock:
            if when == "before":
                (t.base / "armed").touch()
            else:
                fcntl.flock(lock, fcntl.LOCK_EX)
            send(c, tool, args)
            if when == "before":
                entered = t.base / "entered"
                until(lambda: entered.exists() and entered.read_text() == route)
                t.assertEqual(read(file), seen)
            else:
                lab.wait_for_lock(lock, c._proc)
                t.assertEqual(read(file), None if route in CREATED else
                              lab.BEFORE if tool == UNDO else lab.AFTER)
            try:
                revise(t)
                t.assertEqual(t.status()["unresolved"], 1)
                if when == "after-path":
                    file.write_text(OTHER)
                else:
                    independent(writer)
                if when != "after-handle":
                    t.assertEqual(read(file), OTHER)
            finally:
                if when == "before":
                    (t.base / "resume").touch()
                else:
                    fcntl.flock(lock, fcntl.LOCK_UN)
            reply = receive(t, c)
            handle_retained = os.fstat(writer.fileno()).st_nlink > 0
    result = inspect(t, index, file, tool, reply)
    live = read(file)
    entries = records(t.project)
    result.update(route=route, timing=when, preserved=live == OTHER,
                  writer_linked=handle_retained, journal_unchanged=entries == journal,
                  pending=sum(not r["undone"] for r in entries))
    # Actual recovery via the public API after restart. Only synthetic files.
    with t.ordinary() as next_client:
        _, error = next_client.call_tool(UNDO, {"file_path": file.name})
    result.update(recovery_refused=error, survives_recovery=read(file) == OTHER)
    t.assertTrue(all(c["ledger_matched"] for c in t.status()["calls"]))
    return result


def exercise(fn, *args):
    t = Link()
    try:
        return fn(t, *args)
    finally:
        t.doCleanups()


if __name__ == "__main__":
    mode = sys.argv[1]
    timings = {"probe": ["before"], "release": ["after-handle", "after-path"]}[mode]
    rows = [exercise(run, route, when) for when in timings for route in ROUTES]
    print(json.dumps(dict(binary=lab.digest(lab.BINARY), cases=rows), indent=2), flush=True)
    unsafe = [r for r in rows if not (r["preserved"] and r["survives_recovery"]
              and (r["timing"] != "before" or (r["refused"] and r["journal_unchanged"]
                                                and not r["receipts"])))]
    if unsafe:
        raise AssertionError(f"{len(unsafe)} unsafe concurrent changes")
