"""Independent writers against the Round 39 lease guard. Disposable Linux fixtures only.

Six routes by three timings. `handle`: an editor already holds the file open for
writing. `open-at-pause`: an editor opens it between the final check and the move,
then saves after the server replies. `after-path`: a save through the path after
publication. Success keeps the independent bytes visible at the original path.
"""
import json
from pathlib import Path
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "concurrent_workspace"))
from races import (CREATED, OTHER, REOPEN, ROUTES, UNDO, args_for, exercise,
                   independent, lab, put, read, receive, records)
from windows import logs, send, start, until

TIMINGS = ("handle", "open-at-pause", "after-path")


def schedule(t, route, timing):
    start(t)
    file = t.project / "new.txt" if route in CREATED else t.target
    tool, args = args_for(route, file)
    if route in REOPEN:
        with t.ordinary() as initial:
            put(t, initial, file, lab.AFTER)
    t.env["TRIAL_PROBE"] = str(t.base)
    late = None
    with t.ordinary() as client:
        if route in ("undo", "delete"):
            put(t, client, file, lab.AFTER)
        seen = read(file)
        journal = records(t.project)
        index = len(logs(t.project))
        inode = file.stat().st_ino
        retained = t.base / "retained"
        archived = sorted(p.name for p in retained.iterdir()) if retained.exists() else []
        if timing == "handle":
            with file.open("r+b", buffering=0) as writer:
                send(client, tool, args)
                reply = receive(t, client)
                t.assertEqual(read(file), seen, "refusal changed the file")
                independent(writer)
        else:
            point = "installed" if timing == "after-path" else route
            (t.base / "armed").write_text(point)
            send(client, tool, args)
            entered = t.base / "entered"
            until(lambda: entered.exists() and entered.read_text() == point)
            go = threading.Event()

            def open_late():
                with file.open("r+b", buffering=0) as writer:
                    go.wait(15)
                    independent(writer)

            if timing == "open-at-pause":
                late = threading.Thread(target=open_late)
                late.start()
                time.sleep(0.3)
            else:
                file.write_text(OTHER)
            (t.base / "resume").touch()
            reply = receive(t, client)
            if late:
                go.set()
                late.join(15)
                t.assertFalse(late.is_alive(), "late writer never finished")
    del t.env["TRIAL_PROBE"]

    t.assertEqual(read(file), OTHER, "independent save lost")
    refused = bool(reply.get("isError"))
    if timing != "after-path":
        t.assertTrue(refused, "unsafe operation accepted")
        t.assertIn("Refused", reply["content"][0]["text"])
        entry = logs(t.project)[index]
        t.assertEqual(entry["files_written"], [], "refusal recorded a write")
        t.assertNotEqual(entry["status"], "allowed")
        t.assertEqual(records(t.project), journal, "refusal changed the undo journal")
        t.assertEqual(file.stat().st_ino, inode, "original inode was replaced")
        now = sorted(p.name for p in retained.iterdir()) if retained.exists() else []
        t.assertEqual(now, archived, "refusal left an archive")
    with t.ordinary() as next_client:
        next_client.call_tool(UNDO, {"file_path": file.name})
    t.assertEqual(read(file), OTHER, "recovery overwrote the independent save")
    return dict(route=route, timing=timing, refused=refused, preserved=True,
                survives_recovery=True)


if __name__ == "__main__":
    passed, failed = [], []
    for timing in TIMINGS:
        for route in ROUTES:
            try:
                passed.append(exercise(schedule, route, timing))
            except AssertionError as exc:
                failed.append(dict(route=route, timing=timing, assertion=str(exc)[:200]))
    print(json.dumps(dict(binary=lab.digest(lab.BINARY), passed=passed, failed=failed), indent=2))
    if failed:
        raise AssertionError(f"{len(failed)} failed schedules")
