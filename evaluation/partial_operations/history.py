"""Break real journal acknowledgement after validation, on each undo path."""
import json

from operations import (KEY, CREATED, REOPEN, WRITE, UNDO, digest, exercise, lab,
                        logs, put, read, receive, records, send, start, until)


def test(t, route):
    start(t)
    file = t.project / "new.txt" if route in CREATED else t.target
    journal = t.project / ".code-companion/undo_journal.json"
    if route in REOPEN:
        with t.ordinary() as initial:
            put(t, initial, file, lab.AFTER)
    t.env["TRIAL_PROBE"] = str(t.base)
    with t.ordinary() as client:
        if route not in REOPEN:
            put(t, client, file, lab.AFTER)
        original = records(t.project)
        (t.base / "armed").write_text("installed")
        send(client, UNDO, {"file_path": file.name})
        entered = t.base / "entered"
        try:
            until(lambda: entered.exists() and entered.read_text() == "installed")
            journal.rename(t.base / "saved")
            journal.mkdir()
        finally:
            (t.base / "resume").touch()
        result = receive(t, client)
    expected = None if route in CREATED else lab.BEFORE
    t.assertEqual(read(file), expected)
    t.assertTrue(result["isError"], "undo silently accepted a failed journal update")
    t.assertEqual(result["_meta"][KEY], "partial")
    t.assertIn("undo history", result["content"][0]["text"])
    first, last = logs(t.project)
    t.assertEqual((first["tool"], last["tool"], last["status"]), (WRITE, UNDO, "error"))
    change, = last["files_written"]
    t.assertEqual(change["path"], file.name)
    t.assertEqual((change["before_sha256"], change["after_sha256"]),
                  (digest(lab.AFTER), digest(expected)))
    journal.rmdir()
    (t.base / "saved").rename(journal)
    del t.env["TRIAL_PROBE"]
    with t.ordinary() as restarted:
        _, error = restarted.call_tool(UNDO, {"file_path": file.name})
        t.assertTrue(error)
    t.assertEqual(read(file), expected)
    t.assertEqual(records(t.project), original)
    t.assertEqual(logs(t.project)[-1]["files_written"], [])
    t.assertEqual(t.status()["calls"][1]["completion"], "partial")
    return dict(route=route, partial=True, pending_unchanged=True, replay_refused=True)


if __name__ == "__main__":
    passed, failed = [], []
    for route in ("undo", "delete", "restart", "remove"):
        try:
            passed.append(exercise(test, route))
        except AssertionError as exc:
            failed.append(dict(route=route, assertion=str(exc)[:220]))
    print(json.dumps(dict(binary=lab.digest(lab.BINARY), passed=passed, failed=failed), indent=2))
    if failed:
        raise AssertionError(f"{len(failed)} failed journal outcomes")
