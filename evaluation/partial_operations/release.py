"""Production binaries, ordinary projects, real filesystem failures and command exit."""
import json

from operations import (KEY, WRITE, UNDO, digest, exercise, lab, logs, read, receive,
                        records, send, start)


def check(t, case):
    start(t)
    command = case.startswith("command")
    if command:
        (t.project / "test_change.py").write_text(
            "from pathlib import Path\n\ndef test_edit():\n"
            f"    Path('target.txt').write_text({lab.AFTER!r})\n"
            + ("    assert False, 'intentional after write'\n" if case == "command-exit" else ""))
    state = t.project / ".code-companion"
    journal = state / "undo_journal.json"
    ledger = state / "logs/activity.jsonl"
    with t.ordinary() as client:
        if case == "ledger":
            ledger.parent.mkdir(exist_ok=True)
            ledger.mkdir()
        if case.endswith("journal"):
            journal.mkdir()
        if command:
            send(client, "run_command", {"command": "pytest -q test_change.py"})
        else:
            send(client, WRITE, {"file_path": t.target.name, "content": lab.AFTER})
        response = receive(t, client)
    t.assertEqual(read(t.target), lab.AFTER, response)
    t.assertTrue(response["isError"], "success despite partial effects")
    t.assertEqual(response.get("_meta", {}).get(KEY), "partial")
    text = response["content"][0]["text"]
    t.assertTrue(text.startswith("Partial operation."), text)
    if case == "command-exit":
        t.assertIn("intentional after write", text)
        t.assertIn("Exit Code: 1", text)
    if case == "ledger":
        t.assertNotIn("Success:", text)
        ledger.rmdir()
        t.assertFalse(logs(t.project))
    else:
        entry, = logs(t.project)
        t.assertEqual(entry["status"], "error")
        change, = [f for f in entry["files_written"] if f["path"] == t.target.name]
        t.assertEqual(change["before_sha256"], digest(lab.BEFORE))
        t.assertEqual(change["after_sha256"], digest(lab.AFTER))
    call, = t.status()["calls"]
    t.assertEqual(call["completion"], "unknown" if case == "ledger" else "partial")
    if case.endswith("journal"):
        journal.rmdir()
        t.assertFalse(records(t.project))
    with t.ordinary() as restarted:
        _, failed = restarted.call_tool(UNDO, {"file_path": t.target.name})
    t.assertEqual(failed, case.endswith("journal"))
    t.assertEqual(read(t.target), lab.AFTER if failed else lab.BEFORE)
    return dict(case=case, reply="partial", status=call["completion"], undo_after_restart=not failed)


if __name__ == "__main__":
    passed, failed = [], []
    for case in ("journal", "ledger", "command-journal", "command-exit"):
        try:
            passed.append(exercise(check, case))
        except AssertionError as exc:
            failed.append(dict(case=case, assertion=str(exc)[:200]))
    print(json.dumps(dict(binary=lab.digest(lab.BINARY), passed=passed, failed=failed), indent=2))
    if failed:
        raise AssertionError(f"{len(failed)} inaccurate results")
