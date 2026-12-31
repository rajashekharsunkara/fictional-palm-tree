"""Linux fixture. No replay. Check errors, observations, journal and private exports."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workspace_recovery"))
from recover import extracted
from races import (CREATED, OTHER, REOPEN, ROUTES, UNDO, WRITE, args_for, digest,
                   exercise, independent, lab, put, read, receive, records)
from windows import logs, revise, send, start, until

KEY = "code-companion/completion"


def operation(t, route, scenario):
    start(t)
    file = t.project / "new.txt" if route in CREATED else t.target
    tool, args = args_for(route, file)
    slot = int(route in ("undo", "restart"))
    proposed = None if route in CREATED else lab.BEFORE if tool == UNDO else lab.AFTER
    point = "detached" if scenario in ("rollback", "compete", "kill-before") else "installed"
    pause = "rollback" if scenario == "compete" else point
    killed = scenario.startswith("kill")
    if route in REOPEN:
        with t.ordinary() as initial:
            put(t, initial, file, lab.AFTER)
    t.env.update(TRIAL_PROBE=str(t.base), LAB_ROUTE=route)
    if not killed:
        t.env["LAB_ENOSPC"] = point
    with t.ordinary() as client:
        if route in ("undo", "delete"):
            put(t, client, file, lab.AFTER)
        before = read(file)
        t.assertEqual(before, lab.AFTER if tool == UNDO else lab.BEFORE)
        journal = records(t.project)
        index = len(logs(t.project))
        (t.base / "armed").write_text(pause)
        with file.open("r+b", buffering=0) as writer:
            send(client, tool, args)
            entered = t.base / "entered"
            try:
                until(lambda: entered.exists() and entered.read_text() == pause)
                t.assertEqual(read(file), proposed if point == "installed" else None)
                revise(t)
                if scenario == "compete":
                    with file.open("x") as other:
                        other.write(OTHER)
                if scenario == "drift":
                    file.write_text(OTHER)
                if killed:
                    client._proc.kill()
                    t.assertEqual(client._proc.wait(timeout=5), -9)
                    independent(writer)
            finally:
                (t.base / "resume").touch()
            if not killed:
                reply = receive(t, client)
                t.assertTrue(reply["isError"], reply)
                message = reply["content"][0]["text"]
                if scenario == "compete":
                    t.assertEqual(read(file), OTHER, "rollback replaced competitor")
                t.assertIn("os error 17" if scenario == "compete" else "os error 28", message)
    # Fresh process, no probe pause or injected failure.
    for key in ("TRIAL_PROBE", "LAB_ROUTE", "LAB_ENOSPC"):
        t.env.pop(key, None)
    live = read(file)
    expected = {"compete": OTHER, "drift": OTHER, "rollback": before,
                "kill-before": None}.get(scenario, proposed)
    t.assertEqual(live, expected)
    t.assertEqual(records(t.project), journal)
    status = t.status()
    t.assertFalse(status["verified_behavior"] or status["authority_granted"])
    t.assertEqual(status["authorship"], "unknown")
    t.assertEqual(status["unresolved"], int(killed))
    t.assertEqual(len(status["calls"]), index + 1)
    call = status["calls"][index]
    op = call["operation"]
    t.assertEqual((op["tool"], op["revision"]), (tool, 1))
    reported = point == "installed" and not killed
    completion = "partial" if reported else "unknown"
    entries = logs(t.project)
    t.assertEqual(len(entries), index + int(not killed))
    if killed:
        t.assertIsNone(op["outcome"])
        t.assertFalse(call["ledger_matched"])
        t.assertNotIn("recorded_writes", call)
    else:
        row = entries[index]
        t.assertTrue(call["ledger_matched"])
        t.assertEqual(op["outcome"]["ledger_hash"], row["entry_hash"])
        t.assertEqual(op["outcome"]["finish_revision"], 3)
        t.assertEqual(row["status"], "error")
        t.assertEqual(len(row["files_written"]), int(reported), "publication receipt count")
        t.assertEqual(call["recorded_writes"], int(reported))
        t.assertEqual(reply["_meta"][KEY], completion)
        if reported:
            change, = row["files_written"]
            t.assertEqual(change["path"], file.name)
            t.assertEqual(change["operation"], "partial_remove" if proposed is None else "partial_write")
            t.assertEqual(change["before_sha256"], digest(before))
            t.assertEqual(change["after_sha256"], digest(proposed))
            t.assertIn("retry", message)
    t.assertEqual(call["completion"], completion)
    # Cross-check the specific isolated fixture slot, never use it to infer authorship.
    archive = t.base / "retained" / str(slot)
    info = json.loads((archive / "info").read_text())
    t.assertEqual((info["name"], info["route"], info["before"], info["proposal"]),
                  (file.name, route, digest(before), digest(proposed)))
    t.assertFalse((archive / "done").exists())
    if scenario == "rollback":
        t.assertFalse((archive / "old").exists())
        t.assertEqual(file.stat().st_ino, info["identity"][1])
    else:
        saved = extracted(t, slot, OTHER if killed else before, complete=False)
        t.assertEqual(saved["changed"], killed)
    # Exercise the creation path even after interrupted removal.
    retry_path = t.project / "new.txt"
    moved = t.base / "owner-kept"
    if retry_path.exists():
        # Stow the independent file outside the workspace first. An existing
        # destination would let O_EXCL mask a missing archive check.
        retry_path.rename(moved)
        t.assertEqual(read(moved), live)
    t.assertFalse(retry_path.exists())
    with t.ordinary() as restarted:
        _, error = restarted.call_tool(WRITE, dict(file_path="new.txt", content="retry"))
        t.assertTrue(error, "creation bypassed incomplete archive")
    t.assertFalse(retry_path.exists())
    t.assertEqual(read(moved if moved.exists() else file), live)
    t.assertEqual(records(t.project), journal)
    t.assertEqual(logs(t.project)[-1]["files_written"], [])
    t.assertEqual(t.status()["calls"][index]["completion"], completion)
    if reported:
        log = t.project / ".code-companion/logs/activity.jsonl"
        log.rename(log.with_suffix(".saved"))
        missing = t.status()["calls"][index]
        t.assertFalse(missing["ledger_matched"])
        t.assertEqual(missing["completion"], "unknown")
        t.assertNotIn("recorded_writes", missing)
    return dict(route=route, scenario=scenario, completion=completion, published_receipts=int(reported),
                live_matches_proposal=live == proposed, recovery="original path" if scenario == "rollback"
                else "private export", retry_blocked=True)


if __name__ == "__main__":
    passed, failed = [], []
    for scenario in ("installed", "rollback", "compete", "drift", "kill-before", "kill-after"):
        for route in ROUTES:
            try:
                passed.append(exercise(operation, route, scenario))
            except AssertionError as exc:
                failed.append(dict(route=route, scenario=scenario, assertion=str(exc)[:220]))
    print(json.dumps(dict(binary=lab.digest(lab.BINARY), passed=passed, failed=failed), indent=2))
    if failed:
        raise AssertionError(f"{len(failed)} failed outcomes")
