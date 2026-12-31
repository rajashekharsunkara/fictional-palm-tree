"""Linux fixture: marker creation, directory sync, rollback and kill across all 6 routes.

Never replays an operation. Uses slot-free discover.py inspect/extract by durable operation ID.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "concurrent_workspace"))
from races import (CREATED, OTHER, REOPEN, ROUTES, UNDO, WRITE, args_for, digest,
                   exercise, independent, lab, put, read, receive, records)
from windows import logs, revise, send, start, until

KEY = "code-companion/completion"


def tree_manifest(root):
    out = {}
    if not root.exists():
        return out
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            out[rel] = f"symlink:{p.readlink()}"
        elif p.is_file():
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        elif p.is_dir():
            out[rel] = "dir"
    return out


def discover(t, *args, ok=True):
    proc = subprocess.run(
        [sys.executable, "-B", HERE / "discover.py", *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if ok:
        t.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)
    t.assertEqual(proc.returncode, 1, proc.stdout)
    return proc.stderr


def extract_checked(t, op_id, expected_bytes, settled, status, marker_visible, changed):
    before_project = tree_manifest(t.project)
    before_private = tree_manifest(t.base / "private")
    row = discover(t, "extract", str(t.base), op_id, ok=True)
    t.assertEqual(row["operation"], op_id)
    t.assertEqual(row["settled"], settled)
    t.assertEqual(row["status"], status)
    t.assertEqual(row["marker_visible"], marker_visible)
    t.assertEqual(row["changed"], changed)
    t.assertEqual(row["sha256"], digest(expected_bytes))
    t.assertFalse(row["workspace_modified"])
    exported = t.base / "exports" / f"{op_id}.txt"
    t.assertEqual(exported.stat().st_mode & 0o777, 0o600)
    t.assertEqual(read(exported), expected_bytes)
    # Second export to the same operation ID must refuse without altering export or project.
    err = discover(t, "extract", str(t.base), op_id, ok=False)
    t.assertIn("Extraction refused", err)
    t.assertEqual(read(exported), expected_bytes)
    t.assertEqual(tree_manifest(t.project), before_project)
    t.assertEqual(tree_manifest(t.base / "private"), before_private)
    return row


def operation(t, route, scenario):
    start(t)
    file = t.project / "new.txt" if route in CREATED else t.target
    tool, args = args_for(route, file)
    proposed = None if route in CREATED else lab.BEFORE if tool == UNDO else lab.AFTER
    if scenario in ("marker-enospc", "marker-kill"):
        point = "marker"
        pause = "marker"
    elif scenario in ("dirsync-enospc", "dirsync-kill"):
        point = "dirsync"
        pause = "dirsync"
    elif scenario == "rollback":
        point = "detached"
        pause = "detached"
    elif scenario == "compete":
        point = "detached"
        pause = "rollback"
    else:
        raise ValueError(scenario)
    killed = scenario.endswith("-kill")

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
                expected_mid = None if point == "detached" else proposed
                t.assertEqual(read(file), expected_mid)
                revise(t)
                if scenario == "compete":
                    with file.open("x") as other:
                        other.write(OTHER)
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

    for key in ("TRIAL_PROBE", "LAB_ROUTE", "LAB_ENOSPC"):
        t.env.pop(key, None)

    live = read(file)
    expected_live = {"compete": OTHER, "rollback": before}.get(scenario, proposed)
    t.assertEqual(live, expected_live)
    t.assertEqual(records(t.project), journal)

    status = t.status()
    t.assertFalse(status["verified_behavior"] or status["authority_granted"])
    t.assertEqual(status["authorship"], "unknown")
    t.assertEqual(status["unresolved"], int(killed))
    t.assertEqual(len(status["calls"]), index + 1)
    call = status["calls"][index]
    op = call["operation"]
    op_id = op["id"]
    t.assertEqual((op["tool"], op["revision"]), (tool, 1))

    reported = point in ("marker", "dirsync") and not killed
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
    t.assertEqual(call["completion"], completion)

    # Slot-free offline discovery (must not mutate project, private or retained trees).
    snap_before = (
        tree_manifest(t.project),
        tree_manifest(t.base / "private"),
        tree_manifest(t.base / "retained"),
    )
    report = discover(t, "inspect", str(t.base), ok=True)
    snap_after = (
        tree_manifest(t.project),
        tree_manifest(t.base / "private"),
        tree_manifest(t.base / "retained"),
    )
    t.assertEqual(snap_before, snap_after, "inspect modified state")
    t.assertTrue(report["frozen"])
    t.assertEqual(report["delivery"], "unknown")
    t.assertFalse(report["authority_granted"] or report["verified_behavior"])

    discovered, = [o for o in report["operations"] if o["operation"] == op_id]
    expect_marker_visible = scenario in ("dirsync-enospc", "dirsync-kill")
    t.assertEqual(discovered["marker_visible"], expect_marker_visible)
    t.assertFalse(discovered["settled"], "unsettled operation falsely marked settled")
    if scenario == "rollback":
        t.assertEqual(discovered["archive_state"], "rolled_back")
        t.assertEqual(discovered["status"], "rolled_back")
        t.assertFalse(discovered["extractable"])
    else:
        expected_arch = (
            "complete_marker"
            if expect_marker_visible
            else "incomplete_marker"
            if scenario in ("marker-enospc", "marker-kill")
            else "unmarked"
        )
        t.assertEqual(discovered["archive_state"], expected_arch)
        t.assertEqual(discovered["status"], "partial" if reported else "unknown")
        t.assertTrue(discovered["extractable"])
        extract_checked(
            t,
            op_id,
            OTHER if killed else before,
            settled=False,
            status=discovered["status"],
            marker_visible=expect_marker_visible,
            changed=killed,
        )

    # Numeric slot extraction must always be refused.
    t.assertIn("Extraction refused", discover(t, "extract", str(t.base), "0", ok=False))

    # Exercise creation freeze after restart. Stow any existing new.txt so O_EXCL cannot mask a bug.
    retry_path = t.project / "new.txt"
    moved = t.base / "owner-kept"
    if retry_path.exists():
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

    return dict(
        route=route,
        scenario=scenario,
        operation=op_id,
        marker_visible=expect_marker_visible,
        settled=False,
        status=discovered["status"],
        retry_blocked=True,
    )


if __name__ == "__main__":
    passed, failed = [], []
    for scenario in ("marker-enospc", "marker-kill", "dirsync-enospc", "dirsync-kill", "rollback", "compete"):
        for route in ROUTES:
            try:
                passed.append(exercise(operation, route, scenario))
            except AssertionError as exc:
                failed.append(dict(route=route, scenario=scenario, assertion=str(exc)[:220]))
    print(json.dumps(dict(binary=lab.digest(lab.BINARY), passed=passed, failed=failed), indent=2))
    if failed:
        raise AssertionError(f"{len(failed)} failed outcomes")
