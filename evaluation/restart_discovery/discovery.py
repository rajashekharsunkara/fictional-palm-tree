"""Slot-free restart discovery: identical attempts, lost replies, conflicts, damage, missing binding."""
import json
import os
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "concurrent_workspace"))
from finalization import discover, extract_checked, tree_manifest
from races import OTHER, UNDO, WRITE, digest, exercise, independent, lab, put, read, records
from windows import logs, send, start, until

OTHER_TWO = "second independent owner change\n"


def identical_attempts(t, late_which):
    """Two identical write attempts (write -> undo -> identical write) with no known slot number."""
    start(t)
    with t.ordinary() as client:
        with t.target.open("r+b", buffering=0) as w1:
            put(t, client, t.target, lab.AFTER)
            if late_which == "first":
                independent(w1)
        if late_which == "first":
            # After open-handle late save on attempt 1, attempt 2 must be frozen!
            _, blocked = client.call_tool(UNDO, {"file_path": t.target.name})
            t.assertTrue(blocked, "mutation bypassed modified displaced file")
            status = t.status()
            op1 = status["calls"][0]["operation"]["id"]
            report = discover(t, "inspect", str(t.base), ok=True)
            t.assertTrue(report["frozen"])
            rec1 = next(o for o in report["operations"] if o["operation"] == op1)
            t.assertTrue(rec1["settled"] and rec1["displaced_changed"])
            extract_checked(t, op1, OTHER, settled=True, status="completed", marker_visible=True, changed=True)
            return {"case": "identical_first_late_freezes", "op1": op1, "frozen": True}

        # Otherwise cleanly undo and execute an identical second write attempt!
        _, err = client.call_tool(UNDO, {"file_path": t.target.name})
        t.assertFalse(err)
        with t.target.open("r+b", buffering=0) as w2:
            put(t, client, t.target, lab.AFTER)
            if late_which == "second":
                w2.seek(0)
                w2.write(OTHER_TWO.encode())
                w2.truncate()
                os.fsync(w2.fileno())

    status = t.status()
    t.assertEqual(len(status["calls"]), 3)
    op1, op_undo, op2 = [c["operation"]["id"] for c in status["calls"]]
    t.assertEqual(len({op1, op_undo, op2}), 3)
    t.assertEqual(status["calls"][2]["previous_matching_arguments"], op1)
    t.assertEqual(status["calls"][2]["repeat_intent"], "unknown")

    # Verify archive directories are UUID-bound, never numeric slot names.
    names = sorted(p.name for p in (t.base / "retained").iterdir())
    t.assertTrue(names == sorted([op1, op_undo, op2]), f"unbound archive record: {names}")

    before_snap = (tree_manifest(t.project), tree_manifest(t.base / "private"), tree_manifest(t.base / "retained"))
    report = discover(t, "inspect", str(t.base), ok=True)
    after_snap = (tree_manifest(t.project), tree_manifest(t.base / "private"), tree_manifest(t.base / "retained"))
    t.assertEqual(before_snap, after_snap)

    by_op = {o["operation"]: o for o in report["operations"]}
    t.assertEqual(set(by_op), {op1, op_undo, op2})
    for oid in (op1, op_undo, op2):
        t.assertTrue(by_op[oid]["settled"] and by_op[oid]["marker_visible"])
        t.assertEqual(by_op[oid]["status"], "completed")
        t.assertEqual(by_op[oid]["delivery"], "unknown")

    t.assertFalse(by_op[op1]["displaced_changed"])
    t.assertEqual(by_op[op2]["displaced_changed"], late_which == "second")
    extract_checked(t, op1, lab.BEFORE, settled=True, status="completed", marker_visible=True, changed=False)
    extract_checked(
        t,
        op2,
        OTHER_TWO if late_which == "second" else lab.BEFORE,
        settled=True,
        status="completed",
        marker_visible=True,
        changed=late_which == "second",
    )
    t.assertIn("Extraction refused", discover(t, "extract", str(t.base), "0", ok=False))
    return {"case": f"identical_{late_which}", "ops": [op1, op_undo, op2], "distinct_extracted": True}


def lost_reply(t, kind):
    """Pause right before response delivery, kill server, restart and reconcile by operation ID."""
    start(t)
    t.env["TRIAL_PROBE"] = str(t.base)
    if kind == "undo":
        with t.ordinary() as init:
            put(t, init, t.target, lab.AFTER)
    tool = UNDO if kind == "undo" else WRITE
    args = {"file_path": t.target.name} if kind == "undo" else {"file_path": t.target.name, "content": lab.AFTER}
    with t.ordinary() as client:
        with t.target.open("r+b", buffering=0) as writer:
            (t.base / "armed").write_text("reply")
            send(client, tool, args)
            entered = t.base / "entered"
            until(lambda: entered.exists() and entered.read_text() == "reply")
            # Kill right before JSON-RPC response leaves stdout (lost reply).
            client._proc.kill()
            t.assertEqual(client._proc.wait(timeout=5), -9)
            t.assertIsNone(client._lines.get(timeout=2), "unexpected reply received")
            if kind == "write-late":
                independent(writer)
    del t.env["TRIAL_PROBE"]
    (t.base / "armed").unlink(missing_ok=True)
    (t.base / "entered").unlink(missing_ok=True)
    (t.base / "resume").unlink(missing_ok=True)

    status = t.status()
    op_lost = status["calls"][-1]["operation"]["id"]
    report = discover(t, "inspect", str(t.base), ok=True)
    t.assertEqual(report["delivery"], "unknown")
    rec_lost = next(o for o in report["operations"] if o["operation"] == op_lost)
    t.assertTrue(rec_lost["settled"], "unbound archive record")
    t.assertEqual(rec_lost["status"], "completed")
    t.assertEqual(rec_lost["delivery"], "unknown")

    if kind == "write-late":
        t.assertTrue(report["frozen"] and rec_lost["displaced_changed"])
        with t.ordinary() as restarted:
            _, err = restarted.call_tool(WRITE, args)
            t.assertTrue(err, "retry after lost reply bypassed modified displaced file")
        extract_checked(t, op_lost, OTHER, settled=True, status="completed", marker_visible=True, changed=True)
        return {"case": "lost_reply_write_late", "op": op_lost, "retry_blocked": True}

    if kind == "write-retry":
        with t.ordinary() as restarted:
            _, err = restarted.call_tool(WRITE, args)
            t.assertFalse(err)
        after = t.status()
        op_retry = after["calls"][1]["operation"]["id"]
        t.assertNotEqual(op_lost, op_retry)
        t.assertEqual(after["calls"][1]["previous_matching_arguments"], op_lost)
        t.assertEqual(after["calls"][1]["repeat_intent"], "unknown")
        rep2 = discover(t, "inspect", str(t.base), ok=True)
        by_op = {o["operation"]: o for o in rep2["operations"]}
        t.assertTrue(by_op[op_lost]["settled"] and by_op[op_retry]["settled"])
        extract_checked(t, op_lost, lab.BEFORE, settled=True, status="completed", marker_visible=True, changed=False)
        extract_checked(t, op_retry, lab.AFTER, settled=True, status="completed", marker_visible=True, changed=False)
        return {"case": "lost_reply_write_retry", "ops": [op_lost, op_retry]}

    # kind == "undo": lost undo reply -> target is already BEFORE, journal undone; retry says Nothing to undo.
    t.assertEqual(read(t.target), lab.BEFORE)
    extract_checked(t, op_lost, lab.AFTER, settled=True, status="completed", marker_visible=True, changed=False)
    return {"case": "lost_reply_undo", "op": op_lost}


def conflict_case(t, kind):
    """Conflicting ledger & undo journal states must downgrade to unknown and freeze mutations."""
    start(t)
    journal_path = t.project / ".code-companion/undo_journal.json"
    ledger_path = t.project / ".code-companion/logs/activity.jsonl"

    with t.ordinary() as client:
        put(t, client, t.target, lab.AFTER)
        pre_undo_journal = journal_path.read_bytes()
        if kind == "stale-journal":
            _, err = client.call_tool(UNDO, {"file_path": t.target.name})
            t.assertFalse(err)
        elif kind == "phantom-journal":
            # Force a refused/error call (read-only invalid file or syntax error) with 0 writes.
            (t.project / "bad.py").write_text("x = 1\n")
            _, err = client.call_tool(WRITE, {"file_path": "bad.py", "content": "def broken(:\n"})
            t.assertTrue(err)

    calls = t.status()["calls"]
    target_op = calls[-1]["operation"]["id"]
    if kind == "missing-ledger":
        ledger_path.unlink()
    elif kind == "missing-journal":
        journal_path.unlink()
    elif kind == "stale-journal":
        journal_path.write_bytes(pre_undo_journal)
    elif kind == "digest-mismatch":
        doc = json.loads(journal_path.read_text())
        doc["records"][0]["files"][0]["after_sha256"] = "0" * 64
        journal_path.write_text(json.dumps(doc))
    elif kind == "phantom-journal":
        doc = json.loads(journal_path.read_text())
        doc["records"].append(dict(
            id=2,
            operation_id=target_op,
            timestamp=doc["records"][0]["timestamp"],
            client_id="default",
            tool="write_file",
            checkpoint_id=doc["records"][0]["checkpoint_id"],
            files=[dict(path="bad.py", before_sha256=None, after_sha256="1" * 64, undone=False)],
            undone=False,
        ))
        doc["next_id"] = 3
        journal_path.write_text(json.dumps(doc))
    elif kind == "broken-ledger-chain":
        raw = ledger_path.read_text()
        ledger_path.write_text(raw.replace("write_file", "tampered_op", 1))
    else:
        raise ValueError(kind)

    snap_before = (tree_manifest(t.project), tree_manifest(t.base / "private"), tree_manifest(t.base / "retained"))
    report = discover(t, "inspect", str(t.base), ok=True)
    snap_after = (tree_manifest(t.project), tree_manifest(t.base / "private"), tree_manifest(t.base / "retained"))
    t.assertEqual(snap_before, snap_after, "inspect modified state")
    t.assertTrue(report["frozen"])
    rec = next(o for o in report["operations"] if o["operation"] == target_op)
    t.assertEqual(rec["status"], "unknown", f"conflict {kind} not downgraded to unknown: {rec}")
    t.assertTrue(rec["conflict"], f"conflict {kind} missing conflict flag")
    t.assertFalse(rec["settled"], f"conflict {kind} falsely settled")

    # Restarted lab server must keep workspace mutations frozen despite visible done marker!
    with t.ordinary() as restarted:
        _, err = restarted.call_tool(WRITE, {"file_path": "new.txt", "content": "should freeze"})
        t.assertTrue(err, "creation bypassed conflicting ledger/journal")
    t.assertFalse((t.project / "new.txt").exists(), "creation bypassed conflicting ledger/journal")
    return {"case": f"conflict_{kind}", "op": target_op, "status": rec["status"], "frozen": True}


def damage_case(t, kind):
    """Missing or damaged private record alongside a healthy sibling operation."""
    start(t)
    with t.ordinary() as client:
        put(t, client, t.target, "step one\n")
        put(t, client, t.target, lab.AFTER)
    op_good, op_bad = [c["operation"]["id"] for c in t.status()["calls"]]
    bad_dir = t.base / "retained" / op_bad
    t.assertTrue(bad_dir.is_dir(), "unbound archive record")

    decoy = t.base / "decoy"
    decoy.write_text(OTHER)
    if kind == "missing-dir":
        shutil.rmtree(bad_dir)
    elif kind == "corrupt-info":
        (bad_dir / "info").write_text("{broken")
    elif kind == "mismatched-op":
        info = json.loads((bad_dir / "info").read_text())
        info["operation"] = op_good
        (bad_dir / "info").write_text(json.dumps(info))
    elif kind == "weak-mode":
        bad_dir.chmod(0o755)
    elif kind == "substituted-old":
        # Same bytes as old, different inode!
        rep = t.base / "same-bytes"
        rep.write_bytes((bad_dir / "old").read_bytes())
        rep.replace(bad_dir / "old")
    elif kind == "symlink-old":
        (bad_dir / "old").rename(t.base / "moved-old")
        (bad_dir / "old").symlink_to(decoy)
    elif kind == "stray-new":
        (bad_dir / "new").write_text("leftover\n")
        (bad_dir / "new").chmod(0o600)
    elif kind == "oversized-old":
        with (bad_dir / "old").open("ab") as f:
            f.truncate(1024 * 1024 + 1)
    elif kind == "symlink-export":
        (t.base / "exports").mkdir(mode=0o700)
        (t.base / "exports" / f"{op_bad}.txt").symlink_to(decoy)
    else:
        raise ValueError(kind)

    report = discover(t, "inspect", str(t.base), ok=True)
    by_op = {o["operation"]: o for o in report["operations"]}
    if kind != "symlink-export":
        t.assertTrue(report["frozen"])
        expected_arch = "missing" if kind == "missing-dir" else "damaged"
        t.assertEqual(by_op[op_bad]["archive_state"], expected_arch, by_op[op_bad])
        t.assertEqual(by_op[op_bad]["status"], "unknown")
        t.assertFalse(by_op[op_bad]["settled"])
        t.assertFalse(by_op[op_bad]["extractable"])

    # Extraction of damaged/missing/symlink-dest op_bad must fail cleanly.
    err = discover(t, "extract", str(t.base), op_bad, ok=False)
    t.assertIn("Extraction refused", err)
    if kind == "symlink-export":
        t.assertEqual(read(decoy), OTHER)

    # Healthy sibling op_good remains discoverable and safely extractable!
    t.assertTrue(by_op[op_good]["settled"] and by_op[op_good]["extractable"])
    extract_checked(t, op_good, lab.BEFORE, settled=True, status="completed", marker_visible=True, changed=False)

    # Restarted lab server must refuse further mutations when archive is damaged or missing.
    if kind != "symlink-export":
        with t.ordinary() as restarted:
            _, blocked = restarted.call_tool(WRITE, {"file_path": "new.txt", "content": "blocked"})
            t.assertTrue(blocked, "creation bypassed damaged archive")
        t.assertFalse((t.project / "new.txt").exists())

    return {"case": f"damage_{kind}", "good_extracted": True, "bad_refused": True}


def missing_durable_binding(t):
    """If task.json fails mid-session before dispatch, lab retain.rs refuses before mutation."""
    start(t)
    before_stat = t.target.stat()
    with t.ordinary() as client:
        # Break task.json after attachment so observer.begin fails before dispatch.
        t.record.write_text("{broken")
        _, err = client.call_tool(WRITE, {"file_path": t.target.name, "content": lab.AFTER})
        t.assertTrue(err, "missing durable task binding did not refuse mutation")
    t.assertEqual(read(t.target), lab.BEFORE)
    t.assertEqual(t.target.stat().st_ino, before_stat.st_ino)
    t.assertFalse((t.base / "retained").exists() and list((t.base / "retained").iterdir()))
    t.assertFalse(records(t.project))
    t.assertEqual(logs(t.project)[-1]["files_written"], [])
    return {"case": "missing_durable_pre_mutation_binding", "refused": True, "unchanged": True}


def dirsync_kill_without_late_writer(t):
    """SIGKILL after visible done marker before dirsync with unmodified old still freezes."""
    start(t)
    t.env.update(TRIAL_PROBE=str(t.base), LAB_ROUTE="write")
    with t.ordinary() as client:
        (t.base / "armed").write_text("dirsync")
        send(client, WRITE, {"file_path": t.target.name, "content": lab.AFTER})
        entered = t.base / "entered"
        until(lambda: entered.exists() and entered.read_text() == "dirsync")
        client._proc.kill()
        t.assertEqual(client._proc.wait(timeout=5), -9)
    del t.env["TRIAL_PROBE"]
    del t.env["LAB_ROUTE"]
    op_id = t.status()["calls"][0]["operation"]["id"]
    report = discover(t, "inspect", str(t.base), ok=True)
    rec = next(o for o in report["operations"] if o["operation"] == op_id)
    t.assertTrue(rec["marker_visible"], "unbound archive record")
    t.assertFalse(rec["settled"])
    t.assertEqual(rec["status"], "unknown")
    t.assertFalse(rec["displaced_changed"])
    with t.ordinary() as restarted:
        _, blocked = restarted.call_tool(WRITE, {"file_path": "new.txt", "content": "retry"})
        t.assertTrue(blocked, "creation bypassed visible marker after dirsync kill")
    t.assertFalse((t.project / "new.txt").exists())
    extract_checked(t, op_id, lab.BEFORE, settled=False, status="unknown", marker_visible=True, changed=False)
    return {"case": "dirsync_kill_unmodified_old_freezes", "op": op_id, "marker_visible": True, "frozen": True}


if __name__ == "__main__":
    passed, failed = [], []
    plan = [
        (identical_attempts, ["none", "first", "second"]),
        (lost_reply, ["write-retry", "write-late", "undo"]),
        (conflict_case, [
            "missing-ledger",
            "missing-journal",
            "stale-journal",
            "digest-mismatch",
            "phantom-journal",
            "broken-ledger-chain",
        ]),
        (damage_case, [
            "missing-dir",
            "corrupt-info",
            "mismatched-op",
            "weak-mode",
            "substituted-old",
            "symlink-old",
            "stray-new",
            "oversized-old",
            "symlink-export",
        ]),
    ]
    for fn, args in plan:
        for arg in args:
            try:
                passed.append(exercise(fn, arg))
            except AssertionError as exc:
                failed.append(dict(test=fn.__name__, case=arg, assertion=str(exc)[:220]))
    for solo_fn, label in [
        (missing_durable_binding, "broken-task"),
        (dirsync_kill_without_late_writer, "dirsync-kill-clean"),
    ]:
        try:
            passed.append(exercise(solo_fn))
        except AssertionError as exc:
            failed.append(dict(test=solo_fn.__name__, case=label, assertion=str(exc)[:220]))
    print(json.dumps(dict(binary=lab.digest(lab.BINARY), passed=passed, failed=failed), indent=2))
    if failed:
        raise AssertionError(f"{len(failed)} failed discovery cases")
