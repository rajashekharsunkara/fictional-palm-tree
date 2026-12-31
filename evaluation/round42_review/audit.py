"""Independent Linux review. Keep each failed schedule visible."""
import json
from pathlib import Path
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "concurrent_workspace"))
from races import (ROUTES, OTHER, WRITE, UNDO, exercise, lab, put, read, receive, run,
                   send, start, until)


def journal(t, kind):
    start(t)
    path = t.project / ".code-companion/undo_journal.json"
    with t.ordinary() as c:
        put(t, c, t.target, lab.AFTER)
        if kind == "stale-mixed":
            stale = json.loads(path.read_text())
            stale["records"][0].pop("operation_id")
            put(t, c, t.project / "extra.txt", "extra")
        if kind in ("missing-undo", "undo-flags", "absent", "duplicate-undo"):
            t.assertFalse(c.call_tool(UNDO, {"file_path": "target.txt"})[1])
    clean = t.status()["calls"]
    t.assertTrue(all(item["completion"] == "completed" for item in clean))
    data = json.loads(path.read_text())
    row = data["records"][0]
    if kind == "stripped":
        row.pop("operation_id")
    elif kind == "stale-mixed":
        data = stale
    elif kind == "unknown-version":
        data["version"] = 999
    elif kind == "false-rollover":
        row["id"] += 1
        data["next_id"] += 1
        row["operation_id"] = "11111111-1111-4111-8111-111111111111"
    elif kind == "missing-undo":
        row.pop("undo_operations")
    elif kind == "duplicate-undo":
        row["undo_operations"] *= 2
    elif kind == "undo-flags":
        row["undone"] = False
    elif kind != "absent":
        raise ValueError(kind)
    if kind == "absent":
        path.unlink()
    else:
        path.write_text(json.dumps(data))
    before = read(path), read(t.target), t.record.read_bytes()
    status = t.status()
    t.assertEqual(before, (read(path), read(t.target), t.record.read_bytes()))
    t.assertFalse(status["authority_granted"] or status["verified_behavior"])
    call = status["calls"][-1]
    t.assertTrue(call["ledger_matched"])
    t.assertEqual(call["completion"], "unknown")
    t.assertTrue(call["journal_conflict"])


def rollback(t, kind):
    start(t)
    t.env["TRIAL_PROBE"] = str(t.base)
    t.target.chmod(0o644)
    (t.base / "armed").write_text("write")
    with t.ordinary() as c:
        send(c, WRITE, dict(file_path=t.target.name, content=lab.AFTER))
        try:
            event = t.base / "entered"
            until(lambda: event.exists() and event.read_text() == "write")
            if kind == "replacement":
                other = t.project / "independent"
                other.write_text(OTHER)
                other.chmod(0o600)
                other.replace(t.target)
            else:
                t.target.chmod(0o600)
            expected = t.target.stat().st_ino, read(t.target)
        finally:
            (t.base / "resume").touch()
        t.assertTrue(receive(t, c)["isError"])
    t.assertEqual((t.target.stat().st_ino, read(t.target)), expected)
    t.assertEqual(oct(t.target.stat().st_mode & 0o777), "0o600")


def compatibility(t, args):
    route, timing = args
    row = run(t, route, timing)
    t.assertTrue(row["preserved"] and row["survives_recovery"])
    if timing == "before":
        t.assertTrue(row["refused"] and row["journal_unchanged"] and not row["receipts"])


def check(fn, case):
    try:
        exercise(fn, case)
        return {"case": case, "passed": True}
    except AssertionError as exc:
        return {"case": case, "passed": False, "assertion": str(exc)[:180]}


if __name__ == "__main__":
    fn, cases = {
        "journal": (journal, ["stripped", "stale-mixed", "unknown-version", "false-rollover",
                              "missing-undo", "undo-flags", "duplicate-undo", "absent"]),
        "permissions": (rollback, ["replacement", "mode-only"]),
        "compatibility": (compatibility, [(r, w) for r in ROUTES for w in
                                          ("before", "after-path", "after-handle")]),
    }[sys.argv[1]]
    with ThreadPoolExecutor(max_workers=3) as pool:
        rows = list(pool.map(lambda c: check(fn, c), cases))
    print(json.dumps(dict(binary=lab.digest(lab.BINARY), cases=rows), indent=2))
    if not all(row["passed"] for row in rows):
        raise SystemExit(1)
