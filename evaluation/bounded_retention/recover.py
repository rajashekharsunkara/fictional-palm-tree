"""Re-run all 18 independent-writer schedules with slot-free discovery & 0400-sealed extraction."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "concurrent_workspace"))
from races import CREATED, OTHER, ROUTES, exercise, lab, read, records, run


def discover(base, *args, ok=True):
    proc = subprocess.run(
        [sys.executable, "-B", str(HERE / "discover.py"), *args, str(base)],
        capture_output=True,
        text=True,
    )
    if (proc.returncode == 0) != ok:
        raise AssertionError(f"discover {args} rc={proc.returncode}: {proc.stderr}")
    return json.loads(proc.stdout)


def evaluate(t, route, when):
    result = run(t, route, when)
    file = t.project / "new.txt" if route in CREATED else t.target
    before = read(file), records(t.project)
    if when == "after-handle":
        t.assertTrue(result["writer_linked"])
        report = discover(t.base, "inspect")
        changed = [o for o in report["operations"] if o["displaced_changed"] is True]
        t.assertEqual(len(changed), 1, f"expected 1 modified displaced record: {report}")
        op = changed[0]
        t.assertTrue(op["sealed"] and op["extractable"] and not op["writer_open"])
        op_id = op["operation"]
        proc = subprocess.run(
            [sys.executable, "-B", str(HERE / "discover.py"), "extract", str(t.base), op_id],
            capture_output=True,
            text=True,
            check=True,
        )
        ex = json.loads(proc.stdout)
        t.assertTrue(ex["settled"] and ex["status"] == "completed" and ex["changed"])
        t.assertEqual((t.base / "exports" / f"{op_id}.txt").read_text(), OTHER)
        result["exported"] = True
        result["discovered_operation"] = op_id
        t.assertEqual((read(file), records(t.project)), before)
    else:
        t.assertTrue(result["preserved"] and result["survives_recovery"])
        if when == "before":
            t.assertTrue(result["refused"] and result["journal_unchanged"])
            t.assertEqual(result["receipts"], 0)
        result["exported"] = False
    return result


if __name__ == "__main__":
    timing = sys.argv[1]
    schedules = {"probe": ["before"], "plain": ["after-handle", "after-path"]}[timing]
    results = [exercise(evaluate, route, when) for when in schedules for route in ROUTES]
    print(json.dumps({"binary": lab.digest(lab.BINARY), "cases": results}, indent=2))
