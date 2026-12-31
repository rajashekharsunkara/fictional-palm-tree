"""Re-use all 18 independent-writer schedules. Test extraction in a new process."""
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "concurrent_workspace"))
from races import OTHER, CREATED, ROUTES, digest, exercise, lab, read, records, run

HERE = Path(__file__).resolve().parent


def rescue(t, slot):
    return subprocess.run([sys.executable, "-B", HERE / "rescue.py", t.base, str(slot)],
                          check=False, capture_output=True, text=True)


def extracted(t, slot, expected, complete=True):
    process = rescue(t, slot)
    t.assertEqual(process.returncode, 0, process.stderr)
    row = json.loads(process.stdout)
    path = t.base / "exports" / f"{slot}.txt"
    t.assertEqual(row["sha256"], digest(expected))
    t.assertEqual(row["complete"], complete)
    t.assertEqual(path.stat().st_mode & 0o777, 0o600)
    t.assertEqual(read(path), expected)
    again = rescue(t, slot)
    t.assertEqual(again.returncode, 1)
    t.assertIn("Extraction refused", again.stderr)
    t.assertEqual(read(path), expected)
    return row


def evaluate(t, route, when):
    result = run(t, route, when)
    file = t.project / "new.txt" if route in CREATED else t.target
    before = read(file), records(t.project)
    if when == "after-handle":
        # First write of an existing file has its own slot. Creation has none.
        slot = 1 if route in ("undo", "restart") else 0
        t.assertTrue(result["writer_linked"])
        t.assertTrue(extracted(t, slot, OTHER)["changed"])
        result["exported"] = True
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
