"""Re-use all 18 independent-writer schedules with slot-free discovery and extraction."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "concurrent_workspace"))
from finalization import discover, extract_checked
from races import CREATED, OTHER, ROUTES, exercise, lab, read, records, run


def evaluate(t, route, when):
    result = run(t, route, when)
    file = t.project / "new.txt" if route in CREATED else t.target
    before = read(file), records(t.project)
    if when == "after-handle":
        t.assertTrue(result["writer_linked"])
        report = discover(t, "inspect", str(t.base), ok=True)
        changed = [o for o in report["operations"] if o["displaced_changed"] is True]
        t.assertEqual(len(changed), 1, f"expected 1 modified displaced record: {report}")
        op_id = changed[0]["operation"]
        extract_checked(t, op_id, OTHER, settled=True, status="completed", marker_visible=True, changed=True)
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
