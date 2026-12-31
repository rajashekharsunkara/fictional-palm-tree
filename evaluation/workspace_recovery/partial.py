"""Require accurate receipts even on the error path. Deliberately red on a missing receipt."""
import json

from checks import PROPOSAL
from races import WRITE, digest, exercise, lab, read, records
from recover import extracted
from windows import logs, start


def test(t, point):
    start(t)
    t.env["LAB_ENOSPC"] = point
    with t.ordinary() as c:
        message, failed = c.call_tool(WRITE, PROPOSAL)
    t.assertTrue(failed, message)
    t.assertIn("os error 28", message)
    after = read(t.target)
    t.assertEqual(after, lab.AFTER if point == "installed" else lab.BEFORE)
    entry, = logs(t.project)
    t.assertEqual(entry["status"], "error")
    op, = t.status()["calls"]
    t.assertTrue(op["ledger_matched"])
    t.assertEqual(op["operation"]["outcome"]["after"], digest(after))
    writes = entry["files_written"]
    t.assertFalse(records(t.project))
    if point == "installed":
        extracted(t, 0, lab.BEFORE, complete=False)
    accurate = (not writes if after == lab.BEFORE else
                len(writes) == 1 and writes[0]["before_sha256"] == digest(lab.BEFORE)
                and writes[0]["after_sha256"] == digest(after))
    return dict(injected_enospc=point, response_error=True, file_changed=after != lab.BEFORE,
                original_available=True, writes=len(writes), receipt_accurate=accurate)


if __name__ == "__main__":
    rows = [exercise(test, point) for point in ["detached", "installed"]]
    print(json.dumps({"binary": lab.digest(lab.BINARY), "cases": rows}, indent=2), flush=True)
    if not all(row["receipt_accurate"] for row in rows):
        raise AssertionError("An error response hid a completed filesystem change")
