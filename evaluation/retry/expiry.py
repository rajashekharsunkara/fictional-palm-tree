"""Exhaust the real undo journal. Retry the oldest operation after undo and restart."""
import json
import time
import sys
from pathlib import Path

from lost import KEY, call, create, current, lab, logs, records


def run(t):
    t.setUp()
    create(t)
    first = key = current(t, True)
    seen = {key}
    started = time.monotonic()
    with t.client() as c:
        for n in range(501):
            for number, tool, content in [(2*n+2, "write_file", f"edit {n}\n"),
                                          (2*n+3, "undo_last_edit", None)]:
                result = call(t, c, tool, key, content, number)
                t.assertFalse(result.get("isError"), result)
                key = result["_meta"][KEY]
                t.assertNotIn(key, seen)
                seen.add(key)
                t.assertEqual(t.file.read_text(), content or lab.BEFORE)
            if n == 0:
                initial = records(t.work)[0]["id"]
                attempt = json.loads(t.record.read_text())["task"]["operations"][0]
            if n % 100 == 0:
                print("pairs", n+1, "seconds", round(time.monotonic()-started, 2), flush=True)
    before = records(t.work)
    t.assertEqual(len(before), 500)
    t.assertNotIn(initial, [row["id"] for row in before])
    t.assertTrue(all(row["undone"] for row in before))
    t.assertEqual(current(t, True), key)
    with t.client() as c:
        result = call(t, c, "write_file", first, "edit 0\n", 2)
        t.assertTrue(result.get("isError") and "already used" in result["content"][0]["text"])
        t.assertEqual(records(t.work), before)
        t.assertEqual(t.file.read_text(), lab.BEFORE)
        again = call(t, c, "write_file", key, "edit 0\n", 3)
        t.assertFalse(again.get("isError"), again)
    state = t.status()
    t.assertEqual(state["history"], "observed")
    t.assertEqual(state["ledger"], "matched")
    ops = state["operations"]
    t.assertEqual(len(ops), 1004)
    t.assertEqual(ops[0]["outcome"], attempt["outcome"])
    t.assertEqual(ops[-2]["reference"], attempt["id"])
    t.assertEqual(ops[-1]["operation_key"], key)
    t.assertEqual(ops[0]["arguments_sha256"], ops[-1]["arguments_sha256"])
    t.assertEqual(t.output.read_text(), lab.BEFORE)
    t.assertEqual(t.file.read_text(), "edit 0\n")
    t.assertEqual(len(logs(t.work)), len(ops))
    # On this same aged copy, restore the baseline once more and test the
    # exact same expired key against a disposable build with refusal disabled.
    with t.client() as c:
        undo = call(t, c, "undo_last_edit", again["_meta"][KEY])
        t.assertFalse(undo.get("isError"), undo)
    t.assertEqual(t.file.read_text(), lab.BEFORE)
    aged = records(t.work)
    t.assertNotIn(initial, [row["id"] for row in aged])
    faulty = Path(sys.argv[1]).resolve()
    t.assertNotEqual(lab.digest(faulty), lab.digest(lab.BINARY))
    t.env["TRIAL_BIN"] = str(faulty)
    with t.client() as c:
        replay = call(t, c, "write_file", first, "edit 0\n", 2)
        t.assertFalse(replay.get("isError"), replay)
    t.assertEqual(t.file.read_text(), "edit 0\n")
    t.assertNotEqual(aged, records(t.work))
    t.assertEqual(t.output.read_text(), lab.BEFORE)
    return dict(faulty=lab.digest(faulty), disabled_replayed=True, binary=lab.digest(lab.BINARY), pairs=501, expired=True, restart=True,
                retry_refused=True, explicit_repeat_allowed=True, operations=len(ops),
                original_intact=True, ledger=state["ledger"], journal_limit=len(before))


if __name__ == "__main__":
    trial = lab.Trial()
    try:
        print(json.dumps(run(trial), indent=2))
    finally:
        trial.doCleanups()
