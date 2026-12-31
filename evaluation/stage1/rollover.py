"""Generate real journal rollover and check retention independently of undo."""
import json
import time

from exercise import ARGS, BEFORE, BINARY, Trial, digest


def measure():
    trial = Trial()
    trial.setUp()
    try:
        trial.create()
        journal = trial.work / ".code-companion/undo_journal.json"
        durations = []
        with trial.client() as client:
            for n in range(501):
                start = time.monotonic()
                text, error = client.call_tool("write_file", dict(ARGS, content=f"candidate {n}\n"))
                trial.assertFalse(error, text)
                if n == 0:
                    first = json.loads(trial.record.read_bytes())["task"]["operations"][0]
                    first_edit = json.loads(journal.read_bytes())["records"][0]["id"]
                if n < 500:
                    text, error = client.call_tool("undo_last_edit", ARGS)
                    trial.assertFalse(error, text)
                    trial.assertEqual(trial.file.read_text(), BEFORE)
                    durations.append(time.monotonic() - start)
        edits = json.loads(journal.read_bytes())["records"]
        trial.assertEqual(len(edits), 500)
        trial.assertNotIn(first_edit, [r["id"] for r in edits])
        trial.assertFalse(edits[-1]["undone"])
        with trial.client() as client:
            text, error = client.call_tool("undo_last_edit", ARGS)
            trial.assertFalse(error, text)
        report = trial.status()
        trial.assertEqual(report["history"], "observed")
        trial.assertEqual(report["ledger"], "matched")
        trial.assertEqual(len(report["operations"]), 1002)
        trial.assertEqual(len({op["id"] for op in report["operations"]}), 1002)
        trial.assertEqual(report["operations"][0]["id"], first["id"])
        trial.assertEqual(report["operations"][0]["outcome"], first["outcome"])
        trial.assertEqual(trial.file.read_text(), BEFORE)
        trial.assertEqual(trial.output.read_text(), BEFORE)
        return {"binary": digest(BINARY), "writes": 501, "undos": 501, "journal_entries": len(edits),
                "first_edit_expired": True, "first_observation_preserved": True,
                "task_operations": len(report["operations"]), "ledger": report["ledger"],
                "restart_undo": True, "task_bytes": trial.record.stat().st_size,
                "elapsed_first_50_pairs_seconds": round(sum(durations[:50]), 3),
                "elapsed_last_50_pairs_seconds": round(sum(durations[-50:]), 3)}
    finally:
        trial.doCleanups()


if __name__ == "__main__":
    print(json.dumps(measure(), indent=2))
