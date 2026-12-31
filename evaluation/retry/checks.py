"""Real Linux trials with operation keys plus passive ordinary observations."""
import fcntl
import json
import os
import unittest

from lost import OTHER, apply, call, create, current, lab, logs, records, send, until, view
from windows import Link, cancel, revise, start


def check_key(t):
    return current(t, True)


def denied(t, c, tool, key, content=None, number=90):
    before = t.file.read_bytes(), records(t.work)
    reply = call(t, c, tool, key, content, number)
    t.assertTrue(reply.get("isError"), reply)
    t.assertEqual(before, (t.file.read_bytes(), records(t.work)))
    row = logs(t.work)[-1]
    t.assertEqual(row["status"], "blocked")
    t.assertEqual(row["files_written"], [])
    return reply["content"][0]["text"]


class Guarded(unittest.TestCase):
    def setUp(self):
        self.t = lab.Trial()
        self.addCleanup(self.t.doCleanups)
        self.t.setUp()
        self.t.env["TOKIO_WORKER_THREADS"] = os.environ.get("TRIAL_TEST_WORKERS", "4")
        create(self.t)
        self.key = check_key(self.t)

    def tearDown(self):
        t = self.t
        self.assertEqual(t.output.read_text(), lab.BEFORE)
        self.assertEqual((t.folder / "original").read_text(), lab.BEFORE)
        self.assertFalse(t.status()["authority_granted"] or t.status()["verified_behavior"])

    def test_one_session_explicit_repeat_after_undo(self):
        t = self.t
        with t.client() as c:
            first = view(t, c, 2)
            self.assertEqual(first, self.key)
            self.assertFalse(call(t, c, "write_file", first, lab.AFTER, 3).get("isError"))
            undo = view(t, c, 4)
            self.assertNotEqual(first, undo)
            self.assertIn("different arguments", denied(t, c, "undo_last_edit", first, number=5))
            self.assertFalse(call(t, c, "undo_last_edit", undo, number=6).get("isError"))
            repeat = view(t, c, 7)
            self.assertNotIn(repeat, (undo, first))
            self.assertIn("already used", denied(t, c, "write_file", first, lab.AFTER, 8))
            self.assertIn("different arguments", denied(t, c, "write_file", first, OTHER, 9))
            self.assertEqual(view(t, c, 10), repeat)
            self.assertFalse(call(t, c, "write_file", repeat, lab.AFTER, 11).get("isError"))
        self.assertEqual(t.file.read_text(), lab.AFTER)
        self.assertEqual([r["undone"] for r in records(t.work)], [True, False])
        report = t.status()
        accepted = [op for op in report["operations"] if "operation_key" in op]
        self.assertEqual([op["operation_key"] for op in accepted], [first, undo, repeat])
        self.assertEqual(accepted[0]["arguments_sha256"], accepted[-1]["arguments_sha256"])
        self.assertEqual(report["history"], "observed")

    def test_missing_malformed_wrong_key(self):
        t = self.t
        with t.client() as c:
            for number, key in enumerate([None, "", True, {}, "untrusted raw key"], 2):
                denied(t, c, "write_file", key, OTHER, number)
            self.assertEqual(view(t, c, 10), self.key)
        self.assertNotIn("untrusted raw key", t.record.read_text() + t.ledger.read_text())
        self.assertFalse(records(t.work))

    def test_revision_and_reset_invalidate_unused_key(self):
        t = self.t
        t.cli("goal", t.id, "--clear")
        with t.client() as c:
            denied(t, c, "write_file", self.key, OTHER)
        next_key = check_key(t)
        self.assertNotEqual(self.key, next_key)
        new_id = t.cli("reset", t.id)["capture"]["id"]
        fresh = t.cli("status", new_id)
        self.assertTrue(fresh["requires_operation_key"])
        self.assertNotEqual(next_key, fresh["next_operation_key"])
        t.env["TRIAL_ID"] = new_id
        with t.client() as c:
            self.assertTrue(call(t, c, "write_file", next_key, OTHER).get("isError"))
            self.assertEqual(view(t, c, 91), fresh["next_operation_key"])
        self.assertEqual((t.folder.parent / new_id / "work" / lab.NAME).read_text(), lab.BEFORE)
        self.assertFalse(records(t.folder.parent / new_id / "work"))

    def test_independent_edit_survives_old_and_current_keys(self):
        t = self.t
        apply(t, "write_file", self.key, lab.AFTER)
        undo = check_key(t)
        t.file.write_text(OTHER)
        with t.client() as c:
            denied(t, c, "write_file", self.key, lab.AFTER)
            denied(t, c, "undo_last_edit", undo, number=91)
            self.assertIsNone(view(t, c, 92))
        self.assertNotIn("next_operation_key", t.status())
        self.assertEqual(t.file.read_text(), OTHER)

    def test_overlapping_calls_reserve_once(self):
        t = self.t
        with t.client() as c, (t.work / ".code-companion/checkpoints.lock").open("ab") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            send(c, "write_file", self.key, lab.AFTER, 90)
            lab.wait_for_lock(lock, c._proc)
            pending = json.loads(t.record.read_text())["task"]["operations"][0]
            self.assertEqual(pending["operation_key"], self.key)
            self.assertIsNone(pending["outcome"])
            send(c, "write_file", self.key, lab.AFTER, 91)
            c._send({"jsonrpc": "2.0", "method": "ping", "id": 92, "params": {}})
            self.assertEqual(json.loads(c._lines.get(timeout=10))["id"], 92)
            fcntl.flock(lock, fcntl.LOCK_UN)
            replies = [json.loads(c._lines.get(timeout=10)) for _ in range(2)]
            self.assertEqual({r["id"]: bool(r["result"].get("isError")) for r in replies},
                             {90: False, 91: True})
        self.assertEqual(t.status()["operations"][1].get("reference"), pending["id"])
        self.assertEqual(len(records(t.work)), 1)

    def test_rejected_edit_spends_reservation(self):
        t = self.t
        with t.client() as c:
            # The key is valid. The target is outside the trial selection.
            bad = call(t, c, "write_file", self.key, lab.AFTER, path="different.txt")
            self.assertTrue(bad.get("isError"), bad)
            self.assertFalse((t.work / "different.txt").exists())
            self.assertEqual(t.file.read_text(), lab.BEFORE)
            self.assertFalse(records(t.work))
            next_key = view(t, c, 91)
            self.assertIsNotNone(next_key)
            self.assertNotEqual(next_key, self.key)
            self.assertIn("different arguments", denied(t, c, "write_file", self.key, lab.AFTER, 92))
            self.assertFalse(call(t, c, "write_file", next_key, lab.AFTER, 93).get("isError"))
        self.assertEqual(t.file.read_text(), lab.AFTER)
        self.assertEqual(len(records(t.work)), 1)

    def test_cancelled_reservation_remains_unresolved(self):
        t = self.t
        with t.client() as c, (t.work / ".code-companion/checkpoints.lock").open("ab") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            send(c, "write_file", self.key, lab.AFTER)
            lab.wait_for_lock(lock, c._proc)
            cancel(c)
            fcntl.flock(lock, fcntl.LOCK_UN)
            c._proc.stdin.close()
            self.assertEqual(c._proc.wait(timeout=10), 0)
        state = t.status()
        first, = state["operations"]
        self.assertEqual(first["operation_key"], self.key)
        self.assertTrue(first["outcome"]["cancellation_observed"])
        self.assertNotIn("next_operation_key", state)
        self.assertEqual(t.file.read_text(), lab.BEFORE)
        with t.client() as c:
            self.assertIn("already used", denied(t, c, "write_file", self.key, lab.AFTER))
            self.assertIsNone(view(t, c, 91))
        self.assertEqual(t.status()["history"], "incomplete")
        self.assertFalse(records(t.work))

    def test_killed_reservation_never_repeats(self):
        t = self.t
        with t.client() as c, (t.work / ".code-companion/checkpoints.lock").open("ab") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            send(c, "write_file", self.key, lab.AFTER)
            lab.wait_for_lock(lock, c._proc)
            c._proc.kill()
            self.assertEqual(c._proc.wait(timeout=5), -9)
        with t.client() as c:
            denied(t, c, "write_file", self.key, lab.AFTER)
            self.assertIsNone(view(t, c, 91))
        state = t.status()
        self.assertEqual(state["interrupted"], 1)
        self.assertNotIn("next_operation_key", state)
        self.assertEqual(state["history"], "incomplete")
        self.assertEqual(t.file.read_text(), lab.BEFORE)

    def test_missing_ledger_blocks_new_mutation(self):
        t = self.t
        with t.client() as c:
            self.assertEqual(view(t, c, 2), self.key)
        t.ledger.unlink()
        with t.client() as c:
            denied(t, c, "write_file", self.key, lab.AFTER)
        self.assertEqual(t.status()["history"], "incomplete")

    def test_guard_cannot_silently_downgrade(self):
        t = self.t
        create(t, False)
        with t.client() as c:
            denied(t, c, "write_file", self.key, lab.AFTER)
            self.assertFalse(call(t, c, "write_file", None, OTHER, 91).get("isError"))


class Ordinary(unittest.TestCase):
    def test_trial_marker_refused_in_ordinary_workspace(self):
        t = Link()
        self.addCleanup(t.doCleanups)
        start(t)
        create(t.trial)
        key = check_key(t.trial)
        with t.ordinary() as c:
            result = call(t, c, "write_file", key, lab.AFTER, path=t.target.name)
            self.assertTrue(result.get("isError"), result)
            self.assertIn("guarded trial", result["content"][0]["text"])
        self.assertEqual(t.target.read_text(), lab.BEFORE)
        self.assertFalse(records(t.project))
        self.assertEqual(logs(t.project)[-1]["status"], "blocked")
        self.assertEqual(check_key(t.trial), key)

    def test_two_clients_same_request_id_observation_is_passive(self):
        t = Link()
        self.addCleanup(t.doCleanups)
        start(t)
        with t.ordinary() as one, t.ordinary() as two:
            send(one, "write_file", None, lab.AFTER, path=t.target.name)
            until(lambda: t.status()["calls"] and t.status()["calls"][0]["end"] is not None)
            # The first client deliberately has not consumed its answer.
            self.assertEqual(t.target.read_text(), lab.AFTER)
            revise(t)
            t.target.write_text(OTHER)
            self.assertFalse(call(t, two, "write_file", None, lab.AFTER, path=t.target.name).get("isError"))
            self.assertEqual(t.target.read_text(), lab.AFTER)
            self.assertFalse(call(t, two, "write_file", None, OTHER, 91, path=t.target.name).get("isError"))
            self.assertFalse(call(t, two, "undo_last_edit", None, number=92, path=t.target.name).get("isError"))
            self.assertFalse(call(t, two, "undo_last_edit", None, number=93, path=t.target.name).get("isError"))
            self.assertEqual(t.target.read_text(), OTHER)
            self.assertFalse(json.loads(one._lines.get(timeout=10))["result"].get("isError"))
        state = t.status()
        first, second, different = state["calls"][:3]
        self.assertNotEqual(first["operation"]["session"], second["operation"]["session"])
        self.assertEqual([c["operation"]["revision"] for c in [first, second]], [1, 3])
        self.assertEqual(second["previous_matching_arguments"], first["operation"]["id"])
        self.assertEqual(second["repeat_intent"], "unknown")
        self.assertTrue(second["prior_gap"])
        self.assertNotIn("previous_matching_arguments", different)
        self.assertEqual(state["delivery"], "unknown")
        self.assertTrue(all(row["ledger_matched"] for row in state["calls"]))


if __name__ == "__main__":
    print("binary", lab.digest(lab.BINARY), flush=True)
    unittest.main(verbosity=2)
