"""Opt-in stdio observation on real server processes with ordinary permissions."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from switch import BINARY, StdioMcpClient, digest, enter, journal, logs, release, setup


class Work(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.a, self.b, self.env, self.launch = setup(self.base)
        self.target = self.a / "target.txt"
        self.scope = ["--root", self.a, "--allow-root", self.b]
        self.id = self.env["TASK_ID"] = self.start()
        self.record = self.base / "private/tasks" / self.id / "task.json"

    def cli(self, *args, ok=True):
        p = subprocess.run([BINARY, *args], cwd=self.base, env=self.env,
                           stdin=subprocess.DEVNULL, timeout=10, capture_output=True)
        self.assertEqual(p.returncode == 0, ok, p.stderr)
        if ok:
            return json.loads(p.stdout)

    def start(self):
        return self.cli("task", "start", *self.scope, "--file", "target.txt")["task"]

    def status(self, task=None):
        return self.cli("task", "status", task or self.id, *self.scope)

    def client(self, task=None):
        env = dict(self.env)
        if task is not None:
            env["TASK_ID"] = task
        client = StdioMcpClient(self.launch, self.a, env)
        self.addCleanup(client._proc.stdout.close)
        self.addCleanup(client._proc.stderr.close)
        return client

    def test_overlapping_sessions_and_switch(self):
        with self.client() as first, self.client() as second:
            enter(first, self.a)
            pending = self.status()
            self.assertEqual(pending["unresolved"], 1)
            self.assertIsNone(pending["calls"][0]["operation"]["outcome"])
            self.assertFalse(first.call_tool("switch_workspace", {"folder_path": str(self.b)})[1])
            self.assertFalse(first.call_tool("view_file", {"file_path": "target.txt"})[1])
            self.assertFalse(second.call_tool("write_file", {"file_path": "other.txt", "content": "second"})[1])
            self.assertEqual((self.a / "other.txt").read_text(), "second")
            self.target.write_text("external change during command")
            release(first, self.a)
        result = self.status()
        a, b = result["roots"]
        calls = result["calls"]
        self.assertEqual([c["origin"] for c in calls], [a, a, b, a])
        self.assertEqual([c["begin"] for c in calls], [1, 2, 4, 6])
        self.assertEqual([c["end"] for c in calls], [8, 3, 5, 7])
        self.assertTrue(all(c["overlaps"] and c["ledger_matched"] for c in calls))
        self.assertEqual(len({c["operation"]["session"] for c in calls}), 2)
        self.assertEqual(len({c["operation"]["id"] for c in calls}), 4)
        self.assertEqual(calls[0]["selected_effect"], "different_bytes")
        self.assertEqual(result["authorship"], "unknown")
        self.assertEqual(result["coverage"], "partial")
        self.assertEqual(self.target.read_text(), "command result")
        self.assertEqual((self.b / "target.txt").read_text(), "second")
        self.assertIn("run_command", journal(self.a))
        self.assertNotIn("run_command", journal(self.b))

    def test_binding_and_protection(self):
        self.cli("task", "status", self.id, "--root", self.a, ok=False)
        self.cli("serve", "--observe-task", self.id, "--root", self.a, ok=False)
        self.cli("serve", "--observe-task", self.id, *self.scope, "--unsafe-no-sandbox", ok=False)
        second = self.base / "second"
        shutil.copytree(self.a, second)
        self.cli("task", "status", self.id, "--root", second, "--allow-root", self.b, ok=False)
        self.b.rename(self.base / "old")
        self.b.mkdir()
        self.cli("task", "status", self.id, *self.scope, ok=False)

    def test_no_project_control_or_content_in_task(self):
        private_text = "scratch-material-purposefully-private"
        with self.client() as client:
            self.assertFalse(client.call_tool("write_file", {"file_path": "target.txt", "content": private_text})[1])
            self.assertTrue(client.call_tool("view_file", {"file_path": str(self.record)})[1])
            self.assertTrue(client.call_tool("switch_workspace", {"folder_path": str(self.record.parent)})[1])
        result = self.status()
        self.assertEqual([c["operation"]["outcome"]["status"] for c in result["calls"]],
                         ["allowed", "blocked", "blocked"])
        self.assertFalse(result["authority_granted"])
        self.assertFalse(result["verified_behavior"])
        self.assertNotIn(private_text, self.record.read_text())
        self.assertNotIn(private_text, json.dumps(result))
        self.assertEqual(self.record.stat().st_mode & 0o777, 0o600)

    def test_excluded_inputs(self):
        (self.a / ".env").write_text("sample")
        (self.a / "alias.txt").symlink_to(self.target)
        (self.a / "nested/.git").mkdir(parents=True)
        (self.a / "nested/note.txt").write_text("nested")
        for path in (".env", "../b/target.txt", "alias.txt", "nested/note.txt"):
            self.cli("task", "start", *self.scope, "--file", path, ok=False)
        self.cli("task", "start", "--root", self.base, "--file", "a/target.txt", ok=False)
        self.target.unlink()
        self.target.symlink_to(self.b / "target.txt")
        self.assertIsNone(self.status()["current"])

    def test_unlinked_clients_and_external_edits(self):
        other = self.start()
        args = {"file_path": "target.txt"}
        with self.client("") as detached:
            self.assertFalse(detached.call_tool("view_file", dict(args, task=self.id))[1])
        with self.client(other) as peer:
            self.assertFalse(peer.call_tool("view_file", args)[1])
        self.assertEqual(self.status()["calls"], [])
        self.assertEqual(len(self.status(other)["calls"]), 1)
        self.target.write_text("independent")
        with self.client() as client:
            self.assertFalse(client.call_tool("view_file", args)[1])
        self.assertTrue(self.status()["calls"][0]["prior_gap"])
        self.target.unlink()
        with self.client() as client:
            self.assertFalse(client.call_tool("get_current_workspace", {})[1])
        status = self.status()
        self.assertEqual(status["calls"][1]["selected_effect"], "unknown")
        self.assertTrue(status["current_gap"])

    def test_ledger_tamper(self):
        with self.client() as client:
            self.assertFalse(client.call_tool("view_file", {"file_path": "target.txt"})[1])
        self.assertTrue(self.status()["calls"][0]["ledger_matched"])
        row = logs(self.a)[0]
        row["duration_ms"] += 1
        (self.a / ".code-companion/logs/activity.jsonl").write_text(json.dumps(row) + "\n")
        self.assertFalse(self.status()["calls"][0]["ledger_matched"])

    def test_stalled_observer_records_gap_without_blocking_tool(self):
        with self.client() as client:
            fd = os.open(self.record.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                _, err = client.call_tool("view_file", {"file_path": "target.txt"})
                self.assertFalse(err)
            finally:
                os.close(fd)
            self.assertFalse(client.call_tool("get_current_workspace", {})[1])
        result = self.status()
        self.assertTrue(result["observation_gap_recorded"])
        self.assertEqual(len(logs(self.a)), 2)
        self.assertEqual(len(result["calls"]), 1)
        self.assertTrue(result["calls"][0]["ledger_matched"])

    def test_failure_preserves_ordinary_policy(self):
        with self.client() as client:
            data = json.loads(self.record.read_text())
            data["trace"]["clock"] = 12
            self.record.write_text(json.dumps(data))
            self.assertFalse(client.call_tool("write_file", {"file_path": "target.txt", "content": "ordinary"})[1])
            self.assertTrue(client.call_tool("view_file", {"file_path": str(self.record)})[1])
        self.assertEqual(self.target.read_text(), "ordinary")
        self.cli("task", "status", self.id, *self.scope, ok=False)

    def test_failed_snapshot_never_invents_undo(self):
        probe = self.a / "test_probe.py"
        probe.write_text("from pathlib import Path\n\ndef test_sample():\n"
                         "    p = Path('unreadable.txt')\n    p.write_text('private')\n    p.chmod(0)\n")
        with self.client() as client:
            reply, err = client.call_tool("run_command", {"command": "pytest -q"})
            self.assertFalse(err)
            self.assertIn("1 passed", reply)
        self.assertEqual((self.a / "unreadable.txt").stat().st_mode & 0o777, 0)
        entry = logs(self.a)[0]
        self.assertEqual(entry["files_written"], [])
        self.assertIn("comparison incomplete", entry["reason"])
        self.assertEqual(journal(self.a), [])

    def test_interrupted_call_kept_across_restart(self):
        with self.client() as client:
            enter(client, self.a)
            client._proc.kill()
            self.assertEqual(client._proc.wait(timeout=5), -9)
        with self.client() as client:
            self.assertFalse(client.call_tool("get_current_workspace", {})[1])
        state = self.status()
        self.assertEqual(state["unresolved"], 1)
        self.assertIsNone(state["calls"][0]["operation"]["outcome"])
        self.assertEqual(state["calls"][0]["selected_effect"], "unknown")
        self.assertTrue(state["calls"][1]["overlaps"])


if __name__ == "__main__":
    print("binary", digest(BINARY))
    unittest.main(verbosity=2)
