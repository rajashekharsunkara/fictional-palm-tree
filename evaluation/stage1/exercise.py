"""Linux Stage 1 integration tests. Only disposable public or synthetic inputs."""
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "selected_output"))
from live import BIN, OUTPUT, SOURCE, StdioMcpClient, digest, fingerprint, manifest, prepare
from faults import NAME, BEFORE, AFTER, ARGS

BINARY = Path(os.environ.get("STAGE1_BIN", BIN)).resolve()
NOTE = "Leave the sample tests alone and preview only."


def wait_for_lock(lock, proc):
    # On Btrfs fstat can report the subvolume device while the kernel lock
    # table uses the superblock device. Take the identity from the held lock.
    info = Path(f"/proc/self/fdinfo/{lock.fileno()}").read_text().splitlines()
    (identity,) = [line.split()[6] for line in info if line.startswith("lock:") and "FLOCK" in line]
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("server exited before lock contention")
        for line in Path("/proc/locks").read_text().splitlines():
            if "-> FLOCK" in line and identity in line.split() and str(proc.pid) in line.split():
                return
        time.sleep(0.01)
    raise TimeoutError("Missing server waiter on the injected lock")


class Trial(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.owner = self.base / "project"
        self.env = {"HOME": str(self.base), "PATH": os.environ["PATH"],
                    "CODE_COMPANION_CONFIG_DIR": str(self.base / "private"),
                    "TRIAL_BIN": str(BINARY)}
        self.launch = self.base / "launch"
        self.launch.write_text('#!/bin/sh\nexec "$TRIAL_BIN" trial serve "$TRIAL_ID"\n')
        self.launch.chmod(0o700)
        self.output = self.owner / "build" / NAME
        self.output.parent.mkdir(parents=True)
        self.output.write_text(BEFORE)

    def cli(self, *args, ok=True):
        result = subprocess.run([BINARY, "trial", *args], cwd=self.base, env=self.env,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        self.assertNotIn(NOTE.encode(), result.stdout + result.stderr)
        if ok:
            return json.loads(result.stdout)

    def create(self):
        info = self.cli("create", "--root", self.owner, "--output", self.output.relative_to(self.owner))
        self.id = self.env["TRIAL_ID"] = info["capture"]["id"]
        self.folder = Path(info["directory"])
        self.record = self.folder / "task.json"
        self.work = self.folder / "work"
        self.file = self.work / self.output.name
        self.ledger = self.work / ".code-companion/logs/activity.jsonl"
        self.assertEqual(digest(self.file), digest(self.output))
        return info["capture"]["source"]

    def client(self):
        client = StdioMcpClient(self.launch, self.work, self.env)
        self.addCleanup(client._proc.stdout.close)
        self.addCleanup(client._proc.stderr.close)
        return client

    def status(self):
        state = self.cli("status", self.id, "--root", self.owner)
        self.assertFalse(state["authority_granted"])
        self.assertFalse(state["verified_behavior"])
        return state

    def goal(self, text=NOTE, callback=None, ok=True):
        master, slave = pty.openpty()
        try:
            proc = subprocess.Popen([BINARY, "trial", "goal", self.id, "--root", self.owner],
                                    stdin=slave, stderr=slave, stdout=subprocess.PIPE, env=self.env)
            try:
                prompt = b""
                while b"Enter goal" not in prompt:
                    self.assertTrue(select.select([master], [], [], 5)[0], "missing goal prompt")
                    prompt += os.read(master, 4096)
                self.assertIn(self.id.encode(), prompt)
                self.assertIn(digest(self.file).encode(), prompt)
                if callback:
                    callback()
                os.write(master, text.encode() + b"\n")
                reply = proc.communicate(timeout=10)[0]
                self.assertEqual(proc.returncode == 0, ok)
                while select.select([master], [], [], 0)[0]:
                    prompt += os.read(master, 4096)
                self.assertNotIn(NOTE.encode(), prompt + reply)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        finally:
            os.close(master)
            os.close(slave)

    def test_todomvc_two_sessions_and_reset(self):
        self.owner = self.base / "todo"
        prepare(Path(os.environ["TODOMVC_CHECKOUT"]), self.owner)
        self.output = self.owner / OUTPUT
        original = manifest(self.owner)
        self.assertEqual(len(original), 24)
        self.assertEqual(self.create()["git"], "no_root_git")
        self.assertEqual(self.status()["goal"], "unresolved")
        self.goal()
        args = {"file_path": self.file.name}
        with self.client() as client:
            self.assertFalse(client.call_tool("view_file", args)[1])
            self.assertTrue(client.call_tool("run_command", {"command": "echo refused"})[1])
            self.assertTrue(client.call_tool("view_file", {"file_path": "../task.json"})[1])
            self.assertFalse(client.call_tool("write_file", dict(args, content=(self.owner / SOURCE).read_text()))[1])
            self.cli("goal", self.id, "--clear", ok=False)
        self.assertEqual(digest(self.file), original[SOURCE])
        status = self.status()
        self.assertEqual(status["goal"], "provisional")
        self.assertEqual(status["history"], "observed")
        self.assertEqual(status["ledger"], "matched")
        self.assertEqual(status["source_now"], "same_selected_state")
        self.assertNotIn(NOTE, self.ledger.read_text())
        fresh = self.cli("reset", self.id)["capture"]["id"]
        new = self.cli("status", fresh)
        self.assertEqual((new["parent"], new["goal"], new["operations"]), (self.id, "unresolved", []))
        self.cli("goal", self.id, "--clear")
        self.assertNotIn(NOTE, self.record.read_text())
        with self.client() as client:
            self.assertFalse(client.call_tool("undo_last_edit", args)[1])
        status = self.status()
        ops = status["operations"]
        self.assertEqual(status["history"], "observed")
        self.assertEqual([op["revision"] for op in ops], [2, 2, 2, 2, 3])
        self.assertEqual(len({op["id"] for op in ops}), 5)
        self.assertEqual(len({op["session"] for op in ops}), 2)
        self.assertEqual([op["outcome"]["status"] for op in ops],
                         ["allowed", "blocked", "blocked", "allowed", "allowed"])
        self.assertEqual(digest(self.file), original[OUTPUT])
        self.assertEqual(manifest(self.owner), original)
        self.assertFalse((self.owner / ".git").exists())
        print("TodoMVC owner", fingerprint(original), "5 operations, 2 sessions, 3 revisions")

    def test_stale_reply_and_wrong_copy(self):
        self.create()
        self.cli("goal", self.id, "--root", self.owner, ok=False)
        second = self.base / "other"
        shutil.copytree(self.owner, second)
        self.cli("status", self.id, "--root", second, ok=False)
        self.goal(callback=lambda: self.file.write_text("other"), ok=False)
        self.assertEqual(self.status()["revision"], 1)
        self.goal(callback=lambda: self.output.write_text("owner changed"), ok=False)
        self.assertEqual(self.status()["source_now"], "changed")
        self.assertEqual(self.status()["goal"], "unresolved")
        self.output.unlink()
        self.assertEqual(self.status()["source_now"], "unavailable")

    def test_cancel_oversize_and_revision(self):
        self.create()
        self.goal("")
        self.goal("\x03")
        self.goal("x"*513, ok=False)
        self.assertEqual(self.status()["revision"], 1)
        self.goal()
        self.goal("Only inspect the title")
        self.assertNotIn(NOTE, self.record.read_text())
        self.assertEqual(self.status()["revision"], 3)

    def test_git_dirty_and_unindexed(self):
        def git(*args):
            subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                           cwd=self.owner, env=self.env, timeout=10, check=True)
        git("init", "-q")
        git("add", ".")
        git("commit", "-qm", "base")
        marker = self.base / "unexpected"
        helper = self.base / "helper"
        helper.write_text(f"#!/bin/sh\ntouch {marker}\n")
        helper.chmod(0o700)
        git("config", "core.fsmonitor", str(helper))
        snapshot = manifest(self.owner)
        first = self.create()
        self.assertFalse(marker.exists())
        self.assertEqual(manifest(self.owner), snapshot)
        self.assertEqual((first["staged"], first["unstaged"]), (False, False))
        git("config", "--unset", "core.fsmonitor")
        self.output.write_text("index")
        git("add", ".")
        self.output.write_text("working copy")
        index = self.owner / ".git/index"
        saved = digest(index)
        dirty = self.create()
        self.assertEqual((dirty["staged"], dirty["unstaged"]), (True, True))
        self.assertNotEqual(dirty["head_object"], dirty["index_object"])
        self.assertEqual(digest(index), saved)
        git("add", ".")
        self.assertEqual(self.status()["source_now"], "changed")
        self.output = self.owner / "build/untracked.txt"
        self.output.write_text(BEFORE)
        untracked = self.create()
        self.assertEqual(untracked["git"], "not_indexed")
        self.assertIsNone(untracked["unstaged"])
        index.unlink()
        self.assertEqual(self.create()["git"], "unavailable")

    def test_failed_begin_and_independent_reset(self):
        self.create()
        with self.client() as client:
            self.record.write_bytes(b"{")
            msg, error = client.call_tool("write_file", dict(ARGS, content=AFTER))
            self.assertTrue(error and "No operation attempted" in msg)
        self.assertEqual(self.file.read_text(), BEFORE)
        self.cli("status", self.id, ok=False)
        fresh = self.cli("reset", self.id)
        self.assertEqual((Path(fresh["directory"]) / "work" / NAME).read_text(), BEFORE)

    def test_missing_ledger_after_success(self):
        self.create()
        with self.client() as client:
            self.assertFalse(client.call_tool("view_file", ARGS)[1])
        self.assertEqual(self.status()["ledger"], "matched")
        self.ledger.unlink()
        self.assertEqual(self.status()["history"], "incomplete")
        self.assertFalse(self.ledger.exists())

    def test_failed_ledger_append_after_effect(self):
        self.create()
        with self.client() as client:
            self.ledger.mkdir()
            msg, error = client.call_tool("write_file", dict(ARGS, content=AFTER))
            self.assertTrue(error and "ledger write failed" in msg)
        report = self.status()
        self.assertEqual(report["history"], "incomplete")
        self.assertEqual(report["operations"][0]["observed_effect"], "different_bytes")
        self.assertIsNone(report["operations"][0]["outcome"]["ledger_hash"])
        self.assertEqual(self.file.read_text(), AFTER)

    def start_write(self, client, lock):
        fcntl.flock(lock, fcntl.LOCK_EX)
        client._send({"jsonrpc": "2.0", "id": 42, "method": "tools/call",
                      "params": {"name": "write_file", "arguments": dict(ARGS, content=AFTER)}})
        wait_for_lock(lock, client._proc)

    def test_crash_before_journal(self):
        self.create()
        state = self.work / ".code-companion"
        with self.client() as client, (state / "checkpoints.lock").open("xb") as lock:
            self.start_write(client, lock)
            with (state / "undo_journal.json.lock").open("rb") as second:
                fcntl.flock(second, fcntl.LOCK_EX)
                fcntl.flock(lock, fcntl.LOCK_UN)
                wait_for_lock(second, client._proc)
                self.assertEqual(self.file.read_text(), AFTER)
                self.assertFalse((state / "undo_journal.json").exists())
                client._proc.kill()
                self.assertEqual(client._proc.wait(timeout=5), -9)
                self.assertIsNone(client._lines.get(timeout=5))
        status = self.status()
        self.assertEqual(status["interrupted"], 1)
        self.assertEqual(status["history"], "incomplete")
        self.assertIsNone(status["operations"][0]["outcome"])
        with self.client() as client:
            self.assertTrue(client.call_tool("undo_last_edit", ARGS)[1])
        self.assertEqual(self.status()["interrupted"], 1)
        self.assertEqual(self.file.read_text(), AFTER)

    def test_lost_finish_is_not_success(self):
        self.create()
        with self.client() as client, (self.work / ".code-companion/checkpoints.lock").open("xb") as lock:
            self.start_write(client, lock)
            saved = self.record.with_suffix(".saved")
            self.record.rename(saved)
            fcntl.flock(lock, fcntl.LOCK_UN)
            reply = json.loads(client._lines.get(timeout=30))
            self.assertTrue(reply["result"].get("isError", False))
            self.assertIn("outcome recording failed", reply["result"]["content"][0]["text"])
            self.assertEqual(self.file.read_text(), AFTER)
            self.assertFalse(self.record.exists())
            saved.rename(self.record)
        self.assertEqual(self.status()["history"], "incomplete")

    def test_changed_ledger_is_not_evidence(self):
        self.create()
        with self.client() as client:
            self.assertFalse(client.call_tool("view_file", ARGS)[1])
        entry = json.loads(self.ledger.read_text())
        entry["duration_ms"] += 1
        self.ledger.write_text(json.dumps(entry) + "\n")
        self.assertEqual(self.status()["ledger"], "unconfirmed")
        self.assertEqual(self.status()["history"], "incomplete")

    def test_changes_during_checkpoint(self):
        self.create()
        with self.client() as client, (self.work / ".code-companion/checkpoints.lock").open("xb") as lock:
            self.start_write(client, lock)
            attempt = json.loads(self.record.read_text())["task"]["operations"][0]
            self.assertIsNone(attempt["outcome"])
            self.file.write_text("external")
            fcntl.flock(lock, fcntl.LOCK_UN)
            reply = json.loads(client._lines.get(timeout=30))
            self.assertTrue(reply["result"]["isError"])
        self.assertEqual(self.file.read_text(), "external")
        report = self.status()
        self.assertEqual(report["history"], "incomplete")
        self.assertFalse(report["operations"][0]["consistent_with_result"])


if __name__ == "__main__":
    print("binary", digest(BINARY))
    unittest.main(verbosity=2)
