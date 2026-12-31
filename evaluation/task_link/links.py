"""Check explicit task-to-trial references on local Linux release processes."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "stage1"))
import exercise as lab
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workspace_task"))
from switch import PROBE, enter, release


class Link(unittest.TestCase):
    def setUp(self):
        self.trial = lab.Trial()
        self.addCleanup(self.trial.doCleanups)
        self.trial.setUp()
        self.base = self.trial.base
        self.project = self.trial.owner
        self.target = self.trial.output
        self.env = self.trial.env
        self.launch = self.base / "ordinary"
        self.launch.write_text('#!/bin/sh\nexec "$TRIAL_BIN" "$@" --observe-task "$TASK_ID"\n')
        self.launch.chmod(0o700)

    def task(self, *args, ok=True):
        p = subprocess.run([lab.BINARY, "task", *args, "--root", self.project], env=self.env,
                           cwd=self.base, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        self.assertNotIn(lab.NOTE.encode(), p.stdout + p.stderr)
        self.assertEqual(p.returncode == 0, ok, p.stderr)
        if ok:
            return json.loads(p.stdout)

    def start(self):
        info = self.task("start", "--file", self.target.relative_to(self.project))
        self.assertTrue(info["linkable"])
        self.id = self.env["TASK_ID"] = info["task"]
        self.record = self.base / "private/tasks" / self.id / "task.json"
        self.trial.create()

    def ordinary(self):
        client = lab.StdioMcpClient(self.launch, self.project, self.env)
        self.addCleanup(client._proc.stdout.close)
        self.addCleanup(client._proc.stderr.close)
        return client

    def link(self, trial=None, revision=1, trial_revision=1, ok=True):
        before = self.record.read_bytes()
        receipt = self.task("link", self.id, "--trial", trial or self.trial.id,
                            "--revision", str(revision), "--trial-revision", str(trial_revision), ok=ok)
        if ok:
            self.assertEqual(receipt["state"], "matched_start")
            self.assertFalse(receipt["authority_granted"])
            self.assertFalse(receipt["verified_behavior"])
        else:
            self.assertEqual(self.record.read_bytes(), before)

    def status(self):
        return self.task("status", self.id)

    def test_public_copy_and_independent_note(self):
        self.project = self.trial.owner = self.base / "todo"
        lab.prepare(Path(os.environ["TODOMVC_CHECKOUT"]), self.project)
        self.target = self.trial.output = self.project / lab.OUTPUT
        initial = lab.manifest(self.project)
        self.assertEqual(len(initial), 24)
        self.start()
        with self.ordinary() as client:
            self.assertFalse(client.call_tool("view_file", {"file_path": lab.OUTPUT})[1])
        self.trial.goal()
        self.link(trial_revision=2)
        self.assertNotIn(lab.NOTE, self.record.read_text())
        self.assertEqual(self.status()["link"]["state"], "matched_start")
        with self.trial.client() as client:
            self.assertTrue(client.call_tool("run_command", {"command": "echo refused"})[1])
            self.assertFalse(client.call_tool("write_file", {
                "file_path": self.trial.file.name, "content": (self.project / lab.SOURCE).read_text()})[1])
        self.assertEqual(lab.digest(self.trial.file), initial[lab.SOURCE])
        self.assertEqual(self.status()["link"]["state"], "matched_start")
        with self.trial.client() as client:
            self.assertFalse(client.call_tool("undo_last_edit", {"file_path": self.trial.file.name})[1])
        self.assertEqual(lab.digest(self.trial.file), initial[lab.OUTPUT])
        self.assertEqual(self.status()["link"]["state"], "matched_start")
        self.trial.cli("goal", self.trial.id, "--clear")
        self.assertEqual(self.status()["link"]["state"], "unresolved")
        after = {p: h for p, h in lab.manifest(self.project).items() if not p.startswith(".code-companion/")}
        self.assertEqual(initial, after)
        print("TodoMVC owner before and after", lab.fingerprint(after))

    def test_twin_and_different_selection(self):
        self.start()
        twin = self.base / "twin"
        shutil.copytree(self.project, twin)
        other = self.trial.cli("create", "--root", twin, "--output", "build/" + lab.NAME)
        self.link(other["capture"]["id"], ok=False)
        (self.project / "build/other.txt").write_bytes(self.target.read_bytes())
        other = self.trial.cli("create", "--root", self.project, "--output", "build/other.txt")
        self.link(other["capture"]["id"], ok=False)
        self.assertIsNone(self.status()["link"])

    def test_same_bytes_replaced_and_initial_drift(self):
        self.start()
        replacement = self.project / "replacement"
        replacement.write_bytes(self.target.read_bytes())
        replacement.replace(self.target)
        self.link(ok=False)
        self.trial.create()
        self.link(ok=False)
        self.assertEqual(self.target.read_text(), lab.BEFORE)

    def test_drift_after_link(self):
        self.start()
        self.link()
        original = self.target.read_bytes()
        self.target.write_text("temporary edit")
        self.target.write_bytes(original)
        self.assertEqual(self.status()["link"]["state"], "unresolved")
        self.target.write_text("owner edit")
        self.assertEqual(self.status()["link"]["state"], "unresolved")
        self.assertEqual(self.trial.file.read_text(), lab.BEFORE)
        self.assertEqual(self.target.read_text(), "owner edit")

    def test_ordinary_revision_and_explicit_relink(self):
        self.start()
        self.link()
        self.task("revise", self.id, "--revision", "1")
        self.assertEqual(self.status()["link"]["state"], "unresolved")
        self.assertEqual(self.status()["link"]["reason"], "Task revision changed")
        self.task("revise", self.id, "--revision", "1", ok=False)
        self.link(revision=1, ok=False)
        self.link(revision=2)
        with self.ordinary() as client:
            self.assertFalse(client.call_tool("get_current_workspace", {})[1])
        report = self.status()
        self.assertEqual(report["calls"][0]["operation"]["revision"], 2)
        self.assertEqual(report["link"]["state"], "matched_start")

    def test_stale_trial_revision(self):
        self.start()
        self.trial.goal()
        self.link(ok=False)
        self.assertIsNone(self.status()["link"])

    def test_one_binding_per_revision(self):
        self.start()
        self.link()
        reset = self.trial.cli("reset", self.trial.id)["capture"]["id"]
        self.link(reset, ok=False)
        self.assertEqual(self.status()["link"]["trial"], self.trial.id)

    def test_active_or_damaged_trial(self):
        self.start()
        with self.trial.client() as client:
            self.link(ok=False)
            self.assertFalse(client.call_tool("view_file", lab.ARGS)[1])
        self.link()
        self.trial.ledger.unlink()
        self.assertEqual(self.status()["link"]["state"], "unresolved")

    def test_trial_external_write(self):
        self.start()
        self.link()
        self.trial.file.write_text("local trial edit")
        self.assertEqual(self.status()["link"]["state"], "unresolved")
        self.assertEqual(self.trial.file.read_text(), "local trial edit")
        self.assertEqual(self.target.read_text(), lab.BEFORE)

    def test_task_ledger_missing(self):
        self.start()
        with self.ordinary() as client:
            self.assertFalse(client.call_tool("get_current_workspace", {})[1])
        self.link()
        (self.project / ".code-companion/logs/activity.jsonl").unlink()
        self.assertEqual(self.status()["link"]["state"], "unresolved")

    def test_git_index_only_change(self):
        def git(*args):
            subprocess.run(["git", "-c", "user.name=Example", "-c", "user.email=test@example.invalid",
                            *args], cwd=self.project, env=self.env, check=True, timeout=10)
        git("init", "-q")
        git("add", ".")
        git("commit", "-qm", "base")
        self.target.write_text("local working tree")
        self.start()
        self.link()
        git("add", ".")
        self.assertEqual(self.target.read_text(), "local working tree")
        self.assertEqual(self.status()["link"]["state"], "unresolved")

    def test_inflight_old_revision_keeps_identity(self):
        self.start()
        (self.project / "test_probe.py").write_text(PROBE)
        with self.ordinary() as client:
            enter(client, self.project)
            try:
                self.link(ok=False)
                self.task("revise", self.id, "--revision", "1")
            finally:
                release(client, self.project)
            self.assertFalse(client.call_tool("get_current_workspace", {})[1])
        calls = self.status()["calls"]
        self.assertEqual([c["operation"]["revision"] for c in calls], [1, 2])
        self.assertTrue(all(c["ledger_matched"] for c in calls))


if __name__ == "__main__":
    print("binary", lab.digest(lab.BINARY))
    unittest.main(verbosity=2)
