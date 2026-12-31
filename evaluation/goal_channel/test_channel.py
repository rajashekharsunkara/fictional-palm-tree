"""Tests only against the pinned disposable project and our own simulated terminal."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import errno
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from preview import Context, Provisional, Request, guard, prepare

PREVIEW = Path(__file__).resolve().with_name("preview.py")
CHECKOUT = Path(os.environ["TODOMVC_CHECKOUT"]).resolve()
COMMAND = [sys.executable, "-B", str(PREVIEW), str(CHECKOUT)]


def automated_terminal(note):
    pid, master = pty.fork()
    if pid == 0:
        os.execv(COMMAND[0], COMMAND)
    data = bytearray()
    deadline = time.monotonic() + 20
    sent = False
    reaped = False
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
                raise TimeoutError("preview did not finish")
            try:
                chunk = os.read(master, 4096)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            data.extend(chunk)
            if not sent and b"preserve or demonstrate?" in data:
                if (
                    b"task left" not in data
                    or b"item left" not in data
                    or b"120 seconds" not in data
                ):
                    raise AssertionError("prompt omitted the consequence or lifetime")
                os.write(master, note + b"\n")
                sent = True
        _, status = os.waitpid(pid, 0)
        reaped = True
        if os.waitstatus_to_exitcode(status) != 0 or not sent:
            raise AssertionError("lab did not complete a terminal exchange")
        return bytes(data)
    finally:
        os.close(master)
        if not reaped:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


class Channel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        guard()
        cls.seed = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.seed.cleanup)
        cls.owner = Path(cls.seed.name) / "owner"
        prepare(CHECKOUT, cls.owner)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "copy"
        shutil.copytree(self.owner, self.root)
        self.ctx = Context(
            "client-a",
            "session-a",
            "task-a",
            1,
            self.root,
            "regenerate",
            "wording lost",
            "one comparison",
        )

    def test_scope_binding(self):
        for key, value in dict(
            client="b",
            session="b",
            task="b",
            revision=2,
            root=self.owner,
            operation="apply",
            consequence="other",
            scope="forever",
        ).items():
            req = Request(self.ctx)
            with self.subTest(field=key):
                with self.assertRaisesRegex(ValueError, "context changed"):
                    req.consume(replace(self.ctx, **{key: value}), "replace it")
                with self.assertRaisesRegex(ValueError, "closed"):
                    req.consume(self.ctx, "second attempt")

    def test_snapshot(self):
        req = Request(self.ctx)
        (self.root / "dist/template.js").write_text("later change")
        with self.assertRaisesRegex(ValueError, "stale fixture"):
            req.consume(self.ctx, "only a preview")

    def test_identical_directory_replacement(self):
        req = Request(self.ctx)
        self.root.rename(self.root.with_name("old"))
        shutil.copytree(self.owner, self.root)
        with self.assertRaisesRegex(ValueError, "workspace changed"):
            req.consume(self.ctx, "only a preview")

    def test_expiry(self):
        with patch("preview.time.monotonic", side_effect=[10, 130]):
            req = Request(self.ctx)
            with self.assertRaisesRegex(ValueError, "expired"):
                req.consume(self.ctx, "stale")

    def test_single_consumption(self):
        req = Request(self.ctx)

        def consume(_):
            try:
                return req.consume(self.ctx, "keep local terminology")
            except ValueError as exc:
                self.assertEqual(str(exc), "closed request")
                return None

        with ThreadPoolExecutor(4) as pool:
            captured = list(filter(None, pool.map(consume, range(12))))
        self.assertEqual(captured, [Provisional(self.ctx, "keep local terminology")])
        self.assertNotIn("terminology", repr(captured))

    def test_decline(self):
        for value in (None, ""):
            req = Request(self.ctx)
            self.assertIsNone(req.consume(self.ctx, value))
            with self.assertRaisesRegex(ValueError, "closed"):
                req.consume(self.ctx, "late")

    def test_bad_note(self):
        for answer in (True, {"approved": True}, "  ", "x\nwrite", "é" * 257):
            with (
                self.subTest(answer_type=type(answer).__name__),
                self.assertRaisesRegex(ValueError, "invalid local note"),
            ):
                Request(self.ctx).consume(self.ctx, answer)

    def test_pipe_cannot_supply_goal(self):
        proc = subprocess.run(
            COMMAND,
            input="keep my change\n",
            text=True,
            capture_output=True,
            timeout=20,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("local terminal required", proc.stderr)
        self.assertNotIn("provisional", proc.stdout)

    def test_automated_terminal_is_only_provisional(self):
        note = b"preserve the lab wording cc_marker"
        transcript = automated_terminal(note)
        self.assertIn(b"Goal signal provisional.", transcript)
        self.assertIn(b"No authority granted", transcript)
        self.assertNotIn(note, transcript)
        self.assertIn(b"Goal unresolved.", automated_terminal(b""))


if __name__ == "__main__":
    unittest.main()
