"""A real terminal emulator (tmux) as the oracle for what was on screen.

The program under test never reports its own screen. Each Terminal owns a private tmux server.
"""

import os
import shlex
import subprocess
import time
import uuid
from pathlib import Path


class Terminal:
    def __init__(self, base, argv, env, cwd=None, cols=100, rows=40):
        self.base = Path(base)
        self.sock = self.base / f"tmux-{uuid.uuid4().hex[:8]}"
        self.status = self.base / f"status-{uuid.uuid4().hex[:8]}"
        inner = "env -i " + " ".join(shlex.quote(f"{k}={v}") for k, v in env.items())
        inner += " " + " ".join(shlex.quote(str(a)) for a in argv)
        # Keep the pane after exit so the final screen can still be captured.
        shell = f"{inner}; echo $? > {shlex.quote(str(self.status))}; exec sleep 600"
        self._tmux(
            "-f", "/dev/null", "new-session", "-d", "-x", str(cols), "-y", str(rows),
            "-c", str(cwd or self.base), "sh", "-c", shell,
        )

    def _tmux(self, *args, check=True):
        run = subprocess.run(
            ["tmux", "-u", "-S", str(self.sock), *args],
            capture_output=True,
            timeout=20,
            env={"PATH": os.environ["PATH"], "LANG": "C.UTF-8", "TERM": "xterm-256color"},
        )
        if check and run.returncode:
            raise RuntimeError(f"tmux {args[:3]} failed: {run.stderr!r}")
        return run.stdout.decode("utf-8", "replace")

    def screen(self, history=False):
        """Visible cells only, unless history is asked for."""
        extra = ["-S", "-"] if history else []
        return self._tmux("capture-pane", "-p", *extra)

    def wait_for(self, text, timeout=20):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            seen = self.screen()
            if text in seen:
                return seen
            if self.status.exists():
                time.sleep(0.05)
                seen = self.screen(history=True)
                if text in seen:
                    return seen
                raise AssertionError(f"process exited before {text!r}; screen:\n{seen}")
            time.sleep(0.02)
        raise AssertionError(f"timed out waiting for {text!r}; screen:\n{self.screen()}")

    def type(self, text):
        self._tmux("send-keys", "-l", "--", text)

    def enter(self):
        self._tmux("send-keys", "Enter")

    def key(self, name):
        self._tmux("send-keys", name)

    def paste(self, text):
        """What a terminal does on paste: the whole buffer arrives at once, LF sent as CR."""
        self._tmux("set-buffer", "--", text)
        self._tmux("paste-buffer", "-p")

    def slow_paste(self, first, rest, delay=1.0):
        """One two-line paste split by a slow link. Markers are sent only if the program asked."""
        marked = self._tmux("display-message", "-p", "#{bracket_paste_flag}").strip() == "1"
        self.type(("\x1b[200~" if marked else "") + first)
        self.enter()
        time.sleep(delay)
        if not self.status.exists():
            self.type(rest + ("\x1b[201~" if marked else ""))
        return marked

    def resize(self, cols, rows):
        self._tmux("resize-window", "-x", str(cols), "-y", str(rows))

    def pane_pid(self):
        return int(self._tmux("display-message", "-p", "#{pane_pid}").strip())

    def pane_tty(self):
        return self._tmux("display-message", "-p", "#{pane_tty}").strip()

    def wait_exit(self, timeout=30):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.status.exists():
                text = self.status.read_text().strip()
                if text:
                    return int(text)
            time.sleep(0.02)
        raise AssertionError(f"process did not exit; screen:\n{self.screen()}")

    def close(self):
        """Hang up the terminal, as a lost connection does."""
        self._tmux("kill-server", check=False)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
