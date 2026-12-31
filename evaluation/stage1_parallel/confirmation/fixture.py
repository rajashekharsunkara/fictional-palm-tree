"""Disposable projects and the real binary under test. No user workspace is ever touched."""

import hashlib
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2] if len(HERE.parents) >= 3 else HERE
BINARY = Path(os.environ.get("CC_BINARY", REPO / "code-companion-rs/target/release/code-companion"))


class Failed(AssertionError):
    pass


def require(condition, name):
    """Explicit check that survives `python -O`."""
    if not condition:
        raise Failed(name)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def pick_temp_parent():
    """Prefer TMPDIR/CC_TMPDIR if writable (outside any repo), falling back to /tmp."""
    candidates = []
    for key in ("CC_TMPDIR", "TMPDIR"):
        val = os.environ.get(key)
        if val:
            candidates.append(Path(val))
    candidates.extend([Path("/var/tmp"), Path("/tmp")])
    for path in candidates:
        if not path.is_dir():
            continue
        resolved = path.resolve()
        if any((p / ".git").exists() for p in (resolved, *resolved.parents)):
            continue
        try:
            probe = tempfile.TemporaryDirectory(prefix="cc-a2-p-", dir=str(resolved))
            probe.cleanup()
            return resolved
        except OSError:
            continue
    raise Failed("no writable temporary directory outside every git repository")


class Lab:
    """One private temporary tree outside every repository."""

    def __init__(self, workers):
        self.workers = workers
        parent = pick_temp_parent()
        self._temp = tempfile.TemporaryDirectory(prefix="cc-a2-", dir=str(parent))
        self.base = Path(self._temp.name).resolve()
        require(
            not any((p / ".git").exists() for p in (self.base, *self.base.parents)),
            "temporary tree is inside a repository",
        )
        for name in ("project", "home", "config", "observer", "enrollment", "harness"):
            (self.base / name).mkdir(mode=0o700)
        self.project = self.base / "project"
        self.env = {
            "HOME": str(self.base / "home"),
            "PATH": os.environ["PATH"],
            "LANG": "C.UTF-8",
            "TERM": "xterm-256color",
            "CODE_COMPANION_CONFIG_DIR": str(self.base / "config"),
            "TOKIO_WORKER_THREADS": str(workers),
        }

    def cli(self, *args, binary=None, ok=True, stdin=subprocess.DEVNULL, timeout=30):
        target = str(binary or BINARY)
        run = subprocess.run(
            [target, *map(str, args)],
            env=self.env,
            cwd=self.base,
            capture_output=True,
            timeout=timeout,
            stdin=stdin,
        )
        require(
            (run.returncode == 0) == ok,
            f"cli {args[:3]} exit {run.returncode}: {run.stderr[-500:]!r}",
        )
        if not ok:
            return run.stderr.decode(errors="replace")
        return json.loads(run.stdout)

    def write(self, name, text):
        path = self.project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode() if isinstance(text, str) else text)
        return path

    def start_task(self, name="shop.txt", text="price = 10  # old clients read this\n", binary=None):
        self.write(name, text)
        return self.cli("task", "start", "--file", name, "--root", self.project, binary=binary)["task"]

    def status(self, task, binary=None):
        return self.cli("task", "status", task, "--root", self.project, binary=binary)

    def create_trial(self, name="build/item.txt", text="old = True\n", binary=None):
        output = self.write(name, text)
        return self.cli(
            "trial",
            "create",
            "--root",
            self.project,
            "--output",
            f"build/{output.name}" if name.startswith("build/") else name,
            binary=binary,
        )

    def mcp(self, *args, **kwargs):
        return Mcp(self, *args, **kwargs)

    def close(self):
        self._temp.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class Mcp:
    """Minimal newline-delimited JSON-RPC client for the real stdio server."""

    def __init__(self, lab, *extra, root=None, task=None, binary=None, trial_id=None):
        target = str(binary or BINARY)
        if trial_id:
            argv = [target, "trial", "serve", trial_id]
        else:
            argv = [target, "--transport", "stdio", "--root", str(root or lab.project), *extra]
            if task:
                argv += ["--observe-task", task]
        self.log = (lab.base / "harness" / f"mcp-{time.monotonic_ns()}.log").open("wb")
        self.proc = subprocess.Popen(
            argv,
            env=lab.env,
            cwd=root or lab.project,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.log,
        )
        self.next = 0
        self.request(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "agent2-lab", "version": "0"},
            },
        )
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        # Record the live OS thread count and environ TOKIO_WORKER_THREADS of the child process.
        status = Path(f"/proc/{self.proc.pid}/status").read_text()
        self.threads = int(status.split("Threads:")[1].split()[0])
        raw_env = Path(f"/proc/{self.proc.pid}/environ").read_bytes().split(b"\0")
        self.worker_env = next(
            (e.decode().split("=", 1)[1] for e in raw_env if e.startswith(b"TOKIO_WORKER_THREADS=")),
            None,
        )

    def send(self, message):
        self.proc.stdin.write(json.dumps(message).encode() + b"\n")
        self.proc.stdin.flush()

    def request(self, method, params):
        self.next += 1
        self.send({"jsonrpc": "2.0", "id": self.next, "method": method, "params": params})
        while True:
            line = self.proc.stdout.readline()
            require(line, f"MCP server closed during {method}")
            value = json.loads(line)
            if value.get("id") == self.next:
                return value

    def list_tools(self):
        reply = self.request("tools/list", {})
        return [t["name"] for t in reply.get("result", {}).get("tools", [])]

    def call(self, name, **arguments):
        reply = self.request("tools/call", {"name": name, "arguments": arguments})
        if "error" in reply:
            return reply["error"].get("message", ""), True
        result = reply["result"]
        text = "".join(c.get("text", "") for c in result.get("content", []))
        return text, bool(result.get("isError"))

    def close(self):
        if self.proc.poll() is None:
            self.proc.stdin.close()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.proc.stdout.close()
        self.log.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
