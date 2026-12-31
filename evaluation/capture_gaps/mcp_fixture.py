"""Self-contained MCP stdio client and disposable /var/tmp workspace fixture manager.

Uses only Python stdlib. Every workspace and config directory is created under `/var/tmp`
(outside any ancestor `.git` repository boundary) and cleaned up deterministically on exit,
including restoring permissions on intentionally chmod-0000 test files/directories.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_BINARY = REPO_ROOT / "code-companion-rs/target/release/code-companion"

BEFORE = "baseline content line 1\n"
AFTER = "modified content line 1\n"
OTHER = "independent owner content\n"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def chmod_tree_writable(root: Path) -> None:
    """Restore owner rwx/rw permissions bottom-up/top-down so chmod-0000 fixtures delete cleanly."""
    if not root.exists() and not root.is_symlink():
        return
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dp = Path(dirpath)
        try:
            os.chmod(dp, 0o700)
        except OSError:
            pass
        for d in dirnames:
            p = dp / d
            if not p.is_symlink():
                try:
                    os.chmod(p, 0o700)
                except OSError:
                    pass
        for fn in filenames:
            p = dp / fn
            if not p.is_symlink():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass


def ensure_no_ancestor_git(path: Path) -> None:
    for parent in [path, *path.parents]:
        if (parent / ".git").exists():
            raise RuntimeError(f"Fixture path {path} sits under an ancestor .git marker at {parent}")


def wait_for_flock(lock_file, proc: subprocess.Popen, timeout: float = 10.0) -> None:
    """Wait until Linux /proc/locks confirms `proc` is blocked acquiring FLOCK on `lock_file`."""
    st = os.fstat(lock_file.fileno())
    ino_suffix = f":{st.st_ino}"
    waiter_pid = str(proc.pid)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f"Server exited unexpectedly with code {proc.returncode} before lock contention")
        try:
            locks_text = Path("/proc/locks").read_text()
        except OSError:
            locks_text = ""
        for line in locks_text.splitlines():
            # Format: "<n>: -> FLOCK  ADVISORY  WRITE <pid> <maj>:<min>:<ino> 0 EOF"
            # Note: on btrfs subvolumes, /proc/locks reports the superblock dev rather than
            # fstat's subvolume anon dev, so match waiter PID + exact inode suffix.
            parts = line.split()
            if (
                len(parts) >= 7
                and parts[1] == "->"
                and parts[2] == "FLOCK"
                and parts[5] == waiter_pid
                and parts[6].endswith(ino_suffix)
            ):
                return
        time.sleep(0.01)
    raise TimeoutError(f"Timed out waiting for FLOCK contention by pid {waiter_pid} on inode {st.st_ino}")


class StdioMcpClient:
    """Minimal real JSON-RPC 2.0 MCP stdio client driving `code-companion serve`."""

    def __init__(
        self,
        binary: Path,
        workspace: Path,
        config_dir: Path,
        profile: str = "edit-test",
        extra_args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
        workers: int | None = None,
    ) -> None:
        self.binary = Path(binary)
        self.workspace = Path(workspace)
        self.config_dir = Path(config_dir)
        self._next_id = 10
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._stderr_chunks: list[str] = []

        env = dict(os.environ)
        env["CODE_COMPANION_CONFIG_DIR"] = str(self.config_dir)
        worker_count = str(workers if workers is not None else os.environ.get("TRIAL_TEST_WORKERS", "4"))
        env["TOKIO_WORKER_THREADS"] = worker_count
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if extra_env:
            env.update(extra_env)

        cmd = [
            str(self.binary),
            "serve",
            "--root",
            str(self.workspace),
            "--profile",
            profile,
        ]
        if extra_args:
            cmd.extend(extra_args)

        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )
        self._stdout_thread = threading.Thread(target=self._read_stdout, daemon=True)
        self._stderr_thread = threading.Thread(target=self._read_stderr, daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()
        self._handshake()

    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        try:
            for line in self.proc.stdout:
                s = line.strip()
                if s:
                    self._lines.put(s)
        finally:
            self._lines.put(None)

    def _read_stderr(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            self._stderr_chunks.append(line)

    @property
    def stderr_text(self) -> str:
        return "".join(self._stderr_chunks)

    def send_raw(self, payload: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def recv_message(self, timeout: float = 20.0) -> dict[str, Any]:
        line = self._lines.get(timeout=timeout)
        if line is None:
            raise EOFError(f"MCP server closed stdout unexpectedly. stderr:\n{self.stderr_text}")
        return json.loads(line)

    def recv_by_id(self, request_id: int, timeout: float = 25.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            remaining = max(0.05, deadline - time.monotonic())
            msg = self.recv_message(timeout=remaining)
            if msg.get("id") == request_id:
                return msg

    def _handshake(self) -> None:
        init_id = 1
        self.send_raw(
            {
                "jsonrpc": "2.0",
                "id": init_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "capture-gaps-audit", "version": "1.0"},
                },
            }
        )
        reply = self.recv_by_id(init_id, timeout=15.0)
        if "result" not in reply:
            raise RuntimeError(f"MCP initialize failed: {reply}\nstderr:\n{self.stderr_text}")
        self.send_raw({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})

    def send_tool_call(self, name: str, arguments: dict[str, Any]) -> int:
        req_id = self._next_id
        self._next_id += 1
        self.send_raw(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        return req_id

    def call_tool(self, name: str, arguments: dict[str, Any], timeout: float = 25.0) -> dict[str, Any]:
        req_id = self.send_tool_call(name, arguments)
        reply = self.recv_by_id(req_id, timeout=timeout)
        if "result" not in reply:
            raise RuntimeError(f"JSON-RPC error calling {name}: {reply}")
        return reply["result"]

    def kill(self) -> int:
        self.proc.kill()
        return self.proc.wait(timeout=10)

    def close(self) -> None:
        try:
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.close()
        except OSError:
            pass
        if self.proc.poll() is None:
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)

    def __enter__(self) -> "StdioMcpClient":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class WorkspaceFixture:
    """Disposable /var/tmp workspace + isolated private config directory."""

    def __init__(self, binary: Path, workers: int = 4) -> None:
        self.binary = Path(binary)
        self.workers = workers
        self.base = Path(tempfile.mkdtemp(prefix="cc-cap-fix-", dir="/var/tmp"))
        ensure_no_ancestor_git(self.base)
        self.project = self.base / "project"
        self.config = self.base / "config"
        self.project.mkdir(mode=0o755)
        self.config.mkdir(mode=0o700)
        self.target = self.project / "target.txt"

    def write(self, rel: str, content: str | bytes) -> Path:
        p = self.project / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
        return p

    def read(self, rel: str) -> str | None:
        p = self.project / rel
        return p.read_text(encoding="utf-8") if p.exists() else None

    def state_dir(self) -> Path:
        return self.project / ".code-companion"

    def client(
        self,
        profile: str = "edit-test",
        observe_task: str | None = None,
        extra_args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> StdioMcpClient:
        args = list(extra_args or [])
        if observe_task is not None:
            args.extend(["--observe-task", observe_task])
        return StdioMcpClient(
            binary=self.binary,
            workspace=self.project,
            config_dir=self.config,
            profile=profile,
            extra_args=args,
            extra_env=extra_env,
            workers=self.workers,
        )

    def _run_cli(self, argv: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["CODE_COMPANION_CONFIG_DIR"] = str(self.config)
        env["TOKIO_WORKER_THREADS"] = str(self.workers)
        return subprocess.run(
            [str(self.binary), *argv],
            env=env,
            text=True,
            capture_output=True,
            check=check,
            timeout=20,
        )

    def task_start(self, file_rel: str = "target.txt") -> dict[str, Any]:
        proc = self._run_cli(["task", "start", "--root", str(self.project), "--file", file_rel])
        return json.loads(proc.stdout)

    def task_status(self, task_id: str) -> dict[str, Any]:
        proc = self._run_cli(["task", "status", task_id, "--root", str(self.project)])
        return json.loads(proc.stdout)

    def ledger_entries(self) -> list[dict[str, Any]]:
        path = self.state_dir() / "logs/activity.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def undo_journal_data(self) -> dict[str, Any] | None:
        path = self.state_dir() / "undo_journal.json"
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def operations_data(self) -> dict[str, Any] | None:
        path = self.state_dir() / "operations.json"
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def shadow_blob_path(self, commit_ref: str, rel_path: str) -> Path:
        git_dir = self.state_dir() / "checkpoints.git"
        proc = subprocess.run(
            ["git", "--git-dir", str(git_dir), "rev-parse", f"{commit_ref}:{rel_path}"],
            text=True,
            capture_output=True,
            check=True,
            timeout=10,
        )
        oid = proc.stdout.strip()
        return git_dir / "objects" / oid[:2] / oid[2:]

    def cleanup(self) -> None:
        chmod_tree_writable(self.base)
        shutil.rmtree(self.base, ignore_errors=True)

    def __enter__(self) -> "WorkspaceFixture":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.cleanup()
