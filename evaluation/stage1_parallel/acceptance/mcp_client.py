"""Minimal stdio JSON-RPC MCP client with Tokio worker-thread probing."""

from __future__ import annotations

import json
from pathlib import Path
import queue
import subprocess
import threading
import time
from typing import Any


def count_tokio_workers(pid: int) -> dict[str, Any]:
    """Read /proc/<pid>/task/*/comm to empirically verify Tokio worker thread count."""
    task_dir = Path(f"/proc/{pid}/task")
    if not task_dir.is_dir():
        return {"pid": pid, "tokio_worker_threads": None, "thread_comms": []}
    comms: list[str] = []
    for tid in sorted(task_dir.iterdir()):
        try:
            comms.append((tid / "comm").read_text(encoding="utf-8", errors="replace").strip())
        except OSError:
            continue
    tokio_workers = [c for c in comms if c.startswith("tokio-rt-worker") or c.startswith("tokio-runtime")]
    return {
        "pid": pid,
        "tokio_rt_threads": len(tokio_workers),
        "tokio_comms": tokio_workers,
        "all_thread_comms": sorted(comms),
        "all_threads": len(comms),
    }


class McpClient:
    def __init__(
        self,
        binary: Path,
        args: list[str],
        cwd: Path,
        env: dict[str, str],
        client_name: str = "stage1-acceptance",
    ) -> None:
        self.binary = binary
        self.args = args
        self._proc = subprocess.Popen(
            [str(binary), *args],
            cwd=str(cwd),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._next_id = 1
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._stderr: list[str] = []
        self._t_out = threading.Thread(target=self._pump_stdout, daemon=True)
        self._t_err = threading.Thread(target=self._pump_stderr, daemon=True)
        self._t_out.start()
        self._t_err.start()
        try:
            init = self.request(
                "initialize",
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": client_name, "version": "0.1.0"},
                },
                timeout=30.0,
            )
            if "result" not in init:
                raise AssertionError(f"MCP initialize failed: {init}")
            self.notify("notifications/initialized", {})
        except Exception:
            self.close()
            raise

    @property
    def pid(self) -> int:
        return self._proc.pid

    def __enter__(self) -> "McpClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _pump_stdout(self) -> None:
        assert self._proc.stdout is not None
        try:
            for line in self._proc.stdout:
                self._lines.put(line)
        finally:
            self._lines.put(None)

    def _pump_stderr(self) -> None:
        assert self._proc.stderr is not None
        for line in self._proc.stderr:
            self._stderr.append(line)

    def stderr_text(self) -> str:
        return "".join(self._stderr)

    def send_raw(self, payload: dict[str, Any]) -> None:
        assert self._proc.stdin is not None
        try:
            self._proc.stdin.write(json.dumps(payload) + "\n")
            self._proc.stdin.flush()
        except OSError as exc:
            raise AssertionError(f"MCP stdin write failed: {exc}; stderr={self.stderr_text()!r}") from exc

    def notify(self, method: str, params: dict[str, Any]) -> None:
        self.send_raw({"jsonrpc": "2.0", "method": method, "params": params})

    def recv_json(self, timeout: float = 30.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError(f"Timed out waiting for MCP message; stderr={self.stderr_text()!r}")
            try:
                line = self._lines.get(timeout=rem)
            except queue.Empty as exc:
                raise AssertionError(f"Timed out waiting for MCP message; stderr={self.stderr_text()!r}") from exc
            if line is None:
                raise AssertionError(f"MCP stdout closed unexpectedly; stderr={self.stderr_text()!r}")
            line = line.strip()
            if not line:
                continue
            return json.loads(line)

    def request(self, method: str, params: dict[str, Any], timeout: float = 60.0) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        self.send_raw({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError(f"Timed out waiting for MCP {method}; stderr={self.stderr_text()!r}")
            msg = self.recv_json(timeout=rem)
            if msg.get("id") == req_id:
                return msg

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        meta: dict[str, Any] | None = None,
        timeout: float = 60.0,
    ) -> tuple[str, bool, dict[str, Any]]:
        params: dict[str, Any] = {"name": name, "arguments": arguments}
        if meta is not None:
            params["_meta"] = meta
        resp = self.request("tools/call", params, timeout=timeout)
        result = resp.get("result")
        if not isinstance(result, dict):
            raise AssertionError(f"Unexpected tools/call response for {name}: {resp}")
        is_error = bool(result.get("isError", False))
        blocks = result.get("content") or []
        texts = [str(b.get("text", "")) for b in blocks if isinstance(b, dict) and "text" in b]
        return "\n".join(texts), is_error, result

    def close(self) -> None:
        try:
            if self._proc.stdin and not self._proc.stdin.closed:
                self._proc.stdin.close()
        except OSError:
            pass
        if self._proc.poll() is None:
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=3)
        self._t_out.join(timeout=2)
        self._t_err.join(timeout=2)
        for pipe in (self._proc.stdout, self._proc.stderr):
            try:
                if pipe and not pipe.closed:
                    pipe.close()
            except OSError:
                pass
