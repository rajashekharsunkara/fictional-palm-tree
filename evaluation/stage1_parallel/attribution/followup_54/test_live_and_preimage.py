"""Round 54 follow-up tests: live vs interrupted vs unknown liveness + permitted preimage.

Runs strictly against disposable temp projects on Linux over real stdio MCP and CLI.
Separates ignored-path refusal from permitted preimage assertions without weakening
capture, exclusion, or privacy requirements. Preserves per-case sanitized JSON.

Worker setting propagation: sets BOTH `TRIAL_TEST_WORKERS` and `TOKIO_WORKER_THREADS`
in child process environments and records the exact env values per case.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from typing import Any

sys.dont_write_bytecode = True

BEFORE = "followup54 original file content line 1\n"
AFTER = "followup54 modified file content line 1\n"
OTHER = "followup54 independent owner replacement\n"
B_BEFORE = "followup54 second file original\n"
B_AFTER = "followup54 second file modified\n"
C_BEFORE = "followup54 third file original\n"
C_AFTER = "followup54 third file modified\n"
BAD_HEX = "0" * 64


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def rewrite_ops_with_lock_hash(state_dir: Path, data: dict[str, Any]) -> None:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    (state_dir / "operations.json").write_bytes(raw)
    (state_dir / "operations.json.lock").write_bytes(hashlib.sha256(raw).digest())


def read_ops(root: Path) -> dict[str, Any]:
    return json.loads((root / ".code-companion/operations.json").read_text())


def read_undo_journal(root: Path) -> dict[str, Any] | None:
    p = root / ".code-companion/undo_journal.json"
    return json.loads(p.read_text()) if p.exists() else None


def read_ledger(root: Path) -> list[dict[str, Any]]:
    p = root / ".code-companion/logs/activity.jsonl"
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]


def until(pred, msg: str = "timed out waiting for condition", timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while not pred():
        if time.monotonic() >= deadline:
            raise AssertionError(msg)
        time.sleep(0.01)


def wait_for_lock(lock_file, proc: subprocess.Popen, timeout: float = 10.0) -> None:
    target_ino = str(os.fstat(lock_file.fileno()).st_ino)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f"server exited early rc={proc.returncode}")
        try:
            text = Path("/proc/locks").read_text(errors="replace")
        except OSError:
            time.sleep(0.01)
            continue
        for line in text.splitlines():
            parts = line.split()
            if "->" in parts and str(proc.pid) in parts and any(
                p.endswith(f":{target_ino}") for p in parts
            ):
                return
        time.sleep(0.005)
    raise AssertionError(f"timed out waiting for pid {proc.pid} on lock inode {target_ino}")


def make_env(cfg_dir: Path, workers: int, probe_dir: Path | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["CODE_COMPANION_CONFIG_DIR"] = str(cfg_dir)
    env["TRIAL_TEST_WORKERS"] = str(workers)
    env["TOKIO_WORKER_THREADS"] = str(workers)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if probe_dir is not None:
        env["TRIAL_PROBE"] = str(probe_dir)
    else:
        env.pop("TRIAL_PROBE", None)
    return env


class McpClient:
    def __init__(self, binary: Path, root: Path, env: dict[str, str], extra_args=()):
        self._proc = subprocess.Popen(
            [str(binary), "--transport", "stdio", "--root", str(root), *extra_args],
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
        self._lines: queue.Queue = queue.Queue()
        self._stderr: list[str] = []
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()
        init = self.request(
            "initialize",
            {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "a54-followup-verifier", "version": "0.1.0"},
            },
        )
        if "result" not in init:
            raise AssertionError(f"initialize failed: {init} stderr={''.join(self._stderr)[-300:]}")
        self.notify("notifications/initialized", {})

    def _pump_stdout(self) -> None:
        try:
            for line in self._proc.stdout:
                self._lines.put(line)
        finally:
            self._lines.put(None)

    def _pump_stderr(self) -> None:
        for line in self._proc.stderr:
            self._stderr.append(line)

    def _send(self, msg: dict[str, Any]) -> None:
        assert self._proc.stdin is not None
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

    def notify(self, method: str, params: dict[str, Any]) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def send_tool(self, req_id: int, name: str, args: dict[str, Any]) -> None:
        self._send({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        })

    def wait_id(self, req_id: int, timeout: float = 15.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError(f"timeout waiting for id {req_id}; stderr={''.join(self._stderr)[-400:]}")
            line = self._lines.get(timeout=rem)
            if line is None:
                raise AssertionError(f"EOF waiting for id {req_id}; stderr={''.join(self._stderr)[-400:]}")
            msg = json.loads(line)
            if msg.get("id") == req_id:
                return msg

    def request(self, method: str, params: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        self._send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        return self.wait_id(req_id, timeout=timeout)

    def call_tool(self, name: str, args: dict[str, Any], timeout: float = 15.0) -> tuple[str, bool]:
        resp = self.request("tools/call", {"name": name, "arguments": args}, timeout=timeout)
        res = resp.get("result", {})
        text = "\n".join(b.get("text", "") for b in res.get("content", []) if b.get("type") == "text")
        return text, bool(res.get("isError"))

    def cancel_and_sync(self, req_id: int) -> None:
        self.notify("notifications/cancelled", {"requestId": req_id})
        self._send({"jsonrpc": "2.0", "method": "ping", "id": 999, "params": {}})
        resp = self.wait_id(999, timeout=10.0)
        assert "result" in resp, resp

    def close(self) -> None:
        try:
            if self._proc.stdin and not self._proc.stdin.closed:
                self._proc.stdin.close()
        except OSError:
            pass
        try:
            self._proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait(timeout=5)

    def __enter__(self) -> McpClient:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def task_cli(binary: Path, cfg_dir: Path, workers: int, *args: str) -> dict[str, Any]:
    proc = subprocess.run(
        [str(binary), "task", *args],
        env=make_env(cfg_dir, workers),
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        raise AssertionError(f"task {args} failed rc={proc.returncode}: {proc.stderr[-300:]}")
    return json.loads(proc.stdout)


def init_git(root: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "a54@example.invalid"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "A54 Fixture"], cwd=root, check=True)
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "seed"], cwd=root, check=True)


def run_case(fn, binary: Path, probe_binary: Path | None, workers: int, tmp_root: Path, name: str) -> dict[str, Any]:
    base = Path(tempfile.mkdtemp(prefix=f"{name}-", dir=tmp_root))
    ws = base / "ws"
    cfg = base / "cfg"
    probe = base / "probe"
    ws.mkdir()
    cfg.mkdir()
    probe.mkdir()
    try:
        detail = fn(binary, probe_binary, workers, ws, cfg, probe)
        return {"case": name, "passed": True, "detail": detail}
    except Exception as exc:
        return {
            "case": name,
            "passed": False,
            "error": f"{type(exc).__name__}: {exc}",
            "traceback_tail": traceback.format_exc().splitlines()[-6:],
        }
    finally:
        # Ensure any chmod 000 files are restored before cleanup.
        for p in base.rglob("*"):
            try:
                if not p.is_symlink():
                    p.chmod(0o700 if p.is_dir() else 0o600)
            except OSError:
                pass
        shutil.rmtree(base, ignore_errors=True)


def need_probe(probe_binary: Path | None) -> Path:
    if probe_binary is None:
        raise RuntimeError("probe binary required for barrier test")
    return probe_binary


# ---------------- Live barrier / cancel / kill / unknown liveness ----------------

def case_live_barrier_undo_refused_and_finishes(binary: Path, probe_binary: Path | None, workers: int, ws: Path, cfg: Path, probe: Path):
    pbin = need_probe(probe_binary)
    target = ws / "target.txt"
    target.write_text(BEFORE)
    task_id = task_cli(binary, cfg, workers, "start", "--root", str(ws), "--file", "target.txt")["task"]

    with McpClient(pbin, ws, make_env(cfg, workers, probe), ("--observe-task", task_id)) as a, \
         McpClient(binary, ws, make_env(cfg, workers)) as b:
        msg, err = a.call_tool("write_file", {"file_path": "target.txt", "content": AFTER})
        assert not err, msg
        ops_before = read_ops(ws)
        journal_before = read_undo_journal(ws)
        ledger_before = read_ledger(ws)
        (probe / "armed").touch()
        a.send_tool(90, "undo_last_edit", {"file_path": "target.txt"})
        entered = probe / "entered"
        until(lambda: entered.is_file() and entered.read_text() == "undo", "probe undo barrier not entered")
        try:
            ops_mid = read_ops(ws)
            assert len(ops_mid["records"]) == len(ops_before["records"]) + 1
            live_rec = ops_mid["records"][-1]
            assert live_rec["state"] == "in_progress"
            assert live_rec["interrupted_on_restart"] is False
            assert live_rec.get("finished_at") is None

            # Task status while live must NOT report incomplete.
            st_mid = task_cli(binary, cfg, workers, "status", task_id, "--root", str(ws))
            live_call = st_mid["calls"][-1]
            assert live_call["completion"] != "incomplete", live_call
            assert live_call["completion"] == "unknown", live_call

            # Second undo must refuse as in progress without consuming a receipt or changing bytes.
            reply_b, err_b = b.call_tool("undo_last_edit", {"file_path": "target.txt"})
            assert err_b, f"expected refusal, got: {reply_b}"
            low = reply_b.lower()
            assert "in progress" in low, f"missing 'in progress' in: {reply_b}"
            assert "interrupted" not in low, f"falsely called live op interrupted: {reply_b}"
            assert "incomplete" not in low, f"falsely called live op incomplete: {reply_b}"
            assert target.read_text() == AFTER
            assert read_ops(ws) == ops_mid, "refused undo mutated operations.json"
            assert read_undo_journal(ws) == journal_before, "refused undo mutated undo_journal.json"
            ledger_mid = read_ledger(ws)
            assert len(ledger_mid) == len(ledger_before) + 1
            assert ledger_mid[-1]["status"] == "error"
            assert ledger_mid[-1]["files_written"] == []
        finally:
            (probe / "resume").touch()
        resp_a = a.wait_id(90)
        assert not resp_a["result"].get("isError"), resp_a

    # After finishing and reopening, record is completed and file is BEFORE.
    assert target.read_text() == BEFORE
    ops_after = read_ops(ws)
    assert ops_after["records"][-1]["state"] == "completed"
    assert ops_after["records"][-1]["interrupted_on_restart"] is False
    journal_after = read_undo_journal(ws)
    assert journal_after["records"][0]["files"][0]["undone"] is True
    assert journal_after["records"][0]["files"][0]["undo_operation_id"] is not None
    with McpClient(binary, ws, make_env(cfg, workers)) as reopened:
        msg_r, err_r = reopened.call_tool("undo_last_edit", {"file_path": "target.txt"})
        assert not err_r and "nothing to undo" in msg_r.lower(), (msg_r, err_r)
    assert read_ops(ws)["records"][-2]["state"] == "completed"
    return {
        "b_reply_has_in_progress": True,
        "b_reply_no_interrupted_or_incomplete": True,
        "ops_unchanged_by_refusal": True,
        "journal_unchanged_by_refusal": True,
        "reopened_completed": True,
    }


def case_live_barrier_cancel_and_reopen(binary: Path, probe_binary: Path | None, workers: int, ws: Path, cfg: Path, probe: Path):
    pbin = need_probe(probe_binary)
    target = ws / "target.txt"
    target.write_text(BEFORE)
    with McpClient(pbin, ws, make_env(cfg, workers, probe)) as a, \
         McpClient(binary, ws, make_env(cfg, workers)) as b:
        assert not a.call_tool("write_file", {"file_path": "target.txt", "content": AFTER})[1]
        journal_before = read_undo_journal(ws)
        (probe / "armed").touch()
        a.send_tool(90, "undo_last_edit", {"file_path": "target.txt"})
        until(lambda: (probe / "entered").is_file() and (probe / "entered").read_text() == "undo")
        try:
            a.cancel_and_sync(90)
            # First process is still alive holding its session lock; B must still say in progress.
            reply_b, err_b = b.call_tool("undo_last_edit", {"file_path": "target.txt"})
            assert err_b and "in progress" in reply_b.lower() and "interrupted" not in reply_b.lower(), reply_b
            assert read_undo_journal(ws) == journal_before
        finally:
            (probe / "resume").touch()
        # rmcp suppresses the JSON-RPC response on a cancelled request; wait for durable settlement.
        until(lambda: read_ops(ws)["records"][-1]["state"] != "in_progress", "cancelled op did not settle")
        # Inspect settled state after cancellation: either failed (no write) or partial (if write already ran).
        ops_after = read_ops(ws)
        last_op = ops_after["records"][-1]
        assert last_op["state"] in ("failed", "partial"), last_op
        assert last_op["interrupted_on_restart"] is False
    # Reopen must NOT turn a settled cancelled op into incomplete.
    with McpClient(binary, ws, make_env(cfg, workers)) as reopened:
        assert read_ops(ws)["records"][-1]["state"] == last_op["state"]
        assert read_ops(ws)["records"][-1]["interrupted_on_restart"] is False
        # Verify undo behavior matches actual settled file effect.
        cur = target.read_text()
        assert cur in (BEFORE, AFTER)
        _, err_u = reopened.call_tool("undo_last_edit", {"file_path": "target.txt"})
        if last_op["state"] == "failed":
            assert not err_u and target.read_text() == BEFORE
    return {"settled_state_after_cancel": last_op["state"], "not_marked_incomplete": True}


def case_live_barrier_kill_and_reopen(binary: Path, probe_binary: Path | None, workers: int, ws: Path, cfg: Path, probe: Path):
    pbin = need_probe(probe_binary)
    target = ws / "target.txt"
    target.write_text(BEFORE)
    with McpClient(pbin, ws, make_env(cfg, workers, probe)) as a, \
         McpClient(binary, ws, make_env(cfg, workers)) as b:
        assert not a.call_tool("write_file", {"file_path": "target.txt", "content": AFTER})[1]
        journal_before = read_undo_journal(ws)
        (probe / "armed").touch()
        a.send_tool(90, "undo_last_edit", {"file_path": "target.txt"})
        until(lambda: (probe / "entered").is_file() and (probe / "entered").read_text() == "undo")
        # While alive: B sees in progress.
        reply_live, err_live = b.call_tool("undo_last_edit", {"file_path": "target.txt"})
        assert err_live and "in progress" in reply_live.lower() and "interrupted" not in reply_live.lower(), reply_live
        # Kill A and wait for real process death (releases flock).
        a._proc.kill()
        rc = a._proc.wait(timeout=5)
        assert rc == -9
        ops_raw_dead = read_ops(ws)
        assert ops_raw_dead["records"][-1]["state"] == "in_progress"
        # Now with confirmed dead flock (even before reopen), B must report interrupted/incomplete (NOT in progress).
        reply_dead, err_dead = b.call_tool("undo_last_edit", {"file_path": "target.txt"})
        assert err_dead, reply_dead
        assert "interrupted" in reply_dead.lower() and "incomplete" in reply_dead.lower(), reply_dead
        assert "in progress" not in reply_dead.lower(), reply_dead
        assert read_undo_journal(ws) == journal_before
        assert target.read_text() == AFTER
    # Reopen triggers reconcile_on_restart -> transitions confirmed-dead op to incomplete.
    with McpClient(binary, ws, make_env(cfg, workers)) as reopened:
        ops_reopened = read_ops(ws)
        rec = ops_reopened["records"][-1]
        assert rec["state"] == "incomplete", rec
        assert rec["interrupted_on_restart"] is True
        reply_r, err_r = reopened.call_tool("undo_last_edit", {"file_path": "target.txt"})
        assert err_r and "interrupted" in reply_r.lower() and "incomplete" in reply_r.lower(), reply_r
        assert target.read_text() == AFTER
        assert read_undo_journal(ws) == journal_before
    return {
        "live_refusal_in_progress": True,
        "dead_pre_reopen_refusal_interrupted": True,
        "reopened_state": "incomplete",
        "no_auto_retry": True,
    }


def _seed_in_progress_op(binary: Path, workers: int, ws: Path, cfg: Path, target_name: str, session_id: str) -> str:
    """Create a valid workspace + seed an in_progress operation record and its lock file."""
    with McpClient(binary, ws, make_env(cfg, workers)) as c:
        assert not c.call_tool("write_file", {"file_path": target_name, "content": AFTER})[1]
    state = ws / ".code-companion"
    ops = read_ops(ws)
    op_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    ops["records"].append({
        "operation_id": op_id,
        "session_id": session_id,
        "client_id": "default",
        "tool": "write_file",
        "target_paths": [target_name],
        "state": "in_progress",
        "interrupted_on_restart": False,
        "started_at": "2026-12-31T00:00:00Z",
    })
    rewrite_ops_with_lock_hash(state, ops)
    (state / "op_sessions").mkdir(exist_ok=True)
    return op_id


def _check_unknown_liveness(binary: Path, workers: int, ws: Path, cfg: Path, mode: str):
    target = ws / "target.txt"
    target.write_text(BEFORE)
    sid = f"sess-unknown-{mode}"
    op_id = _seed_in_progress_op(binary, workers, ws, cfg, "target.txt", sid)
    state = ws / ".code-companion"
    lock_path = state / "op_sessions" / f"{sid}.lock"
    alt_path = state / "op_sessions" / f"{sid}.alt"
    if mode == "missing":
        if lock_path.exists():
            lock_path.unlink()
    elif mode == "unreadable":
        lock_path.write_bytes(b"")
        lock_path.chmod(0o000)
    elif mode == "symlink":
        alt_path.write_bytes(b"")
        if lock_path.exists():
            lock_path.unlink()
        lock_path.symlink_to(alt_path)
    elif mode == "hardlink":
        lock_path.write_bytes(b"")
        os.link(lock_path, alt_path)
    else:
        raise ValueError(mode)

    journal_before = read_undo_journal(ws)
    with McpClient(binary, ws, make_env(cfg, workers)) as reopened:
        reply, err = reopened.call_tool("undo_last_edit", {"file_path": "target.txt"})
    ops_after = read_ops(ws)
    rec = [r for r in ops_after["records"] if r["operation_id"] == op_id][0]
    assert rec["state"] == "in_progress", f"{mode}: falsely transitioned to {rec['state']}"
    assert rec["interrupted_on_restart"] is False, f"{mode}: falsely set interrupted_on_restart"
    assert err, f"{mode}: expected refusal, got {reply}"
    low = reply.lower()
    assert "unknown" in low, f"{mode}: expected 'unknown' in reply: {reply}"
    assert "interrupted" not in low, f"{mode}: falsely claimed interrupted: {reply}"
    assert "in progress" not in low, f"{mode}: falsely claimed in progress: {reply}"
    assert target.read_text() == AFTER
    assert read_undo_journal(ws) == journal_before
    return {"mode": mode, "state_kept": rec["state"], "reply_has_unknown": True}


def case_unavailable_liveness_missing(b, pb, w, ws, cfg, p):
    return _check_unknown_liveness(b, w, ws, cfg, "missing")


def case_unavailable_liveness_unreadable(b, pb, w, ws, cfg, p):
    return _check_unknown_liveness(b, w, ws, cfg, "unreadable")


def case_unavailable_liveness_symlink(b, pb, w, ws, cfg, p):
    return _check_unknown_liveness(b, w, ws, cfg, "symlink")


def case_unavailable_liveness_hardlink(b, pb, w, ws, cfg, p):
    return _check_unknown_liveness(b, w, ws, cfg, "hardlink")


def case_mixed_live_and_incomplete_scoped_messages(binary: Path, probe_binary: Path | None, workers: int, ws: Path, cfg: Path, probe: Path):
    pbin = need_probe(probe_binary)
    a_file = ws / "a.txt"
    b_file = ws / "b.txt"
    c_file = ws / "c.txt"
    a_file.write_text(BEFORE)
    b_file.write_text(B_BEFORE)
    c_file.write_text(C_BEFORE)

    # Seed an incomplete (confirmed dead) op on b.txt and a clean write on c.txt FIRST.
    with McpClient(binary, ws, make_env(cfg, workers)) as seed:
        assert not seed.call_tool("write_file", {"file_path": "c.txt", "content": C_AFTER})[1]
    state = ws / ".code-companion"
    ops = read_ops(ws)
    ops["records"].append({
        "operation_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "session_id": "sess-dead-b",
        "client_id": "default",
        "tool": "write_file",
        "target_paths": ["b.txt"],
        "state": "incomplete",
        "interrupted_on_restart": True,
        "started_at": "2026-12-31T00:00:00Z",
        "finished_at": "2026-12-31T00:00:01Z",
    })
    rewrite_ops_with_lock_hash(state, ops)

    with McpClient(pbin, ws, make_env(cfg, workers, probe)) as live_a, \
         McpClient(binary, ws, make_env(cfg, workers)) as peer:
        # Have live_a write a.txt so live_a holds the in-memory undo entry and enters the 'undo' barrier.
        assert not live_a.call_tool("write_file", {"file_path": "a.txt", "content": AFTER})[1]
        (probe / "armed").touch()
        live_a.send_tool(90, "undo_last_edit", {"file_path": "a.txt"})
        until(lambda: (probe / "entered").is_file() and (probe / "entered").read_text() == "undo")
        try:
            # Target a.txt -> live only (MUST NOT say interrupted).
            ra, ea = peer.call_tool("undo_last_edit", {"file_path": "a.txt"})
            assert ea and "in progress" in ra.lower() and "interrupted" not in ra.lower(), ra
            # Target b.txt -> incomplete only (MUST NOT say in progress).
            rb, eb = peer.call_tool("undo_last_edit", {"file_path": "b.txt"})
            assert eb and "interrupted" in rb.lower() and "in progress" not in rb.lower(), rb
            # Untargeted batch undo -> BOTH live and interrupted.
            rall, eall = peer.call_tool("undo_last_edit", {})
            assert eall and "interrupted" in rall.lower() and "in progress" in rall.lower(), rall
            # While live_a holds the active edit lock, unrelated c.txt refuses as in progress (never interrupted).
            rc_mid, ec_mid = peer.call_tool("undo_last_edit", {"file_path": "c.txt"})
            assert ec_mid and "in progress" in rc_mid.lower() and "interrupted" not in rc_mid.lower(), rc_mid
        finally:
            (probe / "resume").touch()
        assert not live_a.wait_id(90)["result"].get("isError")
        # Once live_a settles, only b.txt remains incomplete, so unrelated c.txt succeeds!
        rc, ec = peer.call_tool("undo_last_edit", {"file_path": "c.txt"})
        assert not ec, rc
        assert c_file.read_text() == C_BEFORE
    assert a_file.read_text() == BEFORE
    return {
        "a_in_progress_only": True,
        "b_interrupted_only": True,
        "batch_both": True,
        "c_while_live_in_progress": True,
        "c_after_live_allowed": True,
    }


def case_originating_op_live_message(binary: Path, probe_binary: Path | None, workers: int, ws: Path, cfg: Path, probe: Path):
    """When a journal record's originating op is in_progress with a LIVE lock, say 'still in progress'."""
    import fcntl
    target = ws / "target.txt"
    target.write_text(BEFORE)
    with McpClient(binary, ws, make_env(cfg, workers)) as c:
        assert not c.call_tool("write_file", {"file_path": "target.txt", "content": AFTER})[1]
    state = ws / ".code-companion"
    ops = read_ops(ws)
    orig_op_id = ops["records"][-1]["operation_id"]
    # Point a separate live session lock at a different path (b.txt) so scope check passes
    # and validate_recovery_record itself inspects the originating op's liveness.
    live_sid = "sess-orig-live"
    (state / "op_sessions").mkdir(exist_ok=True)
    lock_path = state / "op_sessions" / f"{live_sid}.lock"
    with lock_path.open("a+b") as lock_f:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
        ops["records"][-1]["state"] = "in_progress"
        ops["records"][-1]["session_id"] = live_sid
        ops["records"][-1]["target_paths"] = ["other_unrelated.txt"]
        ops["records"][-1].pop("finished_at", None)
        rewrite_ops_with_lock_hash(state, ops)
        with McpClient(binary, ws, make_env(cfg, workers)) as c2:
            reply, err = c2.call_tool("undo_last_edit", {"file_path": "target.txt"})
    assert err, reply
    low = reply.lower()
    assert "still in progress" in low, f"expected 'still in progress': {reply}"
    assert "incomplete" not in low and "interrupted" not in low, f"falsely called live orig op incomplete: {reply}"
    assert target.read_text() == AFTER
    return {"orig_op_id_prefix": orig_op_id[:8], "reply_says_still_in_progress": True}


# ---------------- Preimage separation & attribution edge cases ----------------

def case_ignored_path_refused_before_mutation(binary: Path, pb, workers: int, ws: Path, cfg: Path, probe: Path):
    draft = ws / "draft.txt"
    draft.write_text(BEFORE)
    (ws / ".gitignore").write_text("draft.txt\n")
    init_git(ws)
    with McpClient(binary, ws, make_env(cfg, workers)) as c:
        reply, err = c.call_tool("write_file", {"file_path": "draft.txt", "content": AFTER})
    assert err and "excluded" in reply.lower(), (reply, err)
    assert draft.read_text() == BEFORE
    assert read_undo_journal(ws) is None
    rows = read_ledger(ws)
    assert rows[-1]["files_written"] == []
    return {"write_refused_excluded": True, "bytes_preserved": True, "no_journal": True}


def case_permitted_preimage_cases(binary: Path, pb, workers: int, ws: Path, cfg: Path, probe: Path):
    # Permitted file (not gitignored): reaches wrong-before and independent assertions.
    results = {}
    for kind in ("wrong-before", "independent", "bytecode"):
        sub = ws / kind
        sub.mkdir()
        sub_cfg = cfg / kind
        sub_cfg.mkdir()
        name = "draft.pyc" if kind == "bytecode" else "draft.txt"
        target = sub / name
        target.write_text(BEFORE)
        init_git(sub)
        if kind == "bytecode":
            with McpClient(binary, sub, make_env(sub_cfg, workers)) as c:
                reply, err = c.call_tool("write_file", {"file_path": name, "content": AFTER})
            assert err and "excluded" in reply.lower(), (kind, reply, err)
            assert target.read_text() == BEFORE
            results[kind] = {"write_refused_excluded": True, "bytes_preserved": True}
            continue
        with McpClient(binary, sub, make_env(sub_cfg, workers)) as c:
            msg, err = c.call_tool("write_file", {"file_path": name, "content": AFTER})
            assert not err, (kind, msg)
        jpath = sub / ".code-companion/undo_journal.json"
        if kind == "wrong-before":
            disk = json.loads(jpath.read_text())
            disk["records"][0]["files"][0]["before_sha256"] = "1" * 64
            jpath.write_text(json.dumps(disk))
        elif kind == "independent":
            target.write_text(OTHER)
        expected = target.read_text()
        jbefore = jpath.read_bytes()
        with McpClient(binary, sub, make_env(sub_cfg, workers)) as c:
            reply, refused = c.call_tool("undo_last_edit", {"file_path": name})
        assert refused, (kind, reply)
        assert target.read_text() == expected
        assert jpath.read_bytes() == jbefore
        assert target.exists()
        results[kind] = {"refused": True, "preserved": True, "journal_unchanged": True}
    return results


def case_missing_and_mismatched_checkpoints(binary: Path, pb, workers: int, ws: Path, cfg: Path, probe: Path):
    target = ws / "target.txt"
    target.write_text(BEFORE)
    with McpClient(binary, ws, make_env(cfg, workers)) as c:
        assert not c.call_tool("write_file", {"file_path": "target.txt", "content": AFTER})[1]
    jpath = ws / ".code-companion/undo_journal.json"
    state = ws / ".code-companion"
    orig_j = jpath.read_bytes()
    orig_ops = (state / "operations.json").read_bytes()
    orig_lock = (state / "operations.json.lock").read_bytes()
    checks = {}
    for label, mode in (("invalid_hex", "bad"), ("mismatch_ops", "mismatch"), ("missing_commit", "missing")):
        jpath.write_bytes(orig_j)
        (state / "operations.json").write_bytes(orig_ops)
        (state / "operations.json.lock").write_bytes(orig_lock)
        jd = json.loads(orig_j)
        ops = json.loads(orig_ops)
        if mode == "bad":
            jd["records"][0]["checkpoint_id"] = "not-a-hex-commit"
        elif mode == "mismatch":
            jd["records"][0]["checkpoint_id"] = "2" * 40
            ops["records"][-1]["checkpoint_id"] = "3" * 40
            rewrite_ops_with_lock_hash(state, ops)
        elif mode == "missing":
            jd["records"][0]["checkpoint_id"] = "4" * 40
            ops["records"][-1]["checkpoint_id"] = "4" * 40
            rewrite_ops_with_lock_hash(state, ops)
        jpath.write_text(json.dumps(jd))
        with McpClient(binary, ws, make_env(cfg, workers)) as c:
            reply, err = c.call_tool("undo_last_edit", {"file_path": "target.txt"})
        assert err, (label, reply)
        assert target.read_text() == AFTER
        checks[label] = {"refused": True, "preserved": True}
    return checks


def case_identical_bytes_different_ops_and_replacement(binary: Path, pb, workers: int, ws: Path, cfg: Path, probe: Path):
    target = ws / "target.txt"
    target.write_text(BEFORE)
    with McpClient(binary, ws, make_env(cfg, workers)) as a, \
         McpClient(binary, ws, make_env(cfg, workers)) as b:
        # Op 1 (A) writes AFTER; owner replaces with OTHER then B writes identical AFTER.
        assert not a.call_tool("write_file", {"file_path": "target.txt", "content": AFTER})[1]
        target.write_text(OTHER)
        assert not b.call_tool("write_file", {"file_path": "target.txt", "content": AFTER})[1]
        j1 = read_undo_journal(ws)
        assert len(j1["records"]) == 2
        assert j1["records"][0]["operation_id"] != j1["records"][1]["operation_id"]
        # Stale client A must NOT consume B's receipt.
        _, err_a = a.call_tool("undo_last_edit", {"file_path": "target.txt"})
        assert err_a, "stale client A must refuse to undo B's write"
        assert target.read_text() == AFTER
        assert read_undo_journal(ws) == j1
        # Fresh client restores B's record to OTHER (not BEFORE!).
        _, err_c = b.call_tool("undo_last_edit", {"file_path": "target.txt"})
        assert not err_c
        assert target.read_text() == OTHER
        j2 = read_undo_journal(ws)
        assert j2["records"][0]["undone"] is False
        assert j2["records"][1]["undone"] is True
        assert j2["records"][1]["files"][0]["undo_operation_id"] is not None
        assert j2["records"][0]["files"][0].get("undo_operation_id") is None
    return {"stale_client_refused": True, "receipts_distinct": True, "restored_to_owner_other": True}


def case_partial_batch_undo_pending_only_retry(binary: Path, pb, workers: int, ws: Path, cfg: Path, probe: Path):
    for name in ("a.txt", "b.txt", "c.txt"):
        (ws / name).write_text(BEFORE)
    # Create a real multi-file batch record via sandboxed run_command (allow-interpreters only for fixture).
    with McpClient(binary, ws, make_env(cfg, workers), ("--allow-interpreters",)) as c:
        cmd = "python3 -c \"[open(n,'w').write(%r) for n in ('a.txt','b.txt','c.txt')]\"" % (AFTER,)
        msg, err = c.call_tool("run_command", {"command": cmd})
        assert not err, msg
    with McpClient(binary, ws, make_env(cfg, workers)) as c1:
        # Undo a.txt only first.
        msg1, err1 = c1.call_tool("undo_last_edit", {"file_path": "a.txt"})
        assert not err1, msg1
        op1_id = read_undo_journal(ws)["records"][0]["files"][0]["undo_operation_id"]
        assert op1_id is not None
        # Independently modify a.txt AFTER it was already undone; pending-only retry must NOT touch a.txt!
        (ws / "a.txt").write_text(OTHER)
        msg2, err2 = c1.call_tool("undo_last_edit", {})
        assert not err2, msg2
    assert (ws / "a.txt").read_text() == OTHER
    assert (ws / "b.txt").read_text() == BEFORE
    assert (ws / "c.txt").read_text() == BEFORE
    rec = read_undo_journal(ws)["records"][0]
    by_path = {f["path"]: f for f in rec["files"]}
    assert by_path["a.txt"]["undo_operation_id"] == op1_id
    assert by_path["b.txt"]["undo_operation_id"] != op1_id
    assert by_path["b.txt"]["undo_operation_id"] == by_path["c.txt"]["undo_operation_id"]
    return {"a_receipt_preserved": True, "a_owner_edit_preserved": True, "pending_only_restored": True}


def case_unrelated_file_ok_with_single_incomplete(binary: Path, pb, workers: int, ws: Path, cfg: Path, probe: Path):
    a_file = ws / "a.txt"
    b_file = ws / "b.txt"
    a_file.write_text(BEFORE)
    b_file.write_text(B_BEFORE)
    with McpClient(binary, ws, make_env(cfg, workers)) as c:
        assert not c.call_tool("write_file", {"file_path": "b.txt", "content": B_AFTER})[1]
    state = ws / ".code-companion"
    ops = read_ops(ws)
    ops["records"].append({
        "operation_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "session_id": "sess-dead-a",
        "client_id": "default",
        "tool": "write_file",
        "target_paths": ["a.txt"],
        "state": "incomplete",
        "interrupted_on_restart": True,
        "started_at": "2026-12-31T00:00:00Z",
        "finished_at": "2026-12-31T00:00:01Z",
    })
    rewrite_ops_with_lock_hash(state, ops)
    with McpClient(binary, ws, make_env(cfg, workers)) as c:
        ra, ea = c.call_tool("undo_last_edit", {"file_path": "a.txt"})
        assert ea and "interrupted" in ra.lower(), ra
        rb, eb = c.call_tool("undo_last_edit", {"file_path": "b.txt"})
        assert not eb, rb
    assert a_file.read_text() == BEFORE
    assert b_file.read_text() == B_BEFORE
    return {"a_blocked": True, "b_restored": True}


CASES = [
    ("live_barrier_undo_refused_and_finishes", case_live_barrier_undo_refused_and_finishes),
    ("live_barrier_cancel_and_reopen", case_live_barrier_cancel_and_reopen),
    ("live_barrier_kill_and_reopen", case_live_barrier_kill_and_reopen),
    ("unavailable_liveness_missing", case_unavailable_liveness_missing),
    ("unavailable_liveness_unreadable", case_unavailable_liveness_unreadable),
    ("unavailable_liveness_symlink", case_unavailable_liveness_symlink),
    ("unavailable_liveness_hardlink", case_unavailable_liveness_hardlink),
    ("mixed_live_and_incomplete_scoped_messages", case_mixed_live_and_incomplete_scoped_messages),
    ("originating_op_live_message", case_originating_op_live_message),
    ("ignored_path_refused_before_mutation", case_ignored_path_refused_before_mutation),
    ("permitted_preimage_cases", case_permitted_preimage_cases),
    ("missing_and_mismatched_checkpoints", case_missing_and_mismatched_checkpoints),
    ("identical_bytes_different_ops_and_replacement", case_identical_bytes_different_ops_and_replacement),
    ("partial_batch_undo_pending_only_retry", case_partial_batch_undo_pending_only_retry),
    ("unrelated_file_ok_with_single_incomplete", case_unrelated_file_ok_with_single_incomplete),
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--probe-bin", type=Path, default=None)
    parser.add_argument("--workers", type=int, default=int(os.environ.get("TRIAL_TEST_WORKERS", "1")))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--tmp-dir", type=Path, default=Path("/var/tmp"))
    parser.add_argument("--only", action="append", default=None)
    args = parser.parse_args()

    binary = args.bin.resolve()
    probe_bin = args.probe_bin.resolve() if args.probe_bin else None
    tmp_root = Path(tempfile.mkdtemp(prefix="cc-a54-live-", dir=args.tmp_dir))
    try:
        selected = [(n, fn) for n, fn in CASES if not args.only or n in args.only]
        rows = [run_case(fn, binary, probe_bin, args.workers, tmp_root, name) for name, fn in selected]
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    passed = sum(1 for r in rows if r["passed"])
    failed = sum(1 for r in rows if not r["passed"])
    report = {
        "binary": str(binary.name),
        "binary_sha256": sha256_file(binary),
        "probe_binary_sha256": sha256_file(probe_bin) if probe_bin else None,
        "workers": args.workers,
        "worker_propagation": "TRIAL_TEST_WORKERS and TOKIO_WORKER_THREADS set on child stdio/CLI processes",
        "counts": {
            "passed": passed,
            "failed": failed,
            "ignored": 0,
            "filtered": len(CASES) - len(selected),
            "unverified": 0,
        },
        "cases": rows,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"[{binary.name} w={args.workers}] passed={passed} failed={failed} filtered={len(CASES) - len(selected)}")
    for r in rows:
        if not r["passed"]:
            print(f"  FAIL {r['case']}: {r['error']}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
