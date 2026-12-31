"""Attribution & Round 51 recovery integration verifier (Linux, disposable fixtures only).

Exercises every case individually (never fail-fast) at configurable Tokio worker count
(`TRIAL_TEST_WORKERS=1` or `4`, passed to child `code-companion` processes via
`TOKIO_WORKER_THREADS`). Outputs sanitized per-case JSON (digests, booleans, classifications,
counts — no raw secrets or private project content).

Usage:
    TRIAL_TEST_WORKERS=1 python3 -B verify_attribution.py --bin /path/to/code-companion --out out.json
    TRIAL_TEST_WORKERS=4 python3 -B verify_attribution.py --bin /path/to/code-companion --out out.json --mode ctrl-no-recovery-guard
"""
from __future__ import annotations

import argparse
import fcntl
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

BEFORE = "attribution fixture original content line 1\n"
AFTER = "attribution fixture modified content line 1\n"
OTHER = "independent unrelated file original line 1\n"
OTHER_AFTER = "independent unrelated file modified line 1\n"
INDEP = "independent owner replacement content\n"
SAME_HEX_ALT = "0" * 64


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def stat_snap(path: Path) -> tuple[str, int, int, int]:
    st = path.stat()
    return (sha256_file(path), st.st_ino, st.st_mtime_ns, st.st_ctime_ns)


def rewrite_ops_with_lock_hash(state_dir: Path, data: dict[str, Any]) -> None:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    (state_dir / "operations.json").write_bytes(raw)
    (state_dir / "operations.json.lock").write_bytes(hashlib.sha256(raw).digest())


def wait_for_lock(lock_file, proc: subprocess.Popen, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f"server exited early rc={proc.returncode}")
        try:
            text = Path("/proc/locks").read_text(errors="replace")
        except OSError:
            time.sleep(0.01)
            continue
        target_ino = str(os.fstat(lock_file.fileno()).st_ino)
        for line in text.splitlines():
            parts = line.split()
            if "->" in parts and str(proc.pid) in parts and any(
                p.endswith(f":{target_ino}") for p in parts
            ):
                return
        time.sleep(0.005)
    raise AssertionError(f"timed out waiting for pid {proc.pid} on lock inode {os.fstat(lock_file.fileno()).st_ino}")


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
                "clientInfo": {"name": "agent3-attribution-verifier", "version": "0.1.0"},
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

    def send(self, msg: dict[str, Any]) -> None:
        assert self._proc.stdin is not None
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

    def notify(self, method: str, params: dict[str, Any]) -> None:
        self.send({"jsonrpc": "2.0", "method": method, "params": params})

    def send_tool(self, name: str, arguments: dict[str, Any], rid: int = 90) -> int:
        self.send({"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": name, "arguments": arguments}})
        return rid

    def recv_id(self, rid: int, timeout: float = 45.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError(f"timeout waiting for id={rid} stderr={''.join(self._stderr)[-300:]}")
            try:
                line = self._lines.get(timeout=rem)
            except queue.Empty:
                raise AssertionError(f"timeout waiting for id={rid} stderr={''.join(self._stderr)[-300:]}")
            if line is None:
                raise AssertionError(f"EOF waiting for id={rid} stderr={''.join(self._stderr)[-300:]}")
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            if msg.get("id") == rid:
                return msg

    def request(self, method: str, params: dict[str, Any], timeout: float = 45.0) -> dict[str, Any]:
        rid = self._next_id
        self._next_id += 1
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        return self.recv_id(rid, timeout=timeout)

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool, dict[str, Any]]:
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        if "error" in resp:
            return json.dumps(resp["error"]), True, {}
        res = resp["result"]
        chunks = [c.get("text", "") for c in res.get("content", []) if isinstance(c, dict)]
        return "\n".join(chunks), bool(res.get("isError", False)), res.get("_meta") or {}

    def kill(self) -> None:
        self._proc.kill()
        rc = self._proc.wait(timeout=5)
        if rc != -9:
            raise AssertionError(f"expected SIGKILL (-9), got {rc}")

    def close(self) -> None:
        if self._proc.poll() is None:
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
            except OSError:
                pass
            try:
                self._proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)

    def __enter__(self) -> "McpClient":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.close()
        return False


class Fixture:
    def __init__(self, binary: Path, workers: int, prefix: str = "attr-"):
        tmp_root = os.environ.get("TMPDIR", "/var/tmp")
        self.base = Path(tempfile.mkdtemp(prefix=prefix, dir=tmp_root))
        self.base.chmod(0o700)
        self.project = self.base / "project"
        self.project.mkdir()
        self.cfg = self.base / "cfg"
        self.cfg.mkdir(mode=0o700)
        self.binary = binary
        self.workers = workers
        self.env = {k: os.environ[k] for k in ("PATH", "USER", "LANG") if k in os.environ}
        self.env.update(
            HOME=str(self.base),
            CODE_COMPANION_CONFIG_DIR=str(self.cfg),
            TOKIO_WORKER_THREADS=str(workers),
            TMPDIR=tmp_root,
            PYTHONDONTWRITEBYTECODE="1",
        )
        self.state = self.project / ".code-companion"

    def client(self, observe_task: str | None = None) -> McpClient:
        extra = ("--observe-task", observe_task) if observe_task else ()
        return McpClient(self.binary, self.project, self.env, extra)

    def task_cmd(self, *args: str) -> dict[str, Any]:
        proc = subprocess.run(
            [str(self.binary), "task", *args],
            env=self.env,
            cwd=self.base,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode != 0:
            raise AssertionError(f"task {args} failed rc={proc.returncode}: {proc.stderr[-300:]}")
        return json.loads(proc.stdout)

    def start_task(self, file_rel: str) -> str:
        return self.task_cmd("start", "--root", str(self.project), "--file", file_rel)["task"]

    def revise_task(self, task_id: str, revision: int) -> int:
        return self.task_cmd("revise", task_id, "--root", str(self.project), "--revision", str(revision))["revision"]

    def status(self, task_id: str) -> dict[str, Any]:
        st = self.task_cmd("status", task_id, "--root", str(self.project))
        if st.get("authority_granted") or st.get("verified_behavior"):
            raise AssertionError("unexpected authority_granted or verified_behavior")
        return st

    def read_undo_journal(self) -> dict[str, Any]:
        return json.loads((self.state / "undo_journal.json").read_text())

    def write_undo_journal(self, data: dict[str, Any]) -> None:
        (self.state / "undo_journal.json").write_text(json.dumps(data))

    def read_ops(self) -> dict[str, Any]:
        return json.loads((self.state / "operations.json").read_text())

    def root_identity(self) -> str:
        real = self.project.resolve()
        st = os.lstat(real)
        payload = str(real).encode("utf-8") + st.st_dev.to_bytes(8, "little") + st.st_ino.to_bytes(8, "little")
        return sha256_bytes(payload)

    def kill_at_lock(self, file_rel: str, content: str, boundary: str, observe_task: str | None = None) -> None:
        self.state.mkdir(exist_ok=True)
        lock1_path = self.state / "checkpoints.lock"
        lock2_path = self.state / "undo_journal.json.lock"
        with self.client(observe_task=observe_task) as c, lock1_path.open("ab") as first, lock2_path.open("ab") as last:
            fcntl.flock(first, fcntl.LOCK_EX)
            c.send_tool("write_file", {"file_path": file_rel, "content": content}, rid=90)
            wait_for_lock(first, c._proc)
            if boundary == "after":
                fcntl.flock(last, fcntl.LOCK_EX)
                fcntl.flock(first, fcntl.LOCK_UN)
                wait_for_lock(last, c._proc)
            c.kill()

    def close(self) -> None:
        shutil.rmtree(self.base, ignore_errors=True)

    def __enter__(self) -> "Fixture":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.close()
        return False


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def setup_edit_and_undo(fx: Fixture, revise_before_undo: bool = False):
    (fx.project / "a.txt").write_text(BEFORE)
    tid = fx.start_task("a.txt")
    with fx.client(observe_task=tid) as c:
        msg, err, _ = c.call_tool("write_file", {"file_path": "a.txt", "content": AFTER})
        require(not err, f"write failed: {msg}")
    if revise_before_undo:
        require(fx.revise_task(tid, 1) == 2, "revise failed")
    with fx.client(observe_task=tid) as c:
        msg, err, _ = c.call_tool("undo_last_edit", {"file_path": "a.txt"})
        require(not err, f"undo failed: {msg}")
    return tid


# --- Individual integration cases ---

def case_bindings_written(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        tid = setup_edit_and_undo(fx)
        st = fx.status(tid)
        op_w = st["calls"][0]["operation"]["id"]
        op_u = st["calls"][1]["operation"]["id"]
        root_id = fx.root_identity()
        uj = fx.read_undo_journal()
        rec = uj["records"][0]
        f0 = rec["files"][0]
        ops = fx.read_ops()["records"]
        ow = next(r for r in ops if r["operation_id"] == op_w)
        ou = next(r for r in ops if r["operation_id"] == op_u)
        ok_status = [c["completion"] for c in st["calls"]] == ["completed", "completed"]
        require(ok_status, f"status={st['calls']}")
        require(rec.get("root_id") == root_id, f"root_id mismatch: {rec.get('root_id')}")
        require(rec.get("task_revision") == 1, f"task_revision mismatch: {rec.get('task_revision')}")
        require(rec.get("operation_id") == op_w, "operation_id mismatch")
        require(f0.get("undo_operation_id") == op_u, "undo_operation_id mismatch")
        require(f0.get("undo_client_id") == "default", "undo_client_id mismatch")
        require(f0.get("undo_task_revision") == 1, "undo_task_revision mismatch")
        require(ow.get("root_id") == root_id and ow.get("task_revision") == 1, f"ops write ctx: {ow}")
        require(ow.get("checkpoint_id") == rec["checkpoint_id"], "ops checkpoint_id mismatch")
        require(ou.get("root_id") == root_id and ou.get("task_revision") == 1, f"ops undo ctx: {ou}")
        return {"bindings_complete": True, "completions": [c["completion"] for c in st["calls"]]}


def case_cross_revision_undo(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        tid = setup_edit_and_undo(fx, revise_before_undo=True)
        st = fx.status(tid)
        rec = fx.read_undo_journal()["records"][0]
        f0 = rec["files"][0]
        require([c["completion"] for c in st["calls"]] == ["completed", "completed"], f"status={st['calls']}")
        require(rec.get("task_revision") == 1, f"edit revision wrong: {rec.get('task_revision')}")
        require(f0.get("undo_task_revision") == 2, f"undo revision wrong: {f0.get('undo_task_revision')}")
        return {"edit_rev": rec["task_revision"], "undo_rev": f0["undo_task_revision"]}


def case_tampered_root_id_status(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        tid = setup_edit_and_undo(fx)
        uj = fx.read_undo_journal()
        uj["records"][0]["root_id"] = SAME_HEX_ALT
        fx.write_undo_journal(uj)
        st = fx.status(tid)
        comp = [c["completion"] for c in st["calls"]]
        conf = [bool(c.get("journal_conflict")) for c in st["calls"]]
        require(comp == ["unknown", "unknown"] and all(conf), f"comp={comp} conf={conf}")
        return {"completions": comp, "conflicts": conf}


def case_tampered_task_revision_status(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        tid = setup_edit_and_undo(fx)
        uj = fx.read_undo_journal()
        uj["records"][0]["task_revision"] = 99
        fx.write_undo_journal(uj)
        st = fx.status(tid)
        comp = [c["completion"] for c in st["calls"]]
        require(comp[0] == "unknown" and st["calls"][0].get("journal_conflict"), f"comp={comp}")
        return {"completions": comp}


def case_tampered_undo_client_id_status(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        tid = setup_edit_and_undo(fx)
        uj = fx.read_undo_journal()
        uj["records"][0]["files"][0]["undo_client_id"] = "other-client"
        fx.write_undo_journal(uj)
        st = fx.status(tid)
        comp = [c["completion"] for c in st["calls"]]
        require(comp == ["completed", "unknown"] and st["calls"][1].get("journal_conflict"), f"comp={comp}")
        return {"completions": comp}


def case_tampered_undo_task_revision_status(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        tid = setup_edit_and_undo(fx, revise_before_undo=True)
        uj = fx.read_undo_journal()
        uj["records"][0]["files"][0]["undo_task_revision"] = 1
        fx.write_undo_journal(uj)
        st = fx.status(tid)
        comp = [c["completion"] for c in st["calls"]]
        require(comp == ["completed", "unknown"] and st["calls"][1].get("journal_conflict"), f"comp={comp}")
        return {"completions": comp}


def case_tampered_ops_checkpoint_mismatch_status(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        tid = setup_edit_and_undo(fx)
        ops = fx.read_ops()
        ops["records"][0]["checkpoint_id"] = "a" * 40
        rewrite_ops_with_lock_hash(fx.state, ops)
        st = fx.status(tid)
        comp = [c["completion"] for c in st["calls"]]
        require(comp == ["unknown", "unknown"], f"comp={comp}")
        return {"completions": comp}


def case_damaged_ops_journal_status(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        tid = setup_edit_and_undo(fx)
        (fx.state / "operations.json").write_text("{corrupt")
        st = fx.status(tid)
        comp = [c["completion"] for c in st["calls"]]
        require(comp == ["unknown", "unknown"], f"comp={comp}")
        return {"completions": comp}


def case_invalid_checkpoint_id_status(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        tid = setup_edit_and_undo(fx)
        uj = fx.read_undo_journal()
        uj["records"][0]["checkpoint_id"] = "not-a-commit"
        fx.write_undo_journal(uj)
        st = fx.status(tid)
        comp = [c["completion"] for c in st["calls"]]
        require(comp == ["unknown", "unknown"], f"comp={comp}")
        return {"completions": comp}


def case_missing_ops_receipt_no_rollover_status(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        tid = setup_edit_and_undo(fx)
        ops = fx.read_ops()
        ops["records"] = ops["records"][1:]
        rewrite_ops_with_lock_hash(fx.state, ops)
        st = fx.status(tid)
        comp = [c["completion"] for c in st["calls"]]
        require(comp == ["unknown", "unknown"], f"comp={comp}")
        return {"completions": comp}


def _setup_written_file(fx: Fixture, rel: str = "a.txt") -> str:
    path = fx.project / rel
    path.write_text(BEFORE)
    tid = fx.start_task(rel)
    with fx.client(observe_task=tid) as c:
        msg, err, _ = c.call_tool("write_file", {"file_path": rel, "content": AFTER})
        require(not err, f"write failed: {msg}")
    return tid


def case_recover_refuses_transplanted_root_id(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        _setup_written_file(fx, "a.txt")
        snap = stat_snap(fx.project / "a.txt")
        uj = fx.read_undo_journal()
        uj["records"][0]["root_id"] = SAME_HEX_ALT
        fx.write_undo_journal(uj)
        with fx.client() as c:
            m1, e1, _ = c.call_tool("undo_last_edit", {"file_path": "a.txt"})
            m2, e2, _ = c.call_tool("undo_last_edit", {})
        require(e1 and e2, f"expected refusal: e1={e1} ({m1}), e2={e2} ({m2})")
        require(stat_snap(fx.project / "a.txt") == snap, "a.txt mutated despite wrong root_id")
        return {"targeted_refused": e1, "batch_refused": e2}


def case_recover_refuses_mismatched_ops_checkpoint(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        _setup_written_file(fx, "a.txt")
        snap = stat_snap(fx.project / "a.txt")
        ops = fx.read_ops()
        ops["records"][0]["checkpoint_id"] = "b" * 40
        rewrite_ops_with_lock_hash(fx.state, ops)
        with fx.client() as c:
            m1, e1, _ = c.call_tool("undo_last_edit", {"file_path": "a.txt"})
        require(e1 and "checkpoint" in m1.lower(), f"expected checkpoint mismatch refusal: e1={e1} msg={m1}")
        require(stat_snap(fx.project / "a.txt") == snap, "a.txt mutated despite checkpoint mismatch")
        return {"refused": e1, "unchanged": True}


def case_recover_refuses_stripped_ops_checkpoint(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        _setup_written_file(fx, "a.txt")
        snap = stat_snap(fx.project / "a.txt")
        ops = fx.read_ops()
        ops["records"][0].pop("checkpoint_id", None)
        rewrite_ops_with_lock_hash(fx.state, ops)
        with fx.client() as c:
            m1, e1, _ = c.call_tool("undo_last_edit", {"file_path": "a.txt"})
        require(e1 and "checkpoint" in m1.lower(), f"expected missing checkpoint refusal: e1={e1} msg={m1}")
        require(stat_snap(fx.project / "a.txt") == snap, "a.txt mutated")
        return {"refused": e1, "unchanged": True}


def case_recover_refuses_missing_ops_receipt_no_rollover(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        _setup_written_file(fx, "a.txt")
        snap = stat_snap(fx.project / "a.txt")
        ops = fx.read_ops()
        ops["records"] = []
        rewrite_ops_with_lock_hash(fx.state, ops)
        with fx.client() as c:
            m1, e1, _ = c.call_tool("undo_last_edit", {"file_path": "a.txt"})
        require(e1 and "missing" in m1.lower(), f"expected missing receipt refusal: e1={e1} msg={m1}")
        require(stat_snap(fx.project / "a.txt") == snap, "a.txt mutated")
        return {"refused": e1, "unchanged": True}


def case_recover_refuses_incomplete_orig_op(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        _setup_written_file(fx, "a.txt")
        snap = stat_snap(fx.project / "a.txt")
        ops = fx.read_ops()
        ops["records"][0]["state"] = "failed"
        rewrite_ops_with_lock_hash(fx.state, ops)
        with fx.client() as c:
            m1, e1, _ = c.call_tool("undo_last_edit", {"file_path": "a.txt"})
        require(e1, f"expected failed-op refusal: msg={m1}")
        require(stat_snap(fx.project / "a.txt") == snap, "a.txt mutated")
        return {"refused": e1, "unchanged": True}


def case_unrelated_write_and_undo_allowed_single_file_incomplete(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        (fx.project / "a.txt").write_text(BEFORE)
        (fx.project / "b.txt").write_text(OTHER)
        (fx.project / "c.txt").write_text("seed\n")
        tid_a = fx.start_task("a.txt")
        with fx.client() as c:
            require(not c.call_tool("write_file", {"file_path": "b.txt", "content": OTHER_AFTER})[1], "write b failed")
        fx.kill_at_lock("a.txt", AFTER, "after", observe_task=tid_a)
        snap_a = stat_snap(fx.project / "a.txt")
        with fx.client() as c:
            mw, ew, _ = c.call_tool("write_file", {"file_path": "c.txt", "content": "updated\n"})
            ms, es, _ = c.call_tool("undo_last_edit", {"file_path": "a.txt"})
            mt, et, _ = c.call_tool("undo_last_edit", {"file_path": "sub/../a.txt"})
            mb, eb, _ = c.call_tool("undo_last_edit", {})
            mu, eu, _ = c.call_tool("undo_last_edit", {"file_path": "b.txt"})
        require(not ew, f"unrelated write c.txt refused: {mw}")
        require(es, f"same-file undo a.txt allowed: {ms}")
        require(et, f"traversal undo sub/../a.txt allowed: {mt}")
        require(eb, f"untargeted batch undo allowed: {mb}")
        require(not eu, f"unrelated single-file undo b.txt refused: {mu}")
        require((fx.project / "b.txt").read_text() == OTHER, "b.txt not restored")
        require(stat_snap(fx.project / "a.txt") == snap_a, "a.txt touched during unrelated undo")
        require(any(r["state"] == "incomplete" and r["target_paths"] == ["a.txt"] for r in fx.read_ops()["records"]), "operations.json missing incomplete a.txt")
        with fx.client(observe_task=tid_a) as reopened:
            require(not reopened.call_tool("view_file", {"file_path": "a.txt"})[1], "reopen view failed")
        require(fx.status(tid_a)["calls"][0]["completion"] == "incomplete", "a.txt lost incomplete state")
        return {
            "write_c_ok": not ew,
            "same_a_refused": es,
            "traversal_a_refused": et,
            "batch_refused": eb,
            "unrelated_b_undo_ok": not eu,
        }


def case_unrelated_undo_blocked_on_workspace_wide_incomplete_cmd(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        (fx.project / "a.txt").write_text(BEFORE)
        (fx.project / "b.txt").write_text(OTHER)
        (fx.project / "pyproject.toml").write_text('[tool.pytest.ini_options]\naddopts = ["-p", "no:cacheprovider"]\n')
        (fx.project / "test_hang.py").write_text(
            f"from pathlib import Path\ndef test_h():\n    Path('a.txt').write_text({AFTER!r})\n"
        )
        with fx.client() as c:
            require(not c.call_tool("write_file", {"file_path": "b.txt", "content": OTHER_AFTER})[1], "write b failed")
        # Kill run_command at undo_journal.json.lock so it stays incomplete with empty target_paths.
        with fx.client() as c, (fx.state / "undo_journal.json.lock").open("ab") as last:
            fcntl.flock(last, fcntl.LOCK_EX)
            c.send_tool("run_command", {"command": "pytest -q test_hang.py"}, rid=90)
            wait_for_lock(last, c._proc)
            c.kill()
        snap_b = stat_snap(fx.project / "b.txt")
        with fx.client() as c:
            mb, eb, _ = c.call_tool("undo_last_edit", {"file_path": "b.txt"})
        require(eb, f"unrelated undo b.txt allowed despite incomplete run_command: {mb}")
        require(stat_snap(fx.project / "b.txt") == snap_b, "b.txt mutated")
        return {"refused": eb, "b_unchanged": True}


def case_unrelated_undo_blocked_on_shared_multifile_record(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        (fx.project / "a.txt").write_text(BEFORE)
        (fx.project / "b.txt").write_text(OTHER)
        (fx.project / "pyproject.toml").write_text('[tool.pytest.ini_options]\naddopts = ["-p", "no:cacheprovider"]\n')
        (fx.project / "test_both.py").write_text(
            f"from pathlib import Path\ndef test_both():\n    Path('a.txt').write_text({AFTER!r})\n    Path('b.txt').write_text({OTHER_AFTER!r})\n"
        )
        with fx.client() as c:
            msg, err, _ = c.call_tool("run_command", {"command": "pytest -q test_both.py"})
            require(not err and "1 passed" in msg, f"pytest failed: {msg}")
        fx.kill_at_lock("a.txt", "second edit\n", "after")
        snap_b = stat_snap(fx.project / "b.txt")
        with fx.client() as c:
            mb, eb, _ = c.call_tool("undo_last_edit", {"file_path": "b.txt"})
        require(eb, f"shared multi-file record undo allowed while a.txt incomplete: {mb}")
        require(stat_snap(fx.project / "b.txt") == snap_b, "b.txt mutated")
        return {"refused": eb, "b_unchanged": True}


def case_unrelated_undo_blocked_on_hardlink_alias(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        (fx.project / "b.txt").write_text(OTHER)
        with fx.client() as c:
            require(not c.call_tool("write_file", {"file_path": "b.txt", "content": OTHER_AFTER})[1], "write b failed")
        os.link(fx.project / "b.txt", fx.project / "a_link.txt")
        fx.kill_at_lock("a_link.txt", "alias write\n", "after")
        snap_b = stat_snap(fx.project / "b.txt")
        with fx.client() as c:
            mb, eb, _ = c.call_tool("undo_last_edit", {"file_path": "b.txt"})
        require(eb, f"hardlink-aliased undo allowed: {mb}")
        require(stat_snap(fx.project / "b.txt") == snap_b, "b.txt mutated")
        return {"refused": eb, "b_unchanged": True}


def case_same_session_local_recovery_and_cross_session_refusal(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        (fx.project / "a.txt").write_text(BEFORE)
        journal_path = fx.state / "undo_journal.json"
        with fx.client() as s1:
            fx.state.mkdir(exist_ok=True)
            journal_path.mkdir()
            m1, e1, meta1 = s1.call_tool("write_file", {"file_path": "a.txt", "content": AFTER})
            require(e1 and meta1.get("code-companion/completion") == "partial", f"expected partial write: {m1} {meta1}")
            journal_path.rmdir()
            # Cross-session must refuse both targeted and batch undo!
            with fx.client() as s2:
                m2t, e2t, _ = s2.call_tool("undo_last_edit", {"file_path": "a.txt"})
                m2b, e2b, _ = s2.call_tool("undo_last_edit", {})
            require(e2t and e2b, f"cross-session allowed during partial: t={e2t} ({m2t}) b={e2b} ({m2b})")
            # Same session recovers its own in-memory snapshot!
            m_ok, e_ok, _ = s1.call_tool("undo_last_edit", {"file_path": "a.txt"})
            require(not e_ok, f"same-session local recovery failed: {m_ok}")
        require((fx.project / "a.txt").read_text() == BEFORE, "a.txt not recovered")
        return {"cross_targeted_refused": e2t, "cross_batch_refused": e2b, "same_session_recovered": not e_ok}


def case_failed_command_guarded_undo_allowed(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        (fx.project / "a.txt").write_text(BEFORE)
        (fx.project / "pyproject.toml").write_text('[tool.pytest.ini_options]\naddopts = ["-p", "no:cacheprovider"]\n')
        (fx.project / "test_fail.py").write_text(
            f"from pathlib import Path\ndef test_f():\n    Path('a.txt').write_text({AFTER!r})\n    assert False\n"
        )
        tid = fx.start_task("a.txt")
        with fx.client(observe_task=tid) as c:
            m1, e1, meta1 = c.call_tool("run_command", {"command": "pytest -q test_fail.py"})
        require(e1 and meta1.get("code-companion/completion") == "partial", f"expected partial cmd: {m1} {meta1}")
        require((fx.project / "a.txt").read_text() == AFTER, "expected write from failing cmd")
        with fx.client(observe_task=tid) as c:
            m2, e2, _ = c.call_tool("undo_last_edit", {"file_path": "a.txt"})
        require(not e2, f"guarded undo after failed command refused: {m2}")
        require((fx.project / "a.txt").read_text() == BEFORE, "a.txt not restored")
        comp = [c["completion"] for c in fx.status(tid)["calls"]]
        require(comp == ["partial", "completed"], f"unexpected status: {comp}")
        return {"completions": comp}


def case_rollover_499_500_501_pinned_and_evicted_completed(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        (fx.project / "keep.txt").write_text(BEFORE)
        (fx.project / "pending.txt").write_text(OTHER)
        (fx.project / "churn.txt").write_text("0\n")
        tid_p = fx.start_task("pending.txt")
        with fx.client() as c:
            require(not c.call_tool("write_file", {"file_path": "keep.txt", "content": AFTER})[1], "write keep failed")
        fx.kill_at_lock("pending.txt", OTHER_AFTER, "after", observe_task=tid_p)
        snap_p = stat_snap(fx.project / "pending.txt")
        results: dict[str, Any] = {}
        with fx.client() as peer:
            for i in range(1, 502):
                _, err, _ = peer.call_tool("write_file", {"file_path": "churn.txt", "content": f"edit {i}\n"})
                require(not err, f"churn edit {i} failed")
                if i in (499, 500, 501):
                    ops = fx.read_ops()["records"]
                    uj = fx.read_undo_journal()["records"]
                    p_found = any(r["state"] == "incomplete" and r["target_paths"] == ["pending.txt"] for r in ops)
                    keep_in_ops = any(r["target_paths"] == ["keep.txt"] for r in ops)
                    keep_in_uj = any(f["path"] == "keep.txt" for r in uj for f in r["files"])
                    require(p_found and len(ops) == 500, f"at {i}: p_found={p_found} ops_len={len(ops)}")
                    results[f"at_{i}"] = {"ops_len": len(ops), "uj_len": len(uj), "pending_incomplete": p_found, "keep_in_ops": keep_in_ops, "keep_in_uj": keep_in_uj}
                    if i == 499:
                        # keep.txt was evicted from operations.json (pending pinned!) while still in undo_journal.json!
                        require(not keep_in_ops and keep_in_uj, f"expected rollover gap at 499: {results['at_499']}")
                        with fx.client() as u:
                            mk, ek, _ = u.call_tool("undo_last_edit", {"file_path": "keep.txt"})
                        require(not ek, f"evicted-after-rollover keep.txt undo falsely refused: {mk}")
                        require((fx.project / "keep.txt").read_text() == BEFORE, "keep.txt not restored")
                        results["keep_undo_after_ops_eviction"] = True
        require(stat_snap(fx.project / "pending.txt") == snap_p, "pending.txt changed")
        return results


def case_cancel_preserves_original_revision_and_attribution(binary: Path, workers: int) -> dict[str, Any]:
    with Fixture(binary, workers) as fx:
        (fx.project / "a.txt").write_text(BEFORE)
        tid = fx.start_task("a.txt")
        out: dict[str, Any] = {}
        for boundary in ("before", "after"):
            with fx.client(observe_task=tid) as c, (fx.state / "checkpoints.lock").open("ab") as first, (fx.state / "undo_journal.json.lock").open("ab") as last:
                fcntl.flock(first, fcntl.LOCK_EX)
                c.send_tool("write_file", {"file_path": "a.txt", "content": AFTER}, rid=90)
                wait_for_lock(first, c._proc)
                if boundary == "after":
                    fcntl.flock(last, fcntl.LOCK_EX)
                    fcntl.flock(first, fcntl.LOCK_UN)
                    wait_for_lock(last, c._proc)
                fx.revise_task(tid, 1 if boundary == "before" else 2)
                c.notify("notifications/cancelled", {"requestId": 90})
                c.send({"jsonrpc": "2.0", "id": 96, "method": "ping", "params": {}})
                pong = c.recv_id(96)
                require("result" in pong, f"ping failed: {pong}")
                fcntl.flock(first, fcntl.LOCK_UN)
                fcntl.flock(last, fcntl.LOCK_UN)
            if boundary == "before":
                require((fx.project / "a.txt").read_text() == BEFORE, "before-cancel mutated disk")
                require(not (fx.state / "undo_journal.json").exists(), "before-cancel created undo journal")
                out["before_unchanged"] = True
            else:
                require((fx.project / "a.txt").read_text() == AFTER, "after-cancel lost write")
                rec = fx.read_undo_journal()["records"][0]
                require(rec.get("task_revision") == 2, f"after-cancel lost starting revision 2: {rec.get('task_revision')}")
                out["after_revision_preserved"] = rec.get("task_revision")
        return out


CASES = [
    ("attr_bindings_written", case_bindings_written),
    ("attr_cross_revision_undo", case_cross_revision_undo),
    ("attr_tampered_root_id_status", case_tampered_root_id_status),
    ("attr_tampered_task_revision_status", case_tampered_task_revision_status),
    ("attr_tampered_undo_client_id_status", case_tampered_undo_client_id_status),
    ("attr_tampered_undo_task_revision_status", case_tampered_undo_task_revision_status),
    ("attr_tampered_ops_checkpoint_mismatch_status", case_tampered_ops_checkpoint_mismatch_status),
    ("attr_damaged_ops_journal_status", case_damaged_ops_journal_status),
    ("attr_invalid_checkpoint_id_status", case_invalid_checkpoint_id_status),
    ("attr_missing_ops_receipt_no_rollover_status", case_missing_ops_receipt_no_rollover_status),
    ("attr_recover_refuses_transplanted_root_id", case_recover_refuses_transplanted_root_id),
    ("attr_recover_refuses_mismatched_ops_checkpoint", case_recover_refuses_mismatched_ops_checkpoint),
    ("attr_recover_refuses_stripped_ops_checkpoint", case_recover_refuses_stripped_ops_checkpoint),
    ("attr_recover_refuses_missing_ops_receipt_no_rollover", case_recover_refuses_missing_ops_receipt_no_rollover),
    ("attr_recover_refuses_incomplete_orig_op", case_recover_refuses_incomplete_orig_op),
    ("attr_unrelated_write_and_undo_allowed_single_file_incomplete", case_unrelated_write_and_undo_allowed_single_file_incomplete),
    ("attr_unrelated_undo_blocked_on_workspace_wide_incomplete_cmd", case_unrelated_undo_blocked_on_workspace_wide_incomplete_cmd),
    ("attr_unrelated_undo_blocked_on_shared_multifile_record", case_unrelated_undo_blocked_on_shared_multifile_record),
    ("attr_unrelated_undo_blocked_on_hardlink_alias", case_unrelated_undo_blocked_on_hardlink_alias),
    ("attr_same_session_local_recovery_and_cross_session_refusal", case_same_session_local_recovery_and_cross_session_refusal),
    ("attr_failed_command_guarded_undo_allowed", case_failed_command_guarded_undo_allowed),
    ("attr_rollover_499_500_501_pinned_and_evicted_completed", case_rollover_499_500_501_pinned_and_evicted_completed),
    ("attr_cancel_preserves_original_revision_and_attribution", case_cancel_preserves_original_revision_and_attribution),
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=int(os.environ.get("TRIAL_TEST_WORKERS", "1")))
    parser.add_argument("--allow-failures", action="store_true")
    args = parser.parse_args()

    binary = args.bin.resolve()
    rows = []
    for name, fn in CASES:
        try:
            detail = fn(binary, args.workers)
            rows.append({"case": name, "passed": True, "detail": detail})
        except AssertionError as exc:
            rows.append({"case": name, "passed": False, "assertion": str(exc)[:300]})
        except Exception as exc:
            rows.append({
                "case": name,
                "passed": False,
                "error": f"{type(exc).__name__}: {exc}"[:300],
                "traceback_tail": traceback.format_exc().splitlines()[-3:],
            })
    passed = sum(1 for r in rows if r["passed"])
    report = {
        "binary_sha256": sha256_file(binary),
        "workers": args.workers,
        "worker_propagation": "TRIAL_TEST_WORKERS -> env TOKIO_WORKER_THREADS on child stdio/CLI processes",
        "total": len(rows),
        "passed": passed,
        "failed": len(rows) - passed,
        "ignored": 0,
        "filtered": 0,
        "unverified": 0,
        "cases": rows,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"workers": args.workers, "passed": passed, "failed": len(rows) - passed, "total": len(rows)}))
    if report["failed"] and not args.allow_failures:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
