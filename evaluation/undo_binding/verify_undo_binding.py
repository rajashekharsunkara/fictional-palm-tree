"""Differential verification of per-file undo-operation binding (Round 42 review follow-up).

Exercises every case individually (never fail-fast) at configurable worker counts
(`TRIAL_TEST_WORKERS=1` and `4`) across:
1. Unmodified Round 42 release binary (`code-companion-rs/target/release/code-companion`)
2. Patched candidate (`PersistedFileMutation.undo_operation_id` + strict `task/linux.rs`)
3. Negative control (per-file matching/validation disabled in `task/linux.rs`)
4. Cross-binary legacy interoperability (Round 42 binary writes record -> patched binary reads & appends)
5. Round 42 regression suite (`audit.py journal`, `batch.py`, `cache.py`, `preimage.py`) on patched binary

All temporary workspaces live under `/var/tmp` (outside any ancestor `.git` marker) and
are deleted automatically. Never writes bytecode or modifies any shipped repository files.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time
import traceback

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
R42_DIR = REPO / "evaluation/round42_review"
BEFORE = "identical before bytes for multi-file undo verification.\n"
AFTER = "identical after bytes produced by governed command.....\n"
ALT_BEFORE = "single file original text\n"
ALT_AFTER = "single file updated text!\n"


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_opt(path: Path):
    return path.read_bytes() if path.exists() else None


class McpClient:
    """Minimal self-contained stdio MCP client that raises AssertionError (never SystemExit)."""

    def __init__(self, binary: Path, root: Path, env: dict, extra_args=()):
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
                "clientInfo": {"name": "undo-binding-verifier", "version": "0.1.0"},
            },
        )
        if "result" not in init:
            raise AssertionError(f"MCP initialize failed: {init} stderr={''.join(self._stderr)}")
        self.notify("notifications/initialized", {})

    def _pump_stdout(self):
        try:
            for line in self._proc.stdout:
                self._lines.put(line)
        finally:
            self._lines.put(None)

    def _pump_stderr(self):
        for line in self._proc.stderr:
            self._stderr.append(line)

    def _send(self, msg: dict):
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

    def notify(self, method: str, params: dict):
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def request(self, method: str, params: dict, timeout: float = 45.0) -> dict:
        rid = self._next_id
        self._next_id += 1
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError(f"MCP timeout waiting for {method}: stderr={''.join(self._stderr)[-500:]}")
            try:
                line = self._lines.get(timeout=rem)
            except queue.Empty:
                raise AssertionError(f"MCP timeout waiting for {method}: stderr={''.join(self._stderr)[-500:]}")
            if line is None:
                raise AssertionError(f"MCP EOF waiting for {method}: stderr={''.join(self._stderr)[-500:]}")
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            if msg.get("id") == rid:
                return msg

    def call_tool(self, name: str, arguments: dict) -> tuple[str, bool]:
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        if "error" in resp:
            return json.dumps(resp["error"]), True
        res = resp["result"]
        chunks = [c.get("text", "") for c in res.get("content", []) if isinstance(c, dict)]
        return "\n".join(chunks), bool(res.get("isError", False))

    def close(self):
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

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


def make_env(base: Path, cfg: Path, workers: int) -> dict:
    env = {k: os.environ[k] for k in ("PATH", "USER", "LANG") if k in os.environ}
    env.update(
        HOME=str(base),
        CODE_COMPANION_CONFIG_DIR=str(cfg),
        TOKIO_WORKER_THREADS=str(workers),
        TMPDIR="/var/tmp",
        PYTHONDONTWRITEBYTECODE="1",
    )
    return env


def task_start(binary: Path, project: Path, base: Path, env: dict, target_rel: str = "a.txt") -> str:
    proc = subprocess.run(
        [str(binary), "task", "start", "--root", str(project), "--file", target_rel],
        env=env,
        cwd=base,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise AssertionError(f"task start failed rc={proc.returncode}: {proc.stderr}")
    return json.loads(proc.stdout)["task"]


def task_status(binary: Path, task_id: str, project: Path, base: Path, env: dict) -> dict:
    proc = subprocess.run(
        [str(binary), "task", "status", task_id, "--root", str(project)],
        env=env,
        cwd=base,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise AssertionError(f"task status failed rc={proc.returncode}: {proc.stderr}")
    return json.loads(proc.stdout)


def checked_status(binary: Path, task_id: str, project: Path, base: Path, cfg: Path, env: dict, files_to_pin) -> dict:
    """Run task status and verify strict read-only immutability plus zero authority claims."""
    jpath = project / ".code-companion/undo_journal.json"
    tpath = cfg / "tasks" / task_id / "task.json"
    before = [read_opt(jpath), read_opt(tpath)] + [read_opt(project / rel) for rel in files_to_pin]
    st = task_status(binary, task_id, project, base, env)
    after = [read_opt(jpath), read_opt(tpath)] + [read_opt(project / rel) for rel in files_to_pin]
    if before != after:
        raise AssertionError("task status mutated workspace, journal, or task state")
    if st.get("authority_granted") or st.get("verified_behavior"):
        raise AssertionError(f"unexpected authority/verified flag: {st}")
    return st


def setup_workspace(base: Path, workers: int, files=("a.txt", "b.txt"), binary: Path = None):
    base.chmod(0o700)
    project = base / "project"
    project.mkdir(parents=True)
    for rel in files:
        p = project / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(BEFORE)
    py_lines = ["from pathlib import Path", "", "def test_edit():"]
    for rel in files:
        py_lines.append(f"    Path({rel!r}).write_text({AFTER!r})")
    (project / "test_edit.py").write_text("\n".join(py_lines) + "\n")
    cfg = base / "private"
    cfg.mkdir(mode=0o700)
    env = make_env(base, cfg, workers)
    task_id = task_start(binary, project, base, env, target_rel=files[0])
    return project, cfg, env, task_id


def run_two_targeted_setup(binary: Path, workers: int, base: Path):
    project, cfg, env, task_id = setup_workspace(base, workers, ("a.txt", "b.txt"), binary)
    with McpClient(binary, project, env, ("--observe-task", task_id)) as c:
        msg, err = c.call_tool("run_command", {"command": "pytest -q test_edit.py"})
        if err or "1 passed" not in msg:
            raise AssertionError(f"pytest run_command failed: err={err} msg={msg}")
        msg1, err1 = c.call_tool("undo_last_edit", {"file_path": "a.txt"})
        if err1:
            raise AssertionError(f"undo a.txt failed: {msg1}")
        msg2, err2 = c.call_tool("undo_last_edit", {"file_path": "b.txt"})
        if err2:
            raise AssertionError(f"undo b.txt failed: {msg2}")
    if (project / "a.txt").read_text() != BEFORE or (project / "b.txt").read_text() != BEFORE:
        raise AssertionError("files were not restored to BEFORE")
    st = checked_status(binary, task_id, project, base, cfg, env, ("a.txt", "b.txt"))
    calls = st["calls"]
    if len(calls) != 3:
        raise AssertionError(f"expected 3 calls, got {len(calls)}")
    op_cmd, op_u1, op_u2 = [c["operation"]["id"] for c in calls]
    jpath = project / ".code-companion/undo_journal.json"
    jdata = json.loads(jpath.read_text())
    return project, cfg, env, task_id, st, op_cmd, op_u1, op_u2, jpath, jdata


def find_file(rec: dict, rel: str) -> dict:
    matches = [f for f in rec["files"] if f["path"] == rel]
    if len(matches) != 1:
        raise AssertionError(f"expected 1 journal file entry for {rel}, got {matches}")
    return matches[0]


def call_summary(st: dict) -> list[dict]:
    return [
        {
            "tool": c["operation"]["tool"],
            "completion": c["completion"],
            "journal_conflict": bool(c.get("journal_conflict", False)),
            "ledger_matched": bool(c.get("ledger_matched", False)),
        }
        for c in st["calls"]
    ]


# --- 13 individual differential cases ---

def case_clean_two_targeted_undos(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="ub-c1-", dir="/var/tmp") as tmp:
        project, cfg, env, task_id, st, op_cmd, op_u1, op_u2, jpath, jdata = run_two_targeted_setup(
            binary, workers, Path(tmp)
        )
        rec = jdata["records"][0]
        fa = find_file(rec, "a.txt")
        fb = find_file(rec, "b.txt")
        completions = [c["completion"] for c in st["calls"]]
        detail = {
            "completions": completions,
            "undo_operations": rec.get("undo_operations", []),
            "a_undo_op_id": fa.get("undo_operation_id"),
            "b_undo_op_id": fb.get("undo_operation_id"),
        }
        if completions != ["completed", "completed", "completed"]:
            raise AssertionError(f"unexpected clean completions: {detail}")
        if fa.get("undo_operation_id") != op_u1 or fb.get("undo_operation_id") != op_u2:
            raise AssertionError(
                f"journal lacks distinct per-file undo_operation_id binding: "
                f"a={fa.get('undo_operation_id')} (want {op_u1}), "
                f"b={fb.get('undo_operation_id')} (want {op_u2})"
            )
        return detail


def case_clean_single_batch_undo(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="ub-c2-", dir="/var/tmp") as tmp:
        base = Path(tmp)
        project, cfg, env, task_id = setup_workspace(base, workers, ("a.txt", "b.txt"), binary)
        with McpClient(binary, project, env, ("--observe-task", task_id)) as c:
            msg, err = c.call_tool("run_command", {"command": "pytest -q test_edit.py"})
            if err or "1 passed" not in msg:
                raise AssertionError(f"pytest failed: {msg}")
            msg_u, err_u = c.call_tool("undo_last_edit", {})
            if err_u:
                raise AssertionError(f"batch undo failed: {msg_u}")
        st = checked_status(binary, task_id, project, base, cfg, env, ("a.txt", "b.txt"))
        op_cmd, op_u1 = [c["operation"]["id"] for c in st["calls"]]
        jdata = json.loads((project / ".code-companion/undo_journal.json").read_text())
        rec = jdata["records"][0]
        fa = find_file(rec, "a.txt")
        fb = find_file(rec, "b.txt")
        caches = [f for f in rec["files"] if f["path"].startswith(".pytest_cache/")]
        if not caches:
            raise AssertionError("expected .pytest_cache observations")
        if any(f["undone"] or "undo_operation_id" in f for f in caches):
            raise AssertionError(f"cache entry unexpectedly marked undone/bound: {caches}")
        completions = [c["completion"] for c in st["calls"]]
        detail = {
            "completions": completions,
            "a_undo_op_id": fa.get("undo_operation_id"),
            "b_undo_op_id": fb.get("undo_operation_id"),
            "cache_entries": len(caches),
        }
        if completions != ["completed", "completed"]:
            raise AssertionError(f"unexpected batch completions: {detail}")
        if fa.get("undo_operation_id") != op_u1 or fb.get("undo_operation_id") != op_u1:
            raise AssertionError(f"batch undo did not bind both files to {op_u1}: {detail}")
        return detail


def case_swapped_undo_order_and_binding(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="ub-c3-", dir="/var/tmp") as tmp:
        project, cfg, env, task_id, st, op_cmd, op_u1, op_u2, jpath, jdata = run_two_targeted_setup(
            binary, workers, Path(tmp)
        )
        rec = jdata["records"][0]
        rec["undo_operations"] = [op_u2, op_u1]
        fa = find_file(rec, "a.txt")
        fb = find_file(rec, "b.txt")
        if "undo_operation_id" in fa or "undo_operation_id" in fb:
            fa["undo_operation_id"] = op_u2
            fb["undo_operation_id"] = op_u1
        jpath.write_text(json.dumps(jdata))
        obs = checked_status(binary, task_id, project, Path(tmp), cfg, env, ("a.txt", "b.txt"))
        summary = call_summary(obs)
        if not (
            summary[0]["completion"] == "completed"
            and summary[1]["completion"] == "unknown"
            and summary[1]["journal_conflict"]
            and summary[2]["completion"] == "unknown"
            and summary[2]["journal_conflict"]
        ):
            raise AssertionError(f"swapped per-file undo mapping not caught: {summary}")
        return {"observed": summary}


def case_collapsed_two_files_keep_list(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="ub-c4-", dir="/var/tmp") as tmp:
        project, cfg, env, task_id, st, op_cmd, op_u1, op_u2, jpath, jdata = run_two_targeted_setup(
            binary, workers, Path(tmp)
        )
        rec = jdata["records"][0]
        find_file(rec, "a.txt")["undo_operation_id"] = op_u1
        find_file(rec, "b.txt")["undo_operation_id"] = op_u1
        jpath.write_text(json.dumps(jdata))
        obs = checked_status(binary, task_id, project, Path(tmp), cfg, env, ("a.txt", "b.txt"))
        summary = call_summary(obs)
        if not (
            summary[1]["completion"] == "unknown"
            and summary[1]["journal_conflict"]
            and summary[2]["completion"] == "unknown"
            and summary[2]["journal_conflict"]
        ):
            raise AssertionError(f"collapsed single-owner mapping (pigeonhole violation) not caught: {summary}")
        return {"observed": summary}


def case_reassigned_two_files_trim_list(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="ub-c5-", dir="/var/tmp") as tmp:
        project, cfg, env, task_id, st, op_cmd, op_u1, op_u2, jpath, jdata = run_two_targeted_setup(
            binary, workers, Path(tmp)
        )
        rec = jdata["records"][0]
        rec["undo_operations"] = [op_u1]
        find_file(rec, "a.txt")["undo_operation_id"] = op_u1
        find_file(rec, "b.txt")["undo_operation_id"] = op_u1
        jpath.write_text(json.dumps(jdata))
        obs = checked_status(binary, task_id, project, Path(tmp), cfg, env, ("a.txt", "b.txt"))
        summary = call_summary(obs)
        if not (
            summary[0]["completion"] == "completed"
            and summary[1]["completion"] == "unknown"
            and summary[1]["journal_conflict"]
            and summary[2]["completion"] == "unknown"
            and summary[2]["journal_conflict"]
        ):
            raise AssertionError(f"reassigned 2-file claim for 1-file undo op_u1 not caught: {summary}")
        return {"observed": summary}


def case_legacy_stripped_with_newer_record(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="ub-c6-", dir="/var/tmp") as tmp:
        base = Path(tmp)
        project, cfg, env, task_id, st, op_cmd, op_u1, op_u2, jpath, jdata = run_two_targeted_setup(
            binary, workers, base
        )
        # Strip per-file undo_operation_id on record 1 (simulating Round 42 legacy journal).
        for f in jdata["records"][0]["files"]:
            f.pop("undo_operation_id", None)
        jpath.write_text(json.dumps(jdata))
        # Perform a fresh edit + undo on c.txt in a new session so legacy and new coexist.
        (project / "c.txt").write_text(ALT_BEFORE)
        with McpClient(binary, project, env, ("--observe-task", task_id)) as c:
            msg_w, err_w = c.call_tool("write_file", {"file_path": "c.txt", "content": ALT_AFTER})
            if err_w:
                raise AssertionError(f"write c.txt failed: {msg_w}")
            msg_u, err_u = c.call_tool("undo_last_edit", {"file_path": "c.txt"})
            if err_u:
                raise AssertionError(f"undo c.txt failed: {msg_u}")
        obs = checked_status(binary, task_id, project, base, cfg, env, ("a.txt", "b.txt", "c.txt"))
        summary = call_summary(obs)
        # Calls: [0]=op_cmd, [1]=op_u1 (legacy), [2]=op_u2 (legacy), [3]=write c.txt, [4]=undo c.txt
        ok = (
            len(summary) == 5
            and summary[0]["completion"] == "completed"
            and summary[1]["completion"] == "unknown"
            and summary[1]["journal_conflict"]
            and summary[2]["completion"] == "unknown"
            and summary[2]["journal_conflict"]
            and summary[3]["completion"] == "completed"
            and summary[4]["completion"] == "completed"
        )
        if not ok:
            raise AssertionError(f"legacy conservative handling with newer sibling failed: {summary}")
        return {"observed": summary}


def case_partial_strip_one_file(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="ub-c7-", dir="/var/tmp") as tmp:
        project, cfg, env, task_id, st, op_cmd, op_u1, op_u2, jpath, jdata = run_two_targeted_setup(
            binary, workers, Path(tmp)
        )
        rec = jdata["records"][0]
        find_file(rec, "b.txt").pop("undo_operation_id", None)
        jpath.write_text(json.dumps(jdata))
        obs = checked_status(binary, task_id, project, Path(tmp), cfg, env, ("a.txt", "b.txt"))
        summary = call_summary(obs)
        if not (
            summary[0]["completion"] == "completed"
            and summary[1]["completion"] == "completed"
            and not summary[1]["journal_conflict"]
            and summary[2]["completion"] == "unknown"
            and summary[2]["journal_conflict"]
        ):
            raise AssertionError(f"partial strip (only b.txt unbound) did not isolate conflict to op_u2: {summary}")
        return {"observed": summary}


def case_undone_false_with_undo_op_id(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="ub-c8-", dir="/var/tmp") as tmp:
        project, cfg, env, task_id, st, op_cmd, op_u1, op_u2, jpath, jdata = run_two_targeted_setup(
            binary, workers, Path(tmp)
        )
        rec = jdata["records"][0]
        cache_entry = next(f for f in rec["files"] if not f["undone"])
        cache_entry["undo_operation_id"] = op_u1
        jpath.write_text(json.dumps(jdata))
        obs = checked_status(binary, task_id, project, Path(tmp), cfg, env, ("a.txt", "b.txt"))
        summary = call_summary(obs)
        if not all(s["completion"] == "unknown" and s["journal_conflict"] for s in summary):
            raise AssertionError(f"undone=false entry carrying undo_operation_id not rejected as Damaged: {summary}")
        return {"observed": summary}


def case_unlisted_undo_op_id(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="ub-c9-", dir="/var/tmp") as tmp:
        project, cfg, env, task_id, st, op_cmd, op_u1, op_u2, jpath, jdata = run_two_targeted_setup(
            binary, workers, Path(tmp)
        )
        rec = jdata["records"][0]
        find_file(rec, "a.txt")["undo_operation_id"] = "99999999-9999-4999-8999-999999999999"
        jpath.write_text(json.dumps(jdata))
        obs = checked_status(binary, task_id, project, Path(tmp), cfg, env, ("a.txt", "b.txt"))
        summary = call_summary(obs)
        if not all(s["completion"] == "unknown" and s["journal_conflict"] for s in summary):
            raise AssertionError(f"unlisted undo_operation_id not rejected as Damaged: {summary}")
        return {"observed": summary}


def case_malformed_undo_op_id(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="ub-c10-", dir="/var/tmp") as tmp:
        project, cfg, env, task_id, st, op_cmd, op_u1, op_u2, jpath, jdata = run_two_targeted_setup(
            binary, workers, Path(tmp)
        )
        rec = jdata["records"][0]
        find_file(rec, "a.txt")["undo_operation_id"] = "not-a-valid-uuid"
        jpath.write_text(json.dumps(jdata))
        obs = checked_status(binary, task_id, project, Path(tmp), cfg, env, ("a.txt", "b.txt"))
        summary = call_summary(obs)
        if not all(s["completion"] == "unknown" and s["journal_conflict"] for s in summary):
            raise AssertionError(f"malformed undo_operation_id not rejected as Damaged: {summary}")
        return {"observed": summary}


def case_repeated_identical_multifile_swap_second(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="ub-c11-", dir="/var/tmp") as tmp:
        base = Path(tmp)
        project, cfg, env, task_id = setup_workspace(base, workers, ("a.txt", "b.txt"), binary)
        with McpClient(binary, project, env, ("--observe-task", task_id)) as c:
            for _ in range(2):
                msg, err = c.call_tool("run_command", {"command": "pytest -q test_edit.py"})
                if err or "1 passed" not in msg:
                    raise AssertionError(f"pytest failed: {msg}")
                for rel in ("a.txt", "b.txt"):
                    mu, eu = c.call_tool("undo_last_edit", {"file_path": rel})
                    if eu:
                        raise AssertionError(f"undo {rel} failed: {mu}")
        clean = checked_status(binary, task_id, project, base, cfg, env, ("a.txt", "b.txt"))
        if [c["completion"] for c in clean["calls"]] != ["completed"] * 6:
            raise AssertionError(f"clean 6-call repeat failed: {call_summary(clean)}")
        op_u3 = clean["calls"][4]["operation"]["id"]
        op_u4 = clean["calls"][5]["operation"]["id"]
        jpath = project / ".code-companion/undo_journal.json"
        jdata = json.loads(jpath.read_text())
        rec2 = jdata["records"][1]
        rec2["undo_operations"] = [op_u4, op_u3]
        fa2 = find_file(rec2, "a.txt")
        fb2 = find_file(rec2, "b.txt")
        if "undo_operation_id" in fa2 or "undo_operation_id" in fb2:
            fa2["undo_operation_id"] = op_u4
            fb2["undo_operation_id"] = op_u3
        jpath.write_text(json.dumps(jdata))
        obs = checked_status(binary, task_id, project, base, cfg, env, ("a.txt", "b.txt"))
        summary = call_summary(obs)
        expected_completions = ["completed", "completed", "completed", "completed", "unknown", "unknown"]
        actual_completions = [s["completion"] for s in summary]
        if actual_completions != expected_completions or not (
            summary[4]["journal_conflict"] and summary[5]["journal_conflict"]
        ):
            raise AssertionError(
                f"swap in second identical record not isolated to op_u3/op_u4: {summary}"
            )
        return {"observed": summary}


def case_interrupted_batch_undo_and_retry(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="ub-c12-", dir="/var/tmp") as tmp:
        base = Path(tmp)
        project, cfg, env, task_id = setup_workspace(base, workers, ("a.txt", "nested/b.txt"), binary)
        with McpClient(binary, project, env, ("--observe-task", task_id)) as c:
            msg, err = c.call_tool("run_command", {"command": "pytest -q test_edit.py"})
            if err or "1 passed" not in msg:
                raise AssertionError(f"pytest failed: {msg}")
        # Create nested/.git boundary so untargeted batch undo reverts a.txt and stops on nested/b.txt.
        marker = project / "nested/.git"
        marker.mkdir()
        with McpClient(binary, project, env, ("--observe-task", task_id)) as c:
            msg1, err1 = c.call_tool("undo_last_edit", {})
            if not err1 or "nested git" not in msg1.lower():
                raise AssertionError(f"expected nested git interruption, got err={err1} msg={msg1}")
        marker.rmdir()
        with McpClient(binary, project, env, ("--observe-task", task_id)) as c:
            msg2, err2 = c.call_tool("undo_last_edit", {})
            if err2:
                raise AssertionError(f"retry batch undo failed: {msg2}")
        clean = checked_status(binary, task_id, project, base, cfg, env, ("a.txt", "nested/b.txt"))
        summary_clean = call_summary(clean)
        op_cmd, op_u1, op_u2 = [c["operation"]["id"] for c in clean["calls"]]
        jpath = project / ".code-companion/undo_journal.json"
        jdata = json.loads(jpath.read_text())
        rec = jdata["records"][0]
        fa = find_file(rec, "a.txt")
        fb = find_file(rec, "nested/b.txt")
        if [s["completion"] for s in summary_clean] != ["completed", "partial", "completed"]:
            raise AssertionError(f"unexpected clean partial+retry completions: {summary_clean}")
        if fa.get("undo_operation_id") != op_u1 or fb.get("undo_operation_id") != op_u2:
            raise AssertionError(
                f"interrupted batch undo lacks distinct per-file bindings: a={fa.get('undo_operation_id')} b={fb.get('undo_operation_id')}"
            )
        # Swapping op_u1 <-> op_u2 must downgrade BOTH partial and retry undos to unknown.
        fa["undo_operation_id"] = op_u2
        fb["undo_operation_id"] = op_u1
        jpath.write_text(json.dumps(jdata))
        tampered = checked_status(binary, task_id, project, base, cfg, env, ("a.txt", "nested/b.txt"))
        summary_tampered = call_summary(tampered)
        if not (
            summary_tampered[0]["completion"] == "completed"
            and summary_tampered[1]["completion"] == "unknown"
            and summary_tampered[1]["journal_conflict"]
            and summary_tampered[2]["completion"] == "unknown"
            and summary_tampered[2]["journal_conflict"]
        ):
            raise AssertionError(f"swapped partial/retry undo mapping not caught: {summary_tampered}")
        return {"clean": summary_clean, "swapped": summary_tampered}


def case_same_session_and_restart_single_file(binary: Path, workers: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="ub-c13-", dir="/var/tmp") as tmp:
        base = Path(tmp)
        project, cfg, env, task_id = setup_workspace(base, workers, ("a.txt",), binary)
        # Session 1: same-session write + in-memory undo, then write for restart undo.
        with McpClient(binary, project, env, ("--observe-task", task_id)) as c:
            if c.call_tool("write_file", {"file_path": "a.txt", "content": ALT_AFTER})[1]:
                raise AssertionError("session1 write1 failed")
            if c.call_tool("undo_last_edit", {"file_path": "a.txt"})[1]:
                raise AssertionError("session1 in-memory undo failed")
            if c.call_tool("write_file", {"file_path": "a.txt", "content": ALT_AFTER})[1]:
                raise AssertionError("session1 write2 failed")
        # Session 2: post-restart targeted undo.
        with McpClient(binary, project, env, ("--observe-task", task_id)) as c:
            if c.call_tool("undo_last_edit", {"file_path": "a.txt"})[1]:
                raise AssertionError("session2 restart undo failed")
        clean = checked_status(binary, task_id, project, base, cfg, env, ("a.txt",))
        op_u1 = clean["calls"][1]["operation"]["id"]
        op_u2 = clean["calls"][3]["operation"]["id"]
        jpath = project / ".code-companion/undo_journal.json"
        jdata = json.loads(jpath.read_text())
        u1_bound = jdata["records"][0]["files"][0].get("undo_operation_id")
        u2_bound = jdata["records"][1]["files"][0].get("undo_operation_id")
        if u1_bound != op_u1 or u2_bound != op_u2:
            raise AssertionError(
                f"same-session/restart single-file undo missing per-file binding: "
                f"u1={u1_bound} (want {op_u1}), u2={u2_bound} (want {op_u2})"
            )
        # Stripping undo_operation_id from record 0 must downgrade call 1 only.
        jdata["records"][0]["files"][0].pop("undo_operation_id")
        jpath.write_text(json.dumps(jdata))
        obs = checked_status(binary, task_id, project, base, cfg, env, ("a.txt",))
        summary = call_summary(obs)
        if [s["completion"] for s in summary] != ["completed", "unknown", "completed", "completed"]:
            raise AssertionError(f"stripped single-file per-file binding not caught: {summary}")
        return {"observed": summary}


CASES = [
    ("clean_two_targeted_undos", case_clean_two_targeted_undos),
    ("clean_single_batch_undo", case_clean_single_batch_undo),
    ("swapped_undo_order_and_binding", case_swapped_undo_order_and_binding),
    ("collapsed_two_files_keep_list", case_collapsed_two_files_keep_list),
    ("reassigned_two_files_trim_list", case_reassigned_two_files_trim_list),
    ("legacy_stripped_with_newer_record", case_legacy_stripped_with_newer_record),
    ("partial_strip_one_file", case_partial_strip_one_file),
    ("undone_false_with_undo_op_id", case_undone_false_with_undo_op_id),
    ("unlisted_undo_op_id", case_unlisted_undo_op_id),
    ("malformed_undo_op_id", case_malformed_undo_op_id),
    ("repeated_identical_multifile_swap_second", case_repeated_identical_multifile_swap_second),
    ("interrupted_batch_undo_and_retry", case_interrupted_batch_undo_and_retry),
    ("same_session_and_restart_single_file", case_same_session_and_restart_single_file),
]


def run_suite_on_binary(label: str, binary: Path, workers: int) -> dict:
    def run_one(item):
        name, fn = item
        try:
            detail = fn(binary, workers)
            return {"case": name, "passed": True, "detail": detail}
        except AssertionError as exc:
            return {"case": name, "passed": False, "assertion": str(exc)[:300]}
        except Exception as exc:
            return {"case": name, "passed": False, "error": f"{type(exc).__name__}: {exc}\n{traceback.format_exc()[-300:]}"}

    with ThreadPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(run_one, CASES))
    passed = sum(1 for r in rows if r["passed"])
    return {
        "label": label,
        "binary": file_sha256(binary),
        "workers": workers,
        "total": len(rows),
        "passed": passed,
        "failed": len(rows) - passed,
        "cases": rows,
    }


def run_cross_binary_legacy_interop(r42_bin: Path, patched_bin: Path, workers: int) -> dict:
    """Real Round 42 binary produces a legacy journal; patched binary inspects & appends."""
    with tempfile.TemporaryDirectory(prefix="ub-interop-", dir="/var/tmp") as tmp:
        base = Path(tmp)
        project, cfg, env, task_id, r42_st, op_cmd, op_u1, op_u2, jpath, r42_jdata = run_two_targeted_setup(
            r42_bin, workers, base
        )
        # Verify genuine Round 42 journal has NO undo_operation_id on files.
        r42_has_per_file = any("undo_operation_id" in f for f in r42_jdata["records"][0]["files"])
        if r42_has_per_file:
            raise AssertionError("Round 42 release unexpectedly emitted undo_operation_id")
        r42_summary = call_summary(r42_st)

        # Step 1: Patched binary reads genuine Round 42 journal cleanly (conservative on legacy undos).
        patched_initial = checked_status(patched_bin, task_id, project, base, cfg, env, ("a.txt", "b.txt"))
        patched_initial_summary = call_summary(patched_initial)

        # Step 2: Patched binary performs a new write + undo in the SAME workspace/task.
        (project / "c.txt").write_text(ALT_BEFORE)
        with McpClient(patched_bin, project, env, ("--observe-task", task_id)) as c:
            mw, ew = c.call_tool("write_file", {"file_path": "c.txt", "content": ALT_AFTER})
            if ew:
                raise AssertionError(f"patched write c.txt failed: {mw}")
            mu, eu = c.call_tool("undo_last_edit", {"file_path": "c.txt"})
            if eu:
                raise AssertionError(f"patched undo c.txt failed: {mu}")

        patched_after = checked_status(patched_bin, task_id, project, base, cfg, env, ("a.txt", "b.txt", "c.txt"))
        patched_after_summary = call_summary(patched_after)
        jdata_after = json.loads(jpath.read_text())
        new_rec = jdata_after["records"][1]
        op_u3 = patched_after["calls"][4]["operation"]["id"]

        ok = (
            [s["completion"] for s in r42_summary] == ["completed", "completed", "completed"]
            and [s["completion"] for s in patched_initial_summary] == ["completed", "unknown", "unknown"]
            and patched_initial_summary[1]["journal_conflict"]
            and patched_initial_summary[2]["journal_conflict"]
            and [s["completion"] for s in patched_after_summary]
            == ["completed", "unknown", "unknown", "completed", "completed"]
            and new_rec["files"][0].get("undo_operation_id") == op_u3
        )
        return {
            "passed": ok,
            "round42_binary": file_sha256(r42_bin),
            "patched_binary": file_sha256(patched_bin),
            "workers": workers,
            "round42_emitted_per_file_id": r42_has_per_file,
            "round42_status": r42_summary,
            "patched_status_on_r42_journal": patched_initial_summary,
            "patched_status_after_new_record": patched_after_summary,
        }


def run_round42_regressions(patched_bin: Path, workers: int) -> dict:
    """Re-run Round 42 review's journal, batch, cache, and preimage suites against patched binary."""
    env = dict(os.environ)
    env["STAGE1_BIN"] = str(patched_bin)
    env["TRIAL_TEST_WORKERS"] = str(workers)
    env["TMPDIR"] = "/var/tmp"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    checks = [
        ("audit_journal", [sys.executable, "-B", str(R42_DIR / "audit.py"), "journal"]),
        ("batch", [sys.executable, "-B", str(R42_DIR / "batch.py")]),
        ("cache", [sys.executable, "-B", str(R42_DIR / "cache.py")]),
        ("preimage", [sys.executable, "-B", str(R42_DIR / "preimage.py")]),
    ]
    results = []
    for name, cmd in checks:
        proc = subprocess.run(cmd, env=env, cwd=REPO, capture_output=True, text=True, timeout=120)
        parsed = None
        if proc.stdout.strip():
            try:
                parsed = json.loads(proc.stdout)
            except json.JSONDecodeError:
                parsed = {"raw_stdout": proc.stdout[-400:]}
        results.append(
            {
                "suite": name,
                "exit": proc.returncode,
                "passed": proc.returncode == 0,
                "output": parsed,
                "stderr_tail": proc.stderr.splitlines()[-10:] if proc.returncode != 0 else [],
            }
        )
    return {
        "binary": file_sha256(patched_bin),
        "workers": workers,
        "total": len(results),
        "passed": sum(1 for r in results if r["passed"]),
        "failed": sum(1 for r in results if not r["passed"]),
        "suites": results,
    }


def main() -> None:
    if len(sys.argv) < 5:
        raise SystemExit(
            f"Usage: {sys.argv[0]} <round42_release_bin> <patched_bin> <negative_control_bin> <output_json>"
        )
    r42_bin = Path(sys.argv[1]).resolve()
    patched_bin = Path(sys.argv[2]).resolve()
    neg_bin = Path(sys.argv[3]).resolve()
    out_path = Path(sys.argv[4]).resolve()
    workers = int(os.environ.get("TRIAL_TEST_WORKERS", "4"))

    r42_report = run_suite_on_binary("round42_release", r42_bin, workers)
    patched_report = run_suite_on_binary("patched_candidate", patched_bin, workers)
    neg_report = run_suite_on_binary("negative_control_disabled_check", neg_bin, workers)
    interop = run_cross_binary_legacy_interop(r42_bin, patched_bin, workers)
    regressions = run_round42_regressions(patched_bin, workers)

    # Differential assertions:
    # - Round 42 release must fail all 13 per-file binding & tamper cases (0/13).
    # - Patched candidate must pass all 13/13 cases, interop, and all 4/4 Round 42 regression suites.
    # - Negative control (writes field but disables task/linux.rs verification) must fail all 11 tamper/legacy cases (2/13).
    expectations = {
        "round42_release_fails_all_13": r42_report["passed"] == 0 and r42_report["failed"] == 13,
        "patched_passes_all_13": patched_report["passed"] == 13 and patched_report["failed"] == 0,
        "negative_control_fails_all_11_verification_cases": neg_report["passed"] == 2 and neg_report["failed"] == 11,
        "cross_binary_legacy_interop_passed": interop["passed"],
        "round42_regressions_all_4_passed": regressions["passed"] == 4 and regressions["failed"] == 0,
    }
    report = {
        "workers": workers,
        "expectations": expectations,
        "all_expectations_met": all(expectations.values()),
        "round42_release": r42_report,
        "patched_candidate": patched_report,
        "negative_control": neg_report,
        "cross_binary_legacy_interop": interop,
        "round42_regressions": regressions,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({
        "workers": workers,
        "expectations": expectations,
        "differential_counts": {
            "round42_release": f"{r42_report['passed']}/{r42_report['total']}",
            "patched_candidate": f"{patched_report['passed']}/{patched_report['total']}",
            "negative_control": f"{neg_report['passed']}/{neg_report['total']}",
            "round42_regressions": f"{regressions['passed']}/{regressions['total']}",
            "cross_binary_interop": interop["passed"],
        },
    }, indent=2))
    if not report["all_expectations_met"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
