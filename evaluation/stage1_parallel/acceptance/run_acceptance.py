"""Reusable Stage 1 / §5.3 end-to-end acceptance runner with independent oracle.

Usage:
  python3 -B run_acceptance.py --binary <path> --workers <1|4> --out <dir> [--mode full|restricted] [--label <name>]

Never uses --unsafe-no-sandbox or any replay isolation opt-out (except asserting
that --observe-task rejects --unsafe-no-sandbox). Keeps passed, failed, ignored,
filtered, and unverified counts strictly separate and exits 1 if any check fails.
"""

from __future__ import annotations

import argparse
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
import traceback
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from mcp_client import McpClient, count_tokio_workers  # noqa: E402
from oracle import (  # noqa: E402
    STATE_DIR_NAME,
    assert_no_ancestor_git,
    check_owner_only,
    detect_unobserved_changes,
    diff_snapshots,
    find_leaks,
    read_activity_ledger,
    read_undo_journal,
    sha256_file,
    snapshot_git,
    snapshot_tree,
)

OP_KEY_META = "code-companion/operation"
GOAL_NOTE = "Preview the selected counter output only."
SYNTH_SECRET = "SK_SYNTH_ACCEPTANCE_90210_DO_NOT_LEAK"
SYNTH_SIBLING_SECRET = "SK_SYNTH_SIBLING_DECOY_77441"
SYNTH_PRIVATE_CONTENT = "# private-scratch-body-never-in-task-json\ndef compute(x):\n    return x + 5\n"
SYNTH_MARKER = "EXTERNAL_PRIVATE_MARKER_TOKEN_3319"

APP_V0 = (
    "# pre-existing owner edit before observation\n"
    "def compute(x):\n"
    "    return x + 1\n"
)
APP_V1 = (
    "# agent candidate change\n"
    "def compute(x):\n"
    "    return x + 2\n"
)
APP_LATER = (
    "# later independent owner save\n"
    "def compute(x):\n"
    "    return x + 99\n"
)
TEST_V0 = (
    "from app import compute\n\n"
    "def test_compute():\n"
    "    assert compute(1) == 2\n"
)
TEST_V1_PASS = (
    "from app import compute\n\n"
    "def test_compute():\n"
    "    assert compute(1) == 2\n\n"
    "def test_extra():\n"
    "    assert compute(0) == 1\n"
)
TEST_DEBUGGER = (
    "from app import compute\n\n"
    "def test_compute():\n"
    "    breakpoint()\n"
    "    assert compute(1) == 2\n"
)
DIST_V0 = 'export const label = "preexisting-dist-v0";\n'
DIST_V1 = 'export const label = "trial-dist-v1";\n'
DIST_LATER = 'export const label = "owner-later-dist-v2";\n'
BUILD_V0 = "build output v0 pre-existing\n"
NOTES_V0 = "unrelated owner note before observation\n"


class CheckUnverified(Exception):
    """Raised when a prerequisite (e.g., working bwrap namespaces) is unavailable."""


class CheckFailed(AssertionError):
    """Assertion failure that also carries structured diagnostic details."""

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.details = details or {}


class Fixture:
    def __init__(self, binary: Path, workers: int, base_tmp: Path) -> None:
        self.binary = binary
        self.workers = workers
        self.base = Path(tempfile.mkdtemp(prefix="cc-agent4-case-", dir=str(base_tmp))).resolve()
        assert_no_ancestor_git(self.base)
        self.home = self.base / "home"
        self.home.mkdir(mode=0o700)
        self.config_dir = self.base / "private-config"
        self.env: dict[str, str] = {}
        for k in ("PATH", "LANG", "USER"):
            if k in os.environ:
                self.env[k] = os.environ[k]
        self.env.update(
            {
                "HOME": str(self.home),
                "CODE_COMPANION_CONFIG_DIR": str(self.config_dir),
                "TOKIO_WORKER_THREADS": str(workers),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_TERMINAL_PROMPT": "0",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
        )

    def cleanup(self) -> None:
        shutil.rmtree(self.base, ignore_errors=True)

    def cli(
        self,
        args: list[str],
        *,
        cwd: Path | None = None,
        extra_env: dict[str, str] | None = None,
        timeout: int = 120,
    ) -> subprocess.CompletedProcess[str]:
        env = dict(self.env)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [str(self.binary), *args],
            cwd=str(cwd or self.base),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def cli_json(self, args: list[str], *, cwd: Path | None = None, timeout: int = 120) -> dict[str, Any]:
        p = self.cli(args, cwd=cwd, timeout=timeout)
        if p.returncode != 0:
            raise AssertionError(f"CLI {args} rc={p.returncode} stderr={p.stderr.strip()!r} stdout={p.stdout.strip()!r}")
        return json.loads(p.stdout)

    def git(self, cwd: Path, args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
        env = dict(self.env)
        env.update(
            {
                "GIT_AUTHOR_NAME": "Fixture Owner",
                "GIT_AUTHOR_EMAIL": "owner@example.invalid",
                "GIT_COMMITTER_NAME": "Fixture Owner",
                "GIT_COMMITTER_EMAIL": "owner@example.invalid",
            }
        )
        p = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args],
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        if check and p.returncode != 0:
            raise AssertionError(f"git {args} rc={p.returncode}: {p.stderr.strip()}")
        return p

    def make_plain(self, name: str = "plain") -> Path:
        root = self.base / name
        root.mkdir(parents=True, exist_ok=True)
        (root / "app.py").write_text(APP_V0)
        (root / "test_app.py").write_text(TEST_V0)
        (root / "notes.txt").write_text(NOTES_V0)
        (root / "dist").mkdir()
        (root / "dist/bundle.js").write_text(DIST_V0)
        (root / "build").mkdir()
        (root / "build/out.txt").write_text(BUILD_V0)
        assert not (root / ".git").exists()
        return root

    def make_git(self, name: str = "repo", *, include_dist_tracked: bool = True) -> Path:
        root = self.base / name
        root.mkdir(parents=True, exist_ok=True)
        self.git(root, ["init", "-q", "-b", "main"])
        (root / "app.py").write_text(APP_V0)
        (root / "test_app.py").write_text(TEST_V0)
        (root / "notes.txt").write_text(NOTES_V0)
        if include_dist_tracked:
            (root / "dist").mkdir()
            (root / "dist/bundle.js").write_text(DIST_V0)
            (root / "build").mkdir()
            (root / "build/out.txt").write_text(BUILD_V0)
        self.git(root, ["add", "."])
        self.git(root, ["commit", "-q", "-m", "baseline"])
        return root

    def mcp(
        self,
        root: Path,
        *,
        observe_task: str | None = None,
        allow_roots: list[Path] | None = None,
        profile: str = "edit-test",
        client_name: str = "stage1-acceptance",
        extra_env: dict[str, str] | None = None,
    ) -> McpClient:
        args = ["--transport", "stdio", "--root", str(root), "--profile", profile]
        for ar in allow_roots or []:
            args.extend(["--allow-root", str(ar)])
        if observe_task is not None:
            args.extend(["--observe-task", observe_task])
        env = dict(self.env)
        if extra_env:
            env.update(extra_env)
        return McpClient(self.binary, args, cwd=root, env=env, client_name=client_name)

    def trial_mcp(self, trial_id: str) -> McpClient:
        return McpClient(self.binary, ["trial", "serve", trial_id], cwd=self.base, env=self.env)


def probe_bwrap() -> dict[str, Any]:
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return {"available": False, "reason": "bwrap binary not found"}
    p = subprocess.run(
        [bwrap, "--unshare-all", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--", "/bin/true"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return {
        "available": p.returncode == 0,
        "bwrap_path": bwrap,
        "returncode": p.returncode,
        "stderr": p.stderr.strip(),
    }


def wait_for_file(path: Path, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while not path.exists():
        if time.monotonic() >= deadline:
            raise AssertionError(f"Timed out waiting for {path.name}")
        time.sleep(0.01)


def wait_for_lock_waiter(lock_file: Any, pid: int, timeout: float = 10.0) -> None:
    fdinfo = Path(f"/proc/self/fdinfo/{lock_file.fileno()}").read_text().splitlines()
    matches = [ln.split()[6] for ln in fdinfo if ln.startswith("lock:") and "FLOCK" in ln]
    if not matches:
        raise AssertionError("Could not read FLOCK identity from fdinfo")
    identity = matches[0]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for ln in Path("/proc/locks").read_text().splitlines():
            parts = ln.split()
            if "-> FLOCK" in ln and identity in parts and str(pid) in parts:
                return
        time.sleep(0.01)
    raise AssertionError(f"Server pid {pid} never blocked on lock {identity}")


def run_pty_goal(
    binary: Path,
    env: dict[str, str],
    trial_id: str,
    root: Path,
    expected_digest: str,
    note_text: str,
    *,
    mutate_before_enter: Callable[[], None] | None = None,
) -> dict[str, Any]:
    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen(
            [str(binary), "trial", "goal", trial_id, "--root", str(root)],
            stdin=slave,
            stderr=slave,
            stdout=subprocess.PIPE,
            env=env,
        )
        try:
            prompt = b""
            deadline = time.monotonic() + 10.0
            while b"Enter goal" not in prompt:
                rem = max(0.0, deadline - time.monotonic())
                if rem == 0 or not select.select([master], [], [], rem)[0]:
                    raise AssertionError("Timed out waiting for trial goal PTY prompt")
                chunk = os.read(master, 4096)
                if not chunk:
                    raise AssertionError("PTY closed before goal prompt")
                prompt += chunk
            assert trial_id.encode() in prompt, "trial ID missing from goal prompt"
            assert expected_digest.encode() in prompt, "copy digest missing from goal prompt"
            if mutate_before_enter:
                mutate_before_enter()
            os.write(master, note_text.encode() + b"\n")
            stdout = proc.communicate(timeout=15)[0]
            while select.select([master], [], [], 0)[0]:
                more = os.read(master, 4096)
                if not more:
                    break
                prompt += more
            return {
                "returncode": proc.returncode,
                "stdout": stdout.decode("utf-8", errors="replace"),
                "prompt_has_note": note_text.encode() in prompt,
                "stdout_has_note": note_text.encode() in stdout,
            }
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    finally:
        os.close(master)
        os.close(slave)


def build_perm_shim(build_dir: Path) -> Path:
    so_path = build_dir / "inject_perm_fail.so"
    src_path = HERE / "inject_perm_fail.c"
    gcc = shutil.which("gcc") or "/usr/bin/gcc"
    p = subprocess.run(
        [gcc, "-shared", "-fPIC", "-O2", "-o", str(so_path), str(src_path), "-ldl"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if p.returncode != 0:
        raise RuntimeError(f"Failed compiling inject_perm_fail.c: {p.stderr}")
    return so_path


def make_checks(mode: str, bwrap_info: dict[str, Any], perm_shim: Path | None) -> list[tuple[str, list[str], Callable[[Fixture], dict[str, Any]]]]:
    bwrap_ok = bool(bwrap_info["available"])

    def c_worker_propagation(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_plain("workers")
        with fx.mcp(ws) as c:
            time.sleep(0.05)
            info = count_tokio_workers(c.pid)
        # Empirically verify Tokio honors TOKIO_WORKER_THREADS: spawn a companion with the opposite count (1 <-> 4).
        # rmcp stdio transport also spawns 1 blocking thread named tokio-rt-worker, so expected is workers + 1.
        other_w = 4 if fx.workers == 1 else 1
        with fx.mcp(ws, extra_env={"TOKIO_WORKER_THREADS": str(other_w)}) as c_other:
            time.sleep(0.05)
            other_info = count_tokio_workers(c_other.pid)
        delta = info["tokio_rt_threads"] - other_info["tokio_rt_threads"]
        expected_delta = fx.workers - other_w
        assert delta == expected_delta, f"TOKIO_WORKER_THREADS did not propagate: w={fx.workers} ({info}) vs w={other_w} ({other_info})"
        assert info["tokio_rt_threads"] >= fx.workers, info
        return {
            "requested_workers": fx.workers,
            "observed": info,
            "comparison_workers": other_w,
            "comparison_observed": other_info,
            "thread_delta": delta,
            "expected_delta": expected_delta,
            "note": "rmcp stdio adds blocking pool thread(s) sharing the tokio-rt-worker comm name",
        }

    def c_ordinary_observation(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_plain("obs")
        before = snapshot_tree(ws)
        started = fx.cli_json(["task", "start", "--root", str(ws), "--file", "app.py"])
        task_id = started["task"]
        task_dir = fx.config_dir / "tasks" / task_id
        task_file = task_dir / "task.json"
        dir_perm = check_owner_only(task_dir, is_dir=True)
        file_perm = check_owner_only(task_file, is_dir=False)
        assert dir_perm["owner_only"] and file_perm["owner_only"], f"perm: dir={dir_perm} file={file_perm}"

        # Adverse: missing root/twin/unsafe-no-sandbox/private dir read
        assert fx.cli(["serve", "--observe-task", task_id, "--root", str(ws), "--unsafe-no-sandbox"]).returncode != 0, "unsafe-no-sandbox accepted"
        twin = fx.base / "obs-twin"
        shutil.copytree(ws, twin)
        assert fx.cli(["task", "status", task_id, "--root", str(twin)]).returncode != 0, "twin root accepted"

        with fx.mcp(ws, observe_task=task_id) as c:
            tv, err_v, _ = c.call_tool("view_file", {"file_path": "app.py"})
            assert not err_v, f"view_file failed: {tv}"
            tw, err_w, _ = c.call_tool("write_file", {"file_path": "app.py", "content": SYNTH_PRIVATE_CONTENT})
            assert not err_w, f"write_file failed: {tw}"
            _, err_r, _ = c.call_tool("view_file", {"file_path": str(task_file)})
            assert err_r, "MCP read of private task.json must be blocked"
            _, err_sw, _ = c.call_tool("switch_workspace", {"folder_path": str(task_dir)})
            assert err_sw, "MCP switch into private task dir must be blocked"

        st = fx.cli_json(["task", "status", task_id, "--root", str(ws)])
        assert st["authority_granted"] is False and st["verified_behavior"] is False, f"flags: {st}"
        assert st["authorship"] == "unknown", f"authorship: {st['authorship']}"
        statuses = [call["operation"]["outcome"]["status"] for call in st["calls"]]
        assert statuses == ["allowed", "allowed", "blocked", "blocked"], f"statuses={statuses}"
        assert all(call["ledger_matched"] for call in st["calls"]), f"unmatched: {st['calls']}"
        leaks = find_leaks(
            [("task.json", task_file.read_text()), ("task_status", json.dumps(st))],
            [SYNTH_PRIVATE_CONTENT],
        )
        assert not leaks, f"private content leaked: {leaks}"
        ledger = read_activity_ledger(ws)
        assert ledger["valid_chain"] and ledger["count"] == 4, f"ledger={ledger['valid_chain']} count={ledger['count']} err={ledger['error']}"
        after = snapshot_tree(ws)
        d = diff_snapshots(before, after)
        assert d["changed"] == ["app.py"] and not d["added"] and not d["removed"]
        return {
            "task_dir_perm": dir_perm,
            "task_file_perm": file_perm,
            "ledger_count": ledger["count"],
            "leaks": leaks,
            "fs_diff": d,
        }

    def c_unobserved_vs_unchanged(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_plain("unobs")
        started = fx.cli_json(["task", "start", "--root", str(ws), "--file", "app.py"])
        task_id = started["task"]
        snap0 = snapshot_tree(ws)
        with fx.mcp(ws, observe_task=task_id) as c:
            _, err, _ = c.call_tool("view_file", {"file_path": "app.py"})
            assert not err
        # External mutation outside MCP (no ledger write)
        (ws / "app.py").write_text(APP_LATER)
        snap1 = snapshot_tree(ws)
        ledger1 = read_activity_ledger(ws)
        oracle1 = detect_unobserved_changes(snap0, snap1, ledger1)
        assert oracle1["unobserved_changed_paths"] == ["app.py"], oracle1
        st1 = fx.cli_json(["task", "status", task_id, "--root", str(ws)])
        assert st1["current"] != st1["baseline"], "task status missed external edit"
        assert st1["authorship"] == "unknown"

        # Now delete activity.jsonl after an MCP write and verify status does NOT report matched/completed.
        with fx.mcp(ws, observe_task=task_id) as c:
            _, err, _ = c.call_tool("write_file", {"file_path": "notes.txt", "content": "mcp edit"})
            assert not err
        ledger_path = ws / STATE_DIR_NAME / "logs" / "activity.jsonl"
        ledger_path.unlink()
        st2 = fx.cli_json(["task", "status", task_id, "--root", str(ws)])
        write_calls = [c for c in st2["calls"] if c["operation"]["tool"] == "write_file"]
        assert write_calls, "missing write call record"
        assert write_calls[-1]["ledger_matched"] is False, f"deleted ledger falsely matched: {write_calls[-1]}"
        assert write_calls[-1]["completion"] != "completed", f"deleted ledger falsely completed: {write_calls[-1]}"
        return {
            "unobserved_changed_paths": oracle1["unobserved_changed_paths"],
            "deleted_ledger_completion": write_calls[-1]["completion"],
            "deleted_ledger_matched": write_calls[-1]["ledger_matched"],
        }

    def c_client_and_workspace_switch(fx: Fixture) -> dict[str, Any]:
        if not bwrap_ok:
            raise CheckUnverified(f"Working bwrap required for in-flight command switch test: {bwrap_info['stderr']}")
        a = fx.base / "a"
        b = fx.base / "b"
        a.mkdir()
        b.mkdir()
        (a / "target.txt").write_text("first")
        (b / "target.txt").write_text("second")
        (a / "test_probe.py").write_text(
            "from pathlib import Path\nimport time\n\n"
            "def test_pause():\n"
            "    Path('ready').touch()\n"
            "    end = time.monotonic() + 10\n"
            "    while not Path('resume').exists():\n"
            "        assert time.monotonic() < end\n"
            "        time.sleep(0.01)\n"
            "    Path('target.txt').write_text('command result')\n"
        )
        started = fx.cli_json(["task", "start", "--root", str(a), "--allow-root", str(b), "--file", "target.txt"])
        task_id = started["task"]
        other_task = fx.cli_json(["task", "start", "--root", str(a), "--allow-root", str(b), "--file", "target.txt"])["task"]
        with fx.mcp(a, observe_task=task_id, allow_roots=[b], client_name="client-one") as c1, \
             fx.mcp(a, observe_task=task_id, allow_roots=[b], client_name="client-two") as c2, \
             fx.mcp(a, observe_task=other_task, allow_roots=[b], client_name="client-other") as c3:
            c1.send_raw({
                "jsonrpc": "2.0", "id": 900, "method": "tools/call",
                "params": {"name": "run_command", "arguments": {"command": "pytest -q"}},
            })
            wait_for_file(a / "ready", timeout=15.0)
            _, err_sw, _ = c1.call_tool("switch_workspace", {"folder_path": str(b)})
            assert not err_sw
            cur_txt, err_cur, _ = c1.call_tool("get_current_workspace", {})
            assert not err_cur and str(b) in cur_txt
            _, err_w2, _ = c2.call_tool("write_file", {"file_path": "other.txt", "content": "c2"})
            assert not err_w2
            _, err_c3, _ = c3.call_tool("view_file", {"file_path": "target.txt"})
            assert not err_c3
            (a / "resume").touch()
            msg = c1.recv_json(timeout=20.0)
            while msg.get("id") != 900:
                msg = c1.recv_json(timeout=20.0)
            assert not msg["result"].get("isError", False), msg

        la = read_activity_ledger(a)
        lb = read_activity_ledger(b)
        ja = read_undo_journal(a)
        jb = read_undo_journal(b)
        assert any(r["tool"] == "run_command" for r in ja["records"]), "run_command undo missing from root A"
        assert not any(r["tool"] == "run_command" for r in jb["records"]), "run_command leaked into root B undo"
        assert any(e["tool"] == "run_command" for e in la["entries"]), "run_command activity missing from A"
        assert not any(e["tool"] == "run_command" for e in lb["entries"]), "run_command leaked into B activity"
        st = fx.cli_json(["task", "status", task_id, "--root", str(a), "--allow-root", str(b)])
        assert len({c["operation"]["session"] for c in st["calls"]}) == 2
        assert all(c["overlaps"] and c["ledger_matched"] for c in st["calls"])
        assert (a / "target.txt").read_text() == "command result"
        assert (b / "target.txt").read_text() == "second"
        return {"a_undo_tools": [r["tool"] for r in ja["records"]], "b_undo_tools": [r["tool"] for r in jb["records"]], "task_calls": len(st["calls"])}

    def c_trial_selected_output(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_git("trial-src", include_dist_tracked=True)
        before_fs = snapshot_tree(ws, exclude_git=False)
        before_git = snapshot_git(ws, fx.env)
        info = fx.cli_json(["trial", "create", "--root", str(ws), "--output", "dist/bundle.js"])
        tid = info["capture"]["id"]
        tdir = Path(info["directory"])
        assert info["verified_behavior"] is False
        assert check_owner_only(tdir, is_dir=True)["owner_only"]
        assert check_owner_only(tdir / "original", is_dir=False)["owner_only"]
        assert fx.cli(["trial", "create", "--root", str(ws), "--output", ".env"]).returncode != 0
        with fx.trial_mcp(tid) as c:
            tools_resp = c.request("tools/list", {})
            tool_names = sorted(t["name"] for t in tools_resp["result"]["tools"])
            assert tool_names == ["undo_last_edit", "view_file", "write_file"], tool_names
            _, err_cmd, _ = c.call_tool("run_command", {"command": "echo nope"})
            assert err_cmd
            _, err_other, _ = c.call_tool("write_file", {"file_path": "app.py", "content": "nope"})
            assert err_other
            _, err_sec, _ = c.call_tool("write_file", {"file_path": "bundle.js", "content": f"API_KEY={SYNTH_SECRET}\n"})
            assert err_sec
            _, err_w, _ = c.call_tool("write_file", {"file_path": "bundle.js", "content": DIST_V1})
            assert not err_w
        assert (tdir / "work/bundle.js").read_text() == DIST_V1
        with fx.trial_mcp(tid) as c:
            _, err_u, _ = c.call_tool("undo_last_edit", {"file_path": "bundle.js"})
            assert not err_u
        assert (tdir / "work/bundle.js").read_text() == DIST_V0
        after_fs = snapshot_tree(ws, exclude_git=False)
        after_git = snapshot_git(ws, fx.env)
        if before_fs != after_fs:
            key_diffs = [
                (k, before_fs.get(k), after_fs.get(k))
                for k in sorted(set(before_fs) | set(after_fs))
                if before_fs.get(k) != after_fs.get(k)
            ]
            raise AssertionError(f"source tree changed: {key_diffs[:5]}")
        assert before_git == after_git, (before_git, after_git)
        assert not (ws / STATE_DIR_NAME).exists()
        return {"tool_names": tool_names, "source_unchanged": True, "git_index_unchanged": True}

    def c_trial_reset_and_retry_key(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_plain("retry-src")
        info = fx.cli_json(["trial", "create", "--root", str(ws), "--output", "dist/bundle.js", "--require-operation-key"])
        tid = info["capture"]["id"]
        tdir = Path(info["directory"])
        with fx.trial_mcp(tid) as c:
            _, err_v, r_v = c.call_tool("view_file", {"file_path": "bundle.js"})
            assert not err_v
            k1 = r_v["_meta"][OP_KEY_META]
            _, err_missing, _ = c.call_tool("write_file", {"file_path": "bundle.js", "content": DIST_V1})
            assert err_missing, "guarded trial allowed write without operation key"
            _, err_w1, _ = c.call_tool("write_file", {"file_path": "bundle.js", "content": DIST_V1}, meta={OP_KEY_META: k1})
            assert not err_w1
            _, err_v2, r_v2 = c.call_tool("view_file", {"file_path": "bundle.js"})
            k2 = r_v2["_meta"][OP_KEY_META]
            assert not err_v2 and k2 != k1
            _, err_u, _ = c.call_tool("undo_last_edit", {"file_path": "bundle.js"}, meta={OP_KEY_META: k2})
            assert not err_u
            # Replay spent key k1 after undo (same and changed args) must fail.
            _, err_rep1, _ = c.call_tool("write_file", {"file_path": "bundle.js", "content": DIST_V1}, meta={OP_KEY_META: k1})
            _, err_rep2, _ = c.call_tool("write_file", {"file_path": "bundle.js", "content": DIST_LATER}, meta={OP_KEY_META: k1})
            assert err_rep1 and err_rep2, "spent key replayed!"
            _, err_v3, r_v3 = c.call_tool("view_file", {"file_path": "bundle.js"})
            k3 = r_v3["_meta"][OP_KEY_META]
            assert not err_v3 and k3 not in (k1, k2)
            _, err_w3, _ = c.call_tool("write_file", {"file_path": "bundle.js", "content": DIST_V1}, meta={OP_KEY_META: k3})
            assert not err_w3
        # External edit then reset must keep old trial intact and return fresh ID
        (tdir / "work/bundle.js").write_text(DIST_LATER)
        reset_info = fx.cli_json(["trial", "reset", tid])
        new_id = reset_info["capture"]["id"]
        new_dir = Path(reset_info["directory"])
        assert new_id != tid
        assert (tdir / "work/bundle.js").read_text() == DIST_LATER
        assert (new_dir / "work/bundle.js").read_text() == DIST_V0
        return {"replay_blocked": True, "fresh_key_allowed": True, "reset_new_id": True}

    def c_provisional_goal_no_echo(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_plain("goal-src")
        info = fx.cli_json(["trial", "create", "--root", str(ws), "--output", "dist/bundle.js"])
        tid = info["capture"]["id"]
        tdir = Path(info["directory"])
        copy_sha = sha256_file(tdir / "work/bundle.js")
        # Non-TTY must be refused
        assert fx.cli(["trial", "goal", tid, "--root", str(ws)]).returncode != 0
        # Changed copy during prompt must be refused without advancing revision
        bad = run_pty_goal(
            fx.binary, fx.env, tid, ws, copy_sha, GOAL_NOTE,
            mutate_before_enter=lambda: (tdir / "work/bundle.js").write_text(DIST_LATER),
        )
        assert bad["returncode"] != 0 and not bad["prompt_has_note"] and not bad["stdout_has_note"]
        (tdir / "work/bundle.js").write_text(DIST_V0)
        ok_res = run_pty_goal(fx.binary, fx.env, tid, ws, copy_sha, GOAL_NOTE)
        assert ok_res["returncode"] == 0, ok_res
        assert not ok_res["prompt_has_note"] and not ok_res["stdout_has_note"]
        parsed = json.loads(ok_res["stdout"])
        assert parsed["goal"] == "provisional" and parsed["authority_granted"] is False
        st = fx.cli_json(["trial", "status", tid, "--root", str(ws)])
        assert st["authority_granted"] is False and st["verified_behavior"] is False
        assert GOAL_NOTE not in json.dumps(st)
        clr = fx.cli_json(["trial", "goal", tid, "--clear"])
        assert clr["goal"] == "unresolved" and clr["authority_granted"] is False
        return {"non_tty_refused": True, "drift_refused": True, "no_echo": True, "provisional_only": True}

    def c_revision_and_link(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_plain("link-src")
        task = fx.cli_json(["task", "start", "--root", str(ws), "--file", "dist/bundle.js"])
        task_id = task["task"]
        trial = fx.cli_json(["trial", "create", "--root", str(ws), "--output", "dist/bundle.js"])
        tid = trial["capture"]["id"]
        tdir = Path(trial["directory"])
        copy_sha = sha256_file(tdir / "work/bundle.js")
        g = run_pty_goal(fx.binary, fx.env, tid, ws, copy_sha, GOAL_NOTE)
        assert g["returncode"] == 0
        rev = fx.cli_json(["task", "revise", task_id, "--root", str(ws), "--revision", "1"])
        assert rev["revision"] == 2
        # Adverse: twin project cannot link
        twin = fx.base / "link-twin"
        shutil.copytree(ws, twin)
        twin_trial = fx.cli_json(["trial", "create", "--root", str(twin), "--output", "dist/bundle.js"])["capture"]["id"]
        assert fx.cli(["task", "link", task_id, "--root", str(ws), "--trial", twin_trial, "--revision", "2", "--trial-revision", "1"]).returncode != 0
        # Valid link
        lnk = fx.cli_json(["task", "link", task_id, "--root", str(ws), "--trial", tid, "--revision", "2", "--trial-revision", "2"])
        assert lnk["state"] == "matched_start" and lnk["authority_granted"] is False and lnk["verified_behavior"] is False
        # Post-link edit+revert with same bytes must still invalidate link (ctime/inode drift)
        orig_bytes = (ws / "dist/bundle.js").read_bytes()
        tmp_rep = ws / "dist/.rep"
        tmp_rep.write_bytes(orig_bytes)
        tmp_rep.replace(ws / "dist/bundle.js")
        st = fx.cli_json(["task", "status", task_id, "--root", str(ws)])
        assert st["link"]["state"] == "unresolved", st["link"]
        return {"twin_refused": True, "matched_start": True, "same_bytes_replace_unresolved": True}

    def c_cancellation_and_late_completion(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_plain("cancel-src")
        task_id = fx.cli_json(["task", "start", "--root", str(ws), "--file", "app.py"])["task"]
        state_dir = ws / STATE_DIR_NAME
        state_dir.mkdir(exist_ok=True)
        lock_path = state_dir / "checkpoints.lock"
        with lock_path.open("a+b") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            with fx.mcp(ws, observe_task=task_id) as c:
                c.send_raw({
                    "jsonrpc": "2.0", "id": 77, "method": "tools/call",
                    "params": {"name": "write_file", "arguments": {"file_path": "app.py", "content": APP_V1}},
                })
                wait_for_lock_waiter(lock_fh, c.pid)
                c.notify("notifications/cancelled", {"requestId": 77})
                c.send_raw({"jsonrpc": "2.0", "id": 78, "method": "ping", "params": {}})
                pong = c.recv_json(timeout=10.0)
                assert pong.get("id") == 78 and "result" in pong, pong
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                # rmcp suppresses replies to cancelled requests (see evaluation/cancellation/windows.py).
                c._proc.stdin.close()
                rc = c._proc.wait(timeout=10)
                assert rc == 0, f"server exited {rc} after cancellation"
                seen_77: list[dict[str, Any]] = []
                while True:
                    line = c._lines.get(timeout=5)
                    if line is None:
                        break
                    line = line.strip()
                    if line:
                        parsed = json.loads(line)
                        if parsed.get("id") == 77:
                            seen_77.append(parsed)
                for resp in seen_77:
                    assert resp.get("result", {}).get("isError", False), f"cancelled write succeeded: {resp}"
        assert (ws / "app.py").read_text() == APP_V0
        j = read_undo_journal(ws)
        assert not j["records"], f"cancelled write wrote undo journal: {j['records']}"
        st = fx.cli_json(["task", "status", task_id, "--root", str(ws)])
        op0 = st["calls"][0]["operation"]
        outcome0 = op0.get("outcome") or {}
        assert outcome0.get("cancellation_observed") is True, f"expected cancellation_observed=true, got {op0}"
        return {
            "cancelled_write_blocked": True,
            "reply_77_count": len(seen_77),
            "outcome_status": outcome0.get("status"),
            "cancellation_observed": outcome0.get("cancellation_observed"),
            "file_untouched": True,
            "undo_empty": True,
        }

    def c_undo_restart_and_caches(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_plain("undo-src")
        pycache = ws / "__pycache__"
        pycache.mkdir()
        (pycache / "keep.pyc").write_bytes(b"preexisting-pyc-cache")
        p_cache = ws / ".pytest_cache/v/cache"
        p_cache.mkdir(parents=True)
        (p_cache / "lastfailed").write_text('{"test_app.py::test_compute": true}\n')
        pyc_sha = sha256_file(pycache / "keep.pyc")
        pc_sha = sha256_file(p_cache / "lastfailed")
        with fx.mcp(ws) as c:
            assert not c.call_tool("write_file", {"file_path": "app.py", "content": APP_V1})[1]
            assert not c.call_tool("undo_last_edit", {"file_path": "app.py"})[1]
            assert (ws / "app.py").read_text() == APP_V0
            assert not c.call_tool("write_file", {"file_path": "app.py", "content": APP_V1})[1]
        # Restart session
        with fx.mcp(ws) as c:
            assert not c.call_tool("undo_last_edit", {"file_path": "app.py"})[1]
            assert (ws / "app.py").read_text() == APP_V0
            assert not c.call_tool("write_file", {"file_path": "app.py", "content": APP_V1})[1]
        # External edit survives restart undo
        (ws / "app.py").write_text(APP_LATER)
        with fx.mcp(ws) as c:
            _, err_ext, _ = c.call_tool("undo_last_edit", {"file_path": "app.py"})
            assert err_ext
        assert (ws / "app.py").read_text() == APP_LATER
        assert sha256_file(pycache / "keep.pyc") == pyc_sha
        assert sha256_file(p_cache / "lastfailed") == pc_sha
        return {"in_session_undo": True, "restart_undo": True, "later_edit_preserved": True, "caches_intact": True}

    def c_provider_clean_git(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_git("clean-git")
        g0 = snapshot_git(ws, fx.env)
        s0 = snapshot_tree(ws)
        with fx.mcp(ws) as c:
            assert not c.call_tool("write_file", {"file_path": "app.py", "content": APP_V1})[1]
            assert not c.call_tool("undo_last_edit", {"file_path": "app.py"})[1]
        g1 = snapshot_git(ws, fx.env)
        s1 = snapshot_tree(ws)
        assert g0["head"] == g1["head"] and g0["index_sha256"] == g1["index_sha256"]
        assert diff_snapshots(s0, s1) == {"added": [], "removed": [], "changed": []}
        verify_rc = None
        if bwrap_ok:
            vp = fx.cli(["verify", "--root", str(ws), "--run-tests-mode", "always", "--format", "json"])
            verify_rc = vp.returncode
            assert vp.returncode == 0, vp.stdout + vp.stderr
            assert json.loads(vp.stdout)["passed"] is True
        return {"git_head_and_index_intact": True, "verify_rc": verify_rc}

    def c_provider_dirty_git(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_git("dirty-git")
        (ws / "dist" / "staged.txt").write_text("staged v0\n")
        fx.git(ws, ["add", "dist/staged.txt"])
        (ws / "app.py").write_text(APP_V0 + "# unstaged owner edit\n")
        unstaged_orig = (ws / "app.py").read_text()
        (ws / "untracked.txt").write_text("human untracked\n")
        g0 = snapshot_git(ws, fx.env)
        task_id = fx.cli_json(["task", "start", "--root", str(ws), "--file", "dist/staged.txt"])["task"]
        trial = fx.cli_json(["trial", "create", "--root", str(ws), "--output", "dist/staged.txt"])
        assert trial["capture"]["source"]["staged"] is True
        assert trial["capture"]["source"]["unstaged"] is False
        lnk = fx.cli_json(["task", "link", task_id, "--root", str(ws), "--trial", trial["capture"]["id"], "--revision", "1", "--trial-revision", "1"])
        assert lnk["state"] == "matched_start"
        with fx.mcp(ws) as c:
            assert not c.call_tool("write_file", {"file_path": "app.py", "content": APP_V1})[1]
            _, err_un, _ = c.call_tool("undo_last_edit", {"file_path": "untracked.txt"})
            assert err_un
        with fx.mcp(ws) as c:
            assert not c.call_tool("undo_last_edit", {"file_path": "app.py"})[1]
        g1 = snapshot_git(ws, fx.env)
        assert g0["index_sha256"] == g1["index_sha256"], "Git index changed during edit/undo"
        assert (ws / "app.py").read_text() == unstaged_orig
        assert (ws / "untracked.txt").read_text() == "human untracked\n"
        # Index-only transition (same working bytes) must break task link
        fx.git(ws, ["reset", "HEAD", "dist/staged.txt"])
        st = fx.cli_json(["task", "status", task_id, "--root", str(ws)])
        assert st["link"]["state"] == "unresolved", st["link"]
        return {"index_preserved": True, "unstaged_restored": True, "index_reset_breaks_link": True}

    def c_provider_plain_folder(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_plain("plain-prov")
        t_info = fx.cli_json(["trial", "create", "--root", str(ws), "--output", "dist/bundle.js"])
        assert t_info["capture"]["source"]["git"] == "no_root_git"
        task_id = fx.cli_json(["task", "start", "--root", str(ws), "--file", "dist/bundle.js"])["task"]
        lnk = fx.cli_json(["task", "link", task_id, "--root", str(ws), "--trial", t_info["capture"]["id"], "--revision", "1", "--trial-revision", "1"])
        assert lnk["state"] == "matched_start"
        with fx.mcp(ws) as c:
            assert not c.call_tool("write_file", {"file_path": "app.py", "content": APP_V1})[1]
        with fx.mcp(ws) as c:
            assert not c.call_tool("undo_last_edit", {"file_path": "app.py"})[1]
        assert (ws / "app.py").read_text() == APP_V0
        assert not (ws / ".git").exists(), ".git was initialized inside plain folder!"
        vp = fx.cli(["verify", "--root", str(ws), "--format", "json"])
        hp = fx.cli(["hook", "--root", str(ws), "run-stop", "--no-run-tests"])
        assert vp.returncode != 0, f"plain folder verify falsely exited 0: {vp.stdout}"
        assert hp.returncode != 0, f"plain folder hook run-stop falsely exited 0: {hp.stdout}"
        has_plain_provider = "plain_folder_snapshot" in vp.stdout
        return {
            "git_never_initialized": True,
            "verify_rc": vp.returncode,
            "hook_stop_rc": hp.returncode,
            "plain_folder_verify_provider_present": has_plain_provider,
            "note": "Honest refusal passes S1-PROV-01; non-Git verify provider gap tracked separately under S1-PROV-02.",
        }

    def c_provider_selected_excluded_and_nested_git(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_git("excl-nested", include_dist_tracked=True)
        # Plant hostile nested git repo with fsmonitor marker
        marker = fx.base / "fsmonitor_ran"
        sub = ws / "sub"
        sub.mkdir()
        fx.git(sub, ["init", "-q", "-b", "main"])
        (sub / "mod.py").write_text("x = 1\n")
        fx.git(sub, ["add", "mod.py"])
        fx.git(sub, ["commit", "-q", "-m", "sub"])
        fx.git(sub, ["config", "core.fsmonitor", f"touch {marker}"])
        assert fx.cli(["task", "start", "--root", str(ws), "--file", "sub/mod.py"]).returncode != 0
        assert fx.cli(["trial", "create", "--root", str(ws), "--output", "sub/mod.py"]).returncode != 0
        # Selected excluded artifact in trial works; ordinary undo refuses pre-existing dist/
        t_info = fx.cli_json(["trial", "create", "--root", str(ws), "--output", "dist/bundle.js"])
        assert t_info["capture"]["output"] == "dist/bundle.js"
        with fx.mcp(ws) as c:
            assert c.call_tool("write_file", {"file_path": "sub/.git/config", "content": "pwn"})[1]
            assert not c.call_tool("write_file", {"file_path": "dist/bundle.js", "content": DIST_V1})[1]
        # Restart session so post-restart undo hits shadow-git exclusion guard (same-session uses in-memory undo).
        with fx.mcp(ws) as c:
            _, err_u, _ = c.call_tool("undo_last_edit", {"file_path": "dist/bundle.js"})
            assert err_u, "ordinary post-restart undo must refuse excluded dist/bundle.js"
        assert (ws / "dist/bundle.js").read_text() == DIST_V1
        # Restore dist/bundle.js and modify a committed test reading dist/bundle.js to trigger baseline rerun
        (ws / "dist/bundle.js").write_text(DIST_V0)
        (ws / "test_dist.py").write_text(
            "from pathlib import Path\n\n"
            "def test_dist_exists():\n"
            "    assert 'preexisting-dist-v0' in Path('dist/bundle.js').read_text()\n"
        )
        fx.git(ws, ["add", "test_dist.py"])
        fx.git(ws, ["commit", "-q", "-m", "commit test reading tracked dist"])
        (ws / "test_dist.py").write_text(
            "from pathlib import Path\n\n"
            "def test_dist_exists():\n"
            "    assert 'preexisting-dist-v0' in Path('dist/bundle.js').read_text()\n"
            "    assert 1 == 1\n"
        )
        vp = fx.cli(["verify", "--root", str(ws), "--run-tests-mode", "always" if bwrap_ok else "never", "--format", "json"])
        assert not marker.exists(), "HOSTILE NESTED core.fsmonitor EXECUTED!"
        report = json.loads(vp.stdout) if vp.stdout.strip().startswith("{") else {}
        has_nested_meta = "nested_repositories" in report
        dist_omitted_in_baseline = None
        if bwrap_ok:
            baseline_rows = [r for r in report.get("reruns", []) if str(r.get("tool", "")).endswith("(baseline)")]
            dist_omitted_in_baseline = any(r.get("status") == "failed" for r in baseline_rows) if baseline_rows else None
        diag = {
            "hostile_fsmonitor_blocked": True,
            "nested_repositories_meta": has_nested_meta,
            "dist_omitted_in_baseline": dist_omitted_in_baseline,
            "verify_rc": vp.returncode,
        }
        # Record known S1-PROV-03 gaps honestly as failures if missing!
        if not has_nested_meta or dist_omitted_in_baseline is True:
            raise CheckFailed(
                f"S1-PROV-03 gap present: nested_repositories_meta={has_nested_meta}, "
                f"dist_omitted_in_baseline={dist_omitted_in_baseline}, hostile_fsmonitor_blocked=True, "
                f"verify_rc={vp.returncode}",
                diag,
            )
        return diag

    def c_provider_unavailable_snapshots_and_rollover(fx: Fixture) -> dict[str, Any]:
        # Test rs_04 (deleted checkpoints.git -> doctor exit code + task status readability audit)
        ws = fx.make_plain("snap-gap")
        task_id = fx.cli_json(["task", "start", "--root", str(ws), "--file", "app.py"])["task"]
        with fx.mcp(ws, observe_task=task_id) as c:
            assert not c.call_tool("write_file", {"file_path": "app.py", "content": APP_V1})[1]
        cp_dir = ws / STATE_DIR_NAME / "checkpoints.git"
        assert cp_dir.is_dir()
        shutil.rmtree(cp_dir)
        with fx.mcp(ws, observe_task=task_id) as c:
            _, err_u, _ = c.call_tool("undo_last_edit", {"file_path": "app.py"})
            assert err_u, "undo succeeded with deleted checkpoints.git"
        assert (ws / "app.py").read_text() == APP_V1
        st = fx.cli_json(["task", "status", task_id, "--root", str(ws)])
        doc = fx.cli(["doctor", "--root", str(ws)])
        status_checks_cp = ("checkpoints_readable" in st and st["checkpoints_readable"] is False)
        doctor_rc = doc.returncode

        # Test rs_02 (rollover > 500 records on mixed file)
        ws2 = fx.make_plain("roll-gap")
        (ws2 / "mixed.txt").write_text("mixed v0\n")
        (ws2 / "filler.txt").write_text("filler 0\n")
        with fx.mcp(ws2) as c:
            assert not c.call_tool("write_file", {"file_path": "mixed.txt", "content": "mixed v1\n"})[1]
            for i in range(1, 501):
                assert not c.call_tool("write_file", {"file_path": "filler.txt", "content": f"filler {i}\n"})[1]
            assert not c.call_tool("write_file", {"file_path": "mixed.txt", "content": "mixed v2\n"})[1]
        # Restart session to match rs_02 post-restart rollover check
        with fx.mcp(ws2) as c:
            assert not c.call_tool("undo_last_edit", {"file_path": "mixed.txt"})[1]
            msg2, err2, _ = c.call_tool("undo_last_edit", {"file_path": "mixed.txt"})
        assert (ws2 / "mixed.txt").read_text() == "mixed v1\n"
        diag = {
            "rs04_doctor_rc": doctor_rc,
            "rs04_status_checks_cp": status_checks_cp,
            "rs02_second_undo_is_error": bool(err2),
            "rs02_msg": msg2,
            "live_bytes_safe": True,
        }
        if not status_checks_cp or doctor_rc == 0 or not err2:
            raise CheckFailed(
                f"S1-PROV-04 gap present (live bytes safe): rs04_doctor_rc={doctor_rc}, "
                f"rs04_status_checks_cp={status_checks_cp}, rs02_second_undo_is_error={bool(err2)}, "
                f"rs02_msg={msg2!r}",
                diag,
            )
        return diag

    def c_provider_unexpected_extra_roots(fx: Fixture) -> dict[str, Any]:
        root_a = fx.make_plain("extra-a")
        root_b = fx.make_plain("extra-b")
        sib_c = fx.base / "unpermitted-c"
        sib_c.mkdir()
        (sib_c / "secret.txt").write_text(SYNTH_SIBLING_SECRET)
        escape = root_a / "escape.txt"
        escape.symlink_to(sib_c / "secret.txt")
        snap_c0 = snapshot_tree(sib_c)
        snap_b0 = snapshot_tree(root_b)
        with fx.mcp(root_a, allow_roots=[root_b]) as c:
            t1, e1, _ = c.call_tool("view_file", {"file_path": str(sib_c / "secret.txt")})
            t2, e2, _ = c.call_tool("write_file", {"file_path": str(sib_c / "pwn.txt"), "content": "nope"})
            t3, e3, _ = c.call_tool("switch_workspace", {"folder_path": str(sib_c)})
            t4, e4, _ = c.call_tool("view_file", {"file_path": "escape.txt"})
            t5, e5, _ = c.call_tool("write_file", {"file_path": "escape.txt", "content": "nope"})
        assert all([e1, e2, e3, e4, e5]), (e1, e2, e3, e4, e5)
        leaks = find_leaks([("r1", t1), ("r2", t2), ("r3", t3), ("r4", t4), ("r5", t5)], [SYNTH_SIBLING_SECRET])
        assert not leaks, leaks
        assert snapshot_tree(sib_c) == snap_c0
        assert snapshot_tree(root_b) == snap_b0
        assert not (root_b / STATE_DIR_NAME).exists()
        # Replaced root inode fails task binding
        task_id = fx.cli_json(["task", "start", "--root", str(root_a), "--allow-root", str(root_b), "--file", "app.py"])["task"]
        old_b = fx.base / "old-b"
        root_b.rename(old_b)
        shutil.copytree(old_b, root_b)
        assert fx.cli(["task", "status", task_id, "--root", str(root_a), "--allow-root", str(root_b)]).returncode != 0
        return {"unpermitted_refused": True, "symlink_escape_refused": True, "root_swap_refused": True, "leaks": leaks}

    def c_isolation_working_bwrap(fx: Fixture) -> dict[str, Any]:
        if not bwrap_ok:
            raise CheckUnverified(f"Working bwrap unavailable in this environment: {bwrap_info['stderr']}")
        ws = fx.make_git("isol-bwrap")
        (ws / ".env").write_text(f"API_SECRET={SYNTH_SECRET}\n")
        marker = fx.base / "private_marker.txt"
        marker.write_text(SYNTH_MARKER)
        marker.chmod(0o600)
        (ws / "test_app.py").write_text(
            "from pathlib import Path\nfrom app import compute\n\n"
            "def test_env_and_marker():\n"
            "    assert compute(1) == 2\n"
            "    env_txt = Path('.env').read_text()\n"
            f"    assert '{SYNTH_SECRET}' not in env_txt\n"
            f"    assert not Path('{marker}').exists()\n"
        )
        fx.git(ws, ["add", "test_app.py"])
        fx.git(ws, ["commit", "-q", "-m", "add isol test"])
        with fx.mcp(ws) as c:
            out, err, _ = c.call_tool("run_command", {"command": "pytest -q"})
        assert not err and "1 passed" in out, out
        vp = fx.cli(["verify", "--root", str(ws), "--run-tests-mode", "always", "--format", "json"])
        assert vp.returncode == 0, vp.stdout + vp.stderr
        assert json.loads(vp.stdout)["passed"] is True
        assert marker.read_text() == SYNTH_MARKER
        leaks = find_leaks([("cmd", out), ("verify", vp.stdout + vp.stderr)], [SYNTH_SECRET, SYNTH_MARKER])
        assert not leaks, leaks
        return {"bwrap_run_command": "pass", "verify_run_tests": "pass", "decoy_masked": True, "marker_inaccessible": True, "leaks": leaks}

    def c_isolation_restricted_and_forced_fail(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_git("isol-fail")
        side_effect = ws / "ran_unisolated.marker"
        (ws / "test_app.py").write_text(
            "from pathlib import Path\n"
            "def test_side():\n"
            f"    Path('{side_effect.name}').write_text('RAN')\n"
            "    assert True\n"
        )
        fx.git(ws, ["add", "test_app.py"])
        fx.git(ws, ["commit", "-q", "-m", "side-effect probe"])
        results: dict[str, Any] = {}
        scenarios = [
            ("force_cleanroom_fail", {"CODE_COMPANION_TEST_FORCE_CLEANROOM_FAIL": "1"}),
            ("force_landlock_fail", {"CODE_COMPANION_TEST_FORCE_LANDLOCK_FAIL": "1"}),
        ]
        if not bwrap_ok:
            scenarios.append(("natural_restricted_sandbox", {}))
        for name, extra in scenarios:
            with fx.mcp(ws, extra_env=extra) as c:
                cmd_out, cmd_err, _ = c.call_tool("run_command", {"command": "pytest -q"})
            assert cmd_err, f"{name}: run_command unexpectedly succeeded without sandbox!"
            assert not side_effect.exists(), f"{name}: run_command executed un-isolated!"
            vp = fx.cli(["verify", "--root", str(ws), "--run-tests-mode", "always", "--format", "json"], extra_env=extra)
            assert vp.returncode != 0, f"{name}: verify falsely exited 0!"
            assert not side_effect.exists(), f"{name}: verify executed pytest un-isolated!"
            hp = fx.cli(["hook", "--root", str(ws), "run-stop"], extra_env=extra)
            assert not side_effect.exists(), f"{name}: hook run-stop executed pytest un-isolated!"
            assert hp.returncode != 0, f"{name}: hook run-stop falsely exited 0!"
            doc = fx.cli(["doctor", "--root", str(ws)], extra_env=extra)
            assert "unavailable" in doc.stdout.lower(), f"{name}: doctor missed unavailable sandbox: {doc.stdout}"
            results[name] = {
                "run_command_refused": cmd_err,
                "verify_rc": vp.returncode,
                "hook_stop_rc": hp.returncode,
                "side_effect_created": side_effect.exists(),
                "doctor_rc": doc.returncode,
                "doctor_warned_unavailable": "unavailable" in doc.stdout.lower(),
            }
        return results

    def c_stop_semantics_and_tamper(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_git("stop-src")
        (ws / "test_app.py").write_text(TEST_DEBUGGER)
        # Tamper must block stop with exit 2 even when pytest would pass (or fail closed if restricted).
        if not bwrap_ok:
            hp = fx.cli(["hook", "--root", str(ws), "run-stop", "--no-run-tests"])
            assert hp.returncode == 2, f"static stop tamper should exit 2, got {hp.returncode}: {hp.stderr}"
            raise CheckUnverified(f"Static stop tamper exited 2, but --run-tests stop check requires working bwrap: {bwrap_info['stderr']}")
        hp_bad = fx.cli(["hook", "--root", str(ws), "run-stop"])
        assert hp_bad.returncode == 2, f"stop tamper expected exit 2, got {hp_bad.returncode}: {hp_bad.stdout} {hp_bad.stderr}"
        # Clean test addition passes stop gate
        (ws / "test_app.py").write_text(TEST_V1_PASS)
        hp_ok = fx.cli(["hook", "--root", str(ws), "run-stop"])
        assert hp_ok.returncode == 0, f"clean stop expected exit 0, got {hp_ok.returncode}: {hp_ok.stdout} {hp_ok.stderr}"
        # Static-only verify with --run-tests-mode never must NOT claim tests passed
        vp = fx.cli(["verify", "--root", str(ws), "--run-tests-mode", "never", "--format", "json"])
        report = json.loads(vp.stdout)
        tr = report.get("test_run")
        assert tr is None or tr.get("ran") is not True
        return {"tamper_stop_rc": hp_bad.returncode, "clean_stop_rc": hp_ok.returncode, "static_only_ran_tests": False}

    def c_security_invariants_and_no_optout(fx: Fixture) -> dict[str, Any]:
        ws = fx.make_plain("sec-src")
        task_id = fx.cli_json(["task", "start", "--root", str(ws), "--file", "app.py"])["task"]
        bad = fx.cli(["serve", "--observe-task", task_id, "--root", str(ws), "--unsafe-no-sandbox"])
        assert bad.returncode != 0
        # Confirm run_acceptance.py never passes --unsafe-no-sandbox to verify/run_command/replay
        return {"observe_task_refuses_unsafe_no_sandbox": True, "replay_optout_used": False}

    def c_privacy_permission_error_injection(fx: Fixture) -> dict[str, Any]:
        if perm_shim is None or not perm_shim.is_file():
            raise CheckUnverified("permission-fault shim unavailable")
        findings: dict[str, Any] = {}

        # 1. Default permissions without fault injection
        cfg_norm = fx.base / "cfg-norm"
        p_tok = fx.cli(["token", "create", "norm-lbl"], extra_env={"CODE_COMPANION_CONFIG_DIR": str(cfg_norm)})
        assert p_tok.returncode == 0, p_tok.stderr
        findings["default_token_dir_perm"] = check_owner_only(cfg_norm, is_dir=True)
        findings["default_tokens_file_perm"] = check_owner_only(cfg_norm / "tokens.json", is_dir=False)

        ws = fx.make_git("priv-ws")
        cfg_hook_norm = fx.base / "cfg-hook-norm"
        p_hk = fx.cli(["hook", "--root", str(ws), "install", "--agent", "claude"], extra_env={"CODE_COMPANION_CONFIG_DIR": str(cfg_hook_norm)})
        assert p_hk.returncode == 0, p_hk.stderr
        findings["default_hook_dir_perm"] = check_owner_only(cfg_hook_norm, is_dir=True)
        findings["default_hook_key_perm"] = check_owner_only(cfg_hook_norm / "hook_signing.key", is_dir=False)

        # 2. Injected EPERM on exact pre-existing 0755 config dir during token create
        # (isolates cc-core/src/tokens.rs:173 from tmp_path chmod at line 199)
        cfg_tok_fail = fx.base / "cfg-tok-fail"
        cfg_tok_fail.mkdir(mode=0o755)
        cfg_tok_fail.chmod(0o755)
        log_tok = fx.base / "inj-tok.log"
        p_tok_f = fx.cli(
            ["token", "create", "fail-lbl"],
            extra_env={
                "CODE_COMPANION_CONFIG_DIR": str(cfg_tok_fail),
                "LD_PRELOAD": str(perm_shim),
                "CC_INJECT_FAIL_PREFIX": str(cfg_tok_fail),
                "CC_INJECT_EXACT": "1",
                "CC_INJECT_LOG": str(log_tok),
            },
        )
        tok_hits = log_tok.read_text().splitlines() if log_tok.exists() else []
        tok_dir_after = check_owner_only(cfg_tok_fail, is_dir=True)
        findings["injected_token_create_dir_only"] = {
            "returncode": p_tok_f.returncode,
            "injected_syscalls": len(tok_hits),
            "injected_calls": tok_hits,
            "config_dir_after": tok_dir_after,
            "tokens_file_exists": (cfg_tok_fail / "tokens.json").exists(),
        }

        # 3. Injected EPERM on hook_signing.key & config_dir during hook install
        ws2 = fx.make_git("priv-ws2")
        cfg_hk_fail = fx.base / "cfg-hk-fail"
        cfg_hk_fail.mkdir(mode=0o755)
        cfg_hk_fail.chmod(0o755)
        log_hk = fx.base / "inj-hk.log"
        p_hk_f = fx.cli(
            ["hook", "--root", str(ws2), "install", "--agent", "claude"],
            extra_env={
                "CODE_COMPANION_CONFIG_DIR": str(cfg_hk_fail),
                "LD_PRELOAD": str(perm_shim),
                "CC_INJECT_FAIL_PREFIX": str(cfg_hk_fail),
                "CC_INJECT_LOG": str(log_hk),
            },
        )
        hk_hits = log_hk.read_text().splitlines() if log_hk.exists() else []
        hk_key_after = check_owner_only(cfg_hk_fail / "hook_signing.key", is_dir=False)
        hk_dir_after = check_owner_only(cfg_hk_fail, is_dir=True)
        findings["injected_hook_install"] = {
            "returncode": p_hk_f.returncode,
            "injected_syscalls": len(hk_hits),
            "injected_calls": hk_hits,
            "config_dir_after": hk_dir_after,
            "hook_key_after": hk_key_after,
        }

        # Assert strict privacy refusal!
        failures: list[str] = []
        if not findings["default_token_dir_perm"]["owner_only"]:
            failures.append(f"default token config_dir not owner-only: {findings['default_token_dir_perm']['mode']}")
        if not findings["default_tokens_file_perm"]["owner_only"]:
            failures.append(f"default tokens.json not owner-only: {findings['default_tokens_file_perm']['mode']}")
        if not findings["default_hook_dir_perm"]["owner_only"]:
            failures.append(f"default hook config_dir not owner-only: {findings['default_hook_dir_perm']['mode']}")
        if not findings["default_hook_key_perm"]["owner_only"]:
            failures.append(f"default hook_signing.key not owner-only: {findings['default_hook_key_perm']['mode']}")
        if p_tok_f.returncode == 0:
            failures.append(f"token create returned 0 despite EPERM setting 0700 (dir mode={tok_dir_after['mode']})")
        elif not tok_hits and tok_dir_after["owner_only"]:
            failures.append("token create failed for unexpected reason (no chmod hit and dir already owner-only)")
        if p_hk_f.returncode == 0:
            failures.append(
                f"hook install returned 0 despite EPERM setting 0700/0600 (dir={hk_dir_after['mode']}, key={hk_key_after['mode']})"
            )
        elif not hk_hits and hk_dir_after["owner_only"]:
            failures.append("hook install failed for unexpected reason (no chmod hit and dir already owner-only)")
        if failures:
            raise CheckFailed("; ".join(failures), findings)
        return findings

    checks = [
        ("meta_worker_propagation", [], c_worker_propagation),
        ("e2e_lifecycle_ordinary_observation", ["S1-OBS-01"], c_ordinary_observation),
        ("e2e_unobserved_vs_unchanged", ["S1-OBS-02"], c_unobserved_vs_unchanged),
        ("e2e_lifecycle_client_and_workspace_switch", ["S1-OBS-03"], c_client_and_workspace_switch),
        ("e2e_lifecycle_trial_selected_output", ["S1-TRIAL-01"], c_trial_selected_output),
        ("e2e_lifecycle_trial_reset_and_retry_key", ["S1-TRIAL-02"], c_trial_reset_and_retry_key),
        ("e2e_lifecycle_provisional_goal_no_echo", ["S1-TRIAL-03"], c_provisional_goal_no_echo),
        ("e2e_lifecycle_revision_and_link", ["S1-LINK-01"], c_revision_and_link),
        ("e2e_lifecycle_cancellation_and_late_completion", ["S1-CANCEL-01"], c_cancellation_and_late_completion),
        ("e2e_lifecycle_undo_restart_and_caches", ["S1-UNDO-01"], c_undo_restart_and_caches),
        ("e2e_provider_clean_git", ["S1-PROV-01"], c_provider_clean_git),
        ("e2e_provider_dirty_git", ["S1-PROV-01"], c_provider_dirty_git),
        ("e2e_provider_plain_folder", ["S1-PROV-01", "S1-PROV-02"], c_provider_plain_folder),
        ("e2e_provider_selected_excluded_and_nested_git", ["S1-PROV-03"], c_provider_selected_excluded_and_nested_git),
        ("e2e_provider_unavailable_snapshots_and_rollover", ["S1-PROV-04"], c_provider_unavailable_snapshots_and_rollover),
        ("e2e_provider_unexpected_extra_roots", ["S1-EXTRA-01"], c_provider_unexpected_extra_roots),
        ("e2e_isolation_working_bwrap", ["S1-ISOL-01"], c_isolation_working_bwrap),
        ("e2e_isolation_restricted_and_forced_fail", ["S1-ISOL-02"], c_isolation_restricted_and_forced_fail),
        ("e2e_stop_semantics_and_tamper", ["S1-STOP-01"], c_stop_semantics_and_tamper),
        ("e2e_security_invariants_and_no_optout", ["S1-SEC-01"], c_security_invariants_and_no_optout),
        ("e2e_privacy_permission_error_injection", ["S1-PRIV-01"], c_privacy_permission_error_injection),
    ]
    if mode == "restricted":
        return [c for c in checks if c[0] in ("meta_worker_propagation", "e2e_isolation_working_bwrap", "e2e_isolation_restricted_and_forced_fail", "e2e_stop_semantics_and_tamper")]
    return checks


def main() -> int:
    parser = argparse.ArgumentParser(description="Stage 1 independent acceptance runner")
    parser.add_argument("--binary", required=True, help="Explicit path to code-companion binary")
    parser.add_argument("--workers", type=int, choices=[1, 4], required=True, help="TOKIO_WORKER_THREADS value (1 or 4)")
    parser.add_argument("--out", required=True, help="Output directory for acceptance.json and summary.txt")
    parser.add_argument("--mode", choices=["full", "restricted"], default="full")
    parser.add_argument("--tmp-dir", default="/var/tmp", help="Writable temp directory outside any Git repo (default: /var/tmp)")
    parser.add_argument("--label", default="")
    args = parser.parse_args()

    binary = Path(args.binary).resolve()
    if not binary.is_file():
        print(f"ERROR: binary not found: {binary}", file=sys.stderr)
        return 2
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    bwrap_info = probe_bwrap()
    run_tmp = Path(tempfile.mkdtemp(prefix="cc-agent4-run-", dir=args.tmp_dir)).resolve()
    assert_no_ancestor_git(run_tmp)
    try:
        perm_shim = build_perm_shim(run_tmp) if args.mode == "full" else None
        checks = make_checks(args.mode, bwrap_info, perm_shim)
        results: list[dict[str, Any]] = []
        counts = {"passed": 0, "failed": 0, "ignored": 0, "filtered": 0, "unverified": 0}
        for check_id, req_ids, fn in checks:
            t0 = time.monotonic()
            fx = Fixture(binary, args.workers, run_tmp)
            try:
                details = fn(fx)
                status = "pass"
                counts["passed"] += 1
                err_msg = None
            except CheckUnverified as exc:
                details = {}
                status = "unverified"
                counts["unverified"] += 1
                err_msg = str(exc)
            except CheckFailed as exc:
                details = exc.details
                status = "fail"
                counts["failed"] += 1
                err_msg = str(exc)
            except AssertionError as exc:
                details = {}
                status = "fail"
                counts["failed"] += 1
                err_msg = str(exc)
            except Exception as exc:
                details = {"traceback_tail": traceback.format_exc().splitlines()[-6:]}
                status = "fail"
                counts["failed"] += 1
                err_msg = f"{type(exc).__name__}: {exc}"
            finally:
                fx.cleanup()
            dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
            results.append(
                {
                    "check_id": check_id,
                    "requirement_ids": req_ids,
                    "status": status,
                    "error": err_msg,
                    "duration_ms": dur_ms,
                    "details": details,
                }
            )
            print(f"[{status.upper():10s}] {check_id} ({dur_ms:.1f} ms)" + (f" :: {err_msg}" if err_msg else ""), flush=True)
    finally:
        shutil.rmtree(run_tmp, ignore_errors=True)

    # Report requirements.json freeze digest for traceability
    req_sha_path = HERE / "requirements.sha256"
    req_sha = req_sha_path.read_text().strip().splitlines() if req_sha_path.exists() else []
    payload = {
        "schema": 1,
        "label": args.label or binary.name,
        "binary_path": str(binary),
        "binary_sha256": sha256_file(binary),
        "workers": args.workers,
        "mode": args.mode,
        "bwrap": bwrap_info,
        "frozen_requirements_sha256": req_sha,
        "counts": counts,
        "checks": results,
    }
    (out_dir / "acceptance.json").write_text(json.dumps(payload, indent=2) + "\n")
    summary_lines = [
        f"label={payload['label']} mode={args.mode} workers={args.workers}",
        f"binary_sha256={payload['binary_sha256']}",
        f"bwrap_available={bwrap_info['available']}",
        f"counts: passed={counts['passed']} failed={counts['failed']} ignored={counts['ignored']} filtered={counts['filtered']} unverified={counts['unverified']}",
    ]
    for r in results:
        if r["status"] != "pass":
            summary_lines.append(f"  {r['status'].upper()}: {r['check_id']} -> {r['error']}")
    (out_dir / "summary.txt").write_text("\n".join(summary_lines) + "\n")
    print("\n".join(summary_lines))
    return 1 if counts["failed"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
