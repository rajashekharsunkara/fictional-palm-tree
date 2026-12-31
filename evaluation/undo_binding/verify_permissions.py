"""Comprehensive verification of Round 41/42 rollback-permission hardening & TOCTOU interval.

Integrates Round 42's `sealed_by_us` guarded permission restoration into a disposable
copy of the Round 41 backend (compiled in `/var/tmp` by `build_permissions_lab.py`),
and verifies EVERY case individually (never fail-fast):
- 18 sealing cases (`evaluation/bounded_retention/sealing.py`) at 1 and 4 workers
- 2 Round 42 rollback-permission cases (`replacement`, `mode-only`) at 1 and 4 workers
- 3 post-seal rollback & check-to-change TOCTOU cases (clean post-seal restore,
  pre-check concurrent chmod blocked by `current.mode() == SEALED_MODE`, and
  deterministic post-check TOCTOU clobber proof) at 1 and 4 workers
- Quantitative unpaused check-to-change timing measurement (N=25 real rollbacks)
- 7 quota cases (`evaluation/bounded_retention/quotas.py`, incl. 4 MiB tmpfs ENOSPC)
- 20 privacy cases (`evaluation/bounded_retention/privacy.py`)
- 18 recovery cases (6 `before` + 6 `after-handle` + 6 `after-path`, EACH run individually
  with zero fail-fast!) at 1 and 4 workers
- 5 negative controls (`unguarded_probe`, `no_mode_recheck_probe`, `guarded_unsealed`,
  `guarded_unbounded`, `guarded_leaky`) proving every guard fails for the exact right reason
  when disabled.

All temporary workspaces live under `/var/tmp` (except the 4 MiB `tmpfs` mount test in
`/tmp`) and are cleaned up automatically. Never writes bytecode or modifies shipped files.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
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
R41_DIR = REPO / "evaluation/bounded_retention"
R42_DIR = REPO / "evaluation/round42_review"
ROUTES = ("write", "replace", "undo", "restart", "delete", "remove")
BEFORE = "VALUE = 100  # initial rollback test.\n"
AFTER = "VALUE = 200  # proposed AI change...\n"
OTHER = "independent owner change\n"


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def until(predicate, timeout: float = 12.0, label: str = "event"):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {label}")
        time.sleep(0.005)


class McpClient:
    """Minimal self-contained stdio MCP client supporting async send/receive for probe races."""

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
                "clientInfo": {"name": "perm-verifier", "version": "0.1.0"},
            },
        )
        if "result" not in init:
            raise AssertionError(f"MCP initialize failed: {init}")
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

    def send_raw(self, msg: dict):
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

    def notify(self, method: str, params: dict):
        self.send_raw({"jsonrpc": "2.0", "method": method, "params": params})

    def send_tool(self, name: str, arguments: dict, rid: int = 90):
        self.send_raw(
            {
                "jsonrpc": "2.0",
                "id": rid,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )

    def receive_id(self, rid: int = 90, timeout: float = 20.0) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise AssertionError(f"timeout waiting for id={rid}: stderr={''.join(self._stderr)[-400:]}")
            try:
                line = self._lines.get(timeout=rem)
            except queue.Empty:
                raise AssertionError(f"timeout waiting for id={rid}: stderr={''.join(self._stderr)[-400:]}")
            if line is None:
                raise AssertionError(f"EOF waiting for id={rid}: stderr={''.join(self._stderr)[-400:]}")
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            if msg.get("id") == rid:
                return msg

    def request(self, method: str, params: dict, timeout: float = 20.0) -> dict:
        rid = self._next_id
        self._next_id += 1
        self.send_raw({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        return self.receive_id(rid, timeout=timeout)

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


def base_env(binary: Path, workers: int) -> dict:
    env = dict(os.environ)
    env["STAGE1_BIN"] = str(binary)
    env["TRIAL_TEST_WORKERS"] = str(workers)
    env["TOKIO_WORKER_THREADS"] = str(workers)
    env["TMPDIR"] = "/var/tmp"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def setup_probe_ws(binary: Path, workers: int, tmp: str, initial_mode: int = 0o644):
    base = Path(tmp).resolve()
    base.chmod(0o700)
    project = base / "project"
    project.mkdir()
    target = project / "target.txt"
    target.write_text(BEFORE)
    target.chmod(initial_mode)
    cfg = base / "private"
    cfg.mkdir(mode=0o700)
    env = {k: os.environ[k] for k in ("PATH", "USER", "LANG") if k in os.environ}
    env.update(
        HOME=str(base),
        CODE_COMPANION_CONFIG_DIR=str(cfg),
        TOKIO_WORKER_THREADS=str(workers),
        TRIAL_PROBE=str(base),
        TMPDIR="/var/tmp",
        PYTHONDONTWRITEBYTECODE="1",
    )
    proc = subprocess.run(
        [str(binary), "task", "start", "--root", str(project), "--file", "target.txt"],
        env=env,
        cwd=base,
        capture_output=True,
        text=True,
        check=True,
    )
    task_id = json.loads(proc.stdout)["task"]
    return base, project, target, env, task_id


def check_r42_rollback_case(binary: Path, kind: str, workers: int) -> dict:
    """Round 42 rollback-permission cases: pre-seal replacement & mode-only must keep 0600."""
    with tempfile.TemporaryDirectory(prefix=f"r42-perm-{kind}-", dir="/var/tmp") as tmp:
        base, project, target, env, task_id = setup_probe_ws(binary, workers, tmp, 0o644)
        (base / "armed").write_text("write")
        with McpClient(binary, project, env, ("--observe-task", task_id)) as c:
            c.send_tool("write_file", {"file_path": "target.txt", "content": AFTER}, rid=90)
            try:
                until(lambda: (base / "entered").exists() and (base / "entered").read_text() == "write", label="write")
                if kind == "replacement":
                    other = project / "independent"
                    other.write_text(OTHER)
                    other.chmod(0o600)
                    other.replace(target)
                elif kind == "mode-only":
                    target.chmod(0o600)
                else:
                    raise ValueError(kind)
                expected_ino = target.stat().st_ino
                expected_bytes = target.read_text()
            finally:
                (base / "resume").touch()
            reply = c.receive_id(90)["result"]
            if not reply.get("isError"):
                raise AssertionError(f"rollback {kind} unexpectedly succeeded")
        actual_ino = target.stat().st_ino
        actual_bytes = target.read_text()
        actual_mode = oct(target.stat().st_mode & 0o777)
        if actual_ino != expected_ino or actual_bytes != expected_bytes:
            raise AssertionError(f"rollback {kind} altered inode or bytes")
        if actual_mode != "0o600":
            raise AssertionError(f"rollback {kind} clobbered mode: got {actual_mode}, expected 0o600")
        return {"case": kind, "passed": True, "mode": actual_mode}


def check_post_seal_rollback(binary: Path, mode_case: str, workers: int) -> dict:
    """Exercise the post-seal (`sealed_by_us == true`) rollback path and check-to-change window.

    Cases:
    - clean_restore: publish fails on transient blocker -> blocker removed before rollback rename ->
      sealed 0400 inode returns to live path and is restored to original 0755.
    - pre_check_chmod_blocked: concurrent chmod 0600 AFTER rollback rename, BEFORE moved.metadata()
      check -> guarded binary sees 0600 != 0400 and preserves 0600 (negative control clobbers to 0644).
    - toctou_window_reproduced: concurrent chmod 0600 AFTER moved.metadata() == 0400 check passes,
      BEFORE rx::fchmod(&original, 0644) -> deterministically reproduces remaining check-to-change
      clobber (0600 -> 0644).
    """
    init_mode = 0o755 if mode_case == "clean_restore" else 0o644
    with tempfile.TemporaryDirectory(prefix=f"r42-ps-{mode_case}-", dir="/var/tmp") as tmp:
        base, project, target, env, task_id = setup_probe_ws(binary, workers, tmp, init_mode)
        orig_ino = target.stat().st_ino
        (base / "armed.publish").touch()
        (base / "armed.rollback").touch()
        if mode_case == "pre_check_chmod_blocked":
            (base / "armed.rollback_pre_check").touch()
        elif mode_case == "toctou_window_reproduced":
            (base / "armed.rollback_toctou").touch()

        with McpClient(binary, project, env, ("--observe-task", task_id)) as c:
            c.send_tool("write_file", {"file_path": "target.txt", "content": AFTER}, rid=90)
            try:
                until(lambda: (base / "entered.publish").exists(), label="publish")
                # At publish: old is sealed 0400 inside retained/<op>/old and target.txt is absent.
                if target.exists():
                    raise AssertionError("target.txt unexpectedly existed at publish boundary")
                slots = list((base / "retained").iterdir())
                if len(slots) != 1 or ((slots[0] / "old").stat().st_mode & 0o7777) != 0o400:
                    raise AssertionError("displaced old was not sealed 0400 before publish")
                # Plant transient blocker so publish renameat2(NOREPLACE) fails EEXIST.
                target.write_text("transient blocker\n")
                (base / "resume.publish").touch()

                until(lambda: (base / "entered.rollback").exists(), label="rollback")
                # Remove transient blocker so rollback renameat2(slot/old -> target.txt, NOREPLACE) succeeds!
                target.unlink()
                (base / "resume.rollback").touch()

                if mode_case == "pre_check_chmod_blocked":
                    until(lambda: (base / "entered.rollback_pre_check").exists(), label="rollback_pre_check")
                    # File is now live on disk at 0400 before moved.metadata() runs; user chmods to 0600.
                    pre_mode = oct(target.stat().st_mode & 0o7777)
                    if pre_mode != "0o400":
                        raise AssertionError(f"expected live 0400 before recheck, got {pre_mode}")
                    target.chmod(0o600)
                    (base / "resume.rollback_pre_check").touch()
                elif mode_case == "toctou_window_reproduced":
                    until(lambda: (base / "entered.rollback_toctou").exists(), label="rollback_toctou")
                    # Check already passed (saw 0400); concurrent chmod 0600 happens in check-to-change window!
                    target.chmod(0o600)
                    (base / "resume.rollback_toctou").touch()
            finally:
                for p in ("resume.publish", "resume.rollback", "resume.rollback_pre_check", "resume.rollback_toctou"):
                    (base / p).touch()
            reply = c.receive_id(90)["result"]
            if not reply.get("isError"):
                raise AssertionError(f"post-seal rollback {mode_case} unexpectedly succeeded")

        final_ino = target.stat().st_ino
        final_bytes = target.read_text()
        final_mode = oct(target.stat().st_mode & 0o7777)
        if final_ino != orig_ino or final_bytes != BEFORE:
            raise AssertionError(f"post-seal rollback {mode_case} lost original inode or bytes")

        if mode_case == "clean_restore":
            if final_mode != "0o755":
                raise AssertionError(f"post-seal clean rollback failed to restore 0o755: got {final_mode}")
            return {"case": mode_case, "passed": True, "final_mode": final_mode}
        if mode_case == "pre_check_chmod_blocked":
            if final_mode != "0o600":
                raise AssertionError(
                    f"pre-check concurrent chmod 0o600 was clobbered to {final_mode}"
                )
            return {"case": mode_case, "passed": True, "final_mode": final_mode}
        if mode_case == "toctou_window_reproduced":
            # Positive demonstration of the remaining unguarded TOCTOU window:
            # after moved.metadata() passes, fchmod(&original, 0644) overwrites the concurrent 0600!
            clobbered = final_mode == "0o644"
            if not clobbered:
                raise AssertionError(
                    f"expected TOCTOU window to clobber 0o600 -> 0o644, got {final_mode}"
                )
            return {
                "case": mode_case,
                "passed": True,
                "toctou_clobber_reproduced": True,
                "concurrent_mode": "0o600",
                "final_mode_after_fchmod": final_mode,
            }
        raise ValueError(mode_case)


def measure_check_to_change_window(timing_bin: Path, iterations: int = 25) -> dict:
    """Measure real unpaused nanosecond latency of the check-to-change window across N rollbacks."""
    samples = []
    with tempfile.TemporaryDirectory(prefix="r42-timing-", dir="/var/tmp") as tmp:
        log_path = Path(tmp) / "timing.jsonl"
        for i in range(iterations):
            sub = Path(tmp) / f"run-{i:02d}"
            sub.mkdir()
            base, project, target, env, task_id = setup_probe_ws(timing_bin, 1, str(sub), 0o644)
            env["ROLLBACK_TIMING_LOG"] = str(log_path)
            (base / "armed.publish").touch()
            (base / "armed.rollback").touch()
            with McpClient(timing_bin, project, env, ("--observe-task", task_id)) as c:
                c.send_tool("write_file", {"file_path": "target.txt", "content": AFTER}, rid=90)
                try:
                    until(lambda: (base / "entered.publish").exists(), label="timing-publish")
                    target.write_text("transient blocker\n")
                    (base / "resume.publish").touch()
                    until(lambda: (base / "entered.rollback").exists(), label="timing-rollback")
                    target.unlink()
                    # From this moment, renameat2 -> fstat check -> fchmod runs completely unpaused!
                    (base / "resume.rollback").touch()
                finally:
                    (base / "resume.publish").touch()
                    (base / "resume.rollback").touch()
                reply = c.receive_id(90)["result"]
                if not reply.get("isError"):
                    raise AssertionError("timing rollback unexpectedly succeeded")
            if (target.stat().st_mode & 0o7777) != 0o644 or target.read_text() != BEFORE:
                raise AssertionError(f"timing run {i} did not cleanly restore 0644/BEFORE")
        for line in log_path.read_text().splitlines():
            if line.strip():
                samples.append(json.loads(line))
    if len(samples) != iterations:
        raise AssertionError(f"expected {iterations} timing samples, got {len(samples)}")

    def summarize(key: str) -> dict:
        vals = sorted(s[key] for s in samples)
        n = len(vals)
        p95_idx = min(n - 1, max(0, math.ceil(0.95 * n) - 1))
        med = vals[n // 2] if n % 2 == 1 else (vals[n // 2 - 1] + vals[n // 2]) / 2.0
        return {
            "min_ns": vals[0],
            "median_ns": round(med, 1),
            "p95_ns": vals[p95_idx],
            "max_ns": vals[-1],
            "median_us": round(med / 1000.0, 3),
            "p95_us": round(vals[p95_idx] / 1000.0, 3),
        }

    return {
        "binary": file_sha256(timing_bin),
        "iterations": iterations,
        "live_0400_window": summarize("live_0400_window_ns"),
        "check_to_change_fstat_to_fchmod": summarize("check_to_change_ns"),
        "post_check_to_fchmod_toctou": summarize("post_check_to_fchmod_ns"),
        "fchmod_sync": summarize("fchmod_sync_ns"),
    }


def run_json_script(script: Path, binary: Path, workers: int, extra_args=(), allow_nonzero: bool = False) -> dict:
    proc = subprocess.run(
        [sys.executable, "-B", str(script), *extra_args],
        env=base_env(binary, workers),
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=240,
    )
    if proc.returncode != 0 and not allow_nonzero:
        raise AssertionError(f"{script.name} rc={proc.returncode}:\nstdout={proc.stdout[-800:]}\nstderr={proc.stderr[-800:]}")
    data = json.loads(proc.stdout)
    data["exit_code"] = proc.returncode
    return data


def run_single_recovery_case(binary: Path, route: str, when: str, workers: int) -> dict:
    """Run ONE Round 41 recovery (route, timing) schedule in its own isolated subprocess (never fail-fast)."""
    snippet = (
        "import json, sys; sys.dont_write_bytecode = True; "
        f"sys.path.insert(0, {str(R41_DIR)!r}); "
        "import recover; "
        f"res = recover.exercise(recover.evaluate, {route!r}, {when!r}); "
        "print(json.dumps(res))"
    )
    proc = subprocess.run(
        [sys.executable, "-B", "-c", snippet],
        env=base_env(binary, workers),
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=90,
    )
    if proc.returncode == 0:
        return {"route": route, "timing": when, "passed": True, "detail": json.loads(proc.stdout)}
    return {
        "route": route,
        "timing": when,
        "passed": False,
        "exit_code": proc.returncode,
        "stderr_tail": proc.stderr.splitlines()[-8:],
    }


def run_recovery_all_18(guarded_probe: Path, guarded_plain: Path, workers: int) -> dict:
    tasks = []
    for route in ROUTES:
        tasks.append((guarded_probe, route, "before"))
    for when in ("after-handle", "after-path"):
        for route in ROUTES:
            tasks.append((guarded_plain, route, when))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(lambda item: run_single_recovery_case(item[0], item[1], item[2], workers), tasks))
    passed = sum(1 for r in rows if r["passed"])
    return {
        "guarded_probe_binary": file_sha256(guarded_probe),
        "guarded_plain_binary": file_sha256(guarded_plain),
        "workers": workers,
        "total": len(rows),
        "passed": passed,
        "failed": len(rows) - passed,
        "cases": rows,
    }


def run_rollback_and_post_seal_suite(binary: Path, workers: int) -> dict:
    tasks = [
        ("r42", "replacement"),
        ("r42", "mode-only"),
        ("post_seal", "clean_restore"),
        ("post_seal", "pre_check_chmod_blocked"),
        ("post_seal", "toctou_window_reproduced"),
    ]

    def run_one(item):
        group, name = item
        try:
            if group == "r42":
                return check_r42_rollback_case(binary, name, workers)
            return check_post_seal_rollback(binary, name, workers)
        except AssertionError as exc:
            return {"case": name, "passed": False, "assertion": str(exc)[:300]}
        except Exception as exc:
            return {"case": name, "passed": False, "error": f"{type(exc).__name__}: {exc}\n{traceback.format_exc()[-300:]}"}

    with ThreadPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(run_one, tasks))
    passed = sum(1 for r in rows if r["passed"])
    return {
        "binary": file_sha256(binary),
        "workers": workers,
        "total": len(rows),
        "passed": passed,
        "failed": len(rows) - passed,
        "cases": rows,
    }


def run_negative_controls(bins: dict) -> dict:
    # 1. Unguarded Round 41 must FAIL BOTH Round 42 rollback-permission cases (0600 -> 0644 clobber).
    unguarded_rows = []
    for kind in ("replacement", "mode-only"):
        try:
            unguarded_rows.append(check_r42_rollback_case(bins["unguarded_probe"], kind, 4))
        except AssertionError as exc:
            unguarded_rows.append({"case": kind, "passed": False, "assertion": str(exc)[:300]})
    unguarded_ok = (
        len(unguarded_rows) == 2
        and all(not r["passed"] and "got 0o644, expected 0o600" in r.get("assertion", "") for r in unguarded_rows)
    )

    # 2. no_mode_recheck_probe (sealed_by_us kept, current.mode() == SEALED_MODE removed)
    #    must PASS Round 42 pre-seal cases yet FAIL post-seal pre_check_chmod_blocked (0600 -> 0644)!
    try:
        nmr_r42_rep = check_r42_rollback_case(bins["no_mode_recheck_probe"], "replacement", 4)
    except AssertionError as exc:
        nmr_r42_rep = {"case": "replacement", "passed": False, "assertion": str(exc)[:300]}
    try:
        nmr_pre = check_post_seal_rollback(bins["no_mode_recheck_probe"], "pre_check_chmod_blocked", 4)
    except AssertionError as exc:
        nmr_pre = {"case": "pre_check_chmod_blocked", "passed": False, "assertion": str(exc)[:300]}
    nmr_ok = (
        nmr_r42_rep["passed"]
        and not nmr_pre["passed"]
        and "clobbered to 0o644" in nmr_pre.get("assertion", "")
    )

    # 3. guarded_unsealed must fail sealing.py (>= 17/18 failures, /proc/self/fd upgrades succeed).
    unsealed = run_json_script(R41_DIR / "sealing.py", bins["guarded_unsealed"], 4, allow_nonzero=True)
    unsealed_joined = "\n".join(f.get("assertion", "") for f in unsealed.get("failed", []))
    unsealed_ok = (
        unsealed["exit_code"] == 1
        and len(unsealed["failed"]) >= 17
        and "/proc/self/fd O_RDONLY->O_WRONLY upgrade succeeded" in unsealed_joined
        and "/proc/self/fd O_PATH->O_WRONLY upgrade succeeded" in unsealed_joined
    )

    # 4. guarded_unbounded must fail quotas.py (>= 2 failures: 5th 900 KiB + open writer edit).
    unbounded = run_json_script(R41_DIR / "quotas.py", bins["guarded_unbounded"], 4, allow_nonzero=True)
    unbounded_joined = "\n".join(f.get("assertion", "") for f in unbounded.get("failed", []))
    unbounded_ok = (
        unbounded["exit_code"] == 1
        and len(unbounded["failed"]) >= 2
        and "5th 900 KiB edit exceeded 4 MiB archive byte quota" in unbounded_joined
        and "server accepted edit while retained file still had open writer" in unbounded_joined
    )

    # 5. guarded_leaky must fail privacy.py (>= 11 failures: excluded/nested-git/secret content).
    leaky = run_json_script(R41_DIR / "privacy.py", bins["guarded_leaky"], 4, allow_nonzero=True)
    leaky_joined = "\n".join(f.get("assertion", "") for f in leaky.get("failed", []))
    leaky_ok = (
        leaky["exit_code"] == 1
        and len(leaky["failed"]) >= 11
        and "excluded path dist/bundle.js was accepted" in leaky_joined
        and "excluded path vendor/subrepo/lib.py was accepted" in leaky_joined
        and "secret content (before_aws) was accepted" in leaky_joined
    )

    return {
        "all_controls_verified": all([unguarded_ok, nmr_ok, unsealed_ok, unbounded_ok, leaky_ok]),
        "unguarded_r41_rollback": {
            "verified_failure": unguarded_ok,
            "binary": file_sha256(bins["unguarded_probe"]),
            "cases": unguarded_rows,
        },
        "no_mode_recheck_post_seal": {
            "verified_failure": nmr_ok,
            "binary": file_sha256(bins["no_mode_recheck_probe"]),
            "pre_seal_replacement": nmr_r42_rep,
            "post_seal_pre_check": nmr_pre,
        },
        "guarded_unsealed": {
            "verified_failure": unsealed_ok,
            "binary": unsealed["binary"],
            "exit_code": unsealed["exit_code"],
            "passed": len(unsealed["passed"]),
            "failed": len(unsealed["failed"]),
        },
        "guarded_unbounded": {
            "verified_failure": unbounded_ok,
            "binary": unbounded["binary"],
            "exit_code": unbounded["exit_code"],
            "passed": len(unbounded["passed"]),
            "failed": len(unbounded["failed"]),
        },
        "guarded_leaky": {
            "verified_failure": leaky_ok,
            "binary": leaky["binary"],
            "exit_code": leaky["exit_code"],
            "passed": len(leaky["passed"]),
            "failed": len(leaky["failed"]),
        },
    }


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {sys.argv[0]} <binaries_dir> <evidence_dir>")
    bdir = Path(sys.argv[1]).resolve()
    edir = Path(sys.argv[2]).resolve()
    edir.mkdir(parents=True, exist_ok=True)

    bins = {
        name: bdir / name
        for name in (
            "guarded_plain",
            "guarded_probe",
            "guarded_timing",
            "unguarded_probe",
            "no_mode_recheck_probe",
            "guarded_unsealed",
            "guarded_unbounded",
            "guarded_leaky",
        )
    }
    for name, path in bins.items():
        if not path.is_file():
            raise SystemExit(f"Missing built binary: {path}")

    # 1. Sealing (18 cases) at 1 and 4 workers.
    sealing_1 = run_json_script(R41_DIR / "sealing.py", bins["guarded_probe"], 1)
    sealing_4 = run_json_script(R41_DIR / "sealing.py", bins["guarded_probe"], 4)
    (edir / "permissions_sealing_1w.json").write_text(json.dumps(sealing_1, indent=2) + "\n")
    (edir / "permissions_sealing_4w.json").write_text(json.dumps(sealing_4, indent=2) + "\n")

    # 2. Rollback-permission (2 Round 42 + 3 post-seal/TOCTOU = 5 cases) at 1 and 4 workers,
    #    plus direct Round 42 audit.py permissions cross-check.
    rb_1 = run_rollback_and_post_seal_suite(bins["guarded_probe"], 1)
    rb_4 = run_rollback_and_post_seal_suite(bins["guarded_probe"], 4)
    r42_audit_perm = run_json_script(R42_DIR / "audit.py", bins["guarded_probe"], 4, extra_args=("permissions",))
    (edir / "permissions_rollback_1w.json").write_text(json.dumps(rb_1, indent=2) + "\n")
    (edir / "permissions_rollback_4w.json").write_text(json.dumps(rb_4, indent=2) + "\n")

    # 3. Quantitative check-to-change TOCTOU timing (N=25 unpaused rollbacks).
    timing = measure_check_to_change_window(bins["guarded_timing"], iterations=25)
    (edir / "permissions_toctou_timing.json").write_text(json.dumps(timing, indent=2) + "\n")

    # 4. Quotas (7 cases) & Privacy (20 cases).
    quotas = run_json_script(R41_DIR / "quotas.py", bins["guarded_probe"], 4)
    privacy = run_json_script(R41_DIR / "privacy.py", bins["guarded_probe"], 4)
    (edir / "permissions_quotas.json").write_text(json.dumps(quotas, indent=2) + "\n")
    (edir / "permissions_privacy.json").write_text(json.dumps(privacy, indent=2) + "\n")

    # 5. Recovery (all 18 cases individually, never fail-fast!) at 1 and 4 workers.
    rec_1 = run_recovery_all_18(bins["guarded_probe"], bins["guarded_plain"], 1)
    rec_4 = run_recovery_all_18(bins["guarded_probe"], bins["guarded_plain"], 4)
    (edir / "permissions_recover_1w.json").write_text(json.dumps(rec_1, indent=2) + "\n")
    (edir / "permissions_recover_4w.json").write_text(json.dumps(rec_4, indent=2) + "\n")

    # 6. All 5 negative controls.
    controls = run_negative_controls(bins)
    (edir / "permissions_controls.json").write_text(json.dumps(controls, indent=2) + "\n")

    summary = {
        "guarded_probe_binary": file_sha256(bins["guarded_probe"]),
        "guarded_plain_binary": file_sha256(bins["guarded_plain"]),
        "sealing_1w": f"{len(sealing_1['passed'])}/{sealing_1['total']}",
        "sealing_4w": f"{len(sealing_4['passed'])}/{sealing_4['total']}",
        "rollback_and_post_seal_1w": f"{rb_1['passed']}/{rb_1['total']}",
        "rollback_and_post_seal_4w": f"{rb_4['passed']}/{rb_4['total']}",
        "r42_audit_permissions": f"{sum(1 for c in r42_audit_perm['cases'] if c['passed'])}/{len(r42_audit_perm['cases'])}",
        "quotas": f"{len(quotas['passed'])}/{quotas['total']}",
        "privacy": f"{len(privacy['passed'])}/{privacy['total']}",
        "recovery_1w": f"{rec_1['passed']}/{rec_1['total']}",
        "recovery_4w": f"{rec_4['passed']}/{rec_4['total']}",
        "toctou_timing_us": {
            "iterations": timing["iterations"],
            "live_0400_median_us": timing["live_0400_window"]["median_us"],
            "live_0400_p95_us": timing["live_0400_window"]["p95_us"],
            "check_to_change_median_us": timing["check_to_change_fstat_to_fchmod"]["median_us"],
            "check_to_change_p95_us": timing["check_to_change_fstat_to_fchmod"]["p95_us"],
            "post_check_toctou_median_us": timing["post_check_to_fchmod_toctou"]["median_us"],
            "post_check_toctou_p95_us": timing["post_check_to_fchmod_toctou"]["p95_us"],
        },
        "all_negative_controls_verified": controls["all_controls_verified"],
        "all_passed": (
            len(sealing_1["failed"]) == 0
            and len(sealing_4["failed"]) == 0
            and rb_1["failed"] == 0
            and rb_4["failed"] == 0
            and all(c["passed"] for c in r42_audit_perm["cases"])
            and len(quotas["failed"]) == 0
            and len(privacy["failed"]) == 0
            and rec_1["failed"] == 0
            and rec_4["failed"] == 0
            and controls["all_controls_verified"]
        ),
    }
    (edir / "permissions_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    if not summary["all_passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
