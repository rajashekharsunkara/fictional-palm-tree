"""Deterministic Round 55 suite matrix runner for the combined 8-patch build.

Runs every requested Writers, Confirmation, Attribution/Recovery, and worker-propagation
check at TRIAL_TEST_WORKERS=1 and 4 (with matching TOKIO_WORKER_THREADS on per-worker
invocations), preserves every nonzero exit code verbatim, and keeps every suite's
counts strictly separate (passed / failed / ignored / filtered / unverified).

Acceptance v2 (`acceptance/followup_54/run_all.py`) is run as a separate step without
pre-setting TOKIO_WORKER_THREADS so its internal w=1 and w=4 loops control workers cleanly.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
EVAL = HERE.parent
REPO = EVAL.parent


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_env(workers: int, stage1_bin: Path | None = None, tmp_dir: str = "/var/tmp") -> dict[str, str]:
    env = dict(os.environ)
    env["TRIAL_TEST_WORKERS"] = str(workers)
    env["TOKIO_WORKER_THREADS"] = str(workers)
    env["TMPDIR"] = tmp_dir
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    chrome = Path.home() / ".cache/ms-playwright/chromium-1248/chrome-linux64"
    if chrome.is_dir():
        env["PATH"] = f"{chrome}:{env.get('PATH', '')}"
    if stage1_bin is not None:
        env["STAGE1_BIN"] = str(stage1_bin)
    return env


def probe_worker_threads(binary: Path, workers: int) -> dict:
    """Spawn real stdio MCP server and inspect /proc/<pid>/task/*/comm."""
    with tempfile.TemporaryDirectory(prefix="cc-r55-wp-", dir="/var/tmp") as td:
        base = Path(td)
        root = base / "proj"
        cfg = base / "cfg"
        root.mkdir()
        cfg.mkdir(mode=0o700)
        env = make_env(workers, tmp_dir=str(base))
        env["CODE_COMPANION_CONFIG_DIR"] = str(cfg)
        proc = subprocess.Popen(
            [str(binary), "--transport", "stdio", "--root", str(root)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
        )
        try:
            init_req = json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "r55-probe", "version": "1.0"},
                },
            })
            assert proc.stdin and proc.stdout
            proc.stdin.write(init_req + "\n")
            proc.stdin.flush()
            _ = proc.stdout.readline()
            time.sleep(0.1)
            comms = []
            task_dir = Path(f"/proc/{proc.pid}/task")
            for tid in sorted(task_dir.iterdir()):
                try:
                    comms.append((tid / "comm").read_text().strip())
                except OSError:
                    pass
            tokio_workers = sum(1 for c in comms if c.startswith("tokio-rt-worker"))
            return {
                "requested_workers": workers,
                "TRIAL_TEST_WORKERS": env["TRIAL_TEST_WORKERS"],
                "TOKIO_WORKER_THREADS": env["TOKIO_WORKER_THREADS"],
                "os_thread_count": len(comms),
                "tokio_rt_worker_threads": tokio_workers,
                "comms": comms,
            }
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def run_step(
    label: str,
    cmd: list[str],
    env: dict[str, str],
    cwd: Path,
    stdout_path: Path | None = None,
    stderr_path: Path | None = None,
    timeout: int = 900,
) -> dict:
    t0 = time.monotonic()
    interrupted = False
    timed_out = False
    try:
        p = subprocess.run(
            cmd,
            env=env,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        rc = p.returncode
        out_txt = p.stdout
        err_txt = p.stderr
    except subprocess.TimeoutExpired as exc:
        rc = 124
        interrupted = True
        timed_out = True
        out_txt = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err_txt = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
    dt = round(time.monotonic() - t0, 2)
    if stdout_path is not None:
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        stdout_path.write_text(out_txt, encoding="utf-8")
    if stderr_path is not None:
        stderr_path.parent.mkdir(parents=True, exist_ok=True)
        stderr_path.write_text(err_txt, encoding="utf-8")
    print(f"[{label}] rc={rc} dt={dt}s timed_out={timed_out}", flush=True)
    return {
        "label": label,
        "exit": rc,
        "elapsed_s": dt,
        "interrupted": interrupted,
        "timed_out": timed_out,
        "TRIAL_TEST_WORKERS": env["TRIAL_TEST_WORKERS"],
        "TOKIO_WORKER_THREADS": env["TOKIO_WORKER_THREADS"],
        "stdout_file": str(stdout_path.relative_to(HERE)) if stdout_path and stdout_path.is_relative_to(HERE) else None,
        "stderr_file": str(stderr_path.relative_to(HERE)) if stderr_path and stderr_path.is_relative_to(HERE) else None,
        "stderr_tail": err_txt.splitlines()[-5:] if rc != 0 else [],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--plain", type=Path, required=True)
    ap.add_argument("--writer-probe", type=Path, required=True)
    ap.add_argument("--attr-probe", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, default=HERE / "evidence")
    ap.add_argument("--workers", type=int, action="append")
    ap.add_argument("--group", action="append", choices=("writers", "confirmation", "attribution"))
    args = ap.parse_args()

    plain = args.plain.resolve()
    wprobe = args.writer_probe.resolve()
    aprobe = args.attr_probe.resolve()
    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    worker_list = args.workers or [1, 4]
    groups = set(args.group) if args.group else {"writers", "confirmation", "attribution"}

    py = sys.executable
    results: list[dict] = []
    wp: dict[str, dict] = {}
    for w in worker_list:
        wp[str(w)] = probe_worker_threads(plain, w)
        print(f"[worker-probe w={w}] os_threads={wp[str(w)]['os_thread_count']} tokio_rt_worker={wp[str(w)]['tokio_rt_worker_threads']}", flush=True)

    for w in worker_list:
        if "writers" in groups:
            results.append(run_step(
                f"held-combined-{w}w",
                [py, "-B", str(EVAL / "parallel_review/held.py")],
                make_env(w, plain),
                REPO,
                out / f"held-combined-{w}w.json",
                out / f"held-combined-{w}w.stderr.txt",
            ))
            results.append(run_step(
                f"held-detail-{w}w",
                [
                    py, "-B", str(EVAL / "stage1_parallel/writers/followup_54/held_detail.py"),
                    "--bin", str(plain), "--label", "combined-55",
                    "--workers", str(w), "--routes", "write,replace,undo,restart,delete,remove",
                    "--out", str(out / f"held-detail-{w}w.json"),
                ],
                make_env(w, plain),
                REPO,
                None,
                out / f"held-detail-{w}w.stderr.txt",
            ))
            for sub in ("matrix", "recovery", "extended"):
                results.append(run_step(
                    f"writers-{sub}-{w}w",
                    [
                        py, "-B", str(EVAL / "stage1_parallel/writers/suite.py"), sub,
                        "--plain", str(plain), "--probe", str(wprobe),
                        "--workers", str(w), "--label", "combined-55",
                        "--out", str(out / f"writers-{sub}-{w}w.json"),
                    ],
                    make_env(w, plain),
                    REPO,
                    None,
                    out / f"writers-{sub}-{w}w.stderr.txt",
                ))
            results.append(run_step(
                f"writers-extended-54-{w}w",
                [
                    py, "-B", str(EVAL / "stage1_parallel/writers/followup_54/extended_54.py"),
                    "--plain", str(plain), "--probe", str(wprobe),
                    "--label", "combined-55", "--workers", str(w),
                    "--out", str(out / f"writers-extended-54-{w}w.json"),
                ],
                make_env(w, plain),
                REPO,
                None,
                out / f"writers-extended-54-{w}w.stderr.txt",
            ))
            results.append(run_step(
                f"writers-preview-54-{w}w",
                [
                    py, "-B", str(EVAL / "stage1_parallel/writers/followup_54/preview_54.py"),
                    "--bin", str(plain), "--label", "combined-55",
                    "--workers", str(w), "--out", str(out / f"writers-preview-54-{w}w.json"),
                ],
                make_env(w, plain),
                REPO,
                None,
                out / f"writers-preview-54-{w}w.stderr.txt",
            ))

        if "confirmation" in groups:
            results.append(run_step(
                f"baseline-goal-{w}w",
                [
                    py, "-B", str(EVAL / "stage1_parallel/confirmation/baseline_goal.py"),
                    "--binary", str(plain), "--workers", str(w),
                    "--out", str(out / f"baseline-goal-{w}w.json"),
                ],
                make_env(w, plain),
                REPO,
                None,
                out / f"baseline-goal-{w}w.stderr.txt",
            ))
            results.append(run_step(
                f"goal-extended-{w}w",
                [
                    py, "-B", str(EVAL / "stage1_parallel/confirmation/goal_extended.py"),
                    "--binary", str(plain), "--workers", str(w),
                    "--out", str(out / f"goal-extended-{w}w.json"),
                ],
                make_env(w, plain),
                REPO,
                None,
                out / f"goal-extended-{w}w.stderr.txt",
            ))
            obs_json = out / f"observer-tests-{w}w.json"
            act_json = out / f"actor-matrix-{w}w.json"
            results.append(run_step(
                f"observer-tests-{w}w",
                [
                    py, "-B", str(EVAL / "stage1_parallel/confirmation/observer_tests.py"),
                    "--binary", str(plain), "--workers", str(w), "--try-bwrap",
                    "--out", str(obs_json),
                ],
                make_env(w, plain),
                REPO,
                None,
                out / f"observer-tests-{w}w.stderr.txt",
            ))
            results.append(run_step(
                f"actor-matrix-{w}w",
                [
                    py, "-B", str(EVAL / "stage1_parallel/confirmation/actor_matrix.py"),
                    "--binary", str(plain), "--workers", str(w),
                    "--out", str(act_json),
                ],
                make_env(w, plain),
                REPO,
                None,
                out / f"actor-matrix-{w}w.stderr.txt",
            ))
            results.append(run_step(
                f"human-score-{w}w",
                [
                    py, "-B", str(EVAL / "stage1_parallel/confirmation/followup_54/human_score.py"),
                    str(obs_json), str(act_json),
                ],
                make_env(w, plain),
                REPO,
                out / f"human-score-{w}w.json",
                out / f"human-score-{w}w.stderr.txt",
            ))

        if "attribution" in groups:
            results.append(run_step(
                f"attr-verify-{w}w",
                [
                    py, "-B", str(EVAL / "stage1_parallel/attribution/verify_attribution.py"),
                    "--bin", str(plain), "--workers", str(w),
                    "--out", str(out / f"attr-verify-{w}w.json"),
                ],
                make_env(w, plain),
                REPO,
                None,
                out / f"attr-verify-{w}w.stderr.txt",
            ))
            results.append(run_step(
                f"attr-live-preimage-{w}w",
                [
                    py, "-B", str(EVAL / "stage1_parallel/attribution/followup_54/test_live_and_preimage.py"),
                    "--bin", str(plain), "--probe-bin", str(aprobe),
                    "--workers", str(w), "--out", str(out / f"attr-live-preimage-{w}w.json"),
                ],
                make_env(w, plain),
                REPO,
                None,
                out / f"attr-live-preimage-{w}w.stderr.txt",
            ))
            results.append(run_step(
                f"overlap-probe-{w}w",
                [py, "-B", str(EVAL / "concurrent_workspace/clients.py"), "probe"],
                make_env(w, aprobe),
                REPO,
                out / f"overlap-probe-{w}w.json",
                out / f"overlap-probe-{w}w.stderr.txt",
            ))
            results.append(run_step(
                f"overlap-release-{w}w",
                [py, "-B", str(EVAL / "concurrent_workspace/clients.py"), "release"],
                make_env(w, plain),
                REPO,
                out / f"overlap-release-{w}w.json",
                out / f"overlap-release-{w}w.stderr.txt",
            ))
            results.append(run_step(
                f"capture-gaps-{w}w",
                [
                    py, "-B", str(EVAL / "capture_gaps/suite.py"),
                    "--bin", str(plain), "--workers", str(w),
                    "--output", str(out / f"capture-gaps-{w}w.json"),
                ],
                make_env(w, plain),
                REPO,
                None,
                out / f"capture-gaps-{w}w.stderr.txt",
            ))
            results.append(run_step(
                f"r51-late-{w}w",
                [py, "-B", str(EVAL / "unfinished_recovery/late.py")],
                make_env(w, plain),
                EVAL / "unfinished_recovery",
                out / f"r51-late-{w}w.json",
                out / f"r51-late-{w}w.stderr.txt",
            ))
            results.append(run_step(
                f"r51-rollback-{w}w",
                [py, "-B", str(EVAL / "unfinished_recovery/rollback.py")],
                make_env(w, plain),
                EVAL / "unfinished_recovery",
                out / f"r51-rollback-{w}w.json",
                out / f"r51-rollback-{w}w.stderr.txt",
            ))

    tag = "-".join(sorted(groups)) + "-" + "".join(str(w) for w in worker_list)
    summary_path = out / f"run-summary-{tag}.json"
    summary_path.write_text(
        json.dumps(
            {
                "plain_sha256": sha256_file(plain),
                "writer_probe_sha256": sha256_file(wprobe),
                "attr_probe_sha256": sha256_file(aprobe),
                "worker_propagation": wp,
                "steps": results,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"wrote {summary_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
