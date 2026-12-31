"""Orchestrate Round 54 follow-up verification matrix at TRIAL_TEST_WORKERS=1 and 4.

Preserves exact nonzero exits (baseline Round 52 failures, disabled-guard controls,
and Round 51 joint journal+checksum rollback counterexample). Never modifies prior labs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ATTR_DIR = HERE.parent
REPO = HERE.parents[3]
EVAL = REPO / "evaluation"
RELEASE = REPO / "code-companion-rs/target/release/code-companion"

UB_SCRIPT = EVAL / "undo_binding/verify_undo_binding.py"
CAP_SCRIPT = EVAL / "capture_gaps/suite.py"
R51_DIR = EVAL / "unfinished_recovery"
OVERLAP_SCRIPT = EVAL / "concurrent_workspace/clients.py"
PREIMAGE_SCRIPT = EVAL / "round42_review/preimage.py"
ATTR_SCRIPT = ATTR_DIR / "verify_attribution.py"
LIVE_SCRIPT = HERE / "test_live_and_preimage.py"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_env(workers: int, stage1_bin: Path | None = None, tmp_dir: str = "/var/tmp") -> dict[str, str]:
    env = dict(os.environ)
    env["TRIAL_TEST_WORKERS"] = str(workers)
    env["TOKIO_WORKER_THREADS"] = str(workers)
    env["TMPDIR"] = tmp_dir
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if stage1_bin is not None:
        env["STAGE1_BIN"] = str(stage1_bin)
    return env


def run_step(label: str, cmd: list[str], env: dict[str, str], cwd: Path, out_file: Path | None = None, err_file: Path | None = None, timeout: int = 1200) -> dict:
    proc = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if out_file is not None:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(proc.stdout)
    if err_file is not None:
        err_file.parent.mkdir(parents=True, exist_ok=True)
        err_file.write_text(proc.stderr)
    print(f"[{label}] exit={proc.returncode}", flush=True)
    return {
        "label": label,
        "exit": proc.returncode,
        "worker_env": f"TRIAL_TEST_WORKERS={env['TRIAL_TEST_WORKERS']} TOKIO_WORKER_THREADS={env['TOKIO_WORKER_THREADS']}",
        "stdout_file": str(out_file.relative_to(HERE)) if out_file and out_file.is_relative_to(HERE) else None,
        "stderr_file": str(err_file.relative_to(HERE)) if err_file and err_file.is_relative_to(HERE) else None,
        "stderr_tail": proc.stderr.splitlines()[-10:] if proc.returncode != 0 else [],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, default=HERE / "evidence")
    parser.add_argument("--tmp-dir", default="/var/tmp")
    parser.add_argument("--workers", type=int, action="append")
    parser.add_argument("--group", action="append", choices=(
        "repro", "live", "controls", "undo-orig", "undo-cand", "capture", "r51", "attr", "overlap-cand"
    ))
    args = parser.parse_args()

    bins = args.bin_dir.resolve()
    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    Path(args.tmp_dir).mkdir(parents=True, exist_ok=True)
    worker_list = args.workers or [1, 4]
    groups = set(args.group) if args.group else {
        "repro", "live", "controls", "undo-orig", "undo-cand", "capture", "r51", "attr", "overlap-cand"
    }
    summary: list[dict] = []

    for w in worker_list:
        if "repro" in groups:
            summary.append(run_step(
                f"repro-overlap-integ-{w}w",
                [sys.executable, "-B", str(OVERLAP_SCRIPT), "probe"],
                make_env(w, bins / "integ-probe", args.tmp_dir),
                REPO,
                out / f"repro-overlap-integ-{w}w.json",
                out / f"repro-overlap-integ-{w}w.stderr.txt",
            ))
            summary.append(run_step(
                f"repro-preimage-integ-{w}w",
                [sys.executable, "-B", str(PREIMAGE_SCRIPT)],
                make_env(w, bins / "integ", args.tmp_dir),
                REPO,
                out / f"repro-preimage-integ-{w}w.json",
                out / f"repro-preimage-integ-{w}w.stderr.txt",
            ))
            summary.append(run_step(
                f"live-baseline-integ-{w}w",
                [sys.executable, "-B", str(LIVE_SCRIPT), "--bin", str(bins / "integ"), "--probe-bin", str(bins / "integ-probe"), "--workers", str(w), "--tmp-dir", args.tmp_dir, "--out", str(out / f"live-baseline-integ-{w}w.json")],
                make_env(w, tmp_dir=args.tmp_dir),
                REPO,
            ))

        if "overlap-cand" in groups:
            summary.append(run_step(
                f"overlap-probe-cand-{w}w",
                [sys.executable, "-B", str(OVERLAP_SCRIPT), "probe"],
                make_env(w, bins / "candidate-probe", args.tmp_dir),
                REPO,
                out / f"overlap-probe-cand-{w}w.json",
                out / f"overlap-probe-cand-{w}w.stderr.txt",
            ))
            summary.append(run_step(
                f"overlap-release-cand-{w}w",
                [sys.executable, "-B", str(OVERLAP_SCRIPT), "release"],
                make_env(w, bins / "candidate", args.tmp_dir),
                REPO,
                out / f"overlap-release-cand-{w}w.json",
                out / f"overlap-release-cand-{w}w.stderr.txt",
            ))

        if "live" in groups:
            summary.append(run_step(
                f"live-candidate-{w}w",
                [sys.executable, "-B", str(LIVE_SCRIPT), "--bin", str(bins / "candidate"), "--probe-bin", str(bins / "candidate-probe"), "--workers", str(w), "--tmp-dir", args.tmp_dir, "--out", str(out / f"live-candidate-{w}w.json")],
                make_env(w, tmp_dir=args.tmp_dir),
                REPO,
            ))

        if "controls" in groups:
            for ctrl in (
                "ctrl-no-liveness-distinction",
                "ctrl-no-unknown-liveness-guard",
                "ctrl-no-nlink-lock-check",
                "ctrl-no-scope-classify",
                "ctrl-no-originating-liveness",
            ):
                pbin = bins / f"{ctrl}-probe"
                cmd = [
                    sys.executable, "-B", str(LIVE_SCRIPT),
                    "--bin", str(bins / ctrl),
                    "--workers", str(w),
                    "--tmp-dir", args.tmp_dir,
                    "--out", str(out / f"live-{ctrl}-{w}w.json"),
                ]
                if pbin.is_file():
                    cmd.extend(["--probe-bin", str(pbin)])
                else:
                    cmd.extend(["--probe-bin", str(bins / "candidate-probe")])
                summary.append(run_step(
                    f"live-{ctrl}-{w}w",
                    cmd,
                    make_env(w, tmp_dir=args.tmp_dir),
                    REPO,
                ))

        if "undo-orig" in groups:
            summary.append(run_step(
                f"undo-orig-{w}w",
                [sys.executable, "-B", str(UB_SCRIPT), str(RELEASE), str(bins / "perfile"), str(bins / "perfile-neg"), str(out / f"undo-orig-{w}w.json")],
                make_env(w, tmp_dir=args.tmp_dir),
                REPO,
            ))

        if "undo-cand" in groups:
            summary.append(run_step(
                f"undo-cand-{w}w",
                [sys.executable, "-B", str(UB_SCRIPT), str(RELEASE), str(bins / "candidate"), str(bins / "ctrl-no-perfile"), str(out / f"undo-cand-{w}w.json")],
                make_env(w, tmp_dir=args.tmp_dir),
                REPO,
            ))

        if "capture" in groups:
            summary.append(run_step(
                f"capture-release-{w}w",
                [sys.executable, "-B", str(CAP_SCRIPT), "--bin", str(RELEASE), "--workers", str(w), "--output", str(out / f"capture-release-{w}w.json")],
                make_env(w, tmp_dir=args.tmp_dir),
                REPO,
            ))
            summary.append(run_step(
                f"capture-cand-{w}w",
                [sys.executable, "-B", str(CAP_SCRIPT), "--bin", str(bins / "candidate"), "--workers", str(w), "--output", str(out / f"capture-cand-{w}w.json")],
                make_env(w, tmp_dir=args.tmp_dir),
                REPO,
            ))

        if "attr" in groups:
            summary.append(run_step(
                f"attr-r51-baseline-{w}w",
                [sys.executable, "-B", str(ATTR_SCRIPT), "--bin", str(bins / "r51"), "--workers", str(w), "--out", str(out / f"attr-r51-baseline-{w}w.json")],
                make_env(w, tmp_dir=args.tmp_dir),
                REPO,
            ))
            summary.append(run_step(
                f"attr-cand-{w}w",
                [sys.executable, "-B", str(ATTR_SCRIPT), "--bin", str(bins / "candidate"), "--workers", str(w), "--out", str(out / f"attr-cand-{w}w.json")],
                make_env(w, tmp_dir=args.tmp_dir),
                REPO,
            ))

        if "r51" in groups:
            summary.append(run_step(
                f"r51-crashes-cand-{w}w",
                [sys.executable, "-B", str(R51_DIR / "crashes.py"), "new"],
                make_env(w, bins / "candidate", args.tmp_dir),
                R51_DIR,
                out / f"r51-crashes-cand-{w}w.json",
                timeout=1200,
            ))
            summary.append(run_step(
                f"r51-faults-cand-{w}w",
                [sys.executable, "-B", str(R51_DIR / "faults51.py")],
                make_env(w, bins / "candidate", args.tmp_dir),
                R51_DIR,
                out / f"r51-faults-cand-{w}w.jsonl",
            ))
            summary.append(run_step(
                f"r51-late-cand-{w}w",
                [sys.executable, "-B", str(R51_DIR / "late.py")],
                make_env(w, bins / "candidate", args.tmp_dir),
                R51_DIR,
                out / f"r51-late-cand-{w}w.json",
            ))
            summary.append(run_step(
                f"r51-rollback-cand-{w}w",
                [sys.executable, "-B", str(R51_DIR / "rollback.py")],
                make_env(w, bins / "candidate", args.tmp_dir),
                R51_DIR,
                out / f"r51-rollback-cand-{w}w.json",
                out / f"r51-rollback-cand-{w}w.stderr.txt",
            ))

    tag = "-".join(sorted(groups)) + "-" + "".join(str(w) for w in worker_list)
    manifest = out / f"run-summary-{tag}.json"
    manifest.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"wrote {manifest}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
