"""Run baseline, integrated candidate, Round 49/51 suites, and negative controls.

Runs every suite intact (never modifying prior labs or suppressing failures). Preserves exact
process exit codes, including expected nonzero exits (release baseline, disabled-guard controls,
and Round 51 joint journal+checksum rollback).

Usage:
    python3 -B run_suites.py --bin-dir /path/to/bins --out-dir /path/to/evidence [--group ...]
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
REPO = HERE.parents[2]
RELEASE = REPO / "code-companion-rs/target/release/code-companion"
UB_SCRIPT = REPO / "evaluation/undo_binding/verify_undo_binding.py"
CAP_SCRIPT = REPO / "evaluation/capture_gaps/suite.py"
R51_DIR = REPO / "evaluation/unfinished_recovery"
ATTR_SCRIPT = HERE / "verify_attribution.py"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def base_env(workers: int, stage1_bin: Path | None = None, tmp_dir: str = "/var/tmp") -> dict[str, str]:
    env = dict(os.environ)
    env["TRIAL_TEST_WORKERS"] = str(workers)
    env["TOKIO_WORKER_THREADS"] = str(workers)
    env["TMPDIR"] = tmp_dir
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if stage1_bin is not None:
        env["STAGE1_BIN"] = str(stage1_bin)
    return env


def run_cmd(label: str, cmd: list[str], env: dict[str, str], cwd: Path, out_file: Path | None = None, timeout: int = 900) -> dict:
    proc = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if out_file is not None:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(proc.stdout)
    entry = {
        "label": label,
        "exit": proc.returncode,
        "stderr_tail": proc.stderr.splitlines()[-8:] if proc.returncode != 0 else [],
        "output": str(out_file.relative_to(HERE)) if out_file and out_file.is_relative_to(HERE) else (str(out_file) if out_file else None),
    }
    print(f"[{label}] exit={proc.returncode}" + (f" -> {entry['output']}" if out_file else ""), flush=True)
    if proc.returncode != 0 and proc.stdout.strip() and out_file is None:
        print(proc.stdout[-400:], flush=True)
    return entry


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, default=HERE / "evidence")
    parser.add_argument("--group", action="append", choices=("undo-orig", "undo-integ", "capture", "r51", "attr", "controls"))
    parser.add_argument("--workers", type=int, action="append")
    parser.add_argument("--tmp-dir", default="/var/tmp")
    args = parser.parse_args()

    groups = set(args.group) if args.group else {"undo-orig", "undo-integ", "capture", "r51", "attr", "controls"}
    worker_list = args.workers or [1, 4]
    tmp_dir = args.tmp_dir
    bins = args.bin_dir.resolve()
    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    summary: list[dict] = []

    for w in worker_list:
        if "undo-orig" in groups:
            summary.append(run_cmd(
                f"undo-orig-{w}w",
                [sys.executable, "-B", str(UB_SCRIPT), str(RELEASE), str(bins / "perfile"), str(bins / "perfile-neg"), str(out / f"undo-orig-{w}w.json")],
                base_env(w, tmp_dir=tmp_dir),
                REPO,
            ))
        if "undo-integ" in groups:
            summary.append(run_cmd(
                f"undo-integ-{w}w",
                [sys.executable, "-B", str(UB_SCRIPT), str(RELEASE), str(bins / "integ"), str(bins / "ctrl-no-perfile"), str(out / f"undo-integ-{w}w.json")],
                base_env(w, tmp_dir=tmp_dir),
                REPO,
            ))
        if "capture" in groups:
            summary.append(run_cmd(
                f"capture-release-{w}w",
                [sys.executable, "-B", str(CAP_SCRIPT), "--bin", str(RELEASE), "--workers", str(w), "--output", str(out / f"capture-release-{w}w.json")],
                base_env(w, tmp_dir=tmp_dir),
                REPO,
            ))
            summary.append(run_cmd(
                f"capture-integ-{w}w",
                [sys.executable, "-B", str(CAP_SCRIPT), "--bin", str(bins / "integ"), "--workers", str(w), "--output", str(out / f"capture-integ-{w}w.json")],
                base_env(w, tmp_dir=tmp_dir),
                REPO,
            ))
        if "r51" in groups:
            summary.append(run_cmd(
                f"r51-crashes-release-{w}w",
                [sys.executable, "-B", str(R51_DIR / "crashes.py"), "release"],
                base_env(w, RELEASE, tmp_dir=tmp_dir),
                R51_DIR,
                out / f"r51-crashes-release-{w}w.json",
                timeout=1200,
            ))
            summary.append(run_cmd(
                f"r51-crashes-integ-{w}w",
                [sys.executable, "-B", str(R51_DIR / "crashes.py"), "new"],
                base_env(w, bins / "integ", tmp_dir=tmp_dir),
                R51_DIR,
                out / f"r51-crashes-integ-{w}w.json",
                timeout=1200,
            ))
            summary.append(run_cmd(
                f"r51-faults-integ-{w}w",
                [sys.executable, "-B", str(R51_DIR / "faults51.py")],
                base_env(w, bins / "integ", tmp_dir=tmp_dir),
                R51_DIR,
                out / f"r51-faults-integ-{w}w.jsonl",
            ))
            summary.append(run_cmd(
                f"r51-late-integ-{w}w",
                [sys.executable, "-B", str(R51_DIR / "late.py")],
                base_env(w, bins / "integ", tmp_dir=tmp_dir),
                R51_DIR,
                out / f"r51-late-integ-{w}w.json",
            ))
            summary.append(run_cmd(
                f"r51-rollback-integ-{w}w",
                [sys.executable, "-B", str(R51_DIR / "rollback.py")],
                base_env(w, bins / "integ", tmp_dir=tmp_dir),
                R51_DIR,
                out / f"r51-rollback-integ-{w}w.json",
            ))
        if "attr" in groups:
            summary.append(run_cmd(
                f"attr-r51-baseline-{w}w",
                [sys.executable, "-B", str(ATTR_SCRIPT), "--bin", str(bins / "r51"), "--workers", str(w), "--out", str(out / f"attr-r51-baseline-{w}w.json")],
                base_env(w, tmp_dir=tmp_dir),
                REPO,
            ))
            summary.append(run_cmd(
                f"attr-integ-{w}w",
                [sys.executable, "-B", str(ATTR_SCRIPT), "--bin", str(bins / "integ"), "--workers", str(w), "--out", str(out / f"attr-integ-{w}w.json")],
                base_env(w, tmp_dir=tmp_dir),
                REPO,
            ))
        if "controls" in groups:
            for ctrl in (
                "ctrl-no-binding-meta",
                "ctrl-no-ops-readonly-check",
                "ctrl-no-recovery-guard",
                "ctrl-no-scope-guard",
            ):
                summary.append(run_cmd(
                    f"attr-{ctrl}-{w}w",
                    [sys.executable, "-B", str(ATTR_SCRIPT), "--bin", str(bins / ctrl), "--workers", str(w), "--out", str(out / f"attr-{ctrl}-{w}w.json")],
                    base_env(w, tmp_dir=tmp_dir),
                    REPO,
                ))

    tag = "-".join(sorted(groups)) + "-" + "".join(str(w) for w in worker_list)
    manifest = out / f"run-summary-{tag}.json"
    manifest.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"wrote {manifest}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
