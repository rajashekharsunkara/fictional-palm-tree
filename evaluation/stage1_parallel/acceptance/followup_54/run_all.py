"""One-command Stage 1 acceptance + folder_providers (45 cases) + scorer rerun.

Usage (coordinator rerun on next combined build):
  python3 -B evaluation/stage1_parallel/acceptance/followup_54/run_all.py \
      --binary <PATH_TO_BINARY> --name <LABEL> --target-role combined --out <OUT_DIR>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
from pathlib import Path
import subprocess
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[3]
FP_DIR = REPO_ROOT / "evaluation/folder_providers"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_fp_suite(
    suite_name: str,
    binary: Path,
    bin_sha: str,
    workers: int,
    out_path: Path,
    execution_env: str,
    run_mode: str,
) -> int:
    env = dict(os.environ)
    env["FOLDER_PROVIDERS_BIN"] = str(binary)
    env["TRIAL_TEST_WORKERS"] = str(workers)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        p = subprocess.run(
            [sys.executable, "-B", str(FP_DIR / f"{suite_name}.py"), "--output", str(out_path)],
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except subprocess.TimeoutExpired:
        out_path.write_text(
            json.dumps(
                {
                    "suite": suite_name,
                    "binary_sha256": bin_sha,
                    "workers": workers,
                    "platform": f"{platform.system().lower()}-{platform.machine().lower()}",
                    "execution_env": execution_env,
                    "run_mode": run_mode,
                    "run_complete": False,
                    "interrupted": True,
                    "timed_out": True,
                    "timeout_seconds": 600,
                    "returncode": 124,
                    "cases": [],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        return 124
    if out_path.is_file():
        data = json.loads(out_path.read_text(encoding="utf-8"))
        # Enrich with exact provenance envelope required by score_acceptance.py
        data["suite"] = suite_name
        data["binary_sha256"] = bin_sha
        data["workers"] = workers
        data["platform"] = f"{platform.system().lower()}-{platform.machine().lower()}"
        data["execution_env"] = execution_env
        data["run_mode"] = run_mode
        data["run_complete"] = (p.returncode in (0, 1))
        data["interrupted"] = False
        data["returncode"] = p.returncode
        out_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return p.returncode


def main() -> int:
    ap = argparse.ArgumentParser(description="One-command Stage 1 acceptance v2 rerun")
    ap.add_argument("--binary", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--target-role", choices=["release", "candidate", "combined"], default="combined")
    ap.add_argument("--build-inputs-sha256", default=None)
    ap.add_argument("--execution-env", choices=["host", "guest"], default="host")
    ap.add_argument("--run-mode", choices=["local", "ci"], default="local")
    ap.add_argument("--external", action="append", default=[])
    ap.add_argument("--platform-evidence", action="append", default=[])
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    binary = Path(args.binary).resolve()
    if not binary.is_file():
        print(f"ERROR: binary not found: {binary}", file=sys.stderr)
        return 2
    bin_sha = sha256_file(binary)
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    exits: dict[str, Any] = {}
    for w in (1, 4):
        acc_dir = out / f"acceptance-{w}w"
        acc_cmd = [
            sys.executable, "-B", str(HERE / "run_acceptance_v2.py"),
            "--binary", str(binary),
            "--workers", str(w),
            "--mode", "full",
            "--label", f"{args.name}-{w}w",
            "--execution-env", args.execution_env,
            "--run-mode", args.run_mode,
            "--out", str(acc_dir),
        ]
        if args.build_inputs_sha256:
            acc_cmd.extend(["--build-inputs-sha256", args.build_inputs_sha256])
        env = dict(os.environ)
        env["TRIAL_TEST_WORKERS"] = str(w)
        p = subprocess.run(acc_cmd, env=env, check=False)
        exits[f"acceptance_{w}w"] = p.returncode

        fp_dir = out / f"fp-{w}w"
        fp_dir.mkdir(parents=True, exist_ok=True)
        for suite in ("plain_folder", "dirty_git", "rollover_snapshots"):
            rc = run_fp_suite(suite, binary, bin_sha, w, fp_dir / f"{suite}.json", args.execution_env, args.run_mode)
            exits[f"fp_{suite}_{w}w"] = rc
            print(f"[fp {w}w] {suite} rc={rc}", flush=True)

    score_cmd = [
        sys.executable, "-B", str(HERE / "score_acceptance.py"),
        "--binary-name", args.name,
        "--binary-sha256", bin_sha,
        "--target-role", args.target_role,
        "--execution-env", args.execution_env,
        "--run-mode", args.run_mode,
        "--acceptance-1w", str(out / "acceptance-1w/acceptance_v2.json"),
        "--acceptance-4w", str(out / "acceptance-4w/acceptance_v2.json"),
        "--out-json", str(out / "gaps_v2.json"),
        "--out-md", str(out / "GAPS_V2.md"),
    ]
    if args.build_inputs_sha256:
        score_cmd.extend(["--build-inputs-sha256", args.build_inputs_sha256])
    for suite in ("plain_folder", "dirty_git", "rollover_snapshots"):
        score_cmd.extend(["--fp-1w", str(out / f"fp-1w/{suite}.json")])
        score_cmd.extend(["--fp-4w", str(out / f"fp-4w/{suite}.json")])
    for e in args.external:
        score_cmd.extend(["--external", e])
    for pe in args.platform_evidence:
        score_cmd.extend(["--platform-evidence", pe])

    sc_p = subprocess.run(score_cmd, check=False)
    exits["scorer"] = sc_p.returncode
    (out / "run_all_exits.json").write_text(json.dumps({"binary_sha256": bin_sha, "exits": exits}, indent=2) + "\n")
    print(f"RUN_ALL exits={exits}")
    return sc_p.returncode


if __name__ == "__main__":
    raise SystemExit(main())
