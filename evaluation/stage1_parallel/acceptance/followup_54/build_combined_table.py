"""Build the unified evidence-derived 25-row gaps_v2.json and GAPS_V2.md
from completed per-binary acceptance v2 and folder_providers (45-case) outputs.

Zero hardcoded verdicts: calls score_acceptance.py directly on each binary's
actual evidence files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE))

from score_acceptance import (  # noqa: E402
    load_spec,
    render_gaps_markdown,
    resolve_combined_integration,
    score_target,
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def score_run_dir(
    spec: dict[str, Any],
    spec_sha: str,
    run_dir: Path,
    binary_name: str,
    target_role: str,
    build_inputs_sha: str | None = None,
) -> dict[str, dict[str, Any]]:
    acc1 = load_json(run_dir / "acceptance-1w/acceptance_v2.json")
    acc4 = load_json(run_dir / "acceptance-4w/acceptance_v2.json")
    bin_sha = acc1["binary_sha256"]
    assert acc4["binary_sha256"] == bin_sha, f"1w/4w binary hash mismatch in {run_dir}"

    scored_pair: dict[int, dict[str, Any]] = {}
    for w, acc in ((1, acc1), (4, acc4)):
        fp_dir = run_dir / f"fp-{w}w"
        fp_reps = []
        for suite in ("plain_folder", "dirty_git", "rollover_snapshots"):
            p = fp_dir / f"{suite}.json"
            if p.is_file():
                fp_reps.append(load_json(p))
        target = {
            "binary_name": binary_name,
            "binary_sha256": bin_sha,
            "target_role": target_role,
            "build_inputs_sha256": build_inputs_sha,
            "workers": w,
            "platform": acc["platform"],
            "execution_env": acc["execution_env"],
            "run_mode": acc["run_mode"],
        }
        scored_pair[w] = score_target(spec, spec_sha, target, [acc], fp_reps)
    resolve_combined_integration(scored_pair, target_role)
    return {
        f"{binary_name}_1w": scored_pair[1],
        f"{binary_name}_4w": scored_pair[4],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--release-dir", required=True)
    ap.add_argument("--combined-dir", required=True)
    ap.add_argument("--combined-build-inputs-sha256", default=None)
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-md", required=True)
    ap.add_argument("--versions-out", required=True)
    args = ap.parse_args()

    spec, spec_sha = load_spec(HERE / "frozen_spec_v2.json")
    cols: dict[str, dict[str, Any]] = {}
    cols.update(score_run_dir(spec, spec_sha, Path(args.release_dir), "release", "release"))
    cols.update(
        score_run_dir(
            spec,
            spec_sha,
            Path(args.combined_dir),
            "combined_r52",
            "combined",
            args.combined_build_inputs_sha256,
        )
    )

    payload = {
        "schema": 2,
        "stage1_status": "open",
        "frozen_spec_id": spec["spec_id"],
        "frozen_spec_sha256": spec_sha,
        "later_stages_separate": spec["later_stage_requirements"],
        "rerun_command_template": (
            "python3 -B evaluation/stage1_parallel/acceptance/followup_54/run_all.py "
            "--binary <COMBINED_BIN> --name combined_next --target-role combined "
            "--execution-env host --run-mode local --out <OUT_DIR>"
        ),
        "scored_columns": cols,
    }
    Path(args.out_json).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    Path(args.out_md).write_text(render_gaps_markdown(cols, spec, spec_sha), encoding="utf-8")

    def cmd_ver(cmd: list[str]) -> str:
        p = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=10)
        return (p.stdout or p.stderr).strip().splitlines()[0] if (p.stdout or p.stderr).strip() else f"rc={p.returncode}"

    rel_acc1 = load_json(Path(args.release_dir) / "acceptance-1w/acceptance_v2.json")
    rel_acc4 = load_json(Path(args.release_dir) / "acceptance-4w/acceptance_v2.json")
    com_acc1 = load_json(Path(args.combined_dir) / "acceptance-1w/acceptance_v2.json")
    com_acc4 = load_json(Path(args.combined_dir) / "acceptance-4w/acceptance_v2.json")

    versions = {
        "schema": 1,
        "platform": f"{platform.system().lower()}-{platform.machine().lower()}",
        "kernel": platform.release(),
        "execution_env": "host",
        "run_mode": "local",
        "git_head": cmd_ver(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"]),
        "git_branch": cmd_ver(["git", "-C", str(REPO_ROOT), "rev-parse", "--abbrev-ref", "HEAD"]),
        "tools": {
            "python3": cmd_ver([sys.executable, "--version"]),
            "rustc": cmd_ver(["rustc", "--version"]),
            "cargo": cmd_ver(["cargo", "--version"]),
            "gcc": cmd_ver(["gcc", "--version"]),
            "bwrap": cmd_ver(["bwrap", "--version"]),
            "git": cmd_ver(["git", "--version"]),
        },
        "frozen_spec_v2_sha256": spec_sha,
        "orig_requirements_json_sha256": sha256_file(HERE.parent / "requirements.json"),
        "orig_build_gaps_py_sha256": sha256_file(HERE.parent / "build_gaps.py"),
        "binaries": {
            "release": {
                "path": "code-companion-rs/target/release/code-companion",
                "sha256": rel_acc1["binary_sha256"],
                "worker_propagation_1w": rel_acc1["worker_propagation"],
                "worker_propagation_4w": rel_acc4["worker_propagation"],
                "original_21_1w": rel_acc1["original_21_counts"],
                "original_21_4w": rel_acc4["original_21_counts"],
                "diagnostic_6_1w": rel_acc1["diagnostic_6_counts"],
                "diagnostic_6_4w": rel_acc4["diagnostic_6_counts"],
            },
            "combined_r52": {
                "source_builder": "evaluation/parallel_review/assemble.py",
                "sha256": com_acc1["binary_sha256"],
                "build_inputs_sha256": args.combined_build_inputs_sha256,
                "worker_propagation_1w": com_acc1["worker_propagation"],
                "worker_propagation_4w": com_acc4["worker_propagation"],
                "original_21_1w": com_acc1["original_21_counts"],
                "original_21_4w": com_acc4["original_21_counts"],
                "diagnostic_6_1w": com_acc1["diagnostic_6_counts"],
                "diagnostic_6_4w": com_acc4["diagnostic_6_counts"],
            },
        },
    }
    Path(args.versions_out).write_text(json.dumps(versions, indent=2) + "\n", encoding="utf-8")
    print("wrote", args.out_json, args.out_md, args.versions_out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
