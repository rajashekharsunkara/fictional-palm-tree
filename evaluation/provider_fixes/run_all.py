"""End-to-end disposable verification driver for Stage 1 provider_fixes.

Executes (without ever mutating code-companion-rs/ or evaluation/folder_providers/):
  1. Unmodified Round 42 release binary -> reproduces all 5 failures (8/8 strict cases fail) at w=1 and w=4.
  2. Disposable /var/tmp patched candidate (code-companion-rs/ + evidence/provider_fixes.patch):
     - cargo clippy --offline --workspace --all-targets --locked -- -D warnings (0 warnings)
     - cargo test --workspace --locked --offline --no-fail-fast (all 297 original + new tests pass)
     - provider_fixes.py strict suite at w=1 and w=4 (8/8 pass, w=1 == w=4)
     - All 45 regression cases from evaluation/folder_providers/ (read-only via python3 -B) at w=1 and w=4
       (45/45 pass, w=1 == w=4, and all 5 previously reproduced gap flags flipped to fixed)
  3. All 5 isolated disabled-guard negative controls (controls.py) verifying 0 missed and 0 extra
     on each faulty build and full pass on the restored candidate build.
  4. Unconditional /var/tmp cleanup on exit.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any

from common import (
    DEFAULT_PATCH,
    DEFAULT_RELEASE_BINARY,
    HERE,
    REPO_ROOT,
    apply_patch_to_copy,
    compile_disposable_cli,
    prepare_disposable_rust_copy,
    run_suite,
    sanitize_text_paths,
    sha256_file,
)
import controls
import provider_fixes

EVIDENCE_DIR = HERE / "evidence"
REGRESSION_SUITES = ("plain_folder", "dirty_git", "rollover_snapshots")
TEST_SUMMARY_RE = re.compile(
    r"test result:\s+(\w+)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;\s+(\d+)\s+measured;\s+(\d+)\s+filtered out"
)


def _parity_snapshot(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "suite": report["suite"],
        "binary": report["binary"],
        "binary_sha256": report["binary_sha256"],
        "total": report["total"],
        "passed": report["passed"],
        "failed": report["failed"],
        "cases": report["cases"],
    }


def _run_cargo_clippy(work: Path, env: dict[str, str]) -> dict[str, Any]:
    proc = subprocess.run(
        [
            "cargo",
            "clippy",
            "--offline",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
        cwd=str(work),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    return {
        "command": "cargo clippy --offline --workspace --all-targets --locked -- -D warnings",
        "returncode": proc.returncode,
        "passed": proc.returncode == 0,
        "stderr_tail": sanitize_text_paths(proc.stderr[-1500:]),
    }


def _run_cargo_test(work: Path, env: dict[str, str]) -> dict[str, Any]:
    proc = subprocess.run(
        [
            "cargo",
            "test",
            "--workspace",
            "--locked",
            "--offline",
            "--no-fail-fast",
        ],
        cwd=str(work),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=900,
    )
    combined = proc.stdout + "\n" + proc.stderr
    suites = []
    total_passed = 0
    total_failed = 0
    total_ignored = 0
    for m in TEST_SUMMARY_RE.finditer(combined):
        status, p, f, ign, meas, filt = (
            m.group(1),
            int(m.group(2)),
            int(m.group(3)),
            int(m.group(4)),
            int(m.group(5)),
            int(m.group(6)),
        )
        suites.append(
            {
                "status": status,
                "passed": p,
                "failed": f,
                "ignored": ign,
                "measured": meas,
                "filtered_out": filt,
            }
        )
        total_passed += p
        total_failed += f
        total_ignored += ign
    return {
        "command": "cargo test --workspace --locked --offline --no-fail-fast",
        "returncode": proc.returncode,
        "passed": proc.returncode == 0 and total_failed == 0 and total_ignored == 0 and total_passed >= 297,
        "total_passed": total_passed,
        "total_failed": total_failed,
        "total_ignored": total_ignored,
        "test_binaries_reported": len(suites),
        "suites": suites,
    }


def _run_readonly_folder_providers_suite(
    suite_name: str, candidate_bin: Path, workers: int, out_path: Path
) -> dict[str, Any]:
    script = REPO_ROOT / "evaluation/folder_providers" / f"{suite_name}.py"
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["TRIAL_TEST_WORKERS"] = str(workers)
    proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(script),
            "--bin",
            str(candidate_bin),
            "--workers",
            str(workers),
            "--output",
            str(out_path),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    if not out_path.is_file():
        raise RuntimeError(
            f"Regression suite {suite_name} (w={workers}) produced no output (rc={proc.returncode}): {proc.stderr}"
        )
    return json.loads(out_path.read_text())


def _write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run full provider_fixes verification matrix")
    parser.add_argument("--patch", type=Path, default=DEFAULT_PATCH)
    parser.add_argument("--release-bin", type=Path, default=DEFAULT_RELEASE_BINARY)
    parser.add_argument("--evidence-dir", type=Path, default=EVIDENCE_DIR)
    args = parser.parse_args()

    patch_path = args.patch.resolve()
    release_bin = args.release_bin.resolve()
    ev_dir = args.evidence_dir.resolve()
    ev_dir.mkdir(parents=True, exist_ok=True)

    # 1. Release reproduction at w=1 and w=4 (expect 0/8 passed, 8/8 failed identically)
    rel_1 = run_suite("provider_fixes", provider_fixes.CASES, binary=release_bin, workers=1)
    rel_4 = run_suite("provider_fixes", provider_fixes.CASES, binary=release_bin, workers=4)
    _write_json(ev_dir / "release-1.json", rel_1)
    _write_json(ev_dir / "release-4.json", rel_4)
    rel_parity = _parity_snapshot(rel_1) == _parity_snapshot(rel_4)

    # 2. Disposable /var/tmp patched candidate: clippy, cargo test, strict suite, 45 regression cases, 5 controls
    with tempfile.TemporaryDirectory(prefix="cc-pfix-run-", dir="/var/tmp") as tmp:
        work, env = prepare_disposable_rust_copy(Path(tmp).resolve())
        apply_patch_to_copy(work, patch_path)

        clippy_res = _run_cargo_clippy(work, env)
        cargo_test_res = _run_cargo_test(work, env)
        candidate_bin = compile_disposable_cli(work, env)

        cargo_report = {
            "patch": "evidence/provider_fixes.patch",
            "patch_sha256": sha256_file(patch_path),
            "candidate_binary_sha256": sha256_file(candidate_bin),
            "clippy": clippy_res,
            "cargo_test": cargo_test_res,
        }
        _write_json(ev_dir / "cargo_checks.json", cargo_report)

        cand_1 = run_suite("provider_fixes", provider_fixes.CASES, binary=candidate_bin, workers=1)
        cand_4 = run_suite("provider_fixes", provider_fixes.CASES, binary=candidate_bin, workers=4)
        _write_json(ev_dir / "candidate-1.json", cand_1)
        _write_json(ev_dir / "candidate-4.json", cand_4)
        cand_parity = _parity_snapshot(cand_1) == _parity_snapshot(cand_4)

        reg_summary: dict[str, Any] = {}
        reg_total = 0
        reg_passed = 0
        reg_all_parity = True
        for sname in REGRESSION_SUITES:
            r1 = _run_readonly_folder_providers_suite(
                sname, candidate_bin, 1, ev_dir / f"regression_{sname}-1.json"
            )
            r4 = _run_readonly_folder_providers_suite(
                sname, candidate_bin, 4, ev_dir / f"regression_{sname}-4.json"
            )
            eq = _parity_snapshot(r1) == _parity_snapshot(r4)
            reg_all_parity &= eq
            reg_total += r1["total"]
            reg_passed += r1["passed"]
            reg_summary[sname] = {
                "w1_passed": r1["passed"],
                "w1_total": r1["total"],
                "w4_passed": r4["passed"],
                "w4_total": r4["total"],
                "w1_eq_w4": eq,
            }

        ctrl_report = controls.run_all_controls(
            patch_path,
            workers=4,
            existing_work=work,
            existing_env=env,
            existing_candidate_bin=candidate_bin,
        )
        _write_json(ev_dir / "controls.json", ctrl_report)

    summary = {
        "patch_sha256": sha256_file(patch_path),
        "release_reproduction": {
            "total": rel_1["total"],
            "passed": rel_1["passed"],
            "failed": rel_1["failed"],
            "w1_eq_w4": rel_parity,
        },
        "cargo_clippy_passed": clippy_res["passed"],
        "cargo_test_passed": cargo_test_res["passed"],
        "cargo_test_counts": {
            "passed": cargo_test_res["total_passed"],
            "failed": cargo_test_res["total_failed"],
            "ignored": cargo_test_res["total_ignored"],
        },
        "candidate_provider_fixes": {
            "total": cand_1["total"],
            "passed": cand_1["passed"],
            "failed": cand_1["failed"],
            "w1_eq_w4": cand_parity,
        },
        "candidate_folder_providers_regression": {
            "total": reg_total,
            "passed": reg_passed,
            "w1_eq_w4": reg_all_parity,
            "suites": reg_summary,
        },
        "negative_controls": {
            "total_controls": ctrl_report["total_controls"],
            "passed_controls": ctrl_report["passed_controls"],
            "failed_controls": ctrl_report["failed_controls"],
        },
    }
    _write_json(ev_dir / "summary.json", summary)
    print(json.dumps(summary, indent=2))

    ok = (
        rel_1["failed"] == rel_1["total"]
        and rel_parity
        and clippy_res["passed"]
        and cargo_test_res["passed"]
        and cand_1["failed"] == 0
        and cand_parity
        and reg_passed == reg_total
        and reg_total == 45
        and reg_all_parity
        and ctrl_report["failed_controls"] == 0
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
