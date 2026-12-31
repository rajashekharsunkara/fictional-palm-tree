"""Run all 7 isolated disabled-guard negative controls against targeted assertions.

Each control disables exactly one guard in a disposable /var/tmp build and must fail its
exact expected case set (0 missed, 0 extra), while the restored candidate passes every case.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent

CONTROLS = [
    {
        "mode": "ctrl-no-post-check",
        "suite": "recovery",
        "use_as": "probe",
        "expected_failures": [
            "recover_before_write",
            "recover_before_replace",
            "recover_before_undo",
            "recover_before_restart",
            "recover_before_delete",
            "recover_before_remove",
        ],
    },
    {
        "mode": "ctrl-destructive-unlink",
        "suite": "recovery",
        "use_as": "plain",
        "expected_failures": [
            "recover_after-handle_delete",
            "recover_after-handle_remove",
        ],
    },
    {
        "mode": "ctrl-unsealed",
        "suite": "extended",
        "use_as": "plain",
        "expected_failures": [
            "seal_procfs_write",
            "seal_procfs_replace",
            "seal_procfs_undo",
            "seal_procfs_delete",
            "multi_file_targeted_undo_and_slots",
            "privacy_allowed__env_example",
            "privacy_allowed_src_core_engine_py",
            "quota_sibling_isolation",
            "faulty_extractor_open_writer_control",
        ],
    },
    {
        "mode": "ctrl-unguarded-mode",
        "suite": "extended",
        "use_as": "probe",
        # Note: publish.rs calls fchmod on the pinned `original` fd (not `moved`), so an atomic
        # replacement inode (`rollback_replacement_0600_preserved`) is structurally immune; the
        # same-inode chmod case (`rollback_mode_only_0600_preserved`) catches the missing guard.
        "expected_failures": [
            "rollback_mode_only_0600_preserved",
        ],
    },
    {
        "mode": "ctrl-no-live-recheck",
        "suite": "extended",
        "use_as": "probe",
        "expected_failures": [
            "rollback_live_recheck_preserves_after_path",
        ],
    },
    {
        "mode": "ctrl-unbounded",
        "suite": "extended",
        "use_as": "plain",
        "expected_failures": [
            "quota_aggregate_4mib",
            "quota_open_writer_probe",
            "quota_mmap_writer_probe",
            "quota_sparse_64mib_bomb",
        ],
    },
    {
        "mode": "ctrl-leaky",
        "suite": "extended",
        "use_as": "plain",
        "expected_failures": [
            "privacy_excluded_dist_out_txt",
            "privacy_excluded_build_out_txt",
            "privacy_excluded_node_modules_x_js",
            "privacy_excluded_target_x_rs",
            "privacy_excluded__venv_x_py",
            "privacy_excluded___pycache___x_pyc",
            "privacy_excluded_a_pyc",
            "privacy_excluded_vendor_subrepo_file_txt",
            "privacy_secret_in_before",
            "privacy_secret_in_after",
        ],
    },
]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_control(bin_dir: Path, spec: dict, workers: int, tmp_dir: Path) -> dict:
    mode = spec["mode"]
    ctrl_bin = bin_dir / mode
    cand_plain = bin_dir / "candidate-plain"
    cand_probe = bin_dir / "candidate-probe"
    plain_arg = ctrl_bin if spec["use_as"] == "plain" else cand_plain
    probe_arg = ctrl_bin if spec["use_as"] == "probe" else cand_probe
    out_json = tmp_dir / f"{mode}-{workers}w.json"
    subprocess.run(
        [
            sys.executable, "-B", str(HERE / "suite.py"), spec["suite"],
            "--plain", str(plain_arg),
            "--probe", str(probe_arg),
            "--label", f"<disposable:{mode}>",
            "--workers", str(workers),
            "--out", str(out_json),
        ],
        capture_output=True,
        text=True,
    )
    data = json.loads(out_json.read_text())
    actual_failed = sorted(c["id"] for c in data["cases"] if not c["passed"])
    expected_failed = sorted(spec["expected_failures"])
    missed = sorted(set(expected_failed) - set(actual_failed))
    extra = sorted(set(actual_failed) - set(expected_failed))
    verified = len(missed) == 0 and len(extra) == 0
    return {
        "mode": mode,
        "suite": spec["suite"],
        "binary_sha256": sha(ctrl_bin),
        "total_cases": data["total"],
        "expected_fail_count": len(expected_failed),
        "actual_fail_count": len(actual_failed),
        "expected_failures": expected_failed,
        "actual_failures": actual_failed,
        "missed_expected_failures": missed,
        "additional_failures": extra,
        "control_verified": verified,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", required=True)
    parser.add_argument("--workers", type=int, default=int(os.environ.get("TRIAL_TEST_WORKERS", "1")))
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    bin_dir = Path(args.bin_dir).resolve()
    import tempfile
    results = {}
    with tempfile.TemporaryDirectory(prefix="cc-w1-ctrl-", dir="/var/tmp") as tmp:
        tmp_dir = Path(tmp)
        for spec in CONTROLS:
            res = run_control(bin_dir, spec, args.workers, tmp_dir)
            results[spec["mode"]] = res
            print(f"{spec['mode']}: {res['actual_fail_count']}/{res['expected_fail_count']} missed={res['missed_expected_failures']} extra={res['additional_failures']} ok={res['control_verified']}")
    all_ok = all(r["control_verified"] for r in results.values())
    report = {
        "suite": "negative_controls",
        "workers": args.workers,
        "all_controls_verified": all_ok,
        "controls": results,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n")
    if not all_ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
