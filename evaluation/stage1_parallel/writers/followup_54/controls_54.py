"""Run all 9 isolated disabled-guard negative controls against targeted assertions.

Includes:
  - 2 NEW Round 54 controls for publish_unobserved:
      ctrl-default-exchange-unlink -> MUST fail held_detail(default, write)
      ctrl-default-no-precheck     -> MUST fail extended_54(default_before_paused)
  - 7 ORIGINAL writers controls (re-verified on the followup_54 base):
      ctrl-no-post-check, ctrl-destructive-unlink, ctrl-unsealed,
      ctrl-unguarded-mode, ctrl-no-live-recheck, ctrl-unbounded, ctrl-leaky
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
WRITERS = HERE.parent
sys.path.insert(0, str(WRITERS))
import controls as orig_controls  # noqa: E402


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_new_control_held(ctrl_bin: Path, workers: int, tmp_dir: Path) -> dict:
    out = tmp_dir / f"ctrl-default-exchange-unlink-{workers}w.json"
    subprocess.run(
        [
            sys.executable, "-B", str(HERE / "held_detail.py"),
            "--bin", str(ctrl_bin),
            "--label", "<disposable:ctrl-default-exchange-unlink>",
            "--workers", str(workers),
            "--routes", "write",
            "--out", str(out),
        ],
        capture_output=True,
        text=True,
    )
    data = json.loads(out.read_text())
    def_case = next(c for c in data["cases"] if not c["observed"])
    failed_as_expected = (
        (not def_case["live_after_close"])
        and (def_case["links_before_close"] == 0)
        and (not def_case["same_inode"])
        and (def_case["classification"] == "destructive_loss")
    )
    return {
        "mode": "ctrl-default-exchange-unlink",
        "suite": "held_detail(write)",
        "binary_sha256": sha(ctrl_bin),
        "total_cases": len(data["cases"]),
        "expected_fail_count": 2,
        "actual_fail_count": sum(1 for c in data["cases"] if not c["live_after_close"]),
        "default_case": {
            "links_before_close": def_case["links_before_close"],
            "same_inode": def_case["same_inode"],
            "live_after_close": def_case["live_after_close"],
            "classification": def_case["classification"],
        },
        "control_verified": failed_as_expected,
    }


def run_new_control_no_precheck(plain_bin: Path, ctrl_bin: Path, workers: int, tmp_dir: Path) -> dict:
    out = tmp_dir / f"ctrl-default-no-precheck-{workers}w.json"
    subprocess.run(
        [
            sys.executable, "-B", str(HERE / "extended_54.py"),
            "--plain", str(plain_bin),
            "--probe", str(ctrl_bin),
            "--label", "<disposable:ctrl-default-no-precheck>",
            "--workers", str(workers),
            "--skip-toctou-stress",
            "--out", str(out),
        ],
        capture_output=True,
        text=True,
    )
    data = json.loads(out.read_text())
    before_case = next(c for c in data["cases"] if c["id"] == "default_before_paused")
    failed_as_expected = (not before_case["passed"]) and (before_case["classification"] == "destructive_loss")
    return {
        "mode": "ctrl-default-no-precheck",
        "suite": "extended_54(default_before_paused)",
        "binary_sha256": sha(ctrl_bin),
        "before_case": before_case,
        "control_verified": failed_as_expected,
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bin-dir", required=True)
    p.add_argument("--workers", type=int, required=True)
    p.add_argument("--out", required=True)
    args = p.parse_args()

    bin_dir = Path(args.bin_dir).resolve()
    tmp_dir = Path(args.out).resolve().parent / f"_ctrl_tmp_{args.workers}w"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    import os
    os.environ["TRIAL_TEST_WORKERS"] = str(args.workers)

    # Temporarily point orig_controls at followup-plain/probe inside bin_dir.
    orig_bin_dir_map = {
        "candidate-plain": "followup-plain",
        "candidate-probe": "followup-probe",
    }
    results = [
        run_new_control_held(bin_dir / "ctrl-default-exchange-unlink", args.workers, tmp_dir),
        run_new_control_no_precheck(bin_dir / "followup-plain", bin_dir / "ctrl-default-no-precheck", args.workers, tmp_dir),
    ]
    for spec in orig_controls.CONTROLS:
        mode = spec["mode"]
        ctrl_bin = bin_dir / mode
        cand_plain = bin_dir / orig_bin_dir_map["candidate-plain"]
        cand_probe = bin_dir / orig_bin_dir_map["candidate-probe"]
        plain_arg = ctrl_bin if spec["use_as"] == "plain" else cand_plain
        probe_arg = ctrl_bin if spec["use_as"] == "probe" else cand_probe
        out_json = tmp_dir / f"{mode}-{args.workers}w.json"
        subprocess.run(
            [
                sys.executable, "-B", str(WRITERS / "suite.py"), spec["suite"],
                "--plain", str(plain_arg),
                "--probe", str(probe_arg),
                "--label", f"<disposable:{mode}>",
                "--workers", str(args.workers),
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
        results.append({
            "mode": mode,
            "suite": spec["suite"],
            "binary_sha256": sha(ctrl_bin),
            "total_cases": len(data["cases"]),
            "expected_fail_count": len(expected_failed),
            "actual_fail_count": len(actual_failed),
            "expected_failures": expected_failed,
            "actual_failures": actual_failed,
            "missed_expected_failures": missed,
            "additional_failures": extra,
            "control_verified": (len(missed) == 0 and len(extra) == 0),
        })

    all_ok = all(r["control_verified"] for r in results)
    report = {
        "suite": "negative_controls_54",
        "workers": args.workers,
        "total_controls": len(results),
        "verified_controls": sum(1 for r in results if r["control_verified"]),
        "all_verified": all_ok,
        "controls": results,
    }
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"workers": args.workers, "verified": report["verified_controls"], "total": len(results), "all_verified": all_ok}))
    if not all_ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
