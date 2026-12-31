"""Build and verify all four isolated disabled-guard negative controls in /var/tmp.

Each negative control disables exactly one guard from the `candidate` build and MUST fail
exclusively on its exact targeted group (`0` missed, `0` unexpected extra failures), while
the restored `candidate` passes 30/30. All `/var/tmp` build directories are deleted on exit.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import build as builder  # noqa: E402
import suite as suite_mod  # noqa: E402

CONTROL_SPECS: list[tuple[str, str, str]] = [
    (
        "no-stop-claim-guard",
        "stop_claims",
        "Disables stop-outcome claim blocking on AllowNotVerified, AllowRetryCapReached, and AllowClean",
    ),
    (
        "no-static-only-guard",
        "static_only",
        "Disables static-only (--no-tests / Never / auto_skipped / --no-run-tests) separation & Markdown verdict guard",
    ),
    (
        "no-invalidation-guard",
        "invalidation_drift",
        "Disables concurrent tree-drift detection and --check-record input-change / widened-boundary invalidation",
    ),
    (
        "no-evidence-manifest-guard",
        "evidence_manifest",
        "Strips detailed per-candidate manifest, RerunEvidence, and CandidateCheckAccounting provenance",
    ),
]


def run_controls(bin_dir: Path | None, workers: int, out_path: Path | None) -> dict:
    created_tmp = None
    if bin_dir is None:
        created_tmp = tempfile.TemporaryDirectory(prefix="cc-stop-ctrl-", dir="/var/tmp")
        work_dir = Path(created_tmp.name)
    else:
        work_dir = bin_dir
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        results = []
        all_ok = True
        for mode, target_group, desc in CONTROL_SPECS:
            bin_path = work_dir / mode
            if not bin_path.is_file():
                builder.build_binary(mode, bin_path)
            rep = suite_mod.run_suite(bin_path, workers, f"<disposable:{mode}>")

            expected_fail = {c[0] for c in suite_mod.CASES if c[1] == target_group}
            actual_fail = {r["case"] for r in rep["cases"] if r["status"] == "fail"}
            missed = sorted(expected_fail - actual_fail)
            extra = sorted(actual_fail - expected_fail)
            exact_match = len(missed) == 0 and len(extra) == 0
            if not exact_match:
                all_ok = False

            results.append(
                {
                    "control": mode,
                    "disabled_guard": desc,
                    "target_group": target_group,
                    "binary_sha256": rep["binary_sha256"],
                    "workers": workers,
                    "expected_failures": len(expected_fail),
                    "actual_failures": len(actual_fail),
                    "passed": rep["passed"],
                    "total": rep["total"],
                    "missed": missed,
                    "extra": extra,
                    "exact_match": exact_match,
                    "groups": rep["groups"],
                }
            )

        payload = {
            "workers": workers,
            "all_exact_match": all_ok,
            "controls": results,
        }
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(payload, indent=2))
        if not all_ok:
            raise SystemExit(1)
        return payload
    finally:
        if created_tmp is not None:
            created_tmp.cleanup()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run isolated disabled-guard negative controls")
    parser.add_argument("--bin-dir", type=Path, default=None)
    parser.add_argument("--workers", type=int, default=int(os.environ.get("TRIAL_TEST_WORKERS", "1")))
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    run_controls(args.bin_dir, max(1, args.workers), args.out)


if __name__ == "__main__":
    main()
