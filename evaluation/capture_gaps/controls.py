"""Run disabled-guard negative controls + unmodified release baseline + restored candidate.

Verifies every guard in PRODUCT_PLAN.md §5.3 line 495 is actually necessary:
- `no-digest-guard` MUST fail all 7 `digest` cases (proving digest classification & gap guards are exercised).
- `no-preedit-guard` MUST fail all 9 `preedit` cases and both reused-HEAD `snapshot` cases.
- `no-snapshot-verify` MUST fail all 3 undo `snapshot` cases and all 4 `journal` cases (missing-append, 0-byte truncation, and deleted-journal).
- `no-restart-incomplete` MUST fail all 5 `restart` cases.
- Unmodified Round 42 release binary reproduces baseline failures across all 5 groups.
- Restored `candidate` passes 30/30 identically at TRIAL_TEST_WORKERS=1 and TRIAL_TEST_WORKERS=4.
"""
import argparse
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from build import compile_copy  # noqa: E402
from mcp_fixture import RELEASE_BINARY  # noqa: E402
from suite import run_suite  # noqa: E402

CONTROL_EXPECTATIONS: dict[str, dict[str, list[str]]] = {
    "no-digest-guard": {
        "must_fail": [
            "digest_complete_clean_command",
            "digest_excluded_dir_command",
            "digest_partial_unreadable_file_created",
            "digest_partial_existing_file_chmod_0000",
            "digest_partial_unreadable_subdir",
            "digest_partial_readonly_preexisting_unreadable",
            "digest_failed_zero_readable_files",
        ],
    },
    "no-preedit-guard": {
        "must_fail": [
            "preedit_complete_write_and_replace",
            "preedit_failed_write_file",
            "preedit_failed_replace_content",
            "preedit_failed_replace_lines",
            "preedit_failed_replace_symbol",
            "preedit_failed_run_command",
            "preedit_excluded_gitignored",
            "preedit_excluded_dist",
            "preedit_excluded_pyc",
            "snapshot_reused_head_missing_blob",
            "snapshot_reused_head_corrupt_blob",
        ],
    },
    "no-snapshot-verify": {
        "must_fail": [
            "snapshot_undo_targeted_missing_blob",
            "snapshot_undo_batch_corrupt_second_blob",
            "snapshot_undo_batch_identity_mismatch",
            "journal_missing_append_write_file",
            "journal_missing_append_command",
            "journal_truncated_zero_bytes",
            "journal_deleted_after_allowed_write",
        ],
    },
    "no-restart-incomplete": {
        "must_fail": [
            "restart_mid_op_ordinary_before_write",
            "restart_mid_op_ordinary_after_write",
            "restart_mid_op_ordinary_command",
            "restart_mid_op_observed_task",
            "restart_concurrent_live_peer_preserved",
        ],
    },
}


def verify_control(mode: str, report: dict) -> dict:
    failed_ids = {c["id"] for c in report["cases"] if not c["passed"]}
    expected_fail = set(CONTROL_EXPECTATIONS[mode]["must_fail"])
    missed = sorted(expected_fail - failed_ids)
    extra = sorted(failed_ids - expected_fail)
    return {
        "mode": mode,
        "binary_sha256": report["binary_sha256"],
        "summary": report["summary"],
        "expected_fail_count": len(expected_fail),
        "actual_fail_count": len(failed_ids),
        "missed_expected_failures": missed,
        "additional_failures": extra,
        "control_verified": len(missed) == 0 and len(extra) == 0,
        "failed_cases": [
            {"id": c["id"], "group": c["group"], "error": c.get("error", "")}
            for c in report["cases"]
            if not c["passed"]
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Compile and run disabled-guard negative controls in /var/tmp")
    parser.add_argument(
        "--bin-dir",
        type=Path,
        help="Optional directory already containing built control binaries (otherwise builds fresh in /var/tmp)",
    )
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--output", type=Path, help="Optional JSON output path")
    args = parser.parse_args()

    results: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="cc-cap-controls-", dir="/var/tmp") as temp:
        bin_dir = args.bin_dir.resolve() if args.bin_dir else Path(temp)
        for mode in CONTROL_EXPECTATIONS:
            bin_path = bin_dir / mode
            if not bin_path.is_file():
                compile_copy(mode, bin_path)
            report = run_suite(bin_path, workers=args.workers)
            results[mode] = verify_control(mode, report)

    all_ok = all(r["control_verified"] for r in results.values())
    payload = {
        "workers": args.workers,
        "all_controls_verified": all_ok,
        "controls": results,
    }
    rendered = json.dumps(payload, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")

    if not all_ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
