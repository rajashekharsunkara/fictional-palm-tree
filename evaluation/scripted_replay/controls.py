"""Run all four disabled-guard negative controls against the 24-case scripted-replay suite.

Verifies every protection in PRODUCT_PLAN.md §5.3 line 499 is genuinely exercised:
- `no-provenance-guard` MUST fail all 5 `provenance` cases (0 missed, 0 extra).
- `no-event-recording` MUST fail all 8 `click_events` cases (0 missed, 0 extra).
- `no-disposable-isolation` MUST fail all 3 `isolation` cases (0 missed, 0 extra).
- `no-security-bounds` MUST fail all 8 `security_bounds` cases (0 missed, 0 extra).
Total exact partition: 5 + 8 + 3 + 8 = 24 cases.
"""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from build import compile_copy  # noqa: E402
from suite import run_suite  # noqa: E402

CONTROL_EXPECTATIONS: dict[str, dict[str, list[str]]] = {
    "no-provenance-guard": {
        "must_fail": [
            "prov_reject_model_reported_verify",
            "prov_reject_model_reported_compare",
            "prov_reject_forged_observed_mac",
            "prov_reject_tampered_stderr_record",
            "prov_reject_incomplete_missing_terminal",
        ],
    },
    "no-event-recording": {
        "must_fail": [
            "click_run_command_closed_stdin_vs_replay",
            "click_eof_baseline_clean_abort",
            "click_false_success_stopiteration_caught",
            "click_upstream_fix_matches_repeated",
            "click_multistep_interactive_and_partial_eof",
            "event_midstream_interrupt_recorded",
            "event_timeout_recorded_and_process_group_killed",
            "event_repeat_disagreement_retained",
        ],
    },
    "no-disposable-isolation": {
        "must_fail": [
            "iso_original_tree_and_git_preserved",
            "iso_repeat_reset_clean_slate",
            "iso_disposable_staging_cleaned_up",
        ],
    },
    "no-security-bounds": {
        "must_fail": [
            "sec_reject_secret_in_input_fixture",
            "sec_redact_secret_in_output_and_flag_compare",
            "sec_decoy_env_tripwire_and_no_real_secret",
            "sec_network_isolated_by_default",
            "sec_bwrap_blocks_host_outside_read",
            "sec_fail_closed_when_cleanroom_unavailable",
            "sec_reject_overbound_fixture_steps_and_bytes",
            "sec_reject_shell_operators_and_untrusted_bin",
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
    parser = argparse.ArgumentParser(
        description="Compile and verify all four disabled-guard negative controls in /var/tmp"
    )
    parser.add_argument(
        "--bin-dir",
        type=Path,
        help="Optional directory already containing built control binaries (otherwise compiles fresh in /var/tmp)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=int(os.environ.get("TRIAL_TEST_WORKERS", "4")),
        help="Concurrent worker count (default: TRIAL_TEST_WORKERS or 4)",
    )
    parser.add_argument("--output", type=Path, help="Optional JSON output path")
    args = parser.parse_args()

    results: dict[str, dict] = {}
    with tempfile.TemporaryDirectory(prefix="cc-sr-controls-", dir="/var/tmp") as temp:
        bin_dir = args.bin_dir.resolve() if args.bin_dir else Path(temp)
        for mode in CONTROL_EXPECTATIONS:
            bin_path = bin_dir / mode
            if not bin_path.is_file():
                compile_copy(mode, bin_path)
            report = run_suite(bin_path, workers=args.workers, binary_label=f"<control:{mode}>")
            results[mode] = verify_control(mode, report)

    all_ok = all(r["control_verified"] for r in results.values())
    payload = {
        "workers": args.workers,
        "all_controls_verified": all_ok,
        "controls": results,
    }
    text = json.dumps(payload, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text)
    print(text, end="")
    if not all_ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
