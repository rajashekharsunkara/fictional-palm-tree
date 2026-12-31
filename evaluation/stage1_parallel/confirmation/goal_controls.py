"""Run baseline_goal.py and goal_extended.py across release, candidate, and all 10 fault controls.

Saves sanitized per-case JSON files under evidence/ and verifies every single-guard
fault control actually fails its target assertion(s) while the restored candidate passes.
"""

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
RELEASE = REPO / "code-companion-rs/target/release/code-companion"
BIN_DIR = HERE / ".build/bin"
EV = HERE / "evidence"

# fault_name -> (suite_script, expected_failing_cases)
EXPECT_FAIL = {
    "extra-input": ("baseline_goal.py", {"paste_two_lines", "paste_partial_second_line", "delayed_second_line"}),
    "hidden": (
        "baseline_goal.py",
        {
            "bidi_override",
            "bidi_isolate",
            "right_to_left_mark",
            "zero_width_space",
            "line_separator",
            "tag_characters",
            "soft_hyphen",
        },
    ),
    "extra-invisible": (
        "goal_extended.py",
        {"combining_grapheme_joiner", "hangul_filler", "khmer_inherent_vowel", "ivs_selector"},
    ),
    "nested-paste": ("goal_extended.py", {"nested_paste_begin"}),
    "unmatched-end": ("goal_extended.py", {"unbalanced_paste_end_before_begin"}),
    "hangup-prompt": ("goal_extended.py", {"disconnect_before_answer"}),
    "hangup-pending": ("goal_extended.py", {"disconnect_during_pending"}),
    "context-recheck": (
        "goal_extended.py",
        {"changed_copy_during_prompt", "changed_original_during_prompt", "changed_root_during_prompt"},
    ),
    "original-recheck": ("goal_extended.py", {"changed_original_during_prompt"}),
    "pretyped-flush": ("goal_extended.py", {"pretyped_before_prompt"}),
}


def run_suite(script, binary, workers, out_path):
    run = subprocess.run(
        [sys.executable, "-B", str(HERE / script), "--binary", str(binary), "--workers", str(workers), "--out", str(out_path)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    data = json.loads(out_path.read_text(encoding="utf-8"))
    failed = {c["case"] for c in data["cases"] if not c["holds"]}
    return run.returncode, data["passed"], data["failed"], failed


def main():
    EV.mkdir(exist_ok=True)
    summary = {"workers": {}, "all_controls_caught": True, "human_evidence": False}
    for workers in (1, 4):
        wrec = {"release": {}, "candidate": {}, "faults": {}}
        for label, binary in (("release", RELEASE), ("candidate", BIN_DIR / "code-companion-candidate")):
            for suite, tag in (("baseline_goal.py", "goal"), ("goal_extended.py", "ext")):
                out = EV / f"{tag}-{label}-{workers}.json"
                rc, passed, failed, fail_set = run_suite(suite, binary, workers, out)
                wrec[label][tag] = {
                    "exit": rc,
                    "passed": passed,
                    "failed": failed,
                    "failed_cases": sorted(fail_set),
                }
                print(f"[w={workers}] {label} {tag}: exit={rc} passed={passed} failed={failed}")
        for fault, (suite, expected) in sorted(EXPECT_FAIL.items()):
            binary = BIN_DIR / f"code-companion-fault-{fault}"
            tag = "goal" if suite == "baseline_goal.py" else "ext"
            out = EV / f"{tag}-fault-{fault}-{workers}.json"
            rc, passed, failed, fail_set = run_suite(suite, binary, workers, out)
            caught = expected.issubset(fail_set) and rc != 0
            if not caught:
                summary["all_controls_caught"] = False
            wrec["faults"][fault] = {
                "suite": tag,
                "exit": rc,
                "passed": passed,
                "failed": failed,
                "expected_failed": sorted(expected),
                "actual_failed": sorted(fail_set),
                "caught": caught,
            }
            print(f"[w={workers}] fault-{fault} ({tag}): exit={rc} passed={passed} failed={failed} caught={caught}")
        summary["workers"][str(workers)] = wrec

    (EV / "goal-controls-summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n")
    ok = (
        summary["all_controls_caught"]
        and all(summary["workers"][w]["candidate"]["goal"]["failed"] == 0 for w in ("1", "4"))
        and all(summary["workers"][w]["candidate"]["ext"]["failed"] == 0 for w in ("1", "4"))
        and all(summary["workers"][w]["release"]["goal"]["failed"] == 10 for w in ("1", "4"))
    )
    print(f"ALL_OK={ok}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
