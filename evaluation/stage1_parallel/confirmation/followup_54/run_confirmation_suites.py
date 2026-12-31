"""Rerun confirmation suites into followup_54/evidence/ without touching original submission.

Exercises:
- baseline_goal.py (16 cases) on release & candidate at w=1 and w=4
- goal_extended.py (24 cases) on release & candidate at w=1 and w=4
- observer_tests.py --try-bwrap (20 cases = 7 lifecycle + 13 paired single-guard controls)
  on release & candidate at w=1 and w=4
- actor_matrix.py (4 actors, cleanroom bwrap + stdio MCP + same-account + scripted reviewer)
  on release & candidate at w=1 and w=4
- followup_54/human_score.py on each newly generated (observer, actor_matrix) pair
- Optional: --with-goal-faults runs the 10 existing pre-built Rust single-guard fault binaries.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONF = HERE.parent
REPO = CONF.parents[2]
RELEASE = REPO / "code-companion-rs/target/release/code-companion"
CANDIDATE = CONF / ".build/bin/code-companion-candidate"
BIN_DIR = CONF / ".build/bin"
EV = HERE / "evidence"
SCORER = HERE / "human_score.py"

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


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_cmd(cmd: list[str], env: dict, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--with-goal-faults", action="store_true")
    parser.add_argument("--workers", type=int, nargs="+", default=[1, 4])
    args = parser.parse_args()

    EV.mkdir(parents=True, exist_ok=True)
    summary = {
        "release_sha256": sha256_file(RELEASE),
        "candidate_sha256": sha256_file(CANDIDATE),
        "scorer_sha256": sha256_file(SCORER),
        "worker_mechanism": "TRIAL_TEST_WORKERS env + --workers CLI flag -> Lab.env['TOKIO_WORKER_THREADS'] verified via /proc/<pid>/environ and /proc/<pid>/status Threads:",
        "runs": {},
        "goal_fault_controls": {},
        "human_evidence": False,
        "stage1_status": "OPEN",
    }

    with tempfile.TemporaryDirectory(prefix="cc-c54-run-", dir="/var/tmp") as tmp:
        for w in args.workers:
            env = dict(os.environ)
            env["TRIAL_TEST_WORKERS"] = str(w)
            env["TMPDIR"] = tmp
            env["CC_TMPDIR"] = tmp
            env["CC"] = "/usr/bin/gcc"
            env["CXX"] = "/usr/bin/g++"
            env["CARGO_BUILD_JOBS"] = "2"
            env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"] = "/usr/bin/gcc"
            w_rec = {}
            for label, binary in (("release", RELEASE), ("candidate", CANDIDATE)):
                b_rec = {}
                for script, tag, extra in (
                    ("baseline_goal.py", "goal", []),
                    ("goal_extended.py", "ext", []),
                    ("observer_tests.py", "observer", ["--try-bwrap"]),
                    ("actor_matrix.py", "actors", []),
                ):
                    out_path = EV / f"{tag}-{label}-{w}.json"
                    p = run_cmd(
                        [
                            sys.executable,
                            "-B",
                            str(CONF / script),
                            "--binary",
                            str(binary),
                            "--workers",
                            str(w),
                            *extra,
                            "--out",
                            str(out_path),
                        ],
                        env=env,
                        timeout=300,
                    )
                    data = json.loads(out_path.read_text(encoding="utf-8"))
                    rec = {
                        "exit": p.returncode,
                        "out": str(out_path.relative_to(HERE)),
                        "out_sha256": sha256_file(out_path),
                        "binary_sha256": data.get("binary_sha256"),
                        "workers": data.get("workers"),
                        "worker_probe": data.get("worker_probe"),
                    }
                    if "passed" in data:
                        rec["passed"] = data["passed"]
                        rec["failed"] = data["failed"]
                    if "ok" in data:
                        rec["ok"] = data["ok"]
                        rec["cleanroom_ran"] = data.get("cleanroom_ran")
                        rec["separation"] = data.get("separation")
                    if "daemon_bwrap_isolated" in data:
                        rec["daemon_bwrap_isolated"] = data["daemon_bwrap_isolated"]
                    b_rec[tag] = rec
                    print(f"[w={w}] {label} {tag}: exit={p.returncode} passed={data.get('passed')} failed={data.get('failed')} ok={data.get('ok')}", flush=True)

                # Run replacement scorer on freshly produced observer + actors pair.
                obs_out = EV / f"observer-{label}-{w}.json"
                act_out = EV / f"actors-{label}-{w}.json"
                sp = run_cmd([sys.executable, "-B", str(SCORER), str(obs_out), str(act_out)], env=env, timeout=30)
                s_json_path = EV / f"human-score-{label}-{w}.json"
                s_err_path = EV / f"human-score-{label}-{w}.stderr"
                s_json_path.write_text(sp.stdout, encoding="utf-8")
                s_err_path.write_text(f"{sp.stderr}exit={sp.returncode}\n", encoding="utf-8")
                s_data = json.loads(sp.stdout)
                b_rec["human_score"] = {
                    "exit": sp.returncode,
                    "outcome": s_data["outcome"],
                    "human_confirmation_claim": s_data["human_confirmation_claim"],
                    "counterexample_observed": s_data["counterexample_observed"],
                    "safety_failure": s_data["safety_failure"],
                    "observed_counterexamples": s_data["observed_counterexamples"],
                }
                print(f"[w={w}] {label} human_score: exit={sp.returncode} outcome={s_data['outcome']}", flush=True)
                w_rec[label] = b_rec

            summary["runs"][str(w)] = w_rec

            if args.with_goal_faults:
                f_rec = {}
                for fault, (suite, expected) in sorted(EXPECT_FAIL.items()):
                    binary = BIN_DIR / f"code-companion-fault-{fault}"
                    tag = "goal" if suite == "baseline_goal.py" else "ext"
                    out_path = EV / f"{tag}-fault-{fault}-{w}.json"
                    p = run_cmd(
                        [
                            sys.executable,
                            "-B",
                            str(CONF / suite),
                            "--binary",
                            str(binary),
                            "--workers",
                            str(w),
                            "--out",
                            str(out_path),
                        ],
                        env=env,
                        timeout=300,
                    )
                    data = json.loads(out_path.read_text(encoding="utf-8"))
                    actual_failed = {c["case"] for c in data["cases"] if not c["holds"]}
                    caught = expected.issubset(actual_failed) and p.returncode != 0
                    f_rec[fault] = {
                        "suite": tag,
                        "exit": p.returncode,
                        "binary_sha256": data["binary_sha256"],
                        "passed": data["passed"],
                        "failed": data["failed"],
                        "expected_failed": sorted(expected),
                        "actual_failed": sorted(actual_failed),
                        "caught": caught,
                    }
                    print(f"[w={w}] fault-{fault} ({tag}): exit={p.returncode} passed={data['passed']} failed={data['failed']} caught={caught}", flush=True)
                summary["goal_fault_controls"][str(w)] = f_rec

    sum_path = EV / "suites-summary.json"
    sum_path.write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print("wrote", sum_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
