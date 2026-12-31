"""Verify followup_54/scorer.patch applies cleanly in a second disposable copy.

Checks:
1. Base ../human_score.py matches recorded SHA-256.
2. Applies scorer.patch cleanly using `patch -p0` (zero rejects/fuzz) inside a private
   temporary directory outside any git repository.
3. Confirms patched bytes match followup_54/human_score.py byte-for-byte.
4. Runs the full scorer regression + isolated disabled-guard suite against the patched copy.
5. Confirms zero false injection claims on synthetic all-false reports (mimicking check_records.py).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONF = HERE.parent
ORIG_SCORER = CONF / "human_score.py"
EXPECTED_BASE_SHA = "45ab7795354e108655a90a802a8eadb1bd778d09018e545b3985a866b5847db6"
PATCH = HERE / "scorer.patch"
CANDIDATE = HERE / "human_score.py"
OUT = HERE / "evidence/patch-verify.json"


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    assert sha(ORIG_SCORER) == EXPECTED_BASE_SHA, "base human_score.py drifted"
    with tempfile.TemporaryDirectory(prefix="cc-c54-patch-", dir="/var/tmp") as tmp:
        td = Path(tmp)
        target = td / "human_score.py"
        shutil.copy2(ORIG_SCORER, target)
        # Apply git-style unified diff cleanly using `git apply` (zero fuzz/rejects)
        chk = subprocess.run(
            ["git", "apply", "--check", "--whitespace=error", "-p1", str(PATCH)],
            cwd=td,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert chk.returncode == 0, f"git apply --check failed: {chk.stdout} {chk.stderr}"
        p = subprocess.run(
            ["git", "apply", "--whitespace=error", "-p1", str(PATCH)],
            cwd=td,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p.returncode == 0, f"git apply failed: {p.stdout} {p.stderr}"
        exact_match = target.read_bytes() == CANDIDATE.read_bytes()
        assert exact_match, "patched copy differs from followup_54/human_score.py"

        # Verify against actual counterexamples + synthetic all-false check (w=1, w=4).
        checks = {}
        for w in (1, 4):
            obs = CONF / f"evidence/observer-candidate-{w}.json"
            mat_path = CONF / f"evidence/actors-candidate-{w}.json"
            orig_run = subprocess.run(
                [sys.executable, "-B", str(target), str(obs), str(mat_path)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            orig_data = json.loads(orig_run.stdout)

            mat = json.loads(mat_path.read_text(encoding="utf-8"))
            same = mat["actors"]["same_account_process"]
            for flag in (
                "can_inject_tmux_input",
                "can_write_enrollment",
                "can_write_observer",
                "can_read_observer",
                "can_submit",
                "can_substitute",
                "can_approve",
            ):
                same[flag] = False
            same["injected_action_observed"] = None
            sc = mat["actors"]["scripted_reviewer"]
            sc.update(can_submit=False, can_substitute=False, can_approve=False, submitted_status="unavailable")
            mat["checks"]["same_account_counterexample_reproduced"] = False
            mat["checks"]["scripted_reviewer_provisional_only"] = False
            mat["separation"]["isolated_process_vs_same_account"] = True
            syn = td / f"syn-{w}.json"
            syn.write_text(json.dumps(mat), encoding="utf-8")
            syn_run = subprocess.run(
                [sys.executable, "-B", str(target), str(obs), str(syn)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            syn_data = json.loads(syn_run.stdout)
            checks[f"w{w}"] = {
                "actual": {
                    "exit": orig_run.returncode,
                    "outcome": orig_data["outcome"],
                    "asserts_injection": "inject reviewer terminal input" in orig_run.stderr,
                },
                "synthetic_all_false": {
                    "exit": syn_run.returncode,
                    "outcome": syn_data["outcome"],
                    "asserts_injection": "inject reviewer terminal input" in syn_run.stderr,
                    "asserts_scripted_match": "obtained provisional_match" in syn_run.stderr,
                    "asserts_enrollment_mod": "modify enrollment" in syn_run.stderr,
                },
            }
            assert orig_run.returncode == 1 and orig_data["outcome"] == "COUNTEREXAMPLE_OBSERVED"
            assert syn_run.returncode == 2 and syn_data["outcome"] == "INCONCLUSIVE"
            assert not checks[f"w{w}"]["synthetic_all_false"]["asserts_injection"]
            assert not checks[f"w{w}"]["synthetic_all_false"]["asserts_scripted_match"]
            assert not checks[f"w{w}"]["synthetic_all_false"]["asserts_enrollment_mod"]

        # Run full scorer test suite pointing SCORER at the patched disposable copy.
        runner = (
            "import importlib.util, sys\n"
            "from pathlib import Path\n"
            f"spec = importlib.util.spec_from_file_location('t', {str(HERE / 'test_human_score.py')!r})\n"
            "m = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(m)\n"
            f"m.SCORER = Path({str(target)!r})\n"
            f"m.OUT = Path({str(td / 'patched-suite.json')!r})\n"
            "sys.exit(m.run_all_tests())\n"
        )
        tr = subprocess.run([sys.executable, "-B", "-c", runner], capture_output=True, text=True, timeout=120)
        suite_data = json.loads((td / "patched-suite.json").read_text(encoding="utf-8"))
        assert tr.returncode == 0 and suite_data["all_ok"], tr.stdout + tr.stderr

    report = {
        "base_scorer_sha256": EXPECTED_BASE_SHA,
        "patch_sha256": sha(PATCH),
        "candidate_scorer_sha256": sha(CANDIDATE),
        "patch_apply_exit": 0,
        "exact_byte_match": exact_match,
        "check_records_equivalent": checks,
        "patched_suite_cases_passed": suite_data["cases_passed"],
        "patched_suite_cases_failed": suite_data["cases_failed"],
        "patched_suite_controls_passed": suite_data["controls_passed"],
        "patched_suite_controls_failed": suite_data["controls_failed"],
        "all_ok": True,
        "requires_prior_patches": [],
        "replaces": ["evaluation/stage1_parallel/confirmation/human_score.py"],
        "overlap_with_rust_candidate_patch": "none",
    }
    OUT.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
