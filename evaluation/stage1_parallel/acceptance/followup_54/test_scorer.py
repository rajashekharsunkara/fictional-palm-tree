"""Synthetic tests, single-observation perturbation, and isolated disabled-guard
adverse controls for score_acceptance.py at both workers=1 and workers=4.

Verifies every frozen decision rule fails when its guard is disabled in isolation
and passes when restored. Zero network or external side effects.
"""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from score_acceptance import (  # noqa: E402
    load_spec,
    resolve_combined_integration,
    score_target,
)


def make_synthetic_passing_report(
    spec: dict[str, Any],
    spec_sha: str,
    *,
    binary_sha: str,
    build_inputs_sha: str,
    workers: int,
    platform: str = "linux-x86_64",
    execution_env: str = "host",
    run_mode: str = "local",
) -> dict[str, Any]:
    checks = []
    for cid in [*spec["original_check_ids"], *spec["diagnostic_check_ids"]]:
        details: dict[str, Any] = {}
        if cid == "e2e_provider_plain_folder":
            details["plain_folder_verify_provider_present"] = True
        checks.append(
            {
                "check_id": cid,
                "status": "pass",
                "error": None,
                "details": details,
                "unreached_assertions": [],
            }
        )
    return {
        "schema": 2,
        "frozen_spec_sha256": spec_sha,
        "binary_sha256": binary_sha,
        "build_inputs_sha256": build_inputs_sha,
        "workers": workers,
        "platform": platform,
        "execution_env": execution_env,
        "run_mode": run_mode,
        "run_complete": True,
        "interrupted": False,
        "checks": checks,
    }


def make_synthetic_fp(
    *,
    binary_sha: str,
    workers: int,
    platform: str = "linux-x86_64",
    execution_env: str = "host",
    run_mode: str = "local",
) -> list[dict[str, Any]]:
    out = []
    for name, count in (("plain_folder", 10), ("dirty_git", 25), ("rollover_snapshots", 10)):
        out.append(
            {
                "suite": name,
                "binary_sha256": binary_sha,
                "workers": workers,
                "platform": platform,
                "execution_env": execution_env,
                "run_mode": run_mode,
                "run_complete": True,
                "interrupted": False,
                "cases": [{"id": f"{name}_{i}", "passed": True} for i in range(count)],
            }
        )
    return out


def status_map(scored: dict[str, Any]) -> dict[str, str]:
    return {r["requirement_id"]: r["status"] for r in scored["requirements"]}


def run_controls_for_worker(spec: dict[str, Any], spec_sha: str, workers: int) -> dict[str, Any]:
    bin_sha = "a" * 64
    stale_bin = "b" * 64
    inputs_sha = "c" * 64
    stale_inputs = "d" * 64
    target = {
        "binary_name": "synthetic",
        "binary_sha256": bin_sha,
        "target_role": "combined",
        "build_inputs_sha256": inputs_sha,
        "workers": workers,
        "platform": "linux-x86_64",
        "execution_env": "host",
        "run_mode": "local",
    }
    good_rep = make_synthetic_passing_report(
        spec, spec_sha, binary_sha=bin_sha, build_inputs_sha=inputs_sha, workers=workers
    )
    good_fp = make_synthetic_fp(binary_sha=bin_sha, workers=workers)

    def eval_rule(name: str, reps: list[dict[str, Any]], fp: list[dict[str, Any]], guard: str, expect_rid: str, expected_restored: str) -> dict[str, Any]:
        restored = score_target(spec, spec_sha, target, reps, fp)
        disabled = score_target(spec, spec_sha, target, reps, fp, disabled_guards=frozenset({guard}))
        r_st = status_map(restored)[expect_rid]
        d_st = status_map(disabled)[expect_rid]
        # Control sensitivity: restored gives expected_restored, disabled gives DIFFERENT verdict!
        ok = (r_st == expected_restored) and (d_st != expected_restored)
        return {
            "rule": name,
            "disabled_guard": guard,
            "requirement_id": expect_rid,
            "restored_status": r_st,
            "disabled_status": d_st,
            "expected_restored": expected_restored,
            "sensitivity_ok": ok,
        }

    cases: list[dict[str, Any]] = []

    # 1. Stale / mismatched binary SHA-256
    stale_bin_rep = copy.deepcopy(good_rep)
    stale_bin_rep["binary_sha256"] = stale_bin
    cases.append(eval_rule("stale_binary_sha256", [stale_bin_rep], good_fp, "binary_hash", "S1-OBS-01", "unverified"))

    # 2. Stale / mismatched build_inputs SHA-256
    stale_in_rep = copy.deepcopy(good_rep)
    stale_in_rep["build_inputs_sha256"] = stale_inputs
    cases.append(eval_rule("stale_build_inputs_sha256", [stale_in_rep], good_fp, "build_inputs_hash", "S1-OBS-01", "unverified"))

    # 3. Wrong worker count
    wrong_w_rep = copy.deepcopy(good_rep)
    wrong_w_rep["workers"] = 4 if workers == 1 else 1
    cases.append(eval_rule("wrong_worker_count", [wrong_w_rep], good_fp, "worker_match", "S1-OBS-01", "unverified"))

    # 4. Stale frozen spec hash
    stale_spec_rep = copy.deepcopy(good_rep)
    stale_spec_rep["frozen_spec_sha256"] = "0" * 64
    cases.append(eval_rule("stale_spec_hash", [stale_spec_rep], good_fp, "spec_hash", "S1-OBS-01", "unverified"))

    # 5. Host vs guest / platform mismatch
    guest_rep = copy.deepcopy(good_rep)
    guest_rep["execution_env"] = "guest"
    cases.append(eval_rule("host_vs_guest_mismatch", [guest_rep], good_fp, "platform_env_match", "S1-OBS-01", "unverified"))

    # 6. Interrupted / incomplete report
    interrupted_rep = copy.deepcopy(good_rep)
    interrupted_rep["run_complete"] = False
    interrupted_rep["interrupted"] = True
    cases.append(eval_rule("interrupted_run", [interrupted_rep], good_fp, "interrupted", "S1-OBS-01", "unverified"))

    # 7. Duplicated contradictory report (first fail, second pass)
    dup_fail = copy.deepcopy(good_rep)
    dup_pass = copy.deepcopy(good_rep)
    for c in dup_fail["checks"]:
        if c["check_id"] == "e2e_lifecycle_ordinary_observation":
            c["status"] = "fail"
            c["error"] = "injected synthetic contradiction"
    cases.append(eval_rule("duplicate_contradictory", [dup_fail, dup_pass], good_fp, "duplicate_conflict", "S1-OBS-01", "unverified"))

    # 8. Missing observation stays unverified (not hardcoded fail!)
    cases.append(eval_rule("missing_observation_unverified", [], [], "missing_unverified", "S1-CONC-01", "unverified"))

    # 9. Early stop with unreached downstream assertions stays unverified
    unreached_rep = copy.deepcopy(good_rep)
    for c in unreached_rep["checks"]:
        if c["check_id"] == "e2e_provider_selected_excluded_and_nested_git":
            c["unreached_assertions"] = ["nested_repositories_meta", "dist_omitted_in_baseline"]
    cases.append(eval_rule("unreached_assertions", [unreached_rep], good_fp, "subchecks_reached", "S1-PROV-03", "unverified"))

    # 10. Identical duplicates are deduplicated cleanly with a warning (still pass)
    dup_same = copy.deepcopy(good_rep)
    dup_res = score_target(spec, spec_sha, target, [good_rep, dup_same], good_fp)
    dup_dedup_ok = (
        status_map(dup_res)["S1-OBS-01"] == "pass"
        and any("identical duplicate deduplicated" in w for w in dup_res["warnings"])
    )

    # 11. Single-observation perturbation proofs (ONLY directly bound rows change!)
    base_scored = score_target(spec, spec_sha, target, [good_rep], good_fp)
    base_map = status_map(base_scored)

    # Perturbation A: flip e2e_privacy_permission_error_injection pass -> fail
    p_a_rep = copy.deepcopy(good_rep)
    for c in p_a_rep["checks"]:
        if c["check_id"] == "e2e_privacy_permission_error_injection":
            c["status"] = "fail"
            c["error"] = "synthetic EPERM"
    p_a_map = status_map(score_target(spec, spec_sha, target, [p_a_rep], good_fp))
    diff_a = sorted(k for k in base_map if base_map[k] != p_a_map[k])

    # Perturbation B: flip plain_folder_verify_provider_present True -> False (ONLY S1-PROV-02 changes)
    p_b_rep = copy.deepcopy(good_rep)
    for c in p_b_rep["checks"]:
        if c["check_id"] == "e2e_provider_plain_folder":
            c["details"]["plain_folder_verify_provider_present"] = False
    p_b_map = status_map(score_target(spec, spec_sha, target, [p_b_rep], good_fp))
    diff_b = sorted(k for k in base_map if base_map[k] != p_b_map[k])

    # Perturbation C: delete e2e_lifecycle_ordinary_observation (ONLY S1-OBS-01 becomes unverified)
    p_c_rep = copy.deepcopy(good_rep)
    p_c_rep["checks"] = [c for c in p_c_rep["checks"] if c["check_id"] != "e2e_lifecycle_ordinary_observation"]
    p_c_map = status_map(score_target(spec, spec_sha, target, [p_c_rep], good_fp))
    diff_c = sorted(k for k in base_map if base_map[k] != p_c_map[k])

    # Perturbation D: drop one folder_providers suite (ONLY S1-PROV-01 becomes unverified)
    p_d_fp = [s for s in good_fp if s["suite"] != "rollover_snapshots"]
    p_d_map = status_map(score_target(spec, spec_sha, target, [good_rep], p_d_fp))
    diff_d = sorted(k for k in base_map if base_map[k] != p_d_map[k])

    # Zero-evidence check: ALL 25 rows MUST be unverified!
    zero_res = score_target(spec, spec_sha, target, [], [])
    zero_all_unverified = all(r["status"] == "unverified" for r in zero_res["requirements"])

    # Combined integration check: S1-INT-01 resolves dynamically
    pair_ok = {
        1: score_target(spec, spec_sha, {**target, "workers": 1}, [make_synthetic_passing_report(spec, spec_sha, binary_sha=bin_sha, build_inputs_sha=inputs_sha, workers=1)], make_synthetic_fp(binary_sha=bin_sha, workers=1)),
        4: score_target(spec, spec_sha, {**target, "workers": 4}, [make_synthetic_passing_report(spec, spec_sha, binary_sha=bin_sha, build_inputs_sha=inputs_sha, workers=4)], make_synthetic_fp(binary_sha=bin_sha, workers=4)),
    }
    resolve_combined_integration(pair_ok, "combined")
    int_stays_unverified_with_missing_ext = (
        status_map(pair_ok[1])["S1-INT-01"] == "unverified"
        and status_map(pair_ok[4])["S1-INT-01"] == "unverified"
    )

    perturbations = {
        "flip_privacy_fail": {"changed_ids": diff_a, "new_status": p_a_map["S1-PRIV-01"], "ok": diff_a == ["S1-PRIV-01"] and p_a_map["S1-PRIV-01"] == "fail"},
        "flip_plain_provider_false": {"changed_ids": diff_b, "new_status": p_b_map["S1-PROV-02"], "ok": diff_b == ["S1-PROV-02"] and p_b_map["S1-PROV-02"] == "fail"},
        "remove_ordinary_obs": {"changed_ids": diff_c, "new_status": p_c_map["S1-OBS-01"], "ok": diff_c == ["S1-OBS-01"] and p_c_map["S1-OBS-01"] == "unverified"},
        "drop_fp_rollover": {"changed_ids": diff_d, "new_status": p_d_map["S1-PROV-01"], "ok": diff_d == ["S1-PROV-01"] and p_d_map["S1-PROV-01"] == "unverified"},
    }

    all_ok = (
        all(c["sensitivity_ok"] for c in cases)
        and dup_dedup_ok
        and all(p["ok"] for p in perturbations.values())
        and zero_all_unverified
        and int_stays_unverified_with_missing_ext
    )
    return {
        "workers": workers,
        "all_passed": all_ok,
        "rule_controls": cases,
        "identical_duplicate_deduplicated": dup_dedup_ok,
        "zero_evidence_all_25_unverified": zero_all_unverified,
        "s1_int_01_stays_unverified_when_external_missing": int_stays_unverified_with_missing_ext,
        "perturbations": perturbations,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Test score_acceptance.py rules, controls, and perturbations")
    ap.add_argument("--spec", default=str(HERE / "frozen_spec_v2.json"))
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    spec, spec_sha = load_spec(Path(args.spec))
    report = {
        "schema": 2,
        "frozen_spec_sha256": spec_sha,
        "1w": run_controls_for_worker(spec, spec_sha, 1),
        "4w": run_controls_for_worker(spec, spec_sha, 4),
    }
    report["all_passed"] = report["1w"]["all_passed"] and report["4w"]["all_passed"]
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for w in ("1w", "4w"):
        r = report[w]
        print(
            f"[scorer {w}] all_passed={r['all_passed']} "
            f"controls={sum(1 for c in r['rule_controls'] if c['sensitivity_ok'])}/{len(r['rule_controls'])} "
            f"perturb={sum(1 for p in r['perturbations'].values() if p['ok'])}/{len(r['perturbations'])} "
            f"zero_unverified={r['zero_evidence_all_25_unverified']}"
        )
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
