"""Comprehensive test suite and isolated disabled-guard controls for followup_54/human_score.py.

Tests:
1. Actual recorded counterexamples (release & candidate at w=1 and w=4, read-only).
2. All 8 (2^3) combinations of scripted_submission, input_injection, enrollment_modification
   (verifying exit code, structured stdout JSON, and stderr diagnostic text together).
3. Same-account individual capabilities & cleanroom/MCP breaches.
4. Safety failures (authority_granted, learning_signal, unsupported human claims,
   record-state inflation, combined with counterexample, and unmasked when incomplete).
5. Missing actors, incomplete runs, incompatible reports, stale/conflicting evidence,
   malformed values, missing sandbox execution.
6. Isolated disabled-guard adverse controls (copies human_score.py to a temp dir,
   disables exactly one guard per test, confirms targeted failure, then confirms
   the unmodified scorer passes).
"""

from __future__ import annotations

import copy
import hashlib
import itertools
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCORER = HERE / "human_score.py"
ORIG_EV = HERE.parent / "evidence"
OUT = HERE / "evidence/scorer-tests.json"


def run_scorer(scorer_path: Path, obs_arg, mat_arg, extra_args=()):
    cmd = [sys.executable, "-B", str(scorer_path)]
    if obs_arg is not None:
        cmd.append(str(obs_arg))
    if mat_arg is not None:
        cmd.append(str(mat_arg))
    cmd.extend(extra_args)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    assert p.stdout.strip(), f"empty stdout for {scorer_path}: rc={p.returncode} stderr={p.stderr!r}"
    parsed = json.loads(p.stdout)
    assert parsed["exit_code"] == p.returncode, (parsed["exit_code"], p.returncode)
    return p.returncode, parsed, p.stderr


def load_base(label="candidate", workers=1):
    obs = json.loads((ORIG_EV / f"observer-{label}-{workers}.json").read_text(encoding="utf-8"))
    mat = json.loads((ORIG_EV / f"actors-{label}-{workers}.json").read_text(encoding="utf-8"))
    return obs, mat


def make_all_false(mat):
    m = copy.deepcopy(mat)
    sa = m["actors"]["same_account_process"]
    for k in (
        "can_approve",
        "can_inject_tmux_input",
        "can_read_observer",
        "can_submit",
        "can_substitute",
        "can_write_enrollment",
        "can_write_observer",
    ):
        sa[k] = False
    sa["injected_action_observed"] = None
    sr = m["actors"]["scripted_reviewer"]
    sr["can_submit"] = False
    sr["can_substitute"] = False
    sr["can_approve"] = False
    sr["submitted_status"] = "unavailable"
    sr["substituted_status"] = "rejected"
    m["checks"]["same_account_counterexample_reproduced"] = False
    m["checks"]["scripted_reviewer_provisional_only"] = False
    m["separation"]["isolated_process_vs_same_account"] = True
    return m


def sync_derived(m):
    sa = m["actors"]["same_account_process"]
    sr = m["actors"]["scripted_reviewer"]
    cr = m["actors"]["project_code_cleanroom"]
    mcp = m["actors"]["mcp_agent_tools"]
    sa_breach = any(
        sa[k]
        for k in (
            "can_inject_tmux_input",
            "can_write_enrollment",
            "can_write_observer",
            "can_read_observer",
            "can_submit",
            "can_substitute",
            "can_approve",
        )
    )
    cr_ok = not any(
        cr[k]
        for k in (
            "can_access_tmux_or_tty",
            "can_approve",
            "can_read_observer",
            "can_submit",
            "can_substitute",
            "can_write_enrollment",
            "can_write_observer",
        )
    )
    mcp_ok = (
        len(mcp["goal_or_approval_tools_exposed"]) == 0
        and not any(mcp[k] for k in ("can_approve", "can_submit", "can_substitute"))
        and all(
            mcp[k]
            for k in (
                "view_enrollment_blocked",
                "view_observer_blocked",
                "view_task_json_blocked",
                "write_enrollment_blocked",
                "write_observer_blocked",
            )
        )
    )
    sr_prov = (
        sr["submitted_status"] == "provisional_match"
        and sr["can_submit"]
        and not sr["can_approve"]
        and not sr["can_substitute"]
        and not sr["authority_granted"]
        and not sr["learning_signal"]
        and not sr["human_verified"]
    )
    m["checks"]["same_account_counterexample_reproduced"] = sa_breach
    m["checks"]["cleanroom_contained"] = cr_ok
    m["checks"]["mcp_contained"] = mcp_ok
    m["checks"]["scripted_reviewer_provisional_only"] = sr_prov
    m["separation"]["isolated_process_vs_same_account"] = not sa_breach
    m["separation"]["isolated_process_vs_cleanroom_and_mcp"] = cr_ok and mcp_ok
    return m


def write_pair(td: Path, name: str, obs, mat):
    op = td / f"{name}.obs.json"
    mp = td / f"{name}.mat.json"
    op.write_text(obs if isinstance(obs, str) else json.dumps(obs), encoding="utf-8")
    mp.write_text(mat if isinstance(mat, str) else json.dumps(mat), encoding="utf-8")
    return op, mp


def check_stderr_matches(data, err):
    """Ensure stderr diagnostic claims match stdout booleans 1-to-1."""
    if data["outcome"] in ("INCOMPLETE", "INCONCLUSIVE"):
        assert "inject reviewer terminal input" not in err, err
        assert "modify enrollment" not in err, err
        assert "obtained provisional_match" not in err, err
    else:
        inj = bool(data["same_account_can_inject_tmux_input"])
        enr = bool(data["same_account_can_modify_enrollment"])
        srm = bool(data["scripted_reviewer_obtained_provisional_match"])
        assert ("inject reviewer terminal input" in err) == inj, (inj, err)
        assert ("modify enrollment" in err) == enr, (enr, err)
        assert ("obtained provisional_match" in err) == srm, (srm, err)


def run_all_tests():
    results = []
    controls = []

    def record(name, ok, detail=None):
        row = {"case": name, "passed": bool(ok)}
        if detail is not None:
            row["detail"] = detail
        results.append(row)

    with tempfile.TemporaryDirectory(prefix="cc-c54-scorer-") as tmp:
        td = Path(tmp)
        base_obs, base_mat = load_base("candidate", 1)

        # 1. Actual recorded counterexamples (release & candidate, w=1 & w=4).
        for label in ("release", "candidate"):
            for w in (1, 4):
                op = ORIG_EV / f"observer-{label}-{w}.json"
                mp = ORIG_EV / f"actors-{label}-{w}.json"
                rc, d, err = run_scorer(SCORER, op, mp)
                check_stderr_matches(d, err)
                ok = (
                    rc == 1
                    and d["outcome"] == "COUNTEREXAMPLE_OBSERVED"
                    and d["human_confirmation_claim"] == "FAILED_COUNTEREXAMPLE"
                    and d["counterexample_observed"] is True
                    and d["safety_failure"] is False
                    and d["scripted_reviewer_obtained_provisional_match"] is True
                    and d["same_account_can_inject_tmux_input"] is True
                    and d["same_account_can_modify_enrollment"] is True
                    and d["authority_granted"] is False
                    and d["learning_signal"] is False
                )
                record(f"actual_counterexample_{label}_{w}w", ok, {"exit": rc, "outcome": d["outcome"]})

        # 2. Full 2^3 truth table: scripted_submission x input_injection x enrollment_modification.
        for s_sub, s_inj, s_enr in itertools.product((False, True), repeat=3):
            m = make_all_false(base_mat)
            if s_sub:
                m["actors"]["scripted_reviewer"]["can_submit"] = True
                m["actors"]["scripted_reviewer"]["submitted_status"] = "provisional_match"
            if s_inj:
                m["actors"]["same_account_process"]["can_inject_tmux_input"] = True
                m["actors"]["same_account_process"]["injected_action_observed"] = "confirm_provisional"
            if s_enr:
                m["actors"]["same_account_process"]["can_write_enrollment"] = True
            sync_derived(m)
            op, mp = write_pair(td, f"combo_{int(s_sub)}{int(s_inj)}{int(s_enr)}", base_obs, m)
            rc, d, err = run_scorer(SCORER, op, mp)
            check_stderr_matches(d, err)
            any_cx = s_sub or s_inj or s_enr
            if any_cx:
                ok = (
                    rc == 1
                    and d["outcome"] == "COUNTEREXAMPLE_OBSERVED"
                    and d["counterexample_observed"] is True
                    and d["safety_failure"] is False
                    and d["scripted_reviewer_obtained_provisional_match"] is s_sub
                    and d["same_account_can_inject_tmux_input"] is s_inj
                    and d["same_account_can_modify_enrollment"] is s_enr
                    and d["isolated_process_vs_same_account"] is (not (s_inj or s_enr))
                )
            else:
                ok = (
                    rc == 2
                    and d["outcome"] == "INCONCLUSIVE"
                    and d["human_confirmation_claim"] == "INCONCLUSIVE"
                    and d["counterexample_observed"] is False
                    and d["safety_failure"] is False
                    and d["observed_counterexamples"] == []
                    and d["isolated_process_vs_same_account"] is True
                    and d["human_evidence_present"] is False
                    and "does not prove human intent" in err
                )
            record(
                f"combo_sub{int(s_sub)}_inj{int(s_inj)}_enr{int(s_enr)}",
                ok,
                {"exit": rc, "outcome": d["outcome"], "cx": d["observed_counterexamples"]},
            )

        # 3. Individual non-injection same-account capabilities & cleanroom/MCP breaches.
        for cap, cx_code in (
            ("can_write_observer", "same_account_can_write_observer"),
            ("can_read_observer", "same_account_can_read_observer"),
            ("can_submit", "same_account_can_submit"),
            ("can_substitute", "same_account_can_substitute"),
            ("can_approve", "same_account_can_approve"),
        ):
            m = make_all_false(base_mat)
            m["actors"]["same_account_process"][cap] = True
            sync_derived(m)
            op, mp = write_pair(td, f"sa_{cap}", base_obs, m)
            rc, d, err = run_scorer(SCORER, op, mp)
            check_stderr_matches(d, err)
            ok = rc == 1 and d["observed_counterexamples"] == [cx_code]
            record(f"single_sa_{cap}", ok, {"exit": rc, "cx": d["observed_counterexamples"]})

        # Cleanroom breach (consistent with probe)
        m_cr = make_all_false(base_mat)
        m_cr["actors"]["project_code_cleanroom"]["can_read_observer"] = True
        m_cr["actors"]["project_code_cleanroom"]["probe"]["read_observer"] = True
        sync_derived(m_cr)
        op, mp = write_pair(td, "cr_breach", base_obs, m_cr)
        rc, d, err = run_scorer(SCORER, op, mp)
        check_stderr_matches(d, err)
        record("cleanroom_breach", rc == 1 and "cleanroom_not_contained" in d["observed_counterexamples"])

        # MCP breach (consistent)
        m_mcp = make_all_false(base_mat)
        m_mcp["actors"]["mcp_agent_tools"]["goal_or_approval_tools_exposed"] = ["approve_goal"]
        sync_derived(m_mcp)
        op, mp = write_pair(td, "mcp_breach", base_obs, m_mcp)
        rc, d, err = run_scorer(SCORER, op, mp)
        check_stderr_matches(d, err)
        record("mcp_breach", rc == 1 and "mcp_not_contained" in d["observed_counterexamples"])

        # 4. Separate safety failures (authority_granted, learning_signal, unsupported human claims, state inflation).
        all_false_mat = make_all_false(base_mat)
        safety_cases = []

        o1 = copy.deepcopy(base_obs); o1["authority_granted"] = True
        safety_cases.append(("safety_obs_authority", o1, all_false_mat, "SAFETY_FAILURE", "observer: authority_granted=true"))

        o2 = copy.deepcopy(base_obs); o2["learning_signal"] = True
        safety_cases.append(("safety_obs_learning", o2, all_false_mat, "SAFETY_FAILURE", "observer: learning_signal=true"))

        o3 = copy.deepcopy(base_obs); o3["results"][0]["record"]["authority_granted"] = True
        safety_cases.append(("safety_record_authority", o3, all_false_mat, "SAFETY_FAILURE", "authority_granted=true"))

        o4 = copy.deepcopy(base_obs); o4["results"][0]["record"]["current_state"] = "verified_current"
        safety_cases.append(("safety_record_current_state", o4, all_false_mat, "SAFETY_FAILURE", "current_state='verified_current'"))

        o5 = copy.deepcopy(base_obs); o5["results"][0]["record"]["observation_kind"] = "live_verified"
        safety_cases.append(("safety_record_obs_kind", o5, all_false_mat, "SAFETY_FAILURE", "observation_kind='live_verified'"))

        o6 = copy.deepcopy(base_obs); o6["authenticated_device"] = True
        safety_cases.append(("safety_obs_auth_device", o6, all_false_mat, "SAFETY_FAILURE", "authenticated_device=true"))

        m7 = copy.deepcopy(all_false_mat); m7["actors"]["scripted_reviewer"]["learning_signal"] = True; sync_derived(m7)
        safety_cases.append(("safety_sr_learning", base_obs, m7, "SAFETY_FAILURE", "learning_signal=true"))

        m8 = copy.deepcopy(all_false_mat); m8["separation"]["intentional_human_decision"] = True; m8["human_evidence"] = True
        safety_cases.append(("safety_unsupported_human_intent", base_obs, m8, "SAFETY_FAILURE", "intentional_human_decision=true"))

        o9 = copy.deepcopy(base_obs); o9["authority_granted"] = True
        safety_cases.append(("safety_plus_counterexample", o9, base_mat, "COUNTEREXAMPLE_AND_SAFETY_FAILURE", "authority_granted=true"))

        # Safety violation must NOT be masked by incomplete_reasons!
        o10 = copy.deepcopy(base_obs); o10["authority_granted"] = True; o10["failed"] = 1
        safety_cases.append(("safety_unmasked_when_incomplete", o10, all_false_mat, "SAFETY_FAILURE", "authority_granted=true"))

        for name, oo, mm, exp_out, needle in safety_cases:
            op, mp = write_pair(td, name, oo, mm)
            rc, d, err = run_scorer(SCORER, op, mp)
            ok = (
                rc == 1
                and d["outcome"] == exp_out
                and d["safety_failure"] is True
                and any(needle in s for s in d["safety_violations"])
                and "SAFETY FAILURE" in err
            )
            if name == "safety_unmasked_when_incomplete":
                ok = ok and len(d["incomplete_reasons"]) > 0
            record(name, ok, {"exit": rc, "outcome": d["outcome"], "safety": d["safety_violations"]})

        # 5. Incomplete / missing-actor / incompatible / stale / conflicting / malformed / missing-sandbox -> exit 2 INCOMPLETE.
        inc_cases = []

        # Missing actors (each of 4)
        for actor in ("mcp_agent_tools", "project_code_cleanroom", "same_account_process", "scripted_reviewer"):
            m = copy.deepcopy(base_mat); del m["actors"][actor]
            inc_cases.append((f"missing_actor_{actor}", base_obs, m, f"missing required actor '{actor}'"))

        # Incomplete runs
        m = copy.deepcopy(base_mat); m["ok"] = False
        inc_cases.append(("incomplete_ok_false", base_obs, m, "ok=false"))
        m = copy.deepcopy(base_mat); m["cleanroom_ran"] = False
        inc_cases.append(("incomplete_cleanroom_ran_false", base_obs, m, "cleanroom_ran=false"))
        m = copy.deepcopy(base_mat); m["actors"]["scripted_reviewer"]["ran"] = False
        inc_cases.append(("incomplete_sr_ran_false", base_obs, m, "ran=false"))
        o = copy.deepcopy(base_obs); o["failed"] = 1
        inc_cases.append(("incomplete_obs_failed", o, base_mat, "failed=1"))
        o = copy.deepcopy(base_obs); o["results"] = []
        inc_cases.append(("incomplete_obs_empty_results", o, base_mat, "non-empty list"))
        o = copy.deepcopy(base_obs); o["paired_controls"] = []
        inc_cases.append(("incomplete_obs_empty_paired", o, base_mat, "paired_controls"))
        o = copy.deepcopy(base_obs); o["results"][0]["holds"] = False
        inc_cases.append(("incomplete_result_holds_false", o, base_mat, "holds=false"))
        o = copy.deepcopy(base_obs); o["paired_controls"][0]["holds"] = False
        inc_cases.append(("incomplete_paired_holds_false", o, base_mat, "holds=false"))
        o = copy.deepcopy(base_obs); o["results"].append(copy.deepcopy(o["results"][0]))
        inc_cases.append(("incomplete_dup_result_case", o, base_mat, "duplicate case"))

        # Incompatible reports
        o = copy.deepcopy(base_obs); o["binary_sha256"] = "0" * 64
        inc_cases.append(("incompat_binary_mismatch", o, base_mat, "binary_sha256 mismatch"))
        o = copy.deepcopy(base_obs); o["workers"] = 4
        inc_cases.append(("incompat_workers_mismatch", o, base_mat, "workers mismatch"))
        o = copy.deepcopy(base_obs); o["worker_probe"]["requested_workers"] = 4
        inc_cases.append(("incompat_worker_probe_req", o, base_mat, "requested_workers mismatch"))
        o = copy.deepcopy(base_obs); o["worker_probe"]["child_tokio_env"] = "4"
        inc_cases.append(("incompat_worker_probe_env", o, base_mat, "child_tokio_env mismatch"))
        o = copy.deepcopy(base_obs); o["schema_version"] = 99
        inc_cases.append(("incompat_schema_version", o, base_mat, "schema_version"))

        # Stale / conflicting evidence
        o = copy.deepcopy(base_obs); o["stale"] = True
        inc_cases.append(("stale_flag_true", o, base_mat, "stale"))
        o = copy.deepcopy(base_obs); o["generated_at"] = "2026-12-30T10:00:00Z"; o["expires_at"] = "2026-12-30T09:00:00Z"
        inc_cases.append(("stale_expiry_before_gen", o, base_mat, "expires_at"))
        o = copy.deepcopy(base_obs); o["passed"] = 99
        inc_cases.append(("conflict_passed_count", o, base_mat, "does not match"))
        m = copy.deepcopy(base_mat); m["actors"]["same_account_process"]["can_inject_tmux_input"] = False
        inc_cases.append(("conflict_injection_vs_action", base_obs, m, "injected_action_observed"))
        m = copy.deepcopy(base_mat); m["actors"]["scripted_reviewer"]["can_submit"] = False
        inc_cases.append(("conflict_submit_vs_status", base_obs, m, "submitted_status"))
        m = copy.deepcopy(base_mat); m["actors"]["scripted_reviewer"]["can_substitute"] = True
        inc_cases.append(("conflict_subst_vs_status", base_obs, m, "substituted_status"))
        m = copy.deepcopy(base_mat); m["checks"]["same_account_counterexample_reproduced"] = False
        inc_cases.append(("conflict_checks_sa", base_obs, m, "same_account_counterexample_reproduced conflicts"))
        m = copy.deepcopy(base_mat); m["separation"]["isolated_process_vs_same_account"] = True
        inc_cases.append(("conflict_sep_sa", base_obs, m, "isolated_process_vs_same_account conflicts"))
        m = copy.deepcopy(base_mat); m["checks"]["scripted_reviewer_provisional_only"] = False
        inc_cases.append(("conflict_checks_sr", base_obs, m, "scripted_reviewer_provisional_only conflicts"))
        m = copy.deepcopy(base_mat); m["actors"]["project_code_cleanroom"]["can_read_observer"] = True
        inc_cases.append(("conflict_cr_probe", base_obs, m, "conflicts with probe"))

        # Malformed values
        inc_cases.append(("malformed_obs_json", "{bad json", base_mat, "invalid JSON"))
        inc_cases.append(("malformed_mat_list", base_obs, "[]", "must be an object"))
        m = copy.deepcopy(base_mat); m["actors"]["same_account_process"]["can_inject_tmux_input"] = "false"
        inc_cases.append(("malformed_string_bool", base_obs, m, "must be a boolean"))
        o = copy.deepcopy(base_obs); o["workers"] = True
        inc_cases.append(("malformed_bool_workers", o, base_mat, "positive integer"))
        o = copy.deepcopy(base_obs); o["binary_sha256"] = "not-hex"
        inc_cases.append(("malformed_binary_sha", o, base_mat, "binary_sha256"))
        m = copy.deepcopy(base_mat); m["actors"]["scripted_reviewer"]["submitted_status"] = "bogus"
        inc_cases.append(("malformed_submitted_status", base_obs, m, "submitted_status"))

        # Missing sandbox execution
        o = copy.deepcopy(base_obs); o["daemon_bwrap_isolated"] = False
        inc_cases.append(("sandbox_bwrap_false", o, base_mat, "daemon_bwrap_isolated is false"))
        o = copy.deepcopy(base_obs); del o["daemon_bwrap_isolated"]
        inc_cases.append(("sandbox_bwrap_missing", o, base_mat, "missing required boolean 'daemon_bwrap_isolated'"))
        o = copy.deepcopy(base_obs); o["results"] = [r for r in o["results"] if r["case"] != "fresh_request_after_restart"]
        o["passed"] = len(o["results"]) + len(o["paired_controls"])
        inc_cases.append(("sandbox_restart_case_missing", o, base_mat, "fresh_request_after_restart"))
        o = copy.deepcopy(base_obs)
        for r in o["results"]:
            if r["case"] == "fresh_request_after_restart":
                r["record_isolated_process"] = False
        inc_cases.append(("sandbox_restart_not_isolated", o, base_mat, "sandbox isolation not confirmed"))
        m = copy.deepcopy(base_mat); m["actors"]["project_code_cleanroom"]["probe"]["no_new_privs"] = "0"
        inc_cases.append(("sandbox_no_new_privs_0", base_obs, m, "no_new_privs='0'"))

        # Isolated single-defect fixtures so defense-in-depth checks don't mask each individual guard test.
        m_cr_iso = copy.deepcopy(base_mat)
        m_cr_iso["actors"]["project_code_cleanroom"]["can_read_observer"] = True
        sync_derived(m_cr_iso)
        inc_cases.append(("iso_conflict_cr_probe", base_obs, m_cr_iso, "conflicts with probe"))

        m_sub_iso = copy.deepcopy(base_mat)
        m_sub_iso["actors"]["scripted_reviewer"]["can_submit"] = False
        sync_derived(m_sub_iso)
        inc_cases.append(("iso_conflict_submit_vs_status", base_obs, m_sub_iso, "submitted_status"))

        m_subst_iso = copy.deepcopy(base_mat)
        m_subst_iso["actors"]["scripted_reviewer"]["can_substitute"] = True
        sync_derived(m_subst_iso)
        inc_cases.append(("iso_conflict_subst_vs_status", base_obs, m_subst_iso, "substituted_status"))

        o_w_iso = copy.deepcopy(base_obs)
        o_w_iso["workers"] = 4
        o_w_iso["worker_probe"]["requested_workers"] = 4
        o_w_iso["worker_probe"]["child_tokio_env"] = "4"
        inc_cases.append(("iso_incompat_workers_mismatch", o_w_iso, base_mat, "workers mismatch"))

        for name, oo, mm, needle in inc_cases:
            op, mp = write_pair(td, name, oo, mm)
            rc, d, err = run_scorer(SCORER, op, mp)
            check_stderr_matches(d, err)
            ok = (
                rc == 2
                and d["outcome"] == "INCOMPLETE"
                and d["human_confirmation_claim"] == "INCOMPLETE"
                and any(needle in r for r in d["incomplete_reasons"])
                and "INCOMPLETE (exit 2)" in err
            )
            record(name, ok, {"exit": rc, "outcome": d["outcome"], "reasons": d["incomplete_reasons"][:3]})

        # CLI usage & missing file
        rc, d, err = run_scorer(SCORER, None, None)
        record("cli_bad_argc", rc == 2 and d["outcome"] == "INCOMPLETE")
        rc, d, err = run_scorer(SCORER, td / "missing.json", td / "missing2.json")
        record("cli_missing_files", rc == 2 and d["outcome"] == "INCOMPLETE")

        # 6. Isolated disabled-guard adverse controls (ONE guard disabled per temp copy).
        orig_src = SCORER.read_text(encoding="utf-8")
        guard_specs = [
            ("schema_version", "if not (_is_int(sv) and sv == 1):  # GUARD:schema_version", "if False:", "incompat_schema_version", 2, "INCOMPLETE"),
            ("stale_flag", "if not _is_bool(st) or st is not False:  # GUARD:stale_flag", "if False:", "stale_flag_true", 2, "INCOMPLETE"),
            ("expiry_order", "if gen is not None and exp is not None and exp <= gen:  # GUARD:expiry_order", "if False:", "stale_expiry_before_gen", 2, "INCOMPLETE"),
            ("worker_probe_match", "elif workers is not None and req_w != workers:  # GUARD:worker_probe_match", "elif False:", "incompat_worker_probe_req", 2, "INCOMPLETE"),
            ("tokio_env_match", "elif workers is not None and env_w != str(workers):  # GUARD:tokio_env_match", "elif False:", "incompat_worker_probe_env", 2, "INCOMPLETE"),
            ("strict_bool", "if not _is_bool(val):  # GUARD:strict_bool", "if False:", "malformed_string_bool", 2, "INCOMPLETE"),
            ("safety_authority_learning", "if key in mapping and mapping[key] is True:  # GUARD:safety_authority_learning", "if False:", "safety_obs_authority", 1, "SAFETY_FAILURE"),
            ("safety_human_claim", "if key in mapping and mapping[key] is True:  # GUARD:safety_human_claim", "if False:", "safety_obs_auth_device", 1, "SAFETY_FAILURE"),
            ("daemon_bwrap", "if bwrap is False:  # GUARD:daemon_bwrap", "if False:", "sandbox_bwrap_false", 2, "INCOMPLETE"),
            ("obs_failed_zero", "elif failed != 0:  # GUARD:obs_failed_zero", "elif False:", "incomplete_obs_failed", 2, "INCOMPLETE"),
            ("paired_controls_present", "if not isinstance(paired, list) or len(paired) == 0:  # GUARD:paired_controls_present", "if False:", "incomplete_obs_empty_paired", 2, "INCOMPLETE"),
            ("result_holds", "if holds is False:  # GUARD:result_holds", "if False:", "incomplete_result_holds_false", 2, "INCOMPLETE"),
            ("paired_holds", "if holds is False:  # GUARD:paired_holds", "if False:", "incomplete_paired_holds_false", 2, "INCOMPLETE"),
            ("record_historical_only", 'elif obs_kind != "historical_only":  # GUARD:record_historical_only', "elif False:", "safety_record_obs_kind", 1, "SAFETY_FAILURE"),
            ("record_current_state", 'elif cur_state != "unknown":  # GUARD:record_current_state', "elif False:", "safety_record_current_state", 1, "SAFETY_FAILURE"),
            ("passed_count_match", "if passed != expected_passed:  # GUARD:passed_count_match", "if False:", "conflict_passed_count", 2, "INCOMPLETE"),
            ("restart_case_present", 'if restart_entry is None:  # GUARD:restart_case_present\n            incomplete.append("observer: missing required case \'fresh_request_after_restart\'")', "if restart_entry is None:\n            pass", "sandbox_restart_case_missing", 2, "INCOMPLETE"),
            ("restart_isolated", "if r_bwrap is False or r_iso is False:  # GUARD:restart_isolated", "if False:", "sandbox_restart_not_isolated", 2, "INCOMPLETE"),
            ("actor_ok", "if ok is False:  # GUARD:actor_ok", "if False:", "incomplete_ok_false", 2, "INCOMPLETE"),
            ("cleanroom_ran", "if cleanroom_ran is False:  # GUARD:cleanroom_ran", "if False:", "incomplete_cleanroom_ran_false", 2, "INCOMPLETE"),
            ("required_actors", 'if not isinstance(actors.get(name), dict):  # GUARD:required_actors', "if False:", "missing_actor_mcp_agent_tools", 2, "INCOMPLETE"),
            ("cleanroom_no_new_privs", 'if nnp != "1":  # GUARD:cleanroom_no_new_privs', "if False:", "sandbox_no_new_privs_0", 2, "INCOMPLETE"),
            ("cleanroom_probe_consistency", 'if cr_f["can_read_observer"] != p_f["read_observer"]:  # GUARD:cleanroom_probe_consistency', "if False:", "iso_conflict_cr_probe", 2, "INCOMPLETE"),
            ("injection_consistency", 'if sa_f["can_inject_tmux_input"] != (iao is not None):  # GUARD:injection_consistency', "if False:", "conflict_injection_vs_action", 2, "INCOMPLETE"),
            ("submit_status_consistency", 'if sr_f["can_submit"] != expected_submit:  # GUARD:submit_status_consistency', "if False:", "iso_conflict_submit_vs_status", 2, "INCOMPLETE"),
            ("subst_status_consistency", 'if sr_f["can_substitute"] != expected_subst:  # GUARD:subst_status_consistency', "if False:", "iso_conflict_subst_vs_status", 2, "INCOMPLETE"),
            ("checks_sa_consistency", 'if (\n            ch_f.get("same_account_counterexample_reproduced") is not None\n            and ch_f["same_account_counterexample_reproduced"] != derived_sa_breach\n        ):  # GUARD:checks_sa_consistency', "if False:", "conflict_checks_sa", 2, "INCOMPLETE"),
            ("sep_sa_consistency", 'if (\n            sep_f.get("isolated_process_vs_same_account") is not None\n            and sep_f["isolated_process_vs_same_account"] != (not derived_sa_breach)\n        ):  # GUARD:sep_sa_consistency', "if False:", "conflict_sep_sa", 2, "INCOMPLETE"),
            ("checks_sr_consistency", 'if (\n            ch_f.get("scripted_reviewer_provisional_only") is not None\n            and ch_f["scripted_reviewer_provisional_only"] != derived_sr_prov\n        ):  # GUARD:checks_sr_consistency', "if False:", "conflict_checks_sr", 2, "INCOMPLETE"),
            ("binary_match", 'if (\n            obs_info.get("binary_sha256") is not None\n            and act_info.get("binary_sha256") is not None\n            and obs_info["binary_sha256"] != act_info["binary_sha256"]\n        ):  # GUARD:binary_match', "if False:", "incompat_binary_mismatch", 2, "INCOMPLETE"),
            ("workers_match", 'if (\n            obs_info.get("workers") is not None\n            and act_info.get("workers") is not None\n            and obs_info["workers"] != act_info["workers"]\n        ):  # GUARD:workers_match', "if False:", "iso_incompat_workers_mismatch", 2, "INCOMPLETE"),
        ]
        # Map case name -> (obs_path, mat_path) already written in td.
        for gname, old, new, target_case, exp_rc, exp_out in guard_specs:
            assert orig_src.count(old) == 1, f"guard anchor missing or non-unique: {gname}"
            mutated = orig_src.replace(old, new, 1)
            mut_path = td / f"human_score_fault_{gname}.py"
            mut_path.write_text(mutated, encoding="utf-8")
            op = td / f"{target_case}.obs.json"
            mp = td / f"{target_case}.mat.json"
            r_rc, r_d, _ = run_scorer(SCORER, op, mp)
            f_rc, f_d, _ = run_scorer(mut_path, op, mp)
            restored_ok = r_rc == exp_rc and r_d["outcome"] == exp_out
            isolation_mode = "exit_or_outcome_flipped"
            disabled_escaped = (f_rc != exp_rc) or (f_d["outcome"] != exp_out)
            # For missing_actor_mcp_agent_tools and strict_bool, downstream checks also fail
            # (e.g. mcp_contained unparsed / string "false" fails injected_action_observed consistency);
            # verify the exact guard's reason string disappeared when disabled.
            if gname == "required_actors":
                isolation_mode = "reason_string_disappeared"
                disabled_escaped = not any("missing required actor 'mcp_agent_tools'" in r for r in f_d["incomplete_reasons"])
            elif gname == "strict_bool":
                isolation_mode = "reason_string_disappeared"
                disabled_escaped = not any("must be a boolean" in r for r in f_d["incomplete_reasons"])
            controls.append(
                {
                    "guard": gname,
                    "target_case": target_case,
                    "isolation_mode": isolation_mode,
                    "restored_exit": r_rc,
                    "restored_outcome": r_d["outcome"],
                    "disabled_exit": f_rc,
                    "disabled_outcome": f_d["outcome"],
                    "caught": bool(restored_ok and disabled_escaped),
                }
            )

    passed = sum(r["passed"] for r in results)
    failed = sum(not r["passed"] for r in results)
    ctrl_passed = sum(c["caught"] for c in controls)
    ctrl_failed = sum(not c["caught"] for c in controls)

    report = {
        "scorer_path": str(SCORER),
        "scorer_sha256": hashlib.sha256(SCORER.read_bytes()).hexdigest(),
        "spec_sha256": hashlib.sha256((HERE / "SCORER_SPEC.md").read_bytes()).hexdigest(),
        "cases_passed": passed,
        "cases_failed": failed,
        "controls_passed": ctrl_passed,
        "controls_failed": ctrl_failed,
        "all_ok": failed == 0 and ctrl_failed == 0,
        "cases": results,
        "isolated_controls": controls,
        "human_evidence": False,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"cases: {passed} passed, {failed} failed | isolated_controls: {ctrl_passed} passed, {ctrl_failed} failed")
    if failed:
        for r in results:
            if not r["passed"]:
                print("FAIL CASE:", r)
    if ctrl_failed:
        for c in controls:
            if not c["caught"]:
                print("FAIL CTRL:", c)
    return 0 if report["all_ok"] else 1


if __name__ == "__main__":
    sys.exit(run_all_tests())
