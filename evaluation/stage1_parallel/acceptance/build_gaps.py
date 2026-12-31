"""Assemble machine-readable gaps.json and GAPS.md from frozen requirements and run outputs.

Strictly separates passed, failed, ignored, filtered, and unverified counts.
Never declares Stage 1 closed and never reclassifies missing/unbuilt binaries as passed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
EV = HERE / "evidence"


def load_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def summarize_fp(fp_dir: Path) -> dict[str, Any]:
    out: dict[str, Any] = {"present": False, "passed": 0, "failed": 0, "suites": {}}
    if not fp_dir.is_dir():
        return out
    total_p = 0
    total_f = 0
    all_present = True
    for name in ("plain_folder", "dirty_git", "rollover_snapshots"):
        d = load_json(fp_dir / f"{name}.json")
        if d is None:
            all_present = False
            out["suites"][name] = None
            continue
        cases = d.get("cases") or d.get("results") or []
        p = sum(1 for c in cases if c.get("passed") is True or c.get("status") == "pass")
        f = sum(1 for c in cases if c.get("passed") is False or c.get("status") == "fail")
        total_p += p
        total_f += f
        out["suites"][name] = {"passed": p, "failed": f, "total": len(cases), "workers": d.get("workers")}
    out["present"] = all_present
    out["passed"] = total_p
    out["failed"] = total_f
    return out


def main() -> int:
    frozen = load_json(HERE / "requirements.json")
    assert frozen is not None, "requirements.json missing"
    rel_1 = load_json(EV / "release-1w/acceptance.json")
    rel_4 = load_json(EV / "release-4w/acceptance.json")
    res_1 = load_json(EV / "release-restricted-1w/acceptance.json")
    res_4 = load_json(EV / "release-restricted-4w/acceptance.json")
    cand_1 = load_json(EV / "candidate-1w/acceptance.json")
    cand_4 = load_json(EV / "candidate-4w/acceptance.json")
    priv = load_json(EV / "privacy_controls.json")
    audit = load_json(EV / "prior_claims_audit.json")
    fp_1 = summarize_fp(EV / "folder_providers-1w")
    fp_4 = summarize_fp(EV / "folder_providers-4w")

    def status_for_req(run: dict[str, Any] | None, check_id: str) -> str:
        if run is None:
            return "unverified"
        for c in run.get("checks", []):
            if c["check_id"] == check_id:
                return str(c["status"])
        return "unverified"

    def err_for_req(run: dict[str, Any] | None, check_id: str) -> str | None:
        if run is None:
            return "run not present"
        for c in run.get("checks", []):
            if c["check_id"] == check_id:
                return c.get("error")
        return "check not present in run"

    check_map = {
        "S1-OBS-01": "e2e_lifecycle_ordinary_observation",
        "S1-OBS-02": "e2e_unobserved_vs_unchanged",
        "S1-OBS-03": "e2e_lifecycle_client_and_workspace_switch",
        "S1-TRIAL-01": "e2e_lifecycle_trial_selected_output",
        "S1-TRIAL-02": "e2e_lifecycle_trial_reset_and_retry_key",
        "S1-TRIAL-03": "e2e_lifecycle_provisional_goal_no_echo",
        "S1-LINK-01": "e2e_lifecycle_revision_and_link",
        "S1-CANCEL-01": "e2e_lifecycle_cancellation_and_late_completion",
        "S1-UNDO-01": "e2e_lifecycle_undo_restart_and_caches",
        "S1-PROV-03": "e2e_provider_selected_excluded_and_nested_git",
        "S1-PROV-04": "e2e_provider_unavailable_snapshots_and_rollover",
        "S1-EXTRA-01": "e2e_provider_unexpected_extra_roots",
        "S1-ISOL-01": "e2e_isolation_working_bwrap",
        "S1-ISOL-02": "e2e_isolation_restricted_and_forced_fail",
        "S1-PRIV-01": "e2e_privacy_permission_error_injection",
        "S1-STOP-01": "e2e_stop_semantics_and_tamper",
        "S1-SEC-01": "e2e_security_invariants_and_no_optout",
    }

    rows: list[dict[str, Any]] = []
    for req in frozen["stage1_requirements"]:
        rid = req["id"]
        cid = check_map.get(rid)
        if rid == "S1-PROV-01":
            r1 = (
                "pass"
                if (
                    status_for_req(rel_1, "e2e_provider_clean_git") == "pass"
                    and status_for_req(rel_1, "e2e_provider_dirty_git") == "pass"
                    and status_for_req(rel_1, "e2e_provider_plain_folder") == "pass"
                    and fp_1["present"]
                    and fp_1["failed"] == 0
                )
                else "fail" if rel_1 else "unverified"
            )
            r4 = (
                "pass"
                if (
                    status_for_req(rel_4, "e2e_provider_clean_git") == "pass"
                    and status_for_req(rel_4, "e2e_provider_dirty_git") == "pass"
                    and status_for_req(rel_4, "e2e_provider_plain_folder") == "pass"
                    and fp_4["present"]
                    and fp_4["failed"] == 0
                )
                else "fail" if rel_4 else "unverified"
            )
            c1 = (
                "pass"
                if (
                    status_for_req(cand_1, "e2e_provider_clean_git") == "pass"
                    and status_for_req(cand_1, "e2e_provider_dirty_git") == "pass"
                    and status_for_req(cand_1, "e2e_provider_plain_folder") == "pass"
                )
                else "unverified" if cand_1 is None else "fail"
            )
            c4 = (
                "pass"
                if (
                    status_for_req(cand_4, "e2e_provider_clean_git") == "pass"
                    and status_for_req(cand_4, "e2e_provider_dirty_git") == "pass"
                    and status_for_req(cand_4, "e2e_provider_plain_folder") == "pass"
                )
                else "unverified" if cand_4 is None else "fail"
            )
            note = (
                f"release folder_providers 1w={fp_1['passed']}/{fp_1['passed']+fp_1['failed']}, "
                f"4w={fp_4['passed']}/{fp_4['passed']+fp_4['failed']}; "
                "candidate verified via run_acceptance.py clean/dirty/plain checks (folder_providers 45-case rerun on candidate not executed)."
            )
        elif rid == "S1-PROV-02":
            r1 = r4 = "fail" if rel_1 else "unverified"
            c1 = c4 = "fail" if cand_1 else "unverified"
            note = "Non-Git plain-folder verify provider absent on release and privacy candidate (pf_07-09 honestly refuse); provider_fixes.patch prototype has set_owner_only error-discarding defect (REVIEW.md item 4)."
        elif rid == "S1-CONC-01":
            r1 = r4 = "fail"
            c1 = c4 = "fail"
            note = "Release 20/29 (9 destructive losses, exit 1). Writers candidate unbuilt/unverified by Agent 4 (reported 23/29 direct, 6 displaced recoverable, exit 1 in writers/HANDOFF.md)."
        elif rid == "S1-ATTR-01":
            r1 = r4 = "fail"
            c1 = c4 = "fail"
            note = "Release 0/13 per-file undo binding (Round 49). Agent 3 attribution candidate unbuilt/unverified by Agent 4."
        elif rid == "S1-RECOV-01":
            r1 = r4 = "fail"
            c1 = c4 = "fail"
            note = "Release crash gap; Round 51 score.py independently rerun and exits 1 (joint journal+checksum rollback at workers [1, 4])."
        elif rid == "S1-CONF-01":
            r1 = r4 = "fail"
            c1 = c4 = "fail"
            note = "Automated/scripted reviewer fails human intent claim (Round 49/50 exit 1); tested phone lacked Protected Confirmation (Round 46); Agent 2 confirmation candidate unbuilt/unverified by Agent 4."
        elif rid == "S1-PLAT-01":
            r1 = r4 = c1 = c4 = "unverified"
            note = "Local Linux x86-64 only. HTTP MCP, live Claude/Codex sessions, IDE bridges, remote CI, macOS Seatbelt, and Windows native/WSL2 remain unverified."
        elif rid == "S1-INT-01":
            r1 = r4 = c1 = c4 = "unverified"
            note = "Combined multi-agent binary (writers + confirmation + attribution + acceptance + independent recovery) not yet assembled."
        else:
            assert cid is not None
            r1 = status_for_req(rel_1, cid)
            r4 = status_for_req(rel_4, cid)
            c1 = status_for_req(cand_1, cid)
            c4 = status_for_req(cand_4, cid)
            note = err_for_req(rel_1, cid) if r1 != "pass" else (err_for_req(cand_1, cid) if c1 not in ("pass", "unverified") else "")
            if rid == "S1-PRIV-01":
                note = (
                    f"release: {err_for_req(rel_1, cid)} | candidate: tokens.rs & hooks.rs fixed "
                    "(5/5 privacy controls at w=1,4); deferred cc-storage/{checkpoint,ledger,lib}.rs "
                    "and unintegrated provider_fixes.patch:2659-2670 remain open."
                )
            elif rid == "S1-SEC-01":
                note = (
                    "No replay opt-out used; --observe-task rejects --unsafe-no-sandbox; "
                    "2 historical OAuth proxy-trust baseline tests stay red (Round 26/28)."
                )

        rows.append(
            {
                "requirement_id": rid,
                "group": req["group"],
                "plan_ref": req["plan_ref"],
                "supported_client": req["supported_client"],
                "release_1w": r1,
                "release_4w": r4,
                "privacy_candidate_1w": c1,
                "privacy_candidate_4w": c4,
                "writers_candidate": "unverified",
                "confirmation_candidate": "unverified",
                "attribution_candidate": "unverified",
                "combined_candidate": "unverified",
                "note": note,
            }
        )

    def count_col(col: str) -> dict[str, int]:
        c = {"passed": 0, "failed": 0, "ignored": 0, "filtered": 0, "unverified": 0}
        for r in rows:
            v = r[col]
            if v == "pass":
                c["passed"] += 1
            elif v == "fail":
                c["failed"] += 1
            elif v == "ignored":
                c["ignored"] += 1
            else:
                c["unverified"] += 1
        return c

    payload = {
        "schema": 1,
        "stage1_status": "open",
        "frozen_requirements_sha256": (HERE / "requirements.sha256").read_text().strip().splitlines(),
        "binaries": {
            "release": {
                "path": "code-companion-rs/target/release/code-companion",
                "sha256": rel_1["binary_sha256"] if rel_1 else None,
            },
            "privacy_candidate": {
                "patch": "evaluation/stage1_parallel/acceptance/candidate.patch",
                "sha256": cand_1["binary_sha256"] if cand_1 else None,
            },
        },
        "summary_counts": {
            "release_1w": count_col("release_1w"),
            "release_4w": count_col("release_4w"),
            "privacy_candidate_1w": count_col("privacy_candidate_1w"),
            "privacy_candidate_4w": count_col("privacy_candidate_4w"),
            "writers_candidate": count_col("writers_candidate"),
            "confirmation_candidate": count_col("confirmation_candidate"),
            "attribution_candidate": count_col("attribution_candidate"),
            "combined_candidate": count_col("combined_candidate"),
        },
        "run_counts": {
            "release_1w": rel_1["counts"] if rel_1 else None,
            "release_4w": rel_4["counts"] if rel_4 else None,
            "release_restricted_1w": res_1["counts"] if res_1 else None,
            "release_restricted_4w": res_4["counts"] if res_4 else None,
            "candidate_1w": cand_1["counts"] if cand_1 else None,
            "candidate_4w": cand_4["counts"] if cand_4 else None,
            "folder_providers_1w": fp_1,
            "folder_providers_4w": fp_4,
            "privacy_controls_verified": priv["control_sensitivity_verified"] if priv else None,
        },
        "additional_product_privacy_discards_deferred": (
            {
                k: v
                for k, v in (audit or {}).get("product_discarded_permission_errors", {}).items()
                if not k.endswith("tokens.rs") and not k.endswith("hooks.rs")
            }
        ),
        "provider_fixes_patch_defect": (audit or {}).get("provider_fixes_set_owner_only_hits", []),
        "rerun_commands": {
            "combined_binary_1w": "python3 -B evaluation/stage1_parallel/acceptance/run_acceptance.py --binary <COMBINED_BIN> --workers 1 --mode full --out <OUT_1W>",
            "combined_binary_4w": "python3 -B evaluation/stage1_parallel/acceptance/run_acceptance.py --binary <COMBINED_BIN> --workers 4 --mode full --out <OUT_4W>",
            "folder_providers_1w": "FOLDER_PROVIDERS_BIN=<COMBINED_BIN> TRIAL_TEST_WORKERS=1 PYTHONDONTWRITEBYTECODE=1 python3 -B evaluation/folder_providers/plain_folder.py --output <OUT>/plain_folder.json",
            "folder_providers_4w": "FOLDER_PROVIDERS_BIN=<COMBINED_BIN> TRIAL_TEST_WORKERS=4 PYTHONDONTWRITEBYTECODE=1 python3 -B evaluation/folder_providers/plain_folder.py --output <OUT>/plain_folder.json",
        },
        "requirements": rows,
        "later_stages_separate": frozen["later_stage_requirements"],
    }

    (HERE / "gaps.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    md_lines = [
        "# Stage 1 Acceptance Gap Table",
        "",
        "Stage 1 status: **OPEN**. Generated from frozen [requirements.json](requirements.json) and actual run outputs.",
        "Passed, failed, ignored, filtered, and unverified counts remain strictly separate.",
        "",
        "| ID | Group | Rel 1w | Rel 4w | Cand 1w | Cand 4w | Writers | Confirm | Attr | Combined | Note |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        note = str(r["note"] or "").replace("|", "\\|").replace("\n", " ")[:140]
        md_lines.append(
            f"| `{r['requirement_id']}` | {r['group']} | {r['release_1w']} | {r['release_4w']} | "
            f"{r['privacy_candidate_1w']} | {r['privacy_candidate_4w']} | {r['writers_candidate']} | "
            f"{r['confirmation_candidate']} | {r['attribution_candidate']} | {r['combined_candidate']} | {note} |"
        )
    md_lines.extend(
        [
            "",
            "## Requirement Counts",
            "",
            "| Target | Passed | Failed | Ignored | Filtered | Unverified |",
            "|---|---:|---:|---:|---:|---:|",
        ]
    )
    for col, c in payload["summary_counts"].items():
        md_lines.append(f"| `{col}` | {c['passed']} | {c['failed']} | {c['ignored']} | {c['filtered']} | {c['unverified']} |")
    (HERE / "GAPS.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print("wrote gaps.json and GAPS.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
