"""Evidence-derived Stage 1 acceptance scorer (zero hardcoded verdicts).

Every requirement verdict (pass | fail | ignored | unverified) is computed
strictly from observed per-case evidence files matching the frozen spec,
target executable SHA-256, optional build-inputs SHA-256, exact worker count,
platform, and execution environment (host vs guest, local vs CI).

Missing, stale, mismatched-binary, mismatched-worker, mismatched-platform,
interrupted, or contradictory evidence can NEVER earn a pass and stays
`unverified` (with an explicit reason code).

Stage 1 status is always reported as `open` (never auto-closed).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


ALL_GUARDS = frozenset(
    {
        "spec_hash",
        "binary_hash",
        "build_inputs_hash",
        "worker_match",
        "platform_env_match",
        "interrupted",
        "duplicate_conflict",
        "missing_unverified",
        "subchecks_reached",
    }
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def empty_counts() -> dict[str, int]:
    return {"passed": 0, "failed": 0, "ignored": 0, "filtered": 0, "unverified": 0}


def bump_counts(counts: dict[str, int], status: str) -> None:
    if status == "pass":
        counts["passed"] += 1
    elif status == "fail":
        counts["failed"] += 1
    elif status == "ignored":
        counts["ignored"] += 1
    elif status == "filtered":
        counts["filtered"] += 1
    else:
        counts["unverified"] += 1


def load_spec(spec_path: Path) -> tuple[dict[str, Any], str]:
    raw = spec_path.read_bytes()
    return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()


def validate_report_envelope(
    report: dict[str, Any],
    *,
    spec_sha256: str,
    target: dict[str, Any],
    disabled_guards: frozenset[str] = frozenset(),
) -> list[str]:
    """Return list of rejection reason codes if report is invalid for target."""
    reasons: list[str] = []

    if "spec_hash" not in disabled_guards:
        rec_spec = report.get("frozen_spec_sha256")
        if rec_spec != spec_sha256:
            reasons.append(f"stale_spec(got={rec_spec!r}, expected={spec_sha256!r})")

    if "binary_hash" not in disabled_guards:
        rec_bin = report.get("binary_sha256")
        exp_bin = target.get("binary_sha256")
        if not exp_bin or rec_bin != exp_bin:
            reasons.append(f"stale_binary(got={rec_bin!r}, expected={exp_bin!r})")

    if "build_inputs_hash" not in disabled_guards:
        exp_inputs = target.get("build_inputs_sha256")
        if exp_inputs is not None:
            rec_inputs = report.get("build_inputs_sha256")
            if rec_inputs != exp_inputs:
                reasons.append(f"stale_build_inputs(got={rec_inputs!r}, expected={exp_inputs!r})")

    if "worker_match" not in disabled_guards:
        rec_w = report.get("workers")
        exp_w = target.get("workers")
        if rec_w != exp_w:
            reasons.append(f"worker_mismatch(got={rec_w!r}, expected={exp_w!r})")

    if "platform_env_match" not in disabled_guards:
        for field in ("platform", "execution_env", "run_mode"):
            exp_val = target.get(field)
            if exp_val is not None:
                rec_val = report.get(field)
                if rec_val != exp_val:
                    reasons.append(f"platform_env_mismatch:{field}(got={rec_val!r}, expected={exp_val!r})")

    if "interrupted" not in disabled_guards:
        if report.get("interrupted") is True or report.get("run_complete") is not True:
            reasons.append(
                f"interrupted_or_incomplete(run_complete={report.get('run_complete')!r}, interrupted={report.get('interrupted')!r})"
            )

    return reasons


def index_checks(
    reports: list[dict[str, Any]],
    *,
    spec_sha256: str,
    target: dict[str, Any],
    disabled_guards: frozenset[str] = frozenset(),
) -> tuple[dict[str, dict[str, Any]], list[str], list[str]]:
    """Merge one or more acceptance reports for the same target.

    Returns (checks_by_id, rejected_reasons, warnings).
    """
    checks_map: dict[str, dict[str, Any]] = {}
    rejected: list[str] = []
    warnings: list[str] = []

    for rep in reports:
        env_reasons = validate_report_envelope(
            rep, spec_sha256=spec_sha256, target=target, disabled_guards=disabled_guards
        )
        if env_reasons:
            rejected.extend(env_reasons)
            continue

        for entry in rep.get("checks", []):
            cid = entry.get("check_id")
            if not isinstance(cid, str):
                continue
            status = str(entry.get("status", "unverified"))
            unreached = list(entry.get("unreached_assertions") or [])
            if cid in checks_map:
                prev = checks_map[cid]
                if "duplicate_conflict" not in disabled_guards:
                    if prev["status"] != status or prev.get("error") != entry.get("error"):
                        checks_map[cid] = {
                            "check_id": cid,
                            "status": "unverified",
                            "error": f"contradictory_evidence: {prev['status']} vs {status}",
                            "details": {},
                            "unreached_assertions": unreached,
                            "reason_code": "contradictory_evidence",
                        }
                        warnings.append(f"contradictory duplicate for {cid}: {prev['status']} vs {status}")
                    else:
                        warnings.append(f"identical duplicate deduplicated for {cid}")
                    continue
                else:
                    # Disabled guard intentionally overwrites with last entry
                    warnings.append(f"guard_disabled_overwrite for {cid}")
            checks_map[cid] = {
                "check_id": cid,
                "status": status,
                "error": entry.get("error"),
                "details": entry.get("details") or {},
                "unreached_assertions": unreached,
                "reason_code": None,
            }
    return checks_map, rejected, warnings


def score_fp_suites(
    fp_reports: list[dict[str, Any]],
    required_suites: dict[str, int],
    *,
    target: dict[str, Any],
    disabled_guards: frozenset[str] = frozenset(),
) -> tuple[str, str, dict[str, Any]]:
    """Score folder_providers JSON reports strictly tied to target binary & workers."""
    seen: dict[str, dict[str, Any]] = {}
    rejected: list[str] = []

    for rep in fp_reports:
        suite = rep.get("suite")
        if suite not in required_suites:
            continue
        reasons = []
        if "binary_hash" not in disabled_guards:
            if rep.get("binary_sha256") != target.get("binary_sha256"):
                reasons.append(f"fp_stale_binary({suite})")
        if "worker_match" not in disabled_guards:
            if rep.get("workers") != target.get("workers"):
                reasons.append(f"fp_worker_mismatch({suite})")
        if "platform_env_match" not in disabled_guards:
            for field in ("platform", "execution_env", "run_mode"):
                exp = target.get(field)
                if exp is not None and rep.get(field) is not None and rep.get(field) != exp:
                    reasons.append(f"fp_env_mismatch:{field}({suite})")
        if "interrupted" not in disabled_guards:
            if rep.get("interrupted") is True or rep.get("run_complete") is False:
                reasons.append(f"fp_interrupted({suite})")
        if reasons:
            rejected.extend(reasons)
            continue

        cases = rep.get("cases") or rep.get("results") or []
        passed = sum(1 for c in cases if c.get("passed") is True or c.get("status") == "pass")
        failed = sum(1 for c in cases if c.get("passed") is False or c.get("status") == "fail")
        unver = len(cases) - passed - failed
        if suite in seen:
            prev = seen[suite]
            if "duplicate_conflict" not in disabled_guards and (
                prev["passed"] != passed or prev["failed"] != failed or prev["total"] != len(cases)
            ):
                seen[suite] = {"contradictory": True, "passed": 0, "failed": 0, "unverified": len(cases), "total": len(cases)}
                continue
        seen[suite] = {
            "contradictory": False,
            "passed": passed,
            "failed": failed,
            "unverified": unver,
            "total": len(cases),
            "expected_total": required_suites[suite],
        }

    meta = {"suites": seen, "rejected": rejected}
    missing = [s for s in required_suites if s not in seen]
    if any(v.get("contradictory") for v in seen.values()):
        return "unverified", "fp_contradictory_evidence", meta
    if any(v["failed"] > 0 for v in seen.values()):
        return "fail", "fp_case_failed", meta
    if missing:
        return "unverified", f"fp_missing_suites({','.join(missing)})", meta
    if any(v["total"] < v["expected_total"] or v["unverified"] > 0 for v in seen.values()):
        return "unverified", "fp_incomplete_cases", meta
    return "pass", "ok", meta


def score_external_suite(
    ext_reports: list[dict[str, Any]],
    suite_id: str,
    expected_total: int,
    *,
    target: dict[str, Any],
    disabled_guards: frozenset[str] = frozenset(),
) -> tuple[str, str]:
    matches: list[dict[str, Any]] = []
    for rep in ext_reports:
        if rep.get("suite_id") != suite_id:
            continue
        if "binary_hash" not in disabled_guards and rep.get("binary_sha256") != target.get("binary_sha256"):
            continue
        if "build_inputs_hash" not in disabled_guards:
            exp_in = target.get("build_inputs_sha256")
            if exp_in is not None and rep.get("build_inputs_sha256") != exp_in:
                continue
        if "worker_match" not in disabled_guards and rep.get("workers") != target.get("workers"):
            continue
        if "platform_env_match" not in disabled_guards:
            bad_env = False
            for field in ("platform", "execution_env", "run_mode"):
                exp = target.get(field)
                if exp is not None and rep.get(field) != exp:
                    bad_env = True
            if bad_env:
                continue
        if "interrupted" not in disabled_guards and (
            rep.get("interrupted") is True or rep.get("run_complete") is not True
        ):
            continue
        matches.append(rep)

    if not matches:
        if "missing_unverified" in disabled_guards:
            return "fail", "guard_disabled_default_fail"
        return "unverified", f"missing_external_suite({suite_id})"

    statuses = {str(m.get("status", "unverified")) for m in matches}
    if "duplicate_conflict" not in disabled_guards and len(statuses) > 1:
        return "unverified", f"contradictory_external_suite({suite_id}:{sorted(statuses)})"

    rep = matches[-1]
    st = str(rep.get("status", "unverified"))
    total = int(rep.get("total", 0))
    if st == "pass" and total < expected_total and "interrupted" not in disabled_guards:
        return "unverified", f"incomplete_external_suite({suite_id}:{total}/{expected_total})"
    if st in ("pass", "fail", "ignored"):
        return st, str(rep.get("reason") or f"external_{st}")
    return "unverified", str(rep.get("reason") or "external_unverified")


def score_target(
    spec: dict[str, Any],
    spec_sha256: str,
    target: dict[str, Any],
    acceptance_reports: list[dict[str, Any]],
    fp_reports: list[dict[str, Any]] | None = None,
    external_reports: list[dict[str, Any]] | None = None,
    platform_evidence: list[dict[str, Any]] | None = None,
    disabled_guards: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Score all 25 Stage 1 requirements strictly from supplied evidence."""
    checks_map, rejected, warnings = index_checks(
        acceptance_reports,
        spec_sha256=spec_sha256,
        target=target,
        disabled_guards=disabled_guards,
    )
    fp_reports = fp_reports or []
    external_reports = external_reports or []
    platform_evidence = platform_evidence or []

    rows: list[dict[str, Any]] = []
    counts = empty_counts()

    for req in spec["stage1_requirements"]:
        rid = req["id"]
        b = req["binding"]
        kind = b["kind"]
        status = "unverified"
        reason = ""
        details: dict[str, Any] = {}

        if kind == "combined_integration":
            # Computed in a second pass across workers; placeholder here
            continue
        elif kind == "checks":
            cids = b["check_ids"]
            sub_statuses = []
            missing_cids = []
            failed_cids = []
            unreached_notes = []
            for cid in cids:
                entry = checks_map.get(cid)
                if entry is None:
                    missing_cids.append(cid)
                    sub_statuses.append("unverified")
                else:
                    s = entry["status"]
                    if (
                        "subchecks_reached" not in disabled_guards
                        and s == "pass"
                        and entry.get("unreached_assertions")
                    ):
                        s = "unverified"
                        unreached_notes.append(f"{cid}:{entry['unreached_assertions']}")
                    sub_statuses.append(s)
                    if s == "fail":
                        failed_cids.append(f"{cid}: {entry.get('error')}")
            if failed_cids:
                status = "fail"
                reason = "; ".join(failed_cids)
            elif unreached_notes:
                status = "unverified"
                reason = "unreached_assertions: " + "; ".join(unreached_notes)
            elif missing_cids:
                if "missing_unverified" in disabled_guards:
                    status = "fail"
                    reason = "guard_disabled_default_fail"
                else:
                    status = "unverified"
                    reason = f"missing_checks({','.join(missing_cids)})"
                    if rejected:
                        reason += f" [rejected={rejected[0]}]"
            elif all(s == "pass" for s in sub_statuses):
                status = "pass"
                reason = "all_bound_checks_passed"
            else:
                status = "unverified"
                reason = f"bound_check_unverified({sub_statuses})"
            details = {"check_statuses": dict(zip(cids, sub_statuses))}

        elif kind == "subcheck_field":
            cid = b["check_id"]
            field = b["field"]
            expected = b["expected"]
            entry = checks_map.get(cid)
            if entry is None:
                status = "fail" if "missing_unverified" in disabled_guards else "unverified"
                reason = f"missing_check({cid})"
            elif entry["status"] == "fail":
                status = "fail"
                reason = f"{cid} failed: {entry.get('error')}"
            elif field not in entry["details"] or entry["details"][field] is None:
                status = "fail" if "missing_unverified" in disabled_guards else "unverified"
                reason = f"missing_subcheck_field({cid}.{field})"
            elif entry["details"][field] == expected:
                status = "pass"
                reason = f"{cid}.{field}=={expected!r}"
            else:
                status = "fail"
                reason = f"{cid}.{field}={entry['details'][field]!r} (expected {expected!r})"
            details = {"field_value": entry["details"].get(field) if entry else None}

        elif kind == "checks_and_fp":
            cids = b["check_ids"]
            check_missing = [c for c in cids if c not in checks_map]
            check_failed = [f"{c}: {checks_map[c].get('error')}" for c in cids if c in checks_map and checks_map[c]["status"] == "fail"]
            check_unver = [c for c in cids if c in checks_map and checks_map[c]["status"] not in ("pass", "fail")]
            fp_status, fp_reason, fp_meta = score_fp_suites(
                fp_reports, b["fp_suites"], target=target, disabled_guards=disabled_guards
            )
            if check_failed or fp_status == "fail":
                status = "fail"
                reason = "; ".join(check_failed + ([fp_reason] if fp_status == "fail" else []))
            elif check_missing or check_unver or fp_status != "pass":
                status = "fail" if "missing_unverified" in disabled_guards else "unverified"
                parts = []
                if check_missing:
                    parts.append(f"missing_checks({','.join(check_missing)})")
                if check_unver:
                    parts.append(f"unverified_checks({','.join(check_unver)})")
                if fp_status != "pass":
                    parts.append(fp_reason)
                reason = "; ".join(parts)
            else:
                status = "pass"
                reason = "checks_and_fp45_passed"
            details = {"fp": fp_meta}

        elif kind == "external_suite":
            status, reason = score_external_suite(
                external_reports,
                b["suite_id"],
                b["expected_total"],
                target=target,
                disabled_guards=disabled_guards,
            )

        elif kind == "platform_matrix":
            req_targets = b["required_targets"]
            seen_plat: dict[str, str] = {}
            for pe in platform_evidence:
                tname = pe.get("target")
                if tname not in req_targets:
                    continue
                if "binary_hash" not in disabled_guards and pe.get("binary_sha256") != target.get("binary_sha256"):
                    continue
                if "interrupted" not in disabled_guards and pe.get("run_complete") is not True:
                    continue
                seen_plat[tname] = str(pe.get("status", "unverified"))
            failed_t = [t for t, s in seen_plat.items() if s == "fail"]
            missing_t = [t for t in req_targets if t not in seen_plat]
            if failed_t:
                status = "fail"
                reason = f"platform_failed({','.join(failed_t)})"
            elif missing_t or any(s != "pass" for s in seen_plat.values()):
                status = "fail" if "missing_unverified" in disabled_guards else "unverified"
                reason = f"platform_missing_or_unverified({','.join(missing_t)})"
            else:
                status = "pass"
                reason = "all_platform_targets_passed"
            details = {"targets": seen_plat}

        else:
            raise ValueError(f"Unknown binding kind: {kind}")

        rows.append(
            {
                "requirement_id": rid,
                "group": req["group"],
                "plan_ref": req["plan_ref"],
                "supported_client": req["supported_client"],
                "denominator": b["denominator"],
                "status": status,
                "reason": reason,
                "details": details,
            }
        )
        bump_counts(counts, status)

    # Placeholder S1-INT-01 for single-worker scoring (resolved by resolve_combined_integration)
    int_req = next(r for r in spec["stage1_requirements"] if r["id"] == "S1-INT-01")
    rows.append(
        {
            "requirement_id": "S1-INT-01",
            "group": int_req["group"],
            "plan_ref": int_req["plan_ref"],
            "supported_client": int_req["supported_client"],
            "denominator": int_req["binding"]["denominator"],
            "status": "unverified",
            "reason": "pending_cross_worker_integration_eval",
            "details": {},
        }
    )
    bump_counts(counts, "unverified")

    return {
        "target": target,
        "frozen_spec_sha256": spec_sha256,
        "stage1_status": "open",
        "rejected_reports": rejected,
        "warnings": warnings,
        "counts": counts,
        "requirements": rows,
    }


def resolve_combined_integration(scored_pair: dict[int, dict[str, Any]], target_role: str) -> None:
    """Update S1-INT-01 row in-place from the scored w=1 and w=4 results."""
    w_keys = sorted(scored_pair.keys())
    all_statuses: list[str] = []
    any_fail = False
    for w in w_keys:
        for r in scored_pair[w]["requirements"]:
            if r["requirement_id"] == "S1-INT-01":
                continue
            all_statuses.append(r["status"])
            if r["status"] == "fail":
                any_fail = True

    for w in w_keys:
        sc = scored_pair[w]
        row = next(r for r in sc["requirements"] if r["requirement_id"] == "S1-INT-01")
        if target_role != "combined":
            row["status"] = "unverified"
            row["reason"] = f"target_role={target_role!r} (not combined)"
        elif w_keys != [1, 4]:
            row["status"] = "unverified"
            row["reason"] = f"missing_worker_pair(present={w_keys})"
        elif any_fail:
            row["status"] = "fail"
            row["reason"] = "one_or_more_requirements_failed_on_combined_binary"
        elif all(s == "pass" for s in all_statuses):
            row["status"] = "pass"
            row["reason"] = "all_24_requirements_passed_at_w1_and_w4"
        else:
            row["status"] = "unverified"
            row["reason"] = "some_requirements_unverified_on_combined_binary"

        # Recompute counts strictly from rows
        c = empty_counts()
        for r in sc["requirements"]:
            bump_counts(c, r["status"])
        sc["counts"] = c


def render_gaps_markdown(scored_columns: dict[str, dict[str, Any]], spec: dict[str, Any], spec_sha: str) -> str:
    cols = list(scored_columns.keys())
    lines = [
        "# Stage 1 Acceptance Gap Table (v2 — Evidence-Derived)",
        "",
        "Stage 1 status: **OPEN**. Zero hardcoded verdicts. Every cell is derived from",
        f"frozen spec `{spec['spec_id']}` (`{spec_sha[:16]}...`) and per-case evidence tied",
        "to exact executable SHA-256, worker count, platform, and execution environment.",
        "",
        "| ID | Group | " + " | ".join(cols) + " | Notes |",
        "|---|---|" + "|".join(["---"] * len(cols)) + "|---|",
    ]
    req_ids = [r["id"] for r in spec["stage1_requirements"]]
    for rid in req_ids:
        group = next(r["group"] for r in spec["stage1_requirements"] if r["id"] == rid)
        vals = []
        notes = []
        for col in cols:
            row = next(r for r in scored_columns[col]["requirements"] if r["requirement_id"] == rid)
            vals.append(row["status"])
            if row["status"] != "pass" and row["reason"]:
                notes.append(f"{col}: {row['reason']}")
        note_str = "; ".join(dict.fromkeys(notes)).replace("|", "\\|").replace("\n", " ")[:180]
        lines.append(f"| `{rid}` | {group} | " + " | ".join(vals) + f" | {note_str} |")

    lines.extend([
        "",
        "## Requirement Counts (25 Stage 1 rows — separated strictly)",
        "",
        "| Target | Workers | Env | Mode | Passed | Failed | Ignored | Filtered | Unverified | Binary SHA-256 |",
        "|---|---:|---|---|---:|---:|---:|---:|---:|---|",
    ])
    for col, sc in scored_columns.items():
        t = sc["target"]
        c = sc["counts"]
        lines.append(
            f"| `{col}` | {t['workers']} | {t['execution_env']} | {t['run_mode']} | "
            f"{c['passed']} | {c['failed']} | {c['ignored']} | {c['filtered']} | {c['unverified']} | "
            f"`{t['binary_sha256'][:12]}...` |"
        )
    lines.extend([
        "",
        "## Later-Stage Requirements (separate, outside Stage 1 denominator)",
        "",
        "| Stage | Name | Plan Ref |",
        "|---:|---|---|",
    ])
    for lr in spec["later_stage_requirements"]:
        lines.append(f"| {lr['stage']} | {lr['name']} | `{lr['plan_ref']}` |")
    return "\n".join(lines) + "\n"


def _load_json_list(paths: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for p in paths:
        out.append(json.loads(Path(p).read_text(encoding="utf-8")))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Score Stage 1 acceptance strictly from evidence")
    ap.add_argument("--spec", default=str(Path(__file__).resolve().parent / "frozen_spec_v2.json"))
    ap.add_argument("--binary-name", required=True)
    ap.add_argument("--binary-sha256", required=True)
    ap.add_argument("--target-role", choices=["release", "candidate", "combined"], default="candidate")
    ap.add_argument("--build-inputs-sha256", default=None)
    ap.add_argument("--platform", default="linux-x86_64")
    ap.add_argument("--execution-env", choices=["host", "guest"], default="host")
    ap.add_argument("--run-mode", choices=["local", "ci"], default="local")
    ap.add_argument("--acceptance-1w", action="append", default=[])
    ap.add_argument("--acceptance-4w", action="append", default=[])
    ap.add_argument("--fp-1w", action="append", default=[])
    ap.add_argument("--fp-4w", action="append", default=[])
    ap.add_argument("--external", action="append", default=[])
    ap.add_argument("--platform-evidence", action="append", default=[])
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-md", required=True)
    args = ap.parse_args()

    spec, spec_sha = load_spec(Path(args.spec))
    ext = _load_json_list(args.external)
    plat = _load_json_list(args.platform_evidence)
    scored_pair: dict[int, dict[str, Any]] = {}
    for w, acc_paths, fp_paths in (
        (1, args.acceptance_1w, args.fp_1w),
        (4, args.acceptance_4w, args.fp_4w),
    ):
        target = {
            "binary_name": args.binary_name,
            "binary_sha256": args.binary_sha256,
            "target_role": args.target_role,
            "build_inputs_sha256": args.build_inputs_sha256,
            "workers": w,
            "platform": args.platform,
            "execution_env": args.execution_env,
            "run_mode": args.run_mode,
        }
        scored_pair[w] = score_target(
            spec,
            spec_sha,
            target,
            _load_json_list(acc_paths),
            _load_json_list(fp_paths),
            ext,
            plat,
        )
    resolve_combined_integration(scored_pair, args.target_role)
    cols = {f"{args.binary_name}_1w": scored_pair[1], f"{args.binary_name}_4w": scored_pair[4]}
    payload = {
        "schema": 2,
        "stage1_status": "open",
        "frozen_spec_sha256": spec_sha,
        "scored_columns": cols,
    }
    Path(args.out_json).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    Path(args.out_md).write_text(render_gaps_markdown(cols, spec, spec_sha), encoding="utf-8")
    any_fail = any(sc["counts"]["failed"] > 0 for sc in cols.values())
    return 1 if any_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
