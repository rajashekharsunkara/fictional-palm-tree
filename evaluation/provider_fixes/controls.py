"""Isolated disabled-guard negative controls for all five Stage 1 provider fixes.

Builds the patched candidate in a disposable /var/tmp copy of code-companion-rs/ using
evidence/provider_fixes.patch, then runs FIVE isolated faulty builds (disabling ONE fix guard
per build) against the ENTIRE provider_fixes suite to prove exact targeting:
  - 0 missed: every targeted assertion for that fix fails on the faulty build
  - 0 extra:  zero unrelated assertions fail on the faulty build
  - restored: all 8/8 assertions pass on the restored patched candidate build

Controls:
  1. ctrl_01_rollover_truncation_disabled
  2. ctrl_02_checkpoint_readability_disabled
  3. ctrl_03_plain_folder_provider_and_history_guard_disabled
  4. ctrl_04_nested_repo_boundary_metadata_disabled
  5. ctrl_05_tracked_excluded_baseline_preservation_disabled

DO-NOT-TOUCH guarantee:
- Operates exclusively inside a temporary /var/tmp directory deleted unconditionally on exit.
- NEVER writes inside code-companion-rs/ or any sibling evaluation/ folder.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import json
from pathlib import Path
import shutil
import tempfile
from typing import Any, Callable

from common import (
    DEFAULT_PATCH,
    apply_patch_to_copy,
    compile_disposable_cli,
    format_binary_label,
    get_workers,
    prepare_disposable_rust_copy,
    run_suite,
    sha256_file,
)
import provider_fixes


def _inject_once(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    count = text.count(old)
    if count != 1:
        raise RuntimeError(
            f"Expected exactly 1 occurrence in {path.name} for snippet ({len(old)} chars), found {count}"
        )
    path.write_text(text.replace(old, new, 1))


def _run_one_control(
    work: Path,
    env: dict[str, str],
    restored_bin: Path,
    workers: int,
    *,
    control_id: str,
    description: str,
    patched_files: list[str],
    apply_fault: Callable[[Path], None],
    target_ids: list[str],
) -> dict[str, Any]:
    backups: dict[str, bytes] = {rel: (work / rel).read_bytes() for rel in patched_files}
    try:
        apply_fault(work)
        faulty_bin = compile_disposable_cli(work, env)
        # Run the ENTIRE provider_fixes suite so both `0 missed` AND `0 extra` are verified!
        faulty_report = run_suite(
            f"provider_fixes::{control_id}::faulty",
            provider_fixes.CASES,
            binary=faulty_bin,
            workers=workers,
        )
        restored_report = run_suite(
            f"provider_fixes::{control_id}::restored",
            provider_fixes.CASES,
            binary=restored_bin,
            workers=workers,
            only=target_ids,
        )
        faulty_failed = {c["id"] for c in faulty_report["cases"] if not c["passed"]}
        want = set(target_ids)
        missed = sorted(want - faulty_failed)
        extra = sorted(faulty_failed - want)
        restored_passed = [c["id"] for c in restored_report["cases"] if c["passed"]]
        control_passed = (
            len(missed) == 0
            and len(extra) == 0
            and set(restored_passed) == want
        )
        return {
            "id": control_id,
            "description": description,
            "target_cases": target_ids,
            "total_suite_cases_run_on_faulty": faulty_report["total"],
            "control_passed": control_passed,
            "missed_targets": missed,
            "extra_failures": extra,
            "faulty_failed_ids": sorted(faulty_failed),
            "faulty_errors": {
                c["id"]: c.get("error", "")[:220]
                for c in faulty_report["cases"]
                if not c["passed"]
            },
            "restored_passed_count": len(restored_passed),
            "restored_passed_ids": restored_passed,
        }
    finally:
        for rel, data in backups.items():
            (work / rel).write_bytes(data)


def run_all_controls(
    patch_path: Path,
    workers: int,
    *,
    existing_work: Path | None = None,
    existing_env: dict[str, str] | None = None,
    existing_candidate_bin: Path | None = None,
) -> dict[str, Any]:
    controls_spec: list[tuple[str, str, list[str], Callable[[Path], None], list[str]]] = [
        (
            "ctrl_01_rollover_truncation_disabled",
            "Disable journal rollover truncation check in server.rs (revert to has_any_record_for_file)",
            ["crates/cc-cli/src/server.rs"],
            lambda w: _inject_once(
                w / "crates/cc-cli/src/server.rs",
                "return match handle.undo_journal.file_history_status(&rel) {\n"
                "                                    Ok(FileJournalStatus::AllUndone) => {\n"
                "                                        ToolExecutionOutput::ok_text(format!(\n"
                '                                            "Nothing to undo for \'{rel}\': all recorded AI edits have already been undone."\n'
                "                                        ))\n"
                "                                    }\n"
                "                                    Ok(FileJournalStatus::RolledOver {\n"
                "                                        dropped_records,\n"
                "                                        max_records,\n"
                "                                    }) => ToolExecutionOutput::err_text(format!(\n"
                '                                        "Refusing to undo \'{rel}\': earlier AI edit(s) rolled off the {max_records}-record undo journal ({dropped_records} record(s) truncated) and cannot be undone. File left untouched."\n'
                "                                    )),\n"
                "                                    Ok(FileJournalStatus::NoRecord | FileJournalStatus::Pending) => {\n"
                "                                        ToolExecutionOutput::err_text(format!(\n"
                '                                            "Refusing to revert \'{rel}\': no pending checkpointed AI edit record is available in undo_journal.json."\n'
                "                                        ))\n"
                "                                    }\n"
                "                                    Err(e) => ToolExecutionOutput::err_text(format!(\n"
                '                                        "Refusing to revert \'{rel}\': failed to read undo journal ({e})."\n'
                "                                    )),\n"
                "                                };",
                "let _ = FileJournalStatus::NoRecord;\n"
                "                                return match handle.undo_journal.has_any_record_for_file(&rel) {\n"
                "                                    Ok(true) => ToolExecutionOutput::ok_text(format!(\n"
                '                                        "Nothing to undo for \'{rel}\': all recorded AI edits have already been undone."\n'
                "                                    )),\n"
                "                                    Ok(false) => ToolExecutionOutput::err_text(format!(\n"
                '                                        "Refusing to revert \'{rel}\': no pending checkpointed AI edit record is available in undo_journal.json."\n'
                "                                    )),\n"
                "                                    Err(e) => ToolExecutionOutput::err_text(format!(\n"
                '                                        "Refusing to revert \'{rel}\': failed to read undo journal ({e})."\n'
                "                                    )),\n"
                "                                };",
            ),
            [
                "fix1_rs02_mixed_rollover_same_file_honest",
                "fix1_rs02_legacy_rolled_over_journal_compat",
            ],
        ),
        (
            "ctrl_02_checkpoint_readability_disabled",
            "Disable read-only shadow-git checkpoint readability checks used by task status and doctor",
            ["crates/cc-storage/src/checkpoint.rs"],
            lambda w: _inject_once(
                w / "crates/cc-storage/src/checkpoint.rs",
                "pub fn verify_checkpoints_readable_readonly(\n"
                "    workspace_root: &Path,\n"
                "    records: &[&PersistedEditRecord],\n"
                ") -> BTreeMap<u64, String> {\n"
                "    let mut errors = BTreeMap::new();\n"
                "    if records.is_empty() {\n"
                "        return errors;\n"
                "    }",
                "pub fn verify_checkpoints_readable_readonly(\n"
                "    workspace_root: &Path,\n"
                "    records: &[&PersistedEditRecord],\n"
                ") -> BTreeMap<u64, String> {\n"
                "    let _ = (workspace_root, records);\n"
                "    if true {\n"
                "        return BTreeMap::new();\n"
                "    }\n"
                "    let mut errors = BTreeMap::new();",
            ),
            [
                "fix2_rs04_deleted_checkpoints_git_task_status_and_doctor",
                "fix2_rs04_corrupt_blob_and_index_task_status_and_doctor",
            ],
        ),
        (
            "ctrl_03_plain_folder_provider_and_history_guard_disabled",
            "Disable plain-folder baseline snapshot provider and missing-history non-Git refusal in cc-verify",
            ["crates/cc-verify/src/diff.rs", "crates/cc-verify/src/checks.rs"],
            lambda w: (
                _inject_once(
                    w / "crates/cc-verify/src/diff.rs",
                    "            if !unstaged.status.success() && !staged.status.success() {\n"
                    "                let stderr = String::from_utf8_lossy(&out.stderr);\n"
                    "                let detail = stderr.trim();\n"
                    '                if detail.to_ascii_lowercase().contains("not a git repository") {\n'
                    "                    return Err(VerifyError::Git(format!(\n"
                    '                        "git diff failed: {detail} (no plain-folder baseline snapshot is available; pre-observation history is unavailable/unverified — capture a first-observation snapshot via `task start` and pass `--task <id>` or `--baseline-snapshot <dir>`)"\n'
                    "                    )));\n"
                    "                }\n"
                    '                return Err(VerifyError::Git(format!("git diff failed: {detail}")));\n'
                    "            }",
                    "            if false { let _ = &out; }",
                ),
                _inject_once(
                    w / "crates/cc-verify/src/checks.rs",
                    "                if let Some(snap_dir) = &options.baseline_snapshot {\n"
                    "                    let snap = load_plain_folder_snapshot(snap_dir, workspace_root)?;",
                    "                if false {\n"
                    "                    let snap_dir = options.baseline_snapshot.as_ref().unwrap();\n"
                    "                    let snap = load_plain_folder_snapshot(snap_dir, workspace_root)?;",
                ),
            ),
            [
                "fix3_plain_folder_fail_closed_without_baseline",
                "fix3_plain_folder_task_snapshot_verify_and_hooks",
            ],
        ),
        (
            "ctrl_04_nested_repo_boundary_metadata_disabled",
            "Disable nested-repository / submodule boundary metadata emission in VerificationReport",
            ["crates/cc-verify/src/checks.rs"],
            lambda w: _inject_once(
                w / "crates/cc-verify/src/checks.rs",
                "        let nested_repositories = discover_nested_repositories(workspace_root);",
                "        let _ = discover_nested_repositories(workspace_root);\n"
                "        let nested_repositories: Vec<NestedRepositoryBoundary> = Vec::new();",
            ),
            [
                "fix4_nested_git_fsmonitor_blocked_and_boundary_metadata",
            ],
        ),
        (
            "ctrl_05_tracked_excluded_baseline_preservation_disabled",
            "Disable Git-tracked dist/ and build/ preservation in copy_dir_filtered baseline reruns",
            ["crates/cc-verify/src/checks.rs"],
            lambda w: _inject_once(
                w / "crates/cc-verify/src/checks.rs",
                "    let tracked_excluded = provider.tracked_excluded_dir_files(workspace_root);",
                "    let _ = provider.tracked_excluded_dir_files(workspace_root);\n"
                "    let tracked_excluded: BTreeSet<String> = BTreeSet::new();",
            ),
            [
                "fix5_tracked_dist_and_build_preserved_in_baseline_rerun",
            ],
        ),
    ]

    def _execute(work: Path, env: dict[str, str], candidate_bin: Path) -> dict[str, Any]:
        # Snapshot the restored candidate binary outside target/debug so faulty rebuilds don't overwrite it!
        restored_copy = work / "restored-code-companion"
        shutil.copy2(candidate_bin, restored_copy)
        results: list[dict[str, Any]] = []
        for ctrl_id, desc, patched_files, apply_fault, target_ids in controls_spec:
            try:
                res = _run_one_control(
                    work,
                    env,
                    restored_copy,
                    workers,
                    control_id=ctrl_id,
                    description=desc,
                    patched_files=patched_files,
                    apply_fault=apply_fault,
                    target_ids=target_ids,
                )
            except Exception as exc:
                res = {
                    "id": ctrl_id,
                    "description": desc,
                    "target_cases": target_ids,
                    "control_passed": False,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            results.append(res)

        passed = sum(1 for r in results if r.get("control_passed"))
        return {
            "suite": "provider_fixes_negative_controls",
            "patch_sha256": sha256_file(patch_path),
            "restored_binary": format_binary_label(restored_copy),
            "restored_binary_sha256": sha256_file(restored_copy),
            "workers": workers,
            "tokio_worker_threads": workers,
            "total_controls": len(results),
            "passed_controls": passed,
            "failed_controls": len(results) - passed,
            "controls": results,
        }

    if existing_work is not None and existing_env is not None and existing_candidate_bin is not None:
        return _execute(existing_work, existing_env, existing_candidate_bin)

    with tempfile.TemporaryDirectory(prefix="cc-pfix-ctrl-", dir="/var/tmp") as tmp:
        work, env = prepare_disposable_rust_copy(Path(tmp).resolve())
        apply_patch_to_copy(work, patch_path)
        candidate_bin = compile_disposable_cli(work, env)
        return _execute(work, env, candidate_bin)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run all 5 isolated disabled-guard negative controls in /var/tmp"
    )
    parser.add_argument("--patch", type=Path, default=DEFAULT_PATCH, help="Path to unified patch")
    parser.add_argument("--workers", type=int, default=None, help="Override TRIAL_TEST_WORKERS")
    parser.add_argument("--output", type=Path, default=None, help="Write JSON report to path")
    args = parser.parse_args()

    workers = get_workers(args.workers)
    report = run_all_controls(args.patch.resolve(), workers)
    encoded = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded)
    else:
        sys.stdout.write(encoded)
    return 0 if report["failed_controls"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
