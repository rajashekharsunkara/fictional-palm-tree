"""Build and verify per-protection disabled-guard negative controls (Linux, disposable copies).

Each control starts from a clean staged `integ` copy (capture_gaps + recovery.patch + candidate.patch)
and disables EXACTLY ONE protection via exact single-occurrence replacement, proving that the
targeted assertion fails with the guard disabled and passes with it restored.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build as bld  # noqa: E402


def replace_once(path: Path, old: str, new: str, label: str) -> None:
    text = path.read_text()
    count = text.count(old)
    if count != 1:
        raise ValueError(f"{path.name} [{label}]: expected 1 occurrence, found {count}")
    path.write_text(text.replace(old, new, 1))


def apply_control(mode: str, work: Path) -> None:
    task_rs = work / "crates/cc-cli/src/task/linux.rs"
    server_rs = work / "crates/cc-cli/src/server.rs"
    ops_rs = work / "crates/cc-storage/src/operations.rs"

    if mode == "ctrl-no-perfile":
        replace_once(
            task_rs,
            """        let mut bound_undo_ops = HashSet::new();
        let mut unbound_undone_files = 0usize;
        for file in &rec.files {
            if let Some(undo_id) = file.undo_operation_id.as_deref() {
                if !file.undone
                    || !Uuid::parse_str(undo_id).is_ok_and(|uuid| uuid.to_string() == undo_id)
                    || !rec.undo_operations.iter().any(|op| op == undo_id)
                {
                    return JournalObservation::Damaged;
                }
                bound_undo_ops.insert(undo_id);
            } else if file.undone {
                unbound_undone_files += 1;
            }
            if file
                .undo_client_id
                .as_deref()
                .is_some_and(|c| !file.undone || c.trim().is_empty())
                || file
                    .undo_task_revision
                    .is_some_and(|rev| !file.undone || rev == 0)
            {
                return JournalObservation::Damaged;
            }
        }
        let unbound_undo_ops = rec.undo_operations.len().saturating_sub(bound_undo_ops.len());
        if unbound_undo_ops > unbound_undone_files {
            return JournalObservation::Damaged;
        }""",
            """        let _ = rec;""",
            "disable per-file structural validation",
        )
        replace_once(
            task_rs,
            """        let bound_raw: Vec<_> = rec
            .files
            .iter()
            .filter(|f| f.undone && f.undo_operation_id.as_deref() == Some(op_id.as_str()))
            .collect();""",
            """        let bound_raw: Vec<_> = rec
            .files
            .iter()
            .filter(|f| f.undone)
            .collect();""",
            "revert undo match to record-level union",
        )
        replace_once(
            task_rs,
            """        ledger_files.sort();
        bound_files.sort();
        return ledger_files != bound_files;""",
            """        return ledger_files.iter().any(|w| !bound_files.contains(w));""",
            "revert multiset equality to subset",
        )

    elif mode == "ctrl-no-binding-meta":
        replace_once(
            task_rs,
            """            || !is_git_commit_id(&rec.checkpoint_id)
            || rec.root_id.as_deref().is_some_and(|r| !is_sha256_hex(r))
            || rec.task_revision == Some(0)""",
            """""",
            "disable checkpoint/root/rev structural checks",
        )
        replace_once(
            task_rs,
            """            || rec.root_id.as_deref().is_some_and(|r| r != call.origin)
            || rec
                .task_revision
                .is_some_and(|rev| rev != call.operation.revision)""",
            """""",
            "disable creator root/rev checks",
        )
        replace_once(
            task_rs,
            """        if rec.root_id.as_deref().is_some_and(|r| r != call.origin) {
            return true;
        }""",
            """""",
            "disable undo root check",
        )
        replace_once(
            task_rs,
            """        if bound_raw.is_empty()
            || bound_raw.iter().any(|f| {
                f.undo_client_id
                    .as_deref()
                    .is_some_and(|c| c != row.client_id || c != call.operation.client)
                    || f.undo_task_revision
                        .is_some_and(|rev| rev != call.operation.revision)
            })
        {
            return true;
        }""",
            """        if bound_raw.is_empty() {
            return true;
        }""",
            "disable per-file undo_client_id and undo_task_revision checks",
        )

    elif mode == "ctrl-no-ops-readonly-check":
        replace_once(
            task_rs,
            ".map(|(root, key)| (key, cc_storage::inspect_operations_readonly(root)))",
            ".map(|(_root, key)| (key, cc_storage::OperationsSnapshot::Absent))",
            "disable read-only operations.json cross-check in task status",
        )

    elif mode == "ctrl-no-recovery-guard":
        replace_once(
            server_rs,
            """        let valid_cp = (record.checkpoint_id.len() == 40 || record.checkpoint_id.len() == 64)
            && record
                .checkpoint_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
        if !valid_cp {
            return Err("Refusing undo: invalid or missing checkpoint identifier.".to_string());
        }
        let current_root_id = workspace_root_identity(root)
            .map_err(|_| "Refusing undo: unable to verify workspace root identity.".to_string())?;
        if let Some(expected_root) = record.root_id.as_deref() {
            if expected_root != current_root_id {
                return Err(
                    "Refusing undo: undo journal record belongs to a different workspace root."
                        .to_string(),
                );
            }
        }
        self.validate_unresolved_scope(root, handle, target_file, Some(record))?;
        if let Some(op_id) = record.operation_id.as_deref() {
            let (found, total, existed) = handle
                .operations
                .find_operation(op_id)
                .map_err(|_| "Operation history unavailable. Undo refused.".to_string())?;
            if let Some(op) = found {
                let state_ok = op.state == OperationState::Completed
                    || (matches!(record.tool.as_str(), "run_command" | "run_safe_command")
                        && op.state == OperationState::Partial);
                if !state_ok {
                    return Err(
                        "Refusing undo: originating operation is incomplete or did not complete cleanly."
                            .to_string(),
                    );
                }
                if op.client_id != record.client_id || op.tool != record.tool {
                    return Err(
                        "Refusing undo: operation receipt mismatches journal client or tool."
                            .to_string(),
                    );
                }
                if let Some(op_root) = op.root_id.as_deref() {
                    if record.root_id.as_deref() != Some(op_root) || op_root != current_root_id {
                        return Err(
                            "Refusing undo: operation receipt root identity mismatches journal."
                                .to_string(),
                        );
                    }
                }
                if let Some(op_rev) = op.task_revision {
                    if record.task_revision != Some(op_rev) {
                        return Err(
                            "Refusing undo: operation receipt task revision mismatches journal."
                                .to_string(),
                        );
                    }
                }
                if let Some(op_cp) = op.checkpoint_id.as_deref() {
                    if op_cp != record.checkpoint_id {
                        return Err(
                            "Refusing undo: operation receipt checkpoint mismatches journal."
                                .to_string(),
                        );
                    }
                } else if op.root_id.is_some() && op.state == OperationState::Completed {
                    return Err(
                        "Refusing undo: operation receipt is missing its bound checkpoint."
                            .to_string(),
                    );
                }
            } else if existed
                && total < cc_storage::MAX_OPERATION_RECORDS
                && record.root_id.is_some()
            {
                return Err(
                    "Refusing undo: originating operation receipt is missing from operation history."
                        .to_string(),
                );
            }
        }
        Ok(())""",
            """        let _ = (root, handle, record, target_file);
        Ok(())""",
            "disable validate_recovery_record guard",
        )

    elif mode == "ctrl-no-scope-guard":
        replace_once(
            ops_rs,
            """fn unresolved_targets_from_records(
    records: &[OperationRecord],
    session_id: &str,
    exclude_op_id: Option<&str>,
) -> Option<Vec<String>> {""",
            """fn unresolved_targets_from_records(
    _records: &[OperationRecord],
    _session_id: &str,
    _exclude_op_id: Option<&str>,
) -> Option<Vec<String>> {
    Some(Vec::new())
}
#[allow(dead_code)]
fn _unused_unresolved_targets_from_records(
    records: &[OperationRecord],
    session_id: &str,
    exclude_op_id: Option<&str>,
) -> Option<Vec<String>> {""",
            "disable operations.rs unresolved target scoping",
        )
        replace_once(
            server_rs,
            """        let unresolved = handle
            .operations
            .unresolved_targets_for_undo(
                &self.session_id,
                self.reservation_op_id
                    .as_deref()
                    .or(self.operation_id.as_deref()),
            )
            .map_err(|_| "Operation history unavailable. Undo refused.".to_string())?;""",
            """        let _ = (root, handle, target_file, record);
        return Ok(());
        #[allow(unreachable_code)]
        let unresolved = handle
            .operations
            .unresolved_targets_for_undo(
                &self.session_id,
                self.reservation_op_id
                    .as_deref()
                    .or(self.operation_id.as_deref()),
            )
            .map_err(|_| "Operation history unavailable. Undo refused.".to_string())?;""",
            "disable server.rs validate_unresolved_scope",
        )
    else:
        raise ValueError(f"unknown control mode: {mode}")


CONTROLS = (
    "ctrl-no-perfile",
    "ctrl-no-binding-meta",
    "ctrl-no-ops-readonly-check",
    "ctrl-no-recovery-guard",
    "ctrl-no-scope-guard",
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build",))
    parser.add_argument("mode", choices=CONTROLS)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    if args.work_dir.exists():
        shutil.rmtree(args.work_dir)
    work = bld.copy_base(args.work_dir)
    bld.apply_layers("integ", work)
    apply_control(args.mode, work)
    for rs in (work / "crates").rglob("*.rs"):
        os.utime(rs, None)
    tmp_dir = args.target_dir / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    env = bld.cargo_env(args.target_dir, tmp_dir)
    subprocess.run(
        ["cargo", "build", "--offline", "--locked", "-p", "cc-cli"],
        cwd=work,
        env=env,
        check=True,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(args.target_dir / "debug/code-companion", args.out)
    digest = hashlib.sha256(args.out.read_bytes()).hexdigest()
    print(json.dumps({"mode": args.mode, "binary_sha256": digest, "out": str(args.out)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
