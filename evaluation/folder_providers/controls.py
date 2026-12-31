"""Suite 4: Isolated negative-control tests built in disposable /var/tmp source copies.

Proves that our evaluation suites actually catch disabled protections BEFORE relying on
passes against the real Round 42 release binary:
  1. plain_folder_false_verify         -- disables non-Git error in cc-verify diff collection
  2. staged_unstaged_blind_source      -- disables staged/unstaged differentiation in trial source
  3. nested_git_boundary_disabled      -- disables reject_repo and is_protected_nested_git_path
  4. excluded_preimage_guard_disabled  -- disables pre-edit agreement & excluded-dir path guard
  5. rollover_and_snapshot_guards_off  -- disables rollover journal_conflicts, trial pre-write capture check,
                                          and finish_edit_for journal_failed escalation

DO-NOT-TOUCH guarantee:
- Copies code-companion-rs/{Cargo.toml,Cargo.lock,crates} into a fresh /var/tmp directory,
  reflinks target/debug/{deps,build,.fingerprint} into /var/tmp/.../target, builds strictly
  inside /var/tmp with CARGO_TARGET_DIR inside /var/tmp, and deletes the temp build directory
  unconditionally on exit. NEVER writes inside code-companion-rs/.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

from common import (
    DEFAULT_BINARY,
    REPO_ROOT,
    assert_no_ancestor_git,
    format_binary_label,
    get_workers,
    run_suite,
    sha256_file,
)
import dirty_git
import plain_folder
import rollover_snapshots

SRC_ROOT = REPO_ROOT / "code-companion-rs"


def _inject_once(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"Expected exactly 1 occurrence in {path.name} for {old!r}, found {count}")
    path.write_text(text.replace(old, new, 1))


def _prepare_build_copy(work: Path) -> dict[str, str]:
    assert_no_ancestor_git(work)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(SRC_ROOT / name, work / name)
    shutil.copytree(SRC_ROOT / "crates", work / "crates")
    target_debug = work / "target/debug"
    target_debug.mkdir(parents=True)
    for sub in ("deps", "build", ".fingerprint"):
        src_sub = SRC_ROOT / "target/debug" / sub
        if src_sub.exists():
            subprocess.run(
                ["cp", "-a", "--reflink=auto", str(src_sub), str(target_debug / sub)],
                check=True,
                stdin=subprocess.DEVNULL,
                capture_output=True,
            )
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(work / "target")
    env["CC"] = "/usr/bin/gcc"
    env["CXX"] = "/usr/bin/g++"
    return env


def _compile(work: Path, env: dict[str, str]) -> Path:
    proc = subprocess.run(
        ["cargo", "build", "--locked", "--offline", "-p", "cc-cli"],
        cwd=str(work),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Disposable fault build failed:\n{proc.stderr[-2000:]}")
    bin_path = work / "target/debug/code-companion"
    if not bin_path.is_file():
        raise RuntimeError(f"Compiled binary missing: {bin_path}")
    return bin_path


def _restore_files(work: Path, rel_paths: list[str]) -> None:
    for rel in rel_paths:
        shutil.copy2(SRC_ROOT / rel, work / rel)


def _run_control(
    work: Path,
    env: dict[str, str],
    release_bin: Path,
    workers: int,
    *,
    control_id: str,
    description: str,
    patched_files: list[str],
    apply_fault: Any,
    suite_name: str,
    suite_cases: list[Any],
    target_ids: list[str],
) -> dict[str, Any]:
    try:
        apply_fault(work)
        faulty_bin = _compile(work, env)
        faulty_report = run_suite(
            f"{suite_name}::{control_id}::faulty",
            suite_cases,
            binary=faulty_bin,
            workers=workers,
            only=target_ids,
        )
        restored_report = run_suite(
            f"{suite_name}::{control_id}::restored",
            suite_cases,
            binary=release_bin,
            workers=workers,
            only=target_ids,
        )
        faulty_failed_ids = [c["id"] for c in faulty_report["cases"] if not c["passed"]]
        restored_passed_ids = [c["id"] for c in restored_report["cases"] if c["passed"]]
        control_passed = (
            set(faulty_failed_ids) == set(target_ids)
            and set(restored_passed_ids) == set(target_ids)
        )
        return {
            "id": control_id,
            "description": description,
            "target_cases": target_ids,
            "control_passed": control_passed,
            "faulty_failed_count": len(faulty_failed_ids),
            "faulty_failed_ids": faulty_failed_ids,
            "faulty_errors": {
                c["id"]: c.get("error", "")[:200] for c in faulty_report["cases"] if not c["passed"]
            },
            "restored_passed_count": len(restored_passed_ids),
            "restored_passed_ids": restored_passed_ids,
        }
    finally:
        _restore_files(work, patched_files)


def run_all_controls(release_bin: Path, workers: int) -> dict[str, Any]:
    controls_spec = [
        (
            "ctrl_01_plain_folder_false_verify",
            "Disable non-Git error guard in cc-verify diff collection so plain folders return an empty diff and falsely pass",
            ["crates/cc-verify/src/diff.rs"],
            lambda w: _inject_once(
                w / "crates/cc-verify/src/diff.rs",
                'if !unstaged.status.success() && !staged.status.success() {\n'
                '                let stderr = String::from_utf8_lossy(&out.stderr);\n'
                '                return Err(VerifyError::Git(format!(\n'
                '                    "git diff failed: {}",\n'
                '                    stderr.trim()\n'
                '                )));\n'
                '            }',
                "if false { let _ = &out; }",
            ),
            "plain_folder",
            plain_folder.CASES,
            [
                "pf_07_verify_static_refuses_plain_folder",
                "pf_08_verify_run_tests_refuses_plain_folder",
                "pf_09_hooks_honest_on_plain_folder",
            ],
        ),
        (
            "ctrl_02_staged_unstaged_blind_source",
            "Disable staged/unstaged differentiation in trial source observation (conflate both to false)",
            ["crates/cc-cli/src/trial/linux/source.rs"],
            lambda w: _inject_once(
                w / "crates/cc-cli/src/trial/linux/source.rs",
                "state.staged = Some(index != head);\n"
                "                state.unstaged = index.as_ref().map(|entry| entry != &raw);\n"
                "                state.index_object = index;\n"
                "                state.head_object = head;",
                "let _ = (&index, &head, &raw);\n"
                "                state.staged = Some(false);\n"
                "                state.unstaged = Some(false);\n"
                "                state.index_object = None;\n"
                "                state.head_object = None;",
            ),
            "dirty_git",
            dirty_git.CASES,
            [
                "dg_staged_trial_create",
                "dg_staged_task_link",
                "dg_unstaged_trial_create",
                "dg_unstaged_task_link",
            ],
        ),
        (
            "ctrl_03_nested_git_boundary_disabled",
            "Disable nested-repo boundary refusal (reject_repo and is_protected_nested_git_path)",
            ["crates/cc-cli/src/trial.rs", "crates/cc-storage/src/checkpoint.rs"],
            lambda w: (
                _inject_once(
                    w / "crates/cc-cli/src/trial.rs",
                    "pub(crate) fn reject_repo(path: &Path) -> Result<()> {\n"
                    '        match fs::symlink_metadata(path.join(".git")) {\n'
                    "            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),\n"
                    "            Err(e) => Err(e.into()),\n"
                    "            Ok(_) => anyhow::bail!(\n"
                    '                "Trial storage and selected output cannot cross repository boundaries"\n'
                    "            ),\n"
                    "        }\n"
                    "    }",
                    "pub(crate) fn reject_repo(_path: &Path) -> Result<()> { Ok(()) }",
                ),
                _inject_once(
                    w / "crates/cc-storage/src/checkpoint.rs",
                    "if self.is_protected_nested_git_path(&normalized) {\n"
                    '            return Err(StorageError::InvalidInput(format!(\n'
                    '                "refusing to modify path inside nested git repository: {normalized:?}"\n'
                    "            )));\n"
                    "        }",
                    "if false { let _ = self.is_protected_nested_git_path(&normalized); }",
                ),
            ),
            "dirty_git",
            dirty_git.CASES,
            [
                "dg_nested_git_task_start",
                "dg_nested_git_trial_create",
                "dg_nested_git_task_link",
                "dg_nested_git_undo_last_edit",
            ],
        ),
        (
            "ctrl_04_excluded_preimage_guard_disabled",
            "Disable pre-edit checkpoint agreement and excluded-dir refusal so excluded files get falsely deleted on undo",
            ["crates/cc-storage/src/checkpoint.rs"],
            lambda w: (
                _inject_once(
                    w / "crates/cc-storage/src/checkpoint.rs",
                    "if !agrees {\n"
                    '                return Err(StorageError::InvalidInput(format!(\n'
                    '                    "checkpoint cannot confirm original contents of \'{normalized}\'. File left untouched."\n'
                    "                )));\n"
                    "            }",
                    "let _ = agrees;",
                ),
                _inject_once(
                    w / "crates/cc-storage/src/checkpoint.rs",
                    "if s == STATE_DIR_NAME || EXCLUDED_DIR_NAMES.contains(&s.as_ref()) {\n"
                    "                    return false;\n"
                    "                }",
                    "if s == STATE_DIR_NAME {\n                    return false;\n                }",
                ),
            ),
            "dirty_git",
            dirty_git.CASES,
            ["dg_excluded_undo_last_edit"],
        ),
        (
            "ctrl_05_rollover_and_snapshot_guards_disabled",
            "Disable rollover journal_conflicts fallback, finish_edit_for journal_failed escalation, and trial pre-write capture guard",
            ["crates/cc-cli/src/task/linux.rs", "crates/cc-cli/src/server.rs"],
            lambda w: (
                _inject_once(
                    w / "crates/cc-cli/src/task/linux.rs",
                    "    // Retention limits or old software can explain a missing binding.\n"
                    "    // Neither can establish the completion of this particular operation.\n"
                    "    needs_record\n"
                    "}",
                    "    let _ = needs_record;\n    false\n}",
                ),
                _inject_once(
                    w / "crates/cc-cli/src/server.rs",
                    "        if out.is_error\n"
                    "            || self.record_undo_journal_for(client_id, tool_name, checkpoint_id, &out.files_written)\n"
                    "        {\n"
                    "            out\n"
                    "        } else {\n"
                    "            out.journal_failed()\n"
                    "        }",
                    "        let _ = self.record_undo_journal_for(client_id, tool_name, checkpoint_id, &out.files_written);\n"
                    "        out",
                ),
                _inject_once(
                    w / "crates/cc-cli/src/server.rs",
                    "                    if captured != Some(true) || target != root.join(&scope.name) {\n"
                    "                        return ToolExecutionOutput::err_text(\n"
                    '                            "Trial capture failed. No edit attempted.",\n'
                    "                        );\n"
                    "                    }",
                    "                    let _ = captured;\n"
                    "                    if target != root.join(&scope.name) {\n"
                    "                        return ToolExecutionOutput::err_text(\"bad target\");\n"
                    "                    }",
                ),
            ),
            "rollover_snapshots",
            rollover_snapshots.CASES,
            [
                "rs_01_ordinary_rollover_505_edits_task_status_and_undo",
                "rs_09_write_while_checkpoints_corrupted_marks_partial",
                "rs_10_trial_corrupted_checkpoint_blocks_write_and_undo",
            ],
        ),
    ]

    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="cc-fp-ctrl-", dir="/var/tmp") as tmp:
        work = Path(tmp).resolve()
        env = _prepare_build_copy(work)
        for (
            ctrl_id,
            desc,
            patched_files,
            apply_fault,
            suite_name,
            suite_cases,
            target_ids,
        ) in controls_spec:
            try:
                res = _run_control(
                    work,
                    env,
                    release_bin,
                    workers,
                    control_id=ctrl_id,
                    description=desc,
                    patched_files=patched_files,
                    apply_fault=apply_fault,
                    suite_name=suite_name,
                    suite_cases=suite_cases,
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
        "suite": "negative_controls",
        "restored_binary": format_binary_label(release_bin),
        "restored_binary_sha256": sha256_file(release_bin),
        "workers": workers,
        "tokio_worker_threads": workers,
        "total_controls": len(results),
        "passed_controls": passed,
        "failed_controls": len(results) - passed,
        "controls": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run isolated negative-control tests in /var/tmp")
    parser.add_argument("--bin", dest="binary", default=None, help="Path to restored release binary")
    parser.add_argument("--workers", type=int, default=None, help="Override TRIAL_TEST_WORKERS")
    parser.add_argument("--output", type=Path, default=None, help="Write JSON report to path")
    args = parser.parse_args()

    release_bin = Path(args.binary).resolve() if args.binary else DEFAULT_BINARY.resolve()
    workers = get_workers(args.workers)
    report = run_all_controls(release_bin, workers)
    encoded = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded)
    else:
        sys.stdout.write(encoded)
    return 0 if report["failed_controls"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
