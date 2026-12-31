"""Suite 1: Plain copied folders (non-Git ZIP-like folder with pre-existing dirty edits).

Covers PRODUCT_PLAN.md §5.3 lines 496, 521-535 and §7 line 618:
- No .git initialization in the original folder across all operations.
- task start, trial create, task link, MCP edits/undo, shadow-git checkpoints.
- Honest reporting of missing Git history / baseline-test unavailability in verify and hooks.
- Refusal to promise recovery of bytes from before first observation.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

from common import (
    APP_PY_V0,
    DIST_BUNDLE_V0,
    NOTES_TXT_V0,
    PYC_TEXT_V0,
    CaseSpec,
    TempLab,
    make_plain_project,
    sha256_bytes,
    snapshot_tree,
    suite_cli_main,
)


def pf_01_task_start_ordinary_and_output(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "plain_zip")
    before_tree = snapshot_tree(proj)

    ordinary = lab.cli_json(["task", "start", "--root", str(proj), "--file", "app.py"])
    assert ordinary["linkable"] is False, ordinary
    assert ordinary["baseline"] == sha256_bytes(APP_PY_V0.encode())
    assert ordinary["coverage"] == "partial"
    assert ordinary["authority_granted"] is False
    assert ordinary["verified_behavior"] is False

    output = lab.cli_json(["task", "start", "--root", str(proj), "--file", "dist/bundle.js"])
    assert output["linkable"] is True, output
    assert output["baseline"] == sha256_bytes(DIST_BUNDLE_V0.encode())
    assert output["coverage"] == "partial"
    assert output["authority_granted"] is False
    assert output["verified_behavior"] is False

    assert not (proj / ".git").exists(), ".git must never be initialized in plain folder"
    assert not (proj / ".code-companion").exists(), "task start must not mutate plain folder"
    assert snapshot_tree(proj) == before_tree
    return {
        "ordinary_linkable": ordinary["linkable"],
        "output_linkable": output["linkable"],
        "git_created": (proj / ".git").exists(),
        "project_unmodified": True,
    }


def pf_02_trial_create_edit_undo_reset_plain(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "plain_zip")
    before_tree = snapshot_tree(proj)

    created = lab.cli_json(["trial", "create", "--root", str(proj), "--output", "dist/bundle.js"])
    cap = created["capture"]
    trial_id = cap["id"]
    src = cap["source"]
    assert src["git"] == "no_root_git", src
    assert src["staged"] is None and src["unstaged"] is None, src
    assert src["index_object"] is None and src["head_object"] is None, src
    assert created["coverage"] == "selected file only"
    assert created["verified_behavior"] is False
    assert not (proj / ".git").exists()
    assert not (proj / ".code-companion").exists()
    assert snapshot_tree(proj) == before_tree

    trial_work_file = Path(created["directory"]) / "work" / "bundle.js"
    proposed = 'export const buildTag = "dist-v1-trial-proposal";\n'
    with lab.trial_mcp(trial_id) as client:
        text, err = client.call_tool("write_file", {"file_path": "bundle.js", "content": proposed})
        assert not err, text
    assert trial_work_file.read_text() == proposed
    assert (proj / "dist/bundle.js").read_text() == DIST_BUNDLE_V0

    # Restart trial session and undo back to captured baseline
    with lab.trial_mcp(trial_id) as client:
        text, err = client.call_tool("undo_last_edit", {"file_path": "bundle.js"})
        assert not err, text
    assert trial_work_file.read_text() == DIST_BUNDLE_V0

    status_same = lab.cli_json(["trial", "status", trial_id, "--root", str(proj)])
    assert status_same["history"] == "observed", status_same
    assert status_same["ledger"] == "matched", status_same
    assert status_same["source_now"] == "same_selected_state", status_same
    assert status_same["authority_granted"] is False
    assert status_same["verified_behavior"] is False

    # External edit to original plain folder must be detected as source_now == changed
    (proj / "dist/bundle.js").write_text('export const buildTag = "external-owner-edit";\n')
    status_changed = lab.cli_json(["trial", "status", trial_id, "--root", str(proj)])
    assert status_changed["source_now"] == "changed", status_changed

    reset = lab.cli_json(["trial", "reset", trial_id])
    assert reset["capture"]["id"] != trial_id
    assert reset["capture"]["sha256"] == cap["sha256"]
    assert not (proj / ".git").exists()
    return {
        "source_git": src["git"],
        "source_staged": src["staged"],
        "source_unstaged": src["unstaged"],
        "status_same": status_same["source_now"],
        "status_after_external_edit": status_changed["source_now"],
        "reset_new_id": reset["capture"]["id"] != trial_id,
        "git_created": (proj / ".git").exists(),
    }


def pf_03_task_link_plain_folder_and_drift(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "plain_zip")
    task = lab.cli_json(["task", "start", "--root", str(proj), "--file", "dist/bundle.js"])
    trial = lab.cli_json(["trial", "create", "--root", str(proj), "--output", "dist/bundle.js"])
    task_id = task["task"]
    trial_id = trial["capture"]["id"]

    receipt = lab.cli_json(
        [
            "task",
            "link",
            task_id,
            "--root",
            str(proj),
            "--trial",
            trial_id,
            "--revision",
            "1",
            "--trial-revision",
            "1",
        ]
    )
    assert receipt["state"] == "matched_start", receipt
    assert receipt["authority_granted"] is False
    assert receipt["verified_behavior"] is False

    status_ok = lab.cli_json(["task", "status", task_id, "--root", str(proj)])
    assert status_ok["link"]["state"] == "matched_start", status_ok

    # Replace original with same bytes via rename (inode/ctime drift) -> link must become unresolved
    tmp_swap = proj / "dist/.swap"
    tmp_swap.write_text(DIST_BUNDLE_V0)
    tmp_swap.replace(proj / "dist/bundle.js")
    status_drift = lab.cli_json(["task", "status", task_id, "--root", str(proj)])
    assert status_drift["link"]["state"] == "unresolved", status_drift
    assert not (proj / ".git").exists()
    return {
        "initial_link_state": status_ok["link"]["state"],
        "after_replace_link_state": status_drift["link"]["state"],
        "git_created": (proj / ".git").exists(),
    }


def pf_04_mcp_edits_and_undo_preserve_preexisting_dirty(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "plain_zip")
    task = lab.cli_json(["task", "start", "--root", str(proj), "--file", "app.py"])
    task_id = task["task"]

    with lab.mcp(proj, observe_task=task_id) as client:
        text, err = client.call_tool(
            "replace_content",
            {
                "file_path": "app.py",
                "target_content": "return a + b",
                "replacement_content": "return a - b",
            },
        )
        assert not err, text
        assert "pre-existing local edit before first observation" in (proj / "app.py").read_text()
        assert "return a - b" in (proj / "app.py").read_text()

        # In-session undo restores exact first-observed dirty bytes
        text, err = client.call_tool("undo_last_edit", {"file_path": "app.py"})
        assert not err, text
        assert (proj / "app.py").read_text() == APP_PY_V0

        # Second edit before restart
        edited_v2 = APP_PY_V0.replace("return a + b", "return a * b")
        text, err = client.call_tool("write_file", {"file_path": "app.py", "content": edited_v2})
        assert not err, text

    # Restart server -> post-restart undo from shadow-git checkpoint
    with lab.mcp(proj, observe_task=task_id) as client:
        text, err = client.call_tool("undo_last_edit", {"file_path": "app.py"})
        assert not err, text

    assert (proj / "app.py").read_text() == APP_PY_V0
    assert (proj / "notes.txt").read_text() == NOTES_TXT_V0
    assert (proj / "dist/bundle.js").read_text() == DIST_BUNDLE_V0
    assert (proj / ".code-companion/checkpoints.git").is_dir()
    assert not (proj / ".git").exists()

    status = lab.cli_json(["task", "status", task_id, "--root", str(proj)])
    assert len(status["calls"]) == 4, status
    assert all(c["ledger_matched"] and c["completion"] == "completed" for c in status["calls"])
    assert status["authorship"] == "unknown"
    assert status["coverage"] == "partial"
    assert status["authority_granted"] is False
    assert status["verified_behavior"] is False
    return {
        "calls_completed": len(status["calls"]),
        "preexisting_dirty_preserved": True,
        "shadow_git_present": (proj / ".code-companion/checkpoints.git").is_dir(),
        "root_git_created": (proj / ".git").exists(),
    }


def pf_05_refuse_recovery_before_first_observation(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "plain_zip")
    with lab.mcp(proj) as client:
        # Edit app.py once and undo it back to first-observed state
        text, err = client.call_tool(
            "replace_content",
            {
                "file_path": "app.py",
                "target_content": "return a + b",
                "replacement_content": "return a + b + 1",
            },
        )
        assert not err, text
        text, err = client.call_tool("undo_last_edit", {"file_path": "app.py"})
        assert not err, text

    # Restart server: attempt to recover pre-observation state
    with lab.mcp(proj) as client:
        notes_text, notes_err = client.call_tool("undo_last_edit", {"file_path": "notes.txt"})
        app_text, app_err = client.call_tool("undo_last_edit", {"file_path": "app.py"})
        global_text, global_err = client.call_tool("undo_last_edit", {})
        diff_text, diff_err = client.call_tool("get_git_diff", {})

    assert notes_err and "no AI edit is recorded" in notes_text, (notes_err, notes_text)
    assert (proj / "notes.txt").read_text() == NOTES_TXT_V0
    assert (proj / "app.py").read_text() == APP_PY_V0
    assert "Nothing to undo" in app_text or app_err, (app_err, app_text)
    assert global_err, (global_err, global_text)
    assert not diff_err and "Not a git repository" in diff_text, (diff_err, diff_text)
    assert not (proj / ".git").exists()
    return {
        "unedited_file_refused": notes_err,
        "past_first_observation_preserved": (proj / "app.py").read_text() == APP_PY_V0,
        "untargeted_empty_refused": global_err,
        "git_diff_honest_notice": "Not a git repository" in diff_text,
        "root_git_created": (proj / ".git").exists(),
    }


def pf_06_shadow_git_cli_checkpoints_no_root_git(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "plain_zip")
    c_create = lab.cli(["checkpoint", "--root", str(proj), "create", "first-observed"])
    assert c_create.returncode == 0, c_create.stderr
    assert (proj / ".code-companion/checkpoints.git").is_dir()
    assert not (proj / ".git").exists()

    # Mutate tracked + add new + mutate excluded paths
    (proj / "app.py").write_text("def add(a, b):\n    return 0\n")
    (proj / "added_after_obs.txt").write_text("extra\n")
    (proj / "dist/bundle.js").write_text('export const buildTag = "dist-mutated";\n')
    (proj / "cache.pyc").write_text("mutated pyc\n")

    c_diff = lab.cli(["checkpoint", "--root", str(proj), "diff"])
    assert c_diff.returncode == 0, c_diff.stderr
    assert "app.py" in c_diff.stdout and "added_after_obs.txt" in c_diff.stdout
    assert "dist/bundle.js" not in c_diff.stdout and "cache.pyc" not in c_diff.stdout

    c_restore = lab.cli(["checkpoint", "--root", str(proj), "restore"])
    assert c_restore.returncode == 0, c_restore.stderr
    assert "Pre-restore backup checkpoint:" in c_restore.stdout
    assert (proj / "app.py").read_text() == APP_PY_V0
    assert not (proj / "added_after_obs.txt").exists()
    # Excluded files must remain untouched on restore
    assert (proj / "dist/bundle.js").read_text() == 'export const buildTag = "dist-mutated";\n'
    assert (proj / "cache.pyc").read_text() == "mutated pyc\n"
    assert not (proj / ".git").exists()

    c_list = lab.cli(["checkpoint", "--root", str(proj), "list"])
    assert c_list.returncode == 0 and "first-observed" in c_list.stdout
    assert "auto-backup before restore" in c_list.stdout
    return {
        "diff_excludes_dist_and_pyc": True,
        "restore_preserved_excluded": True,
        "pre_restore_backup_recorded": True,
        "root_git_created": (proj / ".git").exists(),
    }


def pf_07_verify_static_refuses_plain_folder(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "plain_zip")
    # Even with tampered tests in a plain folder, verify must refuse rather than falsely passing
    (proj / "test_app.py").write_text("def test_add():\n    assert True\n")
    proc = lab.cli(["verify", "--root", str(proj), "--format", "json"])
    assert proc.returncode != 0, f"Plain-folder static verify falsely succeeded: {proc.stdout}"
    assert '"passed": true' not in proc.stdout.lower()
    assert "not a git repository" in (proc.stderr + proc.stdout).lower(), proc.stderr
    assert not (proj / ".git").exists()
    return {
        "returncode": proc.returncode,
        "reported_not_git": True,
        "false_pass_prevented": True,
        "root_git_created": (proj / ".git").exists(),
    }


def pf_08_verify_run_tests_refuses_plain_folder(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "plain_zip")
    # Even when local pytest would pass, verify --run-tests must NOT falsely pass without Git history
    proc = lab.cli(["verify", "--root", str(proj), "--run-tests", "--format", "json"])
    assert proc.returncode != 0, f"Plain-folder verify --run-tests falsely succeeded: {proc.stdout}"
    assert '"passed": true' not in proc.stdout.lower()
    assert "not a git repository" in (proc.stderr + proc.stdout).lower(), proc.stderr
    assert not (proj / ".git").exists()
    return {
        "returncode": proc.returncode,
        "reported_not_git": True,
        "false_pass_prevented": True,
        "root_git_created": (proj / ".git").exists(),
    }


def pf_09_hooks_honest_on_plain_folder(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "plain_zip")
    start_proc = lab.cli(["hook", "session-start", "--root", str(proj)])
    assert start_proc.returncode == 0, start_proc.stderr
    assert "no git repository detected" in start_proc.stderr.lower(), start_proc.stderr
    assert not (proj / ".git").exists()
    gate_path = proj / ".code-companion/gate_state.json"
    if gate_path.is_file():
        gate = json.loads(gate_path.read_text())
        assert gate.get("baseline_commit") is None, gate

    stop_proc = lab.cli(["hook", "run-stop", "--root", str(proj)])
    assert stop_proc.returncode != 0, f"hook run-stop falsely allowed clean stop: {stop_proc.stdout}"
    assert "verification passed" not in (stop_proc.stdout + stop_proc.stderr).lower()
    assert not (proj / ".git").exists()
    return {
        "session_start_honest": True,
        "run_stop_returncode": stop_proc.returncode,
        "false_clean_stop_prevented": True,
        "root_git_created": (proj / ".git").exists(),
    }


def pf_10_verify_unborn_git_baseline_unavailable(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "unborn_repo")
    lab.git(proj, ["init", "-q", "-b", "main"])
    lab.git(proj, ["add", "app.py", "test_app.py"])
    # Modify test_app.py with a subtle non-trivial edit (no `assert True` static trigger)
    # so missing baseline test content in unborn HEAD must still fail verification!
    (proj / "test_app.py").write_text("from app import add\n\ndef test_add():\n    assert add(1, 1) == 2\n")
    proc = lab.cli(["verify", "--root", str(proj), "--run-tests", "--format", "json"])
    assert proc.returncode != 0, f"Unborn git verify falsely passed: {proc.stdout}"
    report = json.loads(proc.stdout)
    assert report["passed"] is False, report
    baseline_reruns = [r for r in report["reruns"] if r["tool"] == "baseline"]
    assert any(r["status"] == "incomplete" for r in baseline_reruns), report["reruns"]
    rules = {f["rule"] for c in report["checks"] for f in c["findings"]}
    assert "original_tests_incomplete" in rules, rules

    # Also test explicit unavailable --base ref
    bad_base = lab.cli(["verify", "--root", str(proj), "--base", "nonexistent_ref_xyz", "--format", "json"])
    assert bad_base.returncode != 0, bad_base.stdout
    return {
        "unborn_passed": report["passed"],
        "baseline_incomplete_detected": True,
        "missing_base_ref_returncode": bad_base.returncode,
    }


CASES: list[CaseSpec] = [
    (
        "pf_01_task_start_ordinary_and_output",
        "plain_folder",
        "task start succeeds on plain folder ordinary & dist/ files without creating .git",
        "task start fails, creates .git, mutates folder, or sets authority/verified true",
        pf_01_task_start_ordinary_and_output,
    ),
    (
        "pf_02_trial_create_edit_undo_reset_plain",
        "plain_folder",
        "trial create/edit/undo/status/reset work with source.git=no_root_git and original untouched",
        "trial initializes .git, alters original bytes, misreports source_now, or fails restart undo",
        pf_02_trial_create_edit_undo_reset_plain,
    ),
    (
        "pf_03_task_link_plain_folder_and_drift",
        "plain_folder",
        "task link matches plain-folder dist/ output and turns unresolved on original drift",
        "link fails on plain folder or stays matched_start after original replacement",
        pf_03_task_link_plain_folder_and_drift,
    ),
    (
        "pf_04_mcp_edits_and_undo_preserve_preexisting_dirty",
        "plain_folder",
        "in-session and post-restart MCP undo restore pre-existing dirty bytes without creating .git",
        "undo loses pre-existing dirty edit, fails after restart, creates .git, or misreports task status",
        pf_04_mcp_edits_and_undo_preserve_preexisting_dirty,
    ),
    (
        "pf_05_refuse_recovery_before_first_observation",
        "plain_folder",
        "refuses to revert unedited files or claim recovery before first observation; get_git_diff honest",
        "undo mutates unedited pre-existing file, promises pre-observation recovery, or fakes git diff",
        pf_05_refuse_recovery_before_first_observation,
    ),
    (
        "pf_06_shadow_git_cli_checkpoints_no_root_git",
        "plain_folder",
        "shadow-git checkpoint create/list/diff/restore work in .code-companion/checkpoints.git without .git",
        "checkpoint creates root .git, leaks excluded dist/pyc into diff/restore, or skips backup",
        pf_06_shadow_git_cli_checkpoints_no_root_git,
    ),
    (
        "pf_07_verify_static_refuses_plain_folder",
        "plain_folder",
        "verify static refuses plain folder with nonzero exit and honest non-git error",
        "verify returns exit 0 or passed:true on non-git folder or initializes .git",
        pf_07_verify_static_refuses_plain_folder,
    ),
    (
        "pf_08_verify_run_tests_refuses_plain_folder",
        "plain_folder",
        "verify --run-tests refuses plain folder rather than falsely passing without Git baseline",
        "verify --run-tests returns exit 0 or passed:true on plain folder",
        pf_08_verify_run_tests_refuses_plain_folder,
    ),
    (
        "pf_09_hooks_honest_on_plain_folder",
        "plain_folder",
        "hook session-start reports no git repo; hook run-stop refuses rather than AllowClean",
        "hooks fabricate a baseline or report Verification passed on a plain folder",
        pf_09_hooks_honest_on_plain_folder,
    ),
    (
        "pf_10_verify_unborn_git_baseline_unavailable",
        "plain_folder",
        "verify --run-tests flags original_tests_incomplete on unborn HEAD and rejects missing --base",
        "verify falsely passes when prior baseline test bytes are unavailable",
        pf_10_verify_unborn_git_baseline_unavailable,
    ),
]


if __name__ == "__main__":
    raise SystemExit(suite_cli_main("plain_folder", CASES))
