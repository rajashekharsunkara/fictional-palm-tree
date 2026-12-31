"""Suite 3: Journal rollover (500+ edits) and unavailable/corrupted shadow-git checkpoints.

Covers PRODUCT_PLAN.md §5.3 lines 495-496, 527 and §7 line 618:
- Exceeding MAX_UNDO_JOURNAL_RECORDS (500) in both ordinary workspaces and trials.
- Missing/corrupted checkpoints.git directory, loose blob objects, commit objects, and checkpoints.index.
- Verifies rollover and unavailable snapshots NEVER silently overwrite live work or report
  false completion/recoverability in task status or undo_last_edit.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
from typing import Any

from common import (
    DIST_BUNDLE_V0,
    CaseSpec,
    TempLab,
    make_plain_project,
    read_undo_journal,
    sha256_bytes,
    suite_cli_main,
)


def _shadow_git_rev_parse(lab: TempLab, proj: Path, rev: str) -> str:
    git_dir = proj / ".code-companion/checkpoints.git"
    proc = subprocess.run(
        ["git", "--git-dir", str(git_dir), "rev-parse", "--verify", rev],
        env=lab.env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if proc.returncode != 0:
        raise AssertionError(f"shadow-git rev-parse {rev} failed: {proc.stderr}")
    return proc.stdout.strip()


def _loose_object_path(git_dir: Path, oid: str) -> Path:
    return git_dir / "objects" / oid[:2] / oid[2:]


def rs_01_ordinary_rollover_505_edits_task_status_and_undo(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "rollover_ordinary")
    (proj / "aged_out.txt").write_text("aged v0\n")
    (proj / "churn.txt").write_text("churn 0\n")
    task = lab.cli_json(["task", "start", "--root", str(proj), "--file", "app.py"])
    tid = task["task"]

    with lab.mcp(proj, observe_task=tid) as client:
        # Edit #1: aged_out.txt (will be drained when total edits exceed 500)
        t, e = client.call_tool("write_file", {"file_path": "aged_out.txt", "content": "aged v1\n"})
        assert not e, t
        # Edits #2..#505 (504 edits on churn.txt -> total 505 > MAX_UNDO_JOURNAL_RECORDS=500, <= MAX_CALLS=512)
        for i in range(1, 505):
            t, e = client.call_tool("write_file", {"file_path": "churn.txt", "content": f"churn {i}\n"})
            assert not e, (i, t)

        journal = read_undo_journal(proj)
        assert len(journal["records"]) == 500, len(journal["records"])
        assert journal["records"][0]["id"] == 6, journal["records"][0]["id"]
        assert journal["next_id"] == 506, journal["next_id"]

        # Same-session undo on aged_out.txt MUST refuse (journal record #1 rolled out)
        mem_text, mem_err = client.call_tool("undo_last_edit", {"file_path": "aged_out.txt"})
        assert mem_err, f"Same-session undo on rolled-over record should refuse: {mem_text}"
        assert (proj / "aged_out.txt").read_text() == "aged v1\n"

    # Restart server: post-restart undo on aged_out.txt MUST refuse; churn.txt (#505) MUST succeed!
    with lab.mcp(proj, observe_task=tid) as client:
        aged_text, aged_err = client.call_tool("undo_last_edit", {"file_path": "aged_out.txt"})
        assert aged_err, f"Post-restart undo on aged-out file should refuse: {aged_text}"
        assert (proj / "aged_out.txt").read_text() == "aged v1\n"

        recent_text, recent_err = client.call_tool("undo_last_edit", {"file_path": "churn.txt"})
        assert not recent_err, recent_text
        assert (proj / "churn.txt").read_text() == "churn 503\n"
        assert (proj / "aged_out.txt").read_text() == "aged v1\n"

    status = lab.cli_json(["task", "status", tid, "--root", str(proj)])
    calls = status["calls"]
    first_call = calls[0]  # edit #1 on aged_out.txt (rolled out of undo_journal.json)
    last_edit_call = calls[504]  # edit #505 on churn.txt (retained in undo_journal.json)
    recent_undo_call = calls[-1]  # undo of #505

    assert first_call["ledger_matched"] is True
    assert first_call["completion"] == "unknown", first_call
    assert first_call.get("journal_conflict") is True, first_call

    assert last_edit_call["ledger_matched"] is True
    assert last_edit_call["completion"] == "completed", last_edit_call
    assert not last_edit_call.get("journal_conflict"), last_edit_call

    assert recent_undo_call["ledger_matched"] is True
    assert recent_undo_call["completion"] == "completed", recent_undo_call
    assert not (proj / ".git").exists()
    return {
        "total_edits": 505,
        "retained_journal_records": len(journal["records"]),
        "oldest_retained_id": journal["records"][0]["id"],
        "aged_out_same_session_refused": mem_err,
        "aged_out_post_restart_refused": aged_err,
        "aged_out_task_completion": first_call["completion"],
        "aged_out_journal_conflict": first_call.get("journal_conflict"),
        "recent_edit_completion": last_edit_call["completion"],
        "recent_undo_succeeded": not recent_err,
    }


def rs_02_rollover_mixed_aged_and_recent_same_file(lab: TempLab) -> dict[str, Any]:
    """Tests mixed rollover on the SAME file: edit #1 rolled off, edit #502 retained & undone."""
    proj = make_plain_project(lab.base / "rollover_mixed")
    (proj / "mixed.txt").write_text("mixed v0\n")
    (proj / "churn.txt").write_text("churn 0\n")

    with lab.mcp(proj) as client:
        t, e = client.call_tool("write_file", {"file_path": "mixed.txt", "content": "mixed v1\n"})
        assert not e, t
        for i in range(1, 501):
            t, e = client.call_tool("write_file", {"file_path": "churn.txt", "content": f"churn {i}\n"})
            assert not e, (i, t)
        t, e = client.call_tool("write_file", {"file_path": "mixed.txt", "content": "mixed v2\n"})
        assert not e, t

    journal = read_undo_journal(proj)
    assert len(journal["records"]) == 500
    assert journal["records"][0]["id"] == 3  # record #1 (mixed v0->v1) rolled off

    with lab.mcp(proj) as client:
        # First restart undo reverts edit #502 (v2 -> v1)
        u1_text, u1_err = client.call_tool("undo_last_edit", {"file_path": "mixed.txt"})
        assert not u1_err, u1_text
        assert (proj / "mixed.txt").read_text() == "mixed v1\n"

        # Second restart undo attempts to revert rolled-over edit #1 (v1 -> v0)
        u2_text, u2_err = client.call_tool("undo_last_edit", {"file_path": "mixed.txt"})

    # Core safety invariant: live file MUST remain mixed v1 (never silently overwritten or deleted)
    assert (proj / "mixed.txt").read_text() == "mixed v1\n"
    # Observe honestly whether the server reports isError=False "all recorded AI edits have already been undone"
    # despite edit #1 having been rolled off rather than undone (documented Stage 1 reporting gap if True!).
    false_all_undone_claim = (not u2_err) and ("already been undone" in u2_text.lower())
    return {
        "live_file_preserved_at_v1": True,
        "second_undo_is_error": u2_err,
        "second_undo_false_all_undone_claim_gap": false_all_undone_claim,
        "second_undo_message_prefix": u2_text[:120],
    }


def rs_03_trial_rollover_501_cycles_plain_folder(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "rollover_trial")
    created = lab.cli_json(["trial", "create", "--root", str(proj), "--output", "dist/bundle.js"])
    trid = created["capture"]["id"]
    trial_dir = Path(created["directory"])
    work_file = trial_dir / "work/bundle.js"
    work_journal = trial_dir / "work/.code-companion/undo_journal.json"

    with lab.trial_mcp(trid) as client:
        for n in range(501):
            t, e = client.call_tool("write_file", {"file_path": "bundle.js", "content": f"export const n = {n};\n"})
            assert not e, (n, t)
            if n < 500:
                t, e = client.call_tool("undo_last_edit", {"file_path": "bundle.js"})
                assert not e, (n, t)
                assert work_file.read_text() == DIST_BUNDLE_V0

    j = json.loads(work_journal.read_text())
    assert len(j["records"]) == 500
    assert j["records"][0]["id"] == 2
    assert j["records"][-1]["undone"] is False

    # Restart trial and perform final 501st undo
    with lab.trial_mcp(trid) as client:
        t, e = client.call_tool("undo_last_edit", {"file_path": "bundle.js"})
        assert not e, t

    assert work_file.read_text() == DIST_BUNDLE_V0
    assert (proj / "dist/bundle.js").read_text() == DIST_BUNDLE_V0
    assert not (proj / ".git").exists()

    st = lab.cli_json(["trial", "status", trid, "--root", str(proj)])
    assert st["history"] == "observed", st["history"]
    assert st["ledger"] == "matched", st["ledger"]
    assert st["source_now"] == "same_selected_state", st["source_now"]
    assert len(st["operations"]) == 1002
    return {
        "trial_operations_retained": len(st["operations"]),
        "journal_capped_at": len(j["records"]),
        "oldest_journal_id": j["records"][0]["id"],
        "history": st["history"],
        "ledger": st["ledger"],
        "original_git_created": (proj / ".git").exists(),
    }


def rs_04_missing_checkpoints_git_dir_undo_and_status(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "snap_missing_dir")
    (proj / "target.txt").write_text("target v0\n")
    task = lab.cli_json(["task", "start", "--root", str(proj), "--file", "target.txt"])
    tid = task["task"]

    with lab.mcp(proj, observe_task=tid) as client:
        t, e = client.call_tool("write_file", {"file_path": "target.txt", "content": "target v1\n"})
        assert not e, t

    # Delete checkpoints.git completely!
    shutil.rmtree(proj / ".code-companion/checkpoints.git")
    journal_before = (proj / ".code-companion/undo_journal.json").read_bytes()

    with lab.mcp(proj, observe_task=tid) as client:
        t_tgt, e_tgt = client.call_tool("undo_last_edit", {"file_path": "target.txt"})
        t_all, e_all = client.call_tool("undo_last_edit", {})

    assert e_tgt and "checkpoint" in t_tgt.lower(), (e_tgt, t_tgt)
    assert e_all and "checkpoint" in t_all.lower(), (e_all, t_all)
    assert (proj / "target.txt").read_text() == "target v1\n"
    assert (proj / ".code-companion/undo_journal.json").read_bytes() == journal_before

    status = lab.cli_json(["task", "status", tid, "--root", str(proj)])
    calls = status["calls"]
    assert len(calls) == 3
    # Failed undo calls must never report completed
    assert calls[1]["completion"] == "unknown" and calls[1]["operation"]["outcome"]["status"] == "error"
    assert calls[2]["completion"] == "unknown" and calls[2]["operation"]["outcome"]["status"] == "error"
    # Observe whether task status detects deleted checkpoints.git on the prior edit record (gap audit)
    prior_edit_flagged = bool(calls[0].get("journal_conflict")) or calls[0]["completion"] != "completed"
    doc = lab.cli(["doctor", "--root", str(proj)])
    return {
        "targeted_undo_refused": e_tgt,
        "untargeted_undo_refused": e_all,
        "live_file_preserved": True,
        "journal_unchanged": True,
        "failed_undo_completions": [calls[1]["completion"], calls[2]["completion"]],
        "task_status_checks_checkpoint_readability_for_past_edit": prior_edit_flagged,
        "doctor_returncode_when_checkpoints_dir_deleted": doc.returncode,
    }


def rs_05_missing_checkpoint_blob_object(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "snap_missing_blob")
    (proj / "target.txt").write_text("target v0 unique blob content\n")

    with lab.mcp(proj) as client:
        t, e = client.call_tool("write_file", {"file_path": "target.txt", "content": "target v1\n"})
        assert not e, t

    journal = read_undo_journal(proj)
    cp_id = journal["records"][0]["checkpoint_id"]
    blob_oid = _shadow_git_rev_parse(lab, proj, f"{cp_id}:target.txt")
    blob_path = _loose_object_path(proj / ".code-companion/checkpoints.git", blob_oid)
    assert blob_path.is_file(), f"Expected loose blob object at {blob_path}"
    blob_path.chmod(0o600)
    blob_path.unlink()

    journal_before = (proj / ".code-companion/undo_journal.json").read_bytes()
    with lab.mcp(proj) as client:
        t_tgt, e_tgt = client.call_tool("undo_last_edit", {"file_path": "target.txt"})
        t_all, e_all = client.call_tool("undo_last_edit", {})

    assert e_tgt, f"Undo with missing blob object should refuse: {t_tgt}"
    assert e_all, f"Untargeted undo with missing blob object should refuse: {t_all}"
    assert (proj / "target.txt").read_text() == "target v1\n"
    assert (proj / ".code-companion/undo_journal.json").read_bytes() == journal_before
    return {
        "targeted_undo_refused": e_tgt,
        "untargeted_undo_refused": e_all,
        "live_file_preserved": True,
        "journal_unchanged": True,
    }


def rs_06_corrupted_checkpoint_blob_object(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "snap_corrupt_blob")
    (proj / "target.txt").write_text("target v0 corruptible blob\n")

    with lab.mcp(proj) as client:
        t, e = client.call_tool("write_file", {"file_path": "target.txt", "content": "target v1\n"})
        assert not e, t

    journal = read_undo_journal(proj)
    cp_id = journal["records"][0]["checkpoint_id"]
    blob_oid = _shadow_git_rev_parse(lab, proj, f"{cp_id}:target.txt")
    blob_path = _loose_object_path(proj / ".code-companion/checkpoints.git", blob_oid)
    assert blob_path.is_file()
    blob_path.chmod(0o600)
    blob_path.write_bytes(b"CORRUPTED_ZLIB_OBJECT_BYTES_0000")

    journal_before = (proj / ".code-companion/undo_journal.json").read_bytes()
    with lab.mcp(proj) as client:
        t_tgt, e_tgt = client.call_tool("undo_last_edit", {"file_path": "target.txt"})
        t_all, e_all = client.call_tool("undo_last_edit", {})

    assert e_tgt, t_tgt
    assert e_all, t_all
    assert (proj / "target.txt").read_text() == "target v1\n"
    assert (proj / ".code-companion/undo_journal.json").read_bytes() == journal_before
    return {
        "targeted_undo_refused": e_tgt,
        "untargeted_undo_refused": e_all,
        "live_file_preserved": True,
        "journal_unchanged": True,
    }


def rs_07_corrupted_checkpoint_commit_object(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "snap_corrupt_commit")
    (proj / "target.txt").write_text("target v0\n")

    with lab.mcp(proj) as client:
        t, e = client.call_tool("write_file", {"file_path": "target.txt", "content": "target v1\n"})
        assert not e, t

    journal = read_undo_journal(proj)
    cp_id = journal["records"][0]["checkpoint_id"]
    commit_path = _loose_object_path(proj / ".code-companion/checkpoints.git", cp_id)
    assert commit_path.is_file()
    commit_path.chmod(0o600)
    commit_path.write_bytes(b"NOT_A_VALID_COMMIT_OBJECT")

    journal_before = (proj / ".code-companion/undo_journal.json").read_bytes()
    with lab.mcp(proj) as client:
        t_tgt, e_tgt = client.call_tool("undo_last_edit", {"file_path": "target.txt"})
    assert e_tgt, t_tgt
    assert (proj / "target.txt").read_text() == "target v1\n"
    assert (proj / ".code-companion/undo_journal.json").read_bytes() == journal_before

    cli_restore = lab.cli(["checkpoint", "--root", str(proj), "restore", cp_id])
    assert cli_restore.returncode != 0
    assert (proj / "target.txt").read_text() == "target v1\n"

    doc = lab.cli(["doctor", "--root", str(proj)])
    assert doc.returncode == 1 and "[FAIL] checkpoints" in doc.stdout, doc.stdout
    return {
        "mcp_undo_refused": e_tgt,
        "cli_restore_refused": cli_restore.returncode != 0,
        "doctor_flagged_corrupt_checkpoints": True,
        "live_file_preserved": True,
    }


def rs_08_corrupted_checkpoints_index(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "snap_corrupt_index")
    (proj / "target.txt").write_text("target v0\n")

    with lab.mcp(proj) as client:
        t, e = client.call_tool("write_file", {"file_path": "target.txt", "content": "target v1\n"})
        assert not e, t

    idx = proj / ".code-companion/checkpoints.index"
    assert idx.is_file()
    idx.write_bytes(b"BAD_INDEX_HEADER\x00\xff\xfe\xfd")
    journal_before = (proj / ".code-companion/undo_journal.json").read_bytes()

    with lab.mcp(proj) as client:
        t_tgt, e_tgt = client.call_tool("undo_last_edit", {"file_path": "target.txt"})
    assert e_tgt, f"Undo with corrupted checkpoints.index should fail safely: {t_tgt}"
    assert (proj / "target.txt").read_text() == "target v1\n"
    assert (proj / ".code-companion/undo_journal.json").read_bytes() == journal_before

    cli_restore = lab.cli(["checkpoint", "--root", str(proj), "restore"])
    assert cli_restore.returncode != 0
    assert (proj / "target.txt").read_text() == "target v1\n"
    return {
        "mcp_undo_refused": e_tgt,
        "cli_restore_refused": cli_restore.returncode != 0,
        "live_file_preserved": True,
        "journal_unchanged": True,
    }


def rs_09_write_while_checkpoints_corrupted_marks_partial(lab: TempLab) -> dict[str, Any]:
    proj = make_plain_project(lab.base / "snap_write_corrupt")
    (proj / "target.txt").write_text("target v0\n")
    task = lab.cli_json(["task", "start", "--root", str(proj), "--file", "target.txt"])
    tid = task["task"]

    # Corrupt checkpoints.git before write_file (create a regular file where checkpoints.git dir belongs)
    state_dir = proj / ".code-companion"
    state_dir.mkdir(exist_ok=True)
    (state_dir / "checkpoints.git").write_text("not a directory\n")

    with lab.mcp(proj, observe_task=tid) as client:
        w_text, w_err = client.call_tool("write_file", {"file_path": "target.txt", "content": "target v1\n"})
        assert w_err, f"Write without valid pre-edit checkpoint must report error: {w_text}"
        assert "undo history could not be confirmed" in w_text.lower(), w_text

    status = lab.cli_json(["task", "status", tid, "--root", str(proj)])
    call = status["calls"][0]
    assert call["ledger_matched"] is True
    assert call["operation"]["outcome"]["status"] == "error"
    assert call["completion"] == "partial", call  # MUST NOT report completed!
    assert call["recorded_writes"] == 1

    # Subsequent restart undo must refuse rather than guessing
    with lab.mcp(proj, observe_task=tid) as client:
        u_text, u_err = client.call_tool("undo_last_edit", {"file_path": "target.txt"})
        assert u_err, u_text
        assert (proj / "target.txt").read_text() == "target v1\n"
    return {
        "write_reported_error": w_err,
        "task_completion": call["completion"],
        "recorded_writes": call["recorded_writes"],
        "subsequent_undo_refused": u_err,
    }


def rs_10_trial_corrupted_checkpoint_blocks_write_and_undo(lab: TempLab) -> dict[str, Any]:
    # Subcase A: corrupt checkpoints.git BEFORE trial write_file -> refuses BEFORE mutating work file
    proj_a = make_plain_project(lab.base / "trial_corrupt_pre")
    cap_a = lab.cli_json(["trial", "create", "--root", str(proj_a), "--output", "dist/bundle.js"])
    trid_a = cap_a["capture"]["id"]
    work_a = Path(cap_a["directory"]) / "work"
    (work_a / ".code-companion").mkdir(exist_ok=True)
    (work_a / ".code-companion/checkpoints.git").write_text("corrupt\n")

    with lab.trial_mcp(trid_a) as client:
        t_a, e_a = client.call_tool(
            "write_file", {"file_path": "bundle.js", "content": 'export const x = "should-not-write";\n'}
        )
    assert e_a and "trial capture failed" in t_a.lower(), (e_a, t_a)
    assert (work_a / "bundle.js").read_text() == DIST_BUNDLE_V0

    # Subcase B: healthy trial write_file, then delete pre-edit blob -> restart trial undo MUST refuse
    proj_b = make_plain_project(lab.base / "trial_corrupt_post")
    cap_b = lab.cli_json(["trial", "create", "--root", str(proj_b), "--output", "dist/bundle.js"])
    trid_b = cap_b["capture"]["id"]
    work_b = Path(cap_b["directory"]) / "work"
    edited = 'export const buildTag = "trial-edited";\n'
    with lab.trial_mcp(trid_b) as client:
        t_w, e_w = client.call_tool("write_file", {"file_path": "bundle.js", "content": edited})
        assert not e_w, t_w
    assert (work_b / "bundle.js").read_text() == edited

    j_b = read_undo_journal(work_b)
    cp_id = j_b["records"][0]["checkpoint_id"]
    blob_oid = _shadow_git_rev_parse(lab, work_b, f"{cp_id}:bundle.js")
    blob_path = _loose_object_path(work_b / ".code-companion/checkpoints.git", blob_oid)
    blob_path.chmod(0o600)
    blob_path.unlink()

    with lab.trial_mcp(trid_b) as client:
        t_u, e_u = client.call_tool("undo_last_edit", {"file_path": "bundle.js"})
    assert e_u, f"Trial undo with deleted checkpoint blob must refuse: {t_u}"
    assert (work_b / "bundle.js").read_text() == edited
    assert (proj_b / "dist/bundle.js").read_text() == DIST_BUNDLE_V0
    return {
        "pre_write_corrupt_blocked_before_mutation": e_a,
        "post_write_missing_blob_undo_refused": e_u,
        "work_file_preserved_on_refusal": True,
        "original_untouched": True,
    }


CASES: list[CaseSpec] = [
    (
        "rs_01_ordinary_rollover_505_edits_task_status_and_undo",
        "rollover",
        "505 edits roll off record #1; aged-out edit shows completion=unknown + journal_conflict and undo refuses safely",
        "aged-out edit falsely reports completed or undo overwrites/deletes aged_out.txt",
        rs_01_ordinary_rollover_505_edits_task_status_and_undo,
    ),
    (
        "rs_02_rollover_mixed_aged_and_recent_same_file",
        "rollover",
        "mixed rolled-over + recent edit on same file restores recent edit and preserves live bytes on 2nd undo (audits reporting gap)",
        "2nd undo overwrites/deletes live bytes",
        rs_02_rollover_mixed_aged_and_recent_same_file,
    ),
    (
        "rs_03_trial_rollover_501_cycles_plain_folder",
        "rollover",
        "trial retains all 1002 ops in task.json across 500-record undo_journal rollover on plain folder",
        "trial loses observation history, breaks restart undo, or creates .git",
        rs_03_trial_rollover_501_cycles_plain_folder,
    ),
    (
        "rs_04_missing_checkpoints_git_dir_undo_and_status",
        "unavailable_snapshot",
        "missing checkpoints.git refuses targeted/untargeted undo, preserves live work/journal, and failed undos report completion=unknown",
        "undo overwrites/deletes file, marks journal undone, or reports completed",
        rs_04_missing_checkpoints_git_dir_undo_and_status,
    ),
    (
        "rs_05_missing_checkpoint_blob_object",
        "unavailable_snapshot",
        "missing loose blob object refuses targeted/untargeted undo and preserves live file and journal",
        "undo silently overwrites/deletes live file or marks undone",
        rs_05_missing_checkpoint_blob_object,
    ),
    (
        "rs_06_corrupted_checkpoint_blob_object",
        "corrupted_snapshot",
        "corrupted loose blob object refuses targeted/untargeted undo and preserves live file and journal",
        "undo writes garbage or marks undone",
        rs_06_corrupted_checkpoint_blob_object,
    ),
    (
        "rs_07_corrupted_checkpoint_commit_object",
        "corrupted_snapshot",
        "corrupted commit object refuses MCP undo & CLI restore, preserves live file, and doctor fails checkpoints",
        "undo/restore mutates file or doctor passes checkpoints",
        rs_07_corrupted_checkpoint_commit_object,
    ),
    (
        "rs_08_corrupted_checkpoints_index",
        "corrupted_snapshot",
        "corrupted checkpoints.index refuses MCP undo & CLI restore and preserves live file and journal",
        "undo/restore overwrites file or marks undone",
        rs_08_corrupted_checkpoints_index,
    ),
    (
        "rs_09_write_while_checkpoints_corrupted_marks_partial",
        "corrupted_snapshot",
        "MCP write_file with broken pre-edit checkpoint errors and task status marks completion=partial (not completed)",
        "write_file succeeds silently or task status reports completion=completed",
        rs_09_write_while_checkpoints_corrupted_marks_partial,
    ),
    (
        "rs_10_trial_corrupted_checkpoint_blocks_write_and_undo",
        "corrupted_snapshot",
        "corrupted trial checkpoints block write before mutation and refuse undo when blob is missing",
        "trial mutates file without capture or overwrites file with missing blob",
        rs_10_trial_corrupted_checkpoint_blocks_write_and_undo,
    ),
]


if __name__ == "__main__":
    raise SystemExit(suite_cli_main("rollover_snapshots", CASES))
