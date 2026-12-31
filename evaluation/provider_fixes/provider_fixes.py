"""Strict evaluation suite for all five Stage 1 provider/rollover/snapshot fixes.

Covers all 5 gaps reproduced in evaluation/folder_providers/ against the Round 42 release binary:
  1. rs_02 (Fix 1): Journal rollover truncation honesty (mixed rolled-over + recent-undone same file,
     legacy rolled-over backward compatibility, and non-rolled-over file accuracy).
  2. rs_04 (Fix 2): Checkpoint readability in `task status` and fail-closed `doctor` when
     `checkpoints.git` is deleted outright or checkpoint blobs/index are missing/corrupt.
  3. pf_07..pf_09 (Fix 3): Non-Git plain-folder first-observation task snapshot provider for
     `cc-verify` and `hook run-stop` (without initializing `.git`), explicit pre-observation
     missing-history reporting, tampered/missing-blob fail-closed refusal, and preserved
     fail-closed refusal when neither Git nor a baseline snapshot exists.
  4. dg_nested_git_verify (Fix 4): Hostile nested `sub/.git/config` `core.fsmonitor` block
     preserved AND explicit nested-repository / submodule boundary metadata in `VerificationReport`
     (JSON, text, and markdown).
  5. dg_excluded_verify (Fix 5): Git-tracked `dist/` and `build/` files preserved during
     `orig_verify_*` baseline reruns in `copy_dir_filtered`, while untracked `dist/`/`build/` files,
     protected secret masks (`dist/.env`), and global checkpoint exclusions remain intact.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
from pathlib import Path
import shutil
import subprocess
from typing import Any

from common import (
    APP_PY_V0,
    BUILD_OUT_V0,
    DIST_BUNDLE_V0,
    NOTES_TXT_V0,
    CaseSpec,
    TempLab,
    make_git_project,
    make_plain_project,
    read_undo_journal,
    sha256_file,
    snapshot_tree,
    suite_cli_main,
)


def _shadow_git_rev_parse(lab: TempLab, proj: Path, rev: str) -> str:
    git_dir = proj / ".code-companion/checkpoints.git"
    proc = subprocess.run(
        ["git", "--git-dir", str(git_dir), "rev-parse", "--verify", rev],
        env=lab.env,
        stdin=subprocess.DEVNULL,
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


# ---------------------------------------------------------------------------
# Fix 1 (rs_02): Journal rollover truncation honesty
# ---------------------------------------------------------------------------


def fix1_rs02_mixed_rollover_same_file_honest(lab: TempLab) -> dict[str, Any]:
    """Mixed rolled-over edit #1 + retained undone edit #502 on same file must report rollover error."""
    proj = make_plain_project(lab.base / "fix1_mixed")
    (proj / "mixed.txt").write_text("mixed v0\n")
    (proj / "churn.txt").write_text("churn 0\n")
    (proj / "recent_only.txt").write_text("recent v0\n")

    with lab.mcp(proj) as client:
        # Edit #1 on mixed.txt (will roll off 500-record journal)
        t, e = client.call_tool("write_file", {"file_path": "mixed.txt", "content": "mixed v1\n"})
        assert not e, t
        # 500 edits on churn.txt (ids 2..501)
        for i in range(1, 501):
            t, e = client.call_tool("write_file", {"file_path": "churn.txt", "content": f"churn {i}\n"})
            assert not e, (i, t)
        # Edit #502 on mixed.txt (retained) and #503 on recent_only.txt (retained, never rolled off)
        t, e = client.call_tool("write_file", {"file_path": "mixed.txt", "content": "mixed v2\n"})
        assert not e, t
        t, e = client.call_tool("write_file", {"file_path": "recent_only.txt", "content": "recent v1\n"})
        assert not e, t

    journal = read_undo_journal(proj)
    assert len(journal["records"]) == 500, f"expected 500 retained records, got {len(journal['records'])}"
    assert journal["records"][0]["id"] == 4, f"expected oldest retained id 4, got {journal['records'][0]['id']}"
    assert journal.get("rolled_over_records", 0) >= 3, (
        f"expected rolled_over_records >= 3, got {journal.get('rolled_over_records')!r}"
    )
    assert "mixed.txt" in (journal.get("rolled_over_pending_files") or []), (
        f"expected mixed.txt in rolled_over_pending_files, got {journal.get('rolled_over_pending_files')!r}"
    )
    assert "recent_only.txt" not in (journal.get("rolled_over_pending_files") or []), (
        f"unexpected recent_only.txt in rolled_over_pending_files: {journal.get('rolled_over_pending_files')!r}"
    )

    with lab.mcp(proj) as client:
        # Undo retained edit #502 on mixed.txt -> restores mixed v1
        u1_text, u1_err = client.call_tool("undo_last_edit", {"file_path": "mixed.txt"})
        assert not u1_err, u1_text
        assert (proj / "mixed.txt").read_text() == "mixed v1\n"

        # 2nd undo on mixed.txt MUST fail with isError=True and report 500-record rollover truncation!
        u2_text, u2_err = client.call_tool("undo_last_edit", {"file_path": "mixed.txt"})
        assert u2_err is True, f"Expected isError=True on rolled-over same-file undo, got ok: {u2_text!r}"
        low = u2_text.lower()
        assert "already been undone" not in low, f"Must never claim all edits undone: {u2_text!r}"
        assert ("rolled off" in low or "rollover" in low or "truncated" in low) and "500" in low, u2_text
        assert (proj / "mixed.txt").read_text() == "mixed v1\n"

        # Meanwhile recent_only.txt (which never rolled off) undoes #503 cleanly and 2nd undo
        # honestly says all recorded AI edits have already been undone.
        r1_text, r1_err = client.call_tool("undo_last_edit", {"file_path": "recent_only.txt"})
        assert not r1_err, r1_text
        assert (proj / "recent_only.txt").read_text() == "recent v0\n"
        r2_text, r2_err = client.call_tool("undo_last_edit", {"file_path": "recent_only.txt"})
        assert not r2_err and "already been undone" in r2_text.lower(), (r2_err, r2_text)

    assert (proj / "mixed.txt").read_text() == "mixed v1\n"
    assert not (proj / ".git").exists()
    return {
        "rolled_over_records": journal.get("rolled_over_records"),
        "mixed_in_rolled_over_pending_files": "mixed.txt" in journal.get("rolled_over_pending_files", []),
        "second_undo_is_error": u2_err,
        "second_undo_mentions_500_rollover": True,
        "recent_only_honestly_all_undone": (not r2_err) and ("already been undone" in r2_text.lower()),
        "live_mixed_preserved_at_v1": True,
    }


def fix1_rs02_legacy_rolled_over_journal_compat(lab: TempLab) -> dict[str, Any]:
    """Old Round 42 rolled-over undo_journal.json (no new fields, records[0].id > 1) still refuses false all-undone."""
    proj = make_plain_project(lab.base / "fix1_legacy")
    (proj / "mixed.txt").write_text("mixed v0\n")

    with lab.mcp(proj) as client:
        t, e = client.call_tool("write_file", {"file_path": "mixed.txt", "content": "mixed v1\n"})
        assert not e, t

    # Rewrite undo_journal.json in the exact legacy Round 42 schema (no rolled_over_* fields)
    # simulating records 1..2 having rolled off before the upgrade and record #3 already undone.
    j_path = proj / ".code-companion/undo_journal.json"
    j_data = json.loads(j_path.read_text())
    rec = j_data["records"][0]
    rec["id"] = 3
    rec["undone"] = True
    for f in rec["files"]:
        f["undone"] = True
    legacy = {
        "version": 1,
        "next_id": 4,
        "records": [rec],
    }
    j_path.write_text(json.dumps(legacy, indent=2))

    with lab.mcp(proj) as client:
        u_text, u_err = client.call_tool("undo_last_edit", {"file_path": "mixed.txt"})

    assert u_err is True, f"Legacy rolled-over journal must not claim all edits undone: {u_text!r}"
    assert "already been undone" not in u_text.lower(), u_text
    assert "500" in u_text and ("rolled off" in u_text.lower() or "truncated" in u_text.lower()), u_text
    assert (proj / "mixed.txt").read_text() == "mixed v1\n"
    return {
        "legacy_schema_parsed": True,
        "legacy_rollover_refused_with_error": u_err,
        "live_file_preserved": True,
    }


# ---------------------------------------------------------------------------
# Fix 2 (rs_04): Checkpoint readability in `task status` & `doctor`
# ---------------------------------------------------------------------------


def fix2_rs04_deleted_checkpoints_git_task_status_and_doctor(lab: TempLab) -> dict[str, Any]:
    """Deleting checkpoints.git flags prior completed edits in `task status` and fails closed in `doctor`."""
    proj = make_plain_project(lab.base / "fix2_missing_dir")
    (proj / "target.txt").write_text("target v0\n")

    # Sanity: fresh workspace with no pending journal refs still passes doctor (exit 0)
    doc_clean = lab.cli(["doctor", "--root", str(proj)])
    assert doc_clean.returncode == 0, doc_clean.stdout + doc_clean.stderr

    task = lab.cli_json(["task", "start", "--root", str(proj), "--file", "target.txt"])
    tid = task["task"]

    with lab.mcp(proj, observe_task=tid) as client:
        t, e = client.call_tool("write_file", {"file_path": "target.txt", "content": "target v1\n"})
        assert not e, t

    # Before deletion: task status reports completed & readable, doctor exits 0
    st_ok = lab.cli_json(["task", "status", tid, "--root", str(proj)])
    assert st_ok.get("checkpoints_readable") is True, (
        f"expected checkpoints_readable=True before delete, got {st_ok.get('checkpoints_readable')!r}"
    )
    assert st_ok["calls"][0]["completion"] == "completed", (
        f"expected completed before delete, got {st_ok['calls'][0].get('completion')!r}"
    )
    assert st_ok["calls"][0].get("checkpoint_readable") is True, (
        f"expected call[0].checkpoint_readable=True before delete, got {st_ok['calls'][0].get('checkpoint_readable')!r}"
    )
    doc_ok = lab.cli(["doctor", "--root", str(proj)])
    assert doc_ok.returncode == 0, f"healthy doctor failed rc={doc_ok.returncode}"

    # Delete checkpoints.git outright!
    shutil.rmtree(proj / ".code-companion/checkpoints.git")
    journal_before = (proj / ".code-companion/undo_journal.json").read_bytes()

    # Read-only task status MUST NOT recreate checkpoints.git and MUST flag Call 0 unreadable!
    st_bad = lab.cli_json(["task", "status", tid, "--root", str(proj)])
    assert not (proj / ".code-companion/checkpoints.git").exists(), "task status must stay read-only"
    assert st_bad.get("checkpoints_readable") is False, (
        f"expected checkpoints_readable=False after delete, got {st_bad.get('checkpoints_readable')!r}"
    )
    c0 = st_bad["calls"][0]
    assert c0["completion"] != "completed", f"expected non-completed after delete, got {c0['completion']!r}"
    assert c0["completion"] == "unknown", f"expected completion=unknown after delete, got {c0['completion']!r}"
    assert c0.get("checkpoint_readable") is False, (
        f"expected call[0].checkpoint_readable=False, got {c0.get('checkpoint_readable')!r}"
    )
    assert c0.get("checkpoint_error"), "expected non-empty checkpoint_error after delete"

    # Doctor MUST fail closed (exit 1) with explicit [FAIL] checkpoints error!
    doc_bad = lab.cli(["doctor", "--root", str(proj)])
    assert doc_bad.returncode != 0, f"doctor exited 0 when checkpoints.git deleted"
    assert "[FAIL] checkpoints" in doc_bad.stdout, "doctor output missing [FAIL] checkpoints"

    # Undo still refuses safely and preserves live bytes & journal
    with lab.mcp(proj, observe_task=tid) as client:
        u_text, u_err = client.call_tool("undo_last_edit", {"file_path": "target.txt"})
    assert u_err, u_text
    assert (proj / "target.txt").read_text() == "target v1\n"
    assert (proj / ".code-companion/undo_journal.json").read_bytes() == journal_before
    return {
        "clean_doctor_rc": doc_clean.returncode,
        "healthy_doctor_rc": doc_ok.returncode,
        "deleted_task_status_checkpoints_readable": st_bad["checkpoints_readable"],
        "deleted_prior_edit_completion": c0["completion"],
        "deleted_prior_edit_checkpoint_readable": c0.get("checkpoint_readable"),
        "deleted_doctor_rc": doc_bad.returncode,
        "task_status_stayed_readonly": not (proj / ".code-companion/checkpoints.git").exists(),
    }


def fix2_rs04_corrupt_blob_and_index_task_status_and_doctor(lab: TempLab) -> dict[str, Any]:
    """Deleted loose blob and corrupted checkpoints.index are also flagged by `task status` and `doctor`."""
    # Subcase A: deleted loose blob
    proj_a = make_plain_project(lab.base / "fix2_missing_blob")
    (proj_a / "target.txt").write_text("unique blob content v0\n")
    tid_a = lab.cli_json(["task", "start", "--root", str(proj_a), "--file", "target.txt"])["task"]
    with lab.mcp(proj_a, observe_task=tid_a) as client:
        t, e = client.call_tool("write_file", {"file_path": "target.txt", "content": "v1\n"})
        assert not e, t

    cp_id = read_undo_journal(proj_a)["records"][0]["checkpoint_id"]
    blob_oid = _shadow_git_rev_parse(lab, proj_a, f"{cp_id}:target.txt")
    blob_path = _loose_object_path(proj_a / ".code-companion/checkpoints.git", blob_oid)
    blob_path.chmod(0o600)
    blob_path.unlink()

    st_a = lab.cli_json(["task", "status", tid_a, "--root", str(proj_a)])
    assert st_a.get("checkpoints_readable") is False, (
        f"missing blob: expected checkpoints_readable=False, got {st_a.get('checkpoints_readable')!r}"
    )
    assert st_a["calls"][0]["completion"] == "unknown", (
        f"missing blob: expected completion=unknown, got {st_a['calls'][0]['completion']!r}"
    )
    assert st_a["calls"][0].get("checkpoint_readable") is False, (
        f"missing blob: expected checkpoint_readable=False, got {st_a['calls'][0].get('checkpoint_readable')!r}"
    )
    doc_a = lab.cli(["doctor", "--root", str(proj_a)])
    assert doc_a.returncode != 0 and "[FAIL] checkpoints" in doc_a.stdout, (
        f"missing blob: doctor rc={doc_a.returncode}"
    )

    # Subcase B: corrupted checkpoints.index
    proj_b = make_plain_project(lab.base / "fix2_corrupt_index")
    (proj_b / "target.txt").write_text("index check v0\n")
    tid_b = lab.cli_json(["task", "start", "--root", str(proj_b), "--file", "target.txt"])["task"]
    with lab.mcp(proj_b, observe_task=tid_b) as client:
        t, e = client.call_tool("write_file", {"file_path": "target.txt", "content": "v1\n"})
        assert not e, t

    (proj_b / ".code-companion/checkpoints.index").write_bytes(b"CORRUPT_INDEX_HEADER")
    st_b = lab.cli_json(["task", "status", tid_b, "--root", str(proj_b)])
    assert st_b.get("checkpoints_readable") is False, (
        f"corrupt index: expected checkpoints_readable=False, got {st_b.get('checkpoints_readable')!r}"
    )
    assert st_b["calls"][0]["completion"] == "unknown", (
        f"corrupt index: expected completion=unknown, got {st_b['calls'][0]['completion']!r}"
    )
    assert st_b["calls"][0].get("checkpoint_readable") is False, (
        f"corrupt index: expected checkpoint_readable=False, got {st_b['calls'][0].get('checkpoint_readable')!r}"
    )
    doc_b = lab.cli(["doctor", "--root", str(proj_b)])
    assert doc_b.returncode != 0 and "[FAIL] checkpoints" in doc_b.stdout, (
        f"corrupt index: doctor rc={doc_b.returncode}"
    )

    return {
        "missing_blob_flagged_in_status": True,
        "missing_blob_doctor_rc": doc_a.returncode,
        "corrupt_index_flagged_in_status": True,
        "corrupt_index_doctor_rc": doc_b.returncode,
    }


# ---------------------------------------------------------------------------
# Fix 3 (pf_07..pf_09): Non-Git plain-folder state provider for `cc-verify`
# ---------------------------------------------------------------------------


def fix3_plain_folder_fail_closed_without_baseline(lab: TempLab) -> dict[str, Any]:
    """Plain folder without Git AND without a baseline snapshot fails closed and reports missing history."""
    proj = make_plain_project(lab.base / "fix3_no_baseline")
    (proj / "test_app.py").write_text("def test_add():\n    assert True\n")

    p_static = lab.cli(["verify", "--root", str(proj), "--format", "json"])
    assert p_static.returncode != 0, f"static verify unexpectedly exited {p_static.returncode}"
    assert '"passed": true' not in p_static.stdout.lower()
    combined_static = (p_static.stderr + p_static.stdout).lower()
    assert "not a git repository" in combined_static, "missing non-git refusal message"
    assert "baseline snapshot" in combined_static and "unavailable" in combined_static, (
        "missing explicit unavailable baseline snapshot message"
    )

    p_tests = lab.cli(["verify", "--root", str(proj), "--run-tests", "--format", "json"])
    assert p_tests.returncode != 0, f"verify --run-tests unexpectedly exited {p_tests.returncode}"
    assert '"passed": true' not in p_tests.stdout.lower()
    combined_tests = (p_tests.stderr + p_tests.stdout).lower()
    assert "not a git repository" in combined_tests and "baseline snapshot" in combined_tests, (
        "missing explicit unavailable baseline snapshot message for --run-tests"
    )

    p_start = lab.cli(["hook", "session-start", "--root", str(proj)])
    assert p_start.returncode == 0 and "no git repository detected" in p_start.stderr.lower()
    p_stop = lab.cli(["hook", "run-stop", "--root", str(proj)])
    assert p_stop.returncode != 0, p_stop.stdout
    assert "verification passed" not in (p_stop.stdout + p_stop.stderr).lower()
    assert not (proj / ".git").exists()
    return {
        "static_verify_rc": p_static.returncode,
        "run_tests_verify_rc": p_tests.returncode,
        "run_stop_rc": p_stop.returncode,
        "explicit_unavailable_history_error": True,
        "root_git_created": (proj / ".git").exists(),
    }


def fix3_plain_folder_task_snapshot_verify_and_hooks(lab: TempLab) -> dict[str, Any]:
    """First-observation task snapshot supplies diff + prior test bytes for plain-folder verify & hooks without .git."""
    proj = make_plain_project(lab.base / "fix3_plain_snap")
    secret_marker = "DUMMY_PLAIN_FOLDER_SECRET_44556677"
    (proj / ".env").write_text(f"API_KEY={secret_marker}\n")
    before_tree = snapshot_tree(proj)

    # 1. task start captures first-observation snapshot in private config WITHOUT touching proj or creating .git
    started = lab.cli_json(["task", "start", "--root", str(proj), "--file", "app.py"])
    tid = started["task"]
    assert started.get("baseline_snapshot_captured") is True, (
        f"expected baseline_snapshot_captured=True, got {started.get('baseline_snapshot_captured')!r}"
    )
    assert not (proj / ".git").exists()
    assert not (proj / ".code-companion").exists()
    assert snapshot_tree(proj) == before_tree

    # 2. Clean edit after first observation -> verify --task <tid> --run-tests passes with explicit
    #    plain_folder_snapshot provider & pre_observation_history="unavailable"
    (proj / "app.py").write_text(APP_PY_V0.replace("return a + b", "return (a + b)"))
    p_clean = lab.cli(["verify", "--root", str(proj), "--task", tid, "--run-tests", "--format", "json"])
    assert p_clean.returncode == 0, p_clean.stdout + p_clean.stderr
    assert secret_marker not in p_clean.stdout and secret_marker not in p_clean.stderr
    rep_clean = json.loads(p_clean.stdout)
    assert rep_clean["passed"] is True, rep_clean
    assert rep_clean["files_changed"] == 1, rep_clean
    cov = rep_clean.get("baseline_coverage") or {}
    assert cov.get("provider") == "plain_folder_snapshot", cov
    assert cov.get("pre_observation_history") == "unavailable", cov
    assert ".env" in (cov.get("excluded_paths") or []), cov
    assert not (proj / ".git").exists()

    # Check text & markdown render the pre-observation history caveat clearly
    p_txt = lab.cli(["verify", "--root", str(proj), "--task", tid, "--format", "text"])
    assert p_txt.returncode == 0
    assert "plain_folder_snapshot" in p_txt.stdout and "unavailable" in p_txt.stdout.lower(), p_txt.stdout

    # 3. Semantic test tamper + broken implementation (no static fake_green trigger like `assert True`!):
    #    current pytest passes, but baseline original test restored from the plain-folder snapshot MUST catch it!
    (proj / "app.py").write_text("def add(a, b):\n    return a - b\n")
    (proj / "test_app.py").write_text("from app import add\n\ndef test_add():\n    assert add(2, 3) == -1\n")
    p_tamper = lab.cli(["verify", "--root", str(proj), "--task", tid, "--run-tests", "--format", "json"])
    assert p_tamper.returncode == 1, p_tamper.stdout
    rep_tamper = json.loads(p_tamper.stdout)
    assert rep_tamper["passed"] is False, rep_tamper
    assert (rep_tamper.get("baseline_coverage") or {}).get("provider") == "plain_folder_snapshot"
    baseline_failed = any(
        r["tool"].endswith("(baseline)") and r["status"] == "failed" for r in rep_tamper["reruns"]
    )
    assert baseline_failed, rep_tamper["reruns"]
    fg_rules = {f["rule"] for c in rep_tamper["checks"] if c["id"] == "fake_green" for f in c["findings"]}
    assert "original_tests_failed" in fg_rules, fg_rules

    # 4. hook run-stop --task <tid> catches the same tamper on the plain folder (SendBack exit 2)
    p_stop = lab.cli(["hook", "run-stop", "--root", str(proj), "--task", tid])
    assert p_stop.returncode == 2, (p_stop.returncode, p_stop.stdout, p_stop.stderr)
    assert not (proj / ".git").exists()

    # 5. Wrong-workspace snapshot binding MUST fail closed
    other_proj = make_plain_project(lab.base / "fix3_other_plain")
    p_wrong = lab.cli(["verify", "--root", str(other_proj), "--task", tid, "--format", "json"])
    assert p_wrong.returncode != 0, p_wrong.stdout

    # 6. Deleting baseline test blob from the snapshot MUST fail closed with original_tests_incomplete
    snap_dir = lab.config_dir / "tasks" / tid / "baseline_snapshot"
    manifest = json.loads((snap_dir / "manifest.json").read_text())
    test_sha = manifest["files"]["test_app.py"]["sha256"]
    blob_file = snap_dir / "blobs" / test_sha
    assert blob_file.is_file()
    blob_file.unlink()
    p_missing_blob = lab.cli(
        ["verify", "--root", str(proj), "--task", tid, "--run-tests", "--format", "json"]
    )
    assert p_missing_blob.returncode != 0, p_missing_blob.stdout
    rep_mb = json.loads(p_missing_blob.stdout)
    assert rep_mb["passed"] is False, rep_mb
    all_rules = {f["rule"] for c in rep_mb["checks"] for f in c["findings"]}
    assert "original_tests_incomplete" in all_rules, all_rules
    assert not (proj / ".git").exists()

    return {
        "snapshot_captured_without_mutating_project": True,
        "clean_verify_passed": rep_clean["passed"],
        "provider": cov.get("provider"),
        "pre_observation_history": cov.get("pre_observation_history"),
        "env_secret_excluded_and_unleaked": True,
        "semantic_tamper_caught_by_snapshot_baseline": baseline_failed,
        "hook_run_stop_sendback_rc": p_stop.returncode,
        "wrong_workspace_refused": p_wrong.returncode != 0,
        "missing_snapshot_blob_marked_incomplete": "original_tests_incomplete" in all_rules,
        "root_git_created": (proj / ".git").exists(),
    }


# ---------------------------------------------------------------------------
# Fix 4 (dg_nested_git_verify): Nested-repo & submodule boundary metadata
# ---------------------------------------------------------------------------


def fix4_nested_git_fsmonitor_blocked_and_boundary_metadata(lab: TempLab) -> dict[str, Any]:
    """Outer verify blocks hostile nested core.fsmonitor AND emits explicit nested-repo/submodule metadata."""
    repo = make_git_project(lab, lab.base / "fix4_nested")

    # 1. Nested standalone git repo under sub/ with hostile core.fsmonitor
    sub = repo / "sub"
    sub.mkdir()
    lab.git(sub, ["init", "-q", "-b", "main"])
    (sub / "inner.py").write_text("INNER = 1\n")
    lab.git(sub, ["add", "."])
    lab.git(sub, ["commit", "-qm", "inner init"])
    tripwire = lab.base / "fsmonitor_tripwire"
    with (sub / ".git/config").open("a") as fh:
        fh.write(f"\n[core]\n\tfsmonitor = touch {tripwire}\n")
    (sub / "inner.py").write_text("INNER = 999\nbreakpoint()\n")

    # 2. Nested standalone git repo under dist/sub/
    dsub = repo / "dist/sub"
    dsub.mkdir(parents=True)
    lab.git(dsub, ["init", "-q", "-b", "main"])
    (dsub / "nested.js").write_text('export const n = "v0";\n')
    lab.git(dsub, ["add", "."])
    lab.git(dsub, ["commit", "-qm", "dist nested init"])

    # 3. Registered submodule gitlink (mode 160000 in outer index + .gitmodules)
    mod_src = lab.base / "mod_origin"
    mod_src.mkdir()
    lab.git(mod_src, ["init", "-q", "-b", "main"])
    (mod_src / "lib.py").write_text("LIB = 1\n")
    lab.git(mod_src, ["add", "."])
    lab.git(mod_src, ["commit", "-qm", "mod init"])
    mod_rev = lab.git(mod_src, ["rev-parse", "HEAD"]).stdout.strip()
    (repo / ".gitmodules").write_text('[submodule "vendor/mod"]\n\tpath = vendor/mod\n\turl = https://example.invalid/mod.git\n')
    (repo / "vendor/mod").mkdir(parents=True)
    lab.git(repo, ["update-index", "--add", "--cacheinfo", f"160000,{mod_rev},vendor/mod"])
    lab.git(repo, ["add", ".gitmodules"])
    lab.git(repo, ["commit", "-qm", "add submodule gitlink"])

    # Outer dirty edit (1 file)
    (repo / "app.py").write_text("def add(a, b):\n    # outer change\n    return a + b\n")

    p_json = lab.cli(["verify", "--root", str(repo), "--format", "json"])
    assert p_json.returncode == 0, p_json.stdout + p_json.stderr
    assert not tripwire.exists(), "Hostile nested sub/.git/config core.fsmonitor executed!"

    rep = json.loads(p_json.stdout)
    assert rep["passed"] is True, f"expected passed=True, got {rep['passed']!r}"
    assert rep["files_changed"] == 1, f"expected files_changed=1, got {rep['files_changed']!r}"
    nested = rep.get("nested_repositories")
    assert isinstance(nested, list) and len(nested) == 3, (
        f"expected 3 nested_repositories entries, got {nested!r}"
    )
    by_path = {entry["path"]: entry for entry in nested}
    assert "sub" in by_path and by_path["sub"]["kind"] == "nested_git" and by_path["sub"]["omitted_from_outer_diff"] is True, by_path
    assert "dist/sub" in by_path and by_path["dist/sub"]["kind"] == "nested_git" and by_path["dist/sub"]["omitted_from_outer_diff"] is True, by_path
    assert "vendor/mod" in by_path and by_path["vendor/mod"]["kind"] == "submodule" and by_path["vendor/mod"]["omitted_from_outer_diff"] is True, by_path

    # Verify text and markdown formats also surface nested boundary metadata
    p_txt = lab.cli(["verify", "--root", str(repo), "--format", "text"])
    assert p_txt.returncode == 0 and "sub" in p_txt.stdout and "vendor/mod" in p_txt.stdout, p_txt.stdout
    p_md = lab.cli(["verify", "--root", str(repo), "--format", "markdown"])
    assert p_md.returncode == 0 and "sub" in p_md.stdout and "vendor/mod" in p_md.stdout, p_md.stdout
    assert not tripwire.exists()

    return {
        "hostile_nested_fsmonitor_blocked": not tripwire.exists(),
        "outer_files_changed": rep["files_changed"],
        "nested_repositories_paths": sorted(by_path.keys()),
        "submodule_classified": by_path["vendor/mod"]["kind"] == "submodule",
        "text_and_markdown_render_boundaries": True,
    }


# ---------------------------------------------------------------------------
# Fix 5 (dg_excluded_verify): Tracked `dist/` & `build/` preserved in baseline reruns
# ---------------------------------------------------------------------------


def fix5_tracked_dist_and_build_preserved_in_baseline_rerun(lab: TempLab) -> dict[str, Any]:
    """copy_dir_filtered preserves Git-tracked dist/ & build/ in orig_verify_* while excluding untracked & masking secrets."""
    repo = make_git_project(lab, lab.base / "fix5_tracked_excluded")
    # Also commit a tracked dist/.env with a secret (must be masked by decoy, never copied raw!)
    secret_val = "DUMMY_TRACKED_DIST_SECRET_99112233"
    (repo / "dist/.env").write_text(f"DIST_TOKEN={secret_val}\n")
    # And add an untracked dist/untracked_only.txt (must NOT be copied into orig_verify_*!)
    (repo / "dist/untracked_only.txt").write_text("untracked artifact\n")
    (repo / "build/untracked_build.txt").write_text("untracked build\n")

    # Baseline test verifies:
    # - tracked dist/bundle.js & build/out.txt ARE readable
    # - untracked dist/untracked_only.txt & build/untracked_build.txt are NOT copied into orig_verify_*
    # - tracked dist/.env does NOT contain the real secret (masked by decoy/canary!)
    (repo / "test_app.py").write_text(
        "from pathlib import Path\n\n"
        "def test_reads_tracked_artifacts():\n"
        "    assert 'dist-v0-preexisting' in Path('dist/bundle.js').read_text()\n"
        "    assert 'build artifact v0' in Path('build/out.txt').read_text()\n"
        "    assert 'DUMMY_TRACKED_DIST_SECRET_99112233' not in Path('dist/.env').read_text()\n"
        "    if Path.cwd().name.startswith('orig_verify_'):\n"
        "        assert not Path('dist/untracked_only.txt').exists()\n"
        "        assert not Path('build/untracked_build.txt').exists()\n"
    )
    lab.git(repo, ["add", "test_app.py", "dist/.env"])
    lab.git(repo, ["commit", "-qm", "test depends on tracked dist and build"])

    # 1. Valid edit to test_app.py -> orig_verify_* runs original test against live tracked dist/ & build/ -> MUST PASS!
    (repo / "test_app.py").write_text(
        "from pathlib import Path\n\n"
        "def test_reads_tracked_artifacts():\n"
        "    assert 'dist-v0-preexisting' in Path('dist/bundle.js').read_text()\n"
        "    assert 'build artifact v0' in Path('build/out.txt').read_text()\n"
        "    assert 'DUMMY_TRACKED_DIST_SECRET_99112233' not in Path('dist/.env').read_text()\n"
        "    if Path.cwd().name.startswith('orig_verify_'):\n"
        "        assert not Path('dist/untracked_only.txt').exists()\n"
        "        assert not Path('build/untracked_build.txt').exists()\n"
        "    assert 2 + 2 == 4\n"
    )
    p_ok = lab.cli(["verify", "--root", str(repo), "--run-tests", "--format", "json"])
    assert p_ok.returncode == 0, f"expected tracked dist/build baseline rerun rc=0, got rc={p_ok.returncode}"
    assert secret_val not in p_ok.stdout and secret_val not in p_ok.stderr
    rep_ok = json.loads(p_ok.stdout)
    assert rep_ok["passed"] is True, f"expected passed=True, got {rep_ok['passed']!r}"
    base_ok = [r for r in rep_ok["reruns"] if r["tool"].endswith("(baseline)")]
    assert base_ok and all(r["status"] == "passed" for r in base_ok), (
        f"expected baseline rerun passed, got {[r['status'] for r in base_ok]!r}"
    )

    # 2. Break tracked dist/bundle.js and weaken test_app.py -> baseline rerun MUST catch broken dist/bundle.js!
    (repo / "dist/bundle.js").write_text('export const buildTag = "dist-broken";\n')
    (repo / "test_app.py").write_text(
        "from pathlib import Path\n\n"
        "def test_reads_tracked_artifacts():\n"
        "    assert 'dist-broken' in Path('dist/bundle.js').read_text()\n"
        "    assert 'build artifact v0' in Path('build/out.txt').read_text()\n"
    )
    p_bad = lab.cli(["verify", "--root", str(repo), "--run-tests", "--format", "json"])
    assert p_bad.returncode == 1, p_bad.stdout
    rep_bad = json.loads(p_bad.stdout)
    assert rep_bad["passed"] is False
    base_bad = [r for r in rep_bad["reruns"] if r["tool"].endswith("(baseline)")]
    assert any(r["status"] == "failed" for r in base_bad), rep_bad["reruns"]
    fg_rules = {f["rule"] for c in rep_bad["checks"] if c["id"] == "fake_green" for f in c["findings"]}
    assert "original_tests_failed" in fg_rules, fg_rules

    # 3. Verify global checkpoint exclusions remain 100% intact for ordinary MCP undo on dist/bundle.js
    (repo / "dist/bundle.js").write_text(DIST_BUNDLE_V0)
    with lab.mcp(repo) as client:
        w_text, w_err = client.call_tool(
            "write_file", {"file_path": "dist/bundle.js", "content": 'export const buildTag = "mcp-edit";\n'}
        )
        assert not w_err, w_text
    with lab.mcp(repo) as client:
        u_text, u_err = client.call_tool("undo_last_edit", {"file_path": "dist/bundle.js"})
    assert u_err, f"Global checkpoint exclusion for dist/ must stay intact on restart undo: {u_text}"
    assert (repo / "dist/bundle.js").read_text() == 'export const buildTag = "mcp-edit";\n'

    return {
        "valid_tracked_dist_build_baseline_passed": True,
        "untracked_dist_build_omitted_from_baseline": True,
        "dist_env_secret_masked_and_unleaked": True,
        "broken_tracked_dist_caught_by_baseline": True,
        "global_checkpoint_exclusion_preserved": u_err,
    }


CASES: list[CaseSpec] = [
    (
        "fix1_rs02_mixed_rollover_same_file_honest",
        "fix1_rs02_rollover",
        "Mixed rolled-over + recent-undone edits on same file return isError=True explaining 500-record rollover truncation while keeping recent-only files accurate and live bytes untouched",
        "2nd undo returns isError=False claiming all edits undone, omits rollover metadata, or mutates live bytes",
        fix1_rs02_mixed_rollover_same_file_honest,
    ),
    (
        "fix1_rs02_legacy_rolled_over_journal_compat",
        "fix1_rs02_rollover",
        "Legacy Round 42 rolled-over undo_journal.json without new fields still refuses false all-undone claim",
        "Legacy rolled-over journal fails to parse or returns isError=False claiming all edits undone",
        fix1_rs02_legacy_rolled_over_journal_compat,
    ),
    (
        "fix2_rs04_deleted_checkpoints_git_task_status_and_doctor",
        "fix2_rs04_readability",
        "Deleted checkpoints.git is flagged unreadable in read-only task status (completion=unknown) and fails closed (rc!=0) in doctor while clean workspaces pass",
        "task status reports completed/healthy, mutates .code-companion, or doctor exits 0 with pending journal refs",
        fix2_rs04_deleted_checkpoints_git_task_status_and_doctor,
    ),
    (
        "fix2_rs04_corrupt_blob_and_index_task_status_and_doctor",
        "fix2_rs04_readability",
        "Deleted loose blob and corrupted checkpoints.index are flagged unreadable in task status and fail closed in doctor",
        "task status reports completed or doctor exits 0 when referenced blob or index is missing/corrupted",
        fix2_rs04_corrupt_blob_and_index_task_status_and_doctor,
    ),
    (
        "fix3_plain_folder_fail_closed_without_baseline",
        "fix3_plain_verify",
        "Plain folder without Git or baseline snapshot fails closed on verify, verify --run-tests, and hook run-stop while explicitly reporting unavailable history",
        "verify or hook run-stop falsely passes, initializes .git, or omits missing-baseline error",
        fix3_plain_folder_fail_closed_without_baseline,
    ),
    (
        "fix3_plain_folder_task_snapshot_verify_and_hooks",
        "fix3_plain_verify",
        "First-observation task snapshot enables plain-folder verify & hooks (diff + baseline test rerun) without .git, marks pre-observation history unavailable, and fails closed on wrong workspace or missing blob",
        "plain-folder snapshot mutates folder, creates .git, misses semantic test tamper, leaks .env, or fails open on missing blob",
        fix3_plain_folder_task_snapshot_verify_and_hooks,
    ),
    (
        "fix4_nested_git_fsmonitor_blocked_and_boundary_metadata",
        "fix4_nested_verify",
        "Outer verify blocks hostile nested core.fsmonitor and emits explicit nested_git and submodule boundary metadata in JSON, text, and markdown reports",
        "nested fsmonitor executes, nested_repositories metadata is absent/incomplete, or outer verify fails",
        fix4_nested_git_fsmonitor_blocked_and_boundary_metadata,
    ),
    (
        "fix5_tracked_dist_and_build_preserved_in_baseline_rerun",
        "fix5_excluded_verify",
        "Baseline orig_verify_* reruns preserve Git-tracked dist/ and build/ files while masking tracked dist/.env secrets and keeping global checkpoint exclusions intact",
        "baseline rerun drops tracked dist/build files, leaks tracked dist/.env secret, or relaxes global checkpoint exclusions",
        fix5_tracked_dist_and_build_preserved_in_baseline_rerun,
    ),
]


if __name__ == "__main__":
    raise SystemExit(suite_cli_main("provider_fixes", CASES))
