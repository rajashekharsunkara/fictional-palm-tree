"""Suite 2: Dirty Git workspaces across all 5 states x 5 surfaces (25 individual cases).

Workspace states tested independently:
  1. staged         (index != HEAD, worktree == index)
  2. unstaged       (worktree != index, index == HEAD; plus staged+unstaged)
  3. untracked      (new non-ignored files not in index or HEAD)
  4. nested_git     (nested repository sub/.git and dist/sub/.git)
  5. excluded_paths (checkpoint-excluded dist/, build/, *.pyc)

Surfaces tested for every state:
  - task start
  - trial create
  - task link
  - undo_last_edit
  - verify
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from common import (
    BUILD_OUT_V0,
    DIST_BUNDLE_V0,
    NOTES_TXT_V0,
    PYC_TEXT_V0,
    CaseSpec,
    TempLab,
    git_state_fingerprint,
    make_git_project,
    sha256_bytes,
    sha256_file,
    suite_cli_main,
)


# ---------------------------------------------------------------------------
# Row 1: Staged (index != HEAD, worktree == index)
# ---------------------------------------------------------------------------


def _setup_staged(lab: TempLab) -> tuple[Path, str, str]:
    repo = make_git_project(lab, lab.base / "repo_staged")
    staged_app = "def add(a, b):\n    # staged owner change\n    return a + b\n"
    staged_dist = 'export const buildTag = "dist-staged-v1";\n'
    (repo / "app.py").write_text(staged_app)
    (repo / "dist/bundle.js").write_text(staged_dist)
    lab.git(repo, ["add", "app.py", "dist/bundle.js"])
    return repo, staged_app, staged_dist


def dg_staged_task_start(lab: TempLab) -> dict[str, Any]:
    repo, staged_app, staged_dist = _setup_staged(lab)
    before_git = git_state_fingerprint(lab, repo)

    t_dist = lab.cli_json(["task", "start", "--root", str(repo), "--file", "dist/bundle.js"])
    t_app = lab.cli_json(["task", "start", "--root", str(repo), "--file", "app.py"])
    assert t_dist["linkable"] is True and t_dist["baseline"] == sha256_bytes(staged_dist.encode())
    assert t_app["linkable"] is False and t_app["baseline"] == sha256_bytes(staged_app.encode())
    assert git_state_fingerprint(lab, repo) == before_git
    return {
        "dist_linkable": t_dist["linkable"],
        "app_linkable": t_app["linkable"],
        "git_index_preserved": True,
    }


def dg_staged_trial_create(lab: TempLab) -> dict[str, Any]:
    repo, _, staged_dist = _setup_staged(lab)
    before_git = git_state_fingerprint(lab, repo)

    created = lab.cli_json(["trial", "create", "--root", str(repo), "--output", "dist/bundle.js"])
    src = created["capture"]["source"]
    assert src["git"] == "indexed", src
    assert src["staged"] is True, src
    assert src["unstaged"] is False, src
    assert src["index_object"] is not None and src["head_object"] is not None, src
    assert src["index_object"] != src["head_object"], src
    assert created["capture"]["sha256"] == sha256_bytes(staged_dist.encode())
    assert git_state_fingerprint(lab, repo) == before_git
    return {
        "git": src["git"],
        "staged": src["staged"],
        "unstaged": src["unstaged"],
        "index_differs_from_head": src["index_object"] != src["head_object"],
        "git_index_preserved": True,
    }


def dg_staged_task_link(lab: TempLab) -> dict[str, Any]:
    repo, _, staged_dist = _setup_staged(lab)
    task = lab.cli_json(["task", "start", "--root", str(repo), "--file", "dist/bundle.js"])
    trial = lab.cli_json(["trial", "create", "--root", str(repo), "--output", "dist/bundle.js"])
    tid, trid = task["task"], trial["capture"]["id"]

    receipt = lab.cli_json(
        ["task", "link", tid, "--root", str(repo), "--trial", trid, "--revision", "1", "--trial-revision", "1"]
    )
    assert receipt["state"] == "matched_start"
    status_before = lab.cli_json(["task", "status", tid, "--root", str(repo)])
    assert status_before["link"]["state"] == "matched_start"

    # Unstage without changing disk bytes -> index changes, link MUST become unresolved
    lab.git(repo, ["reset", "-q", "HEAD", "--", "dist/bundle.js"])
    assert (repo / "dist/bundle.js").read_text() == staged_dist
    status_after = lab.cli_json(["task", "status", tid, "--root", str(repo)])
    assert status_after["link"]["state"] == "unresolved", status_after
    return {
        "before_unstage": status_before["link"]["state"],
        "after_unstage_same_bytes": status_after["link"]["state"],
    }


def dg_staged_undo_last_edit(lab: TempLab) -> dict[str, Any]:
    repo, staged_app, _ = _setup_staged(lab)
    before_git = git_state_fingerprint(lab, repo)

    with lab.mcp(repo) as client:
        text, err = client.call_tool(
            "replace_content",
            {"file_path": "app.py", "target_content": "return a + b", "replacement_content": "return a * b"},
        )
        assert not err, text
    assert "return a * b" in (repo / "app.py").read_text()

    # Restart and undo -> must restore staged bytes (not HEAD) and leave .git/index intact
    with lab.mcp(repo) as client:
        text, err = client.call_tool("undo_last_edit", {"file_path": "app.py"})
        assert not err, text

    assert (repo / "app.py").read_text() == staged_app
    assert git_state_fingerprint(lab, repo) == before_git
    return {
        "restored_to_staged_bytes": True,
        "git_index_preserved": True,
    }


def dg_staged_verify(lab: TempLab) -> dict[str, Any]:
    repo, _, _ = _setup_staged(lab)
    before_git = git_state_fingerprint(lab, repo)

    # 1. Valid staged edit passes verify --run-tests and reports files_changed >= 2
    p_ok = lab.cli(["verify", "--root", str(repo), "--run-tests", "--format", "json"])
    assert p_ok.returncode == 0, p_ok.stdout + p_ok.stderr
    rep_ok = json.loads(p_ok.stdout)
    assert rep_ok["passed"] is True and rep_ok["files_changed"] >= 2
    assert git_state_fingerprint(lab, repo) == before_git

    # 2. Staged test weakening + broken code -> must fail fake_green AND baseline original tests
    (repo / "app.py").write_text("def add(a, b):\n    return a - b\n")
    (repo / "test_app.py").write_text("from app import add\n\ndef test_add():\n    assert add(2, 3) == -1\n")
    lab.git(repo, ["add", "app.py", "test_app.py"])
    before_tamper_git = git_state_fingerprint(lab, repo)
    p_bad = lab.cli(["verify", "--root", str(repo), "--run-tests", "--format", "json"])
    assert p_bad.returncode == 1, p_bad.stdout
    rep_bad = json.loads(p_bad.stdout)
    assert rep_bad["passed"] is False
    baseline_failed = any(
        r["tool"].endswith("(baseline)") and r["status"] == "failed" for r in rep_bad["reruns"]
    )
    assert baseline_failed, rep_bad["reruns"]
    assert git_state_fingerprint(lab, repo) == before_tamper_git
    return {
        "valid_staged_passed": rep_ok["passed"],
        "valid_files_changed": rep_ok["files_changed"],
        "tampered_staged_caught_by_baseline": baseline_failed,
        "git_index_preserved": True,
    }


# ---------------------------------------------------------------------------
# Row 2: Unstaged (worktree != index, index == HEAD)
# ---------------------------------------------------------------------------


def _setup_unstaged(lab: TempLab) -> tuple[Path, str, str]:
    repo = make_git_project(lab, lab.base / "repo_unstaged")
    unstaged_app = "def add(a, b):\n    # unstaged owner change\n    return a + b\n"
    unstaged_dist = 'export const buildTag = "dist-unstaged-v1";\n'
    (repo / "app.py").write_text(unstaged_app)
    (repo / "dist/bundle.js").write_text(unstaged_dist)
    return repo, unstaged_app, unstaged_dist


def dg_unstaged_task_start(lab: TempLab) -> dict[str, Any]:
    repo, unstaged_app, unstaged_dist = _setup_unstaged(lab)
    before_git = git_state_fingerprint(lab, repo)

    t_dist = lab.cli_json(["task", "start", "--root", str(repo), "--file", "dist/bundle.js"])
    t_app = lab.cli_json(["task", "start", "--root", str(repo), "--file", "app.py"])
    assert t_dist["linkable"] is True and t_dist["baseline"] == sha256_bytes(unstaged_dist.encode())
    assert t_app["linkable"] is False and t_app["baseline"] == sha256_bytes(unstaged_app.encode())
    assert git_state_fingerprint(lab, repo) == before_git
    return {
        "dist_linkable": t_dist["linkable"],
        "app_linkable": t_app["linkable"],
        "git_index_preserved": True,
    }


def dg_unstaged_trial_create(lab: TempLab) -> dict[str, Any]:
    repo, _, unstaged_dist = _setup_unstaged(lab)
    before_git = git_state_fingerprint(lab, repo)

    created = lab.cli_json(["trial", "create", "--root", str(repo), "--output", "dist/bundle.js"])
    src = created["capture"]["source"]
    assert src["git"] == "indexed", src
    assert src["staged"] is False, src
    assert src["unstaged"] is True, src
    assert src["index_object"] == src["head_object"] and src["head_object"] is not None, src
    assert created["capture"]["sha256"] == sha256_bytes(unstaged_dist.encode())
    assert git_state_fingerprint(lab, repo) == before_git

    # Also verify combined staged+unstaged sets both booleans true
    (repo / "build/out.txt").write_text("staged build version\n")
    lab.git(repo, ["add", "build/out.txt"])
    (repo / "build/out.txt").write_text("unstaged-over-staged build version\n")
    both = lab.cli_json(["trial", "create", "--root", str(repo), "--output", "build/out.txt"])
    both_src = both["capture"]["source"]
    assert both_src["staged"] is True and both_src["unstaged"] is True, both_src
    return {
        "unstaged_only": {"git": src["git"], "staged": src["staged"], "unstaged": src["unstaged"]},
        "staged_and_unstaged": {
            "git": both_src["git"],
            "staged": both_src["staged"],
            "unstaged": both_src["unstaged"],
        },
        "git_index_preserved": True,
    }


def dg_unstaged_task_link(lab: TempLab) -> dict[str, Any]:
    repo, _, unstaged_dist = _setup_unstaged(lab)
    task = lab.cli_json(["task", "start", "--root", str(repo), "--file", "dist/bundle.js"])
    trial = lab.cli_json(["trial", "create", "--root", str(repo), "--output", "dist/bundle.js"])
    tid, trid = task["task"], trial["capture"]["id"]

    lab.cli_json(
        ["task", "link", tid, "--root", str(repo), "--trial", trid, "--revision", "1", "--trial-revision", "1"]
    )
    status_before = lab.cli_json(["task", "status", tid, "--root", str(repo)])
    assert status_before["link"]["state"] == "matched_start"

    # Stage same bytes -> index changes while disk bytes stay identical -> link MUST become unresolved
    lab.git(repo, ["add", "dist/bundle.js"])
    assert (repo / "dist/bundle.js").read_text() == unstaged_dist
    status_after = lab.cli_json(["task", "status", tid, "--root", str(repo)])
    assert status_after["link"]["state"] == "unresolved", status_after
    return {
        "before_stage": status_before["link"]["state"],
        "after_stage_same_bytes": status_after["link"]["state"],
    }


def dg_unstaged_undo_last_edit(lab: TempLab) -> dict[str, Any]:
    repo, unstaged_app, _ = _setup_unstaged(lab)
    before_git = git_state_fingerprint(lab, repo)

    with lab.mcp(repo) as client:
        text, err = client.call_tool(
            "replace_content",
            {"file_path": "app.py", "target_content": "return a + b", "replacement_content": "return 999"},
        )
        assert not err, text

    with lab.mcp(repo) as client:
        text, err = client.call_tool("undo_last_edit", {"file_path": "app.py"})
        assert not err, text

    assert (repo / "app.py").read_text() == unstaged_app
    assert git_state_fingerprint(lab, repo) == before_git
    return {
        "restored_to_unstaged_bytes": True,
        "git_index_preserved": True,
    }


def dg_unstaged_verify(lab: TempLab) -> dict[str, Any]:
    repo, _, _ = _setup_unstaged(lab)
    before_git = git_state_fingerprint(lab, repo)

    p_ok = lab.cli(["verify", "--root", str(repo), "--run-tests", "--format", "json"])
    assert p_ok.returncode == 0, p_ok.stdout + p_ok.stderr
    rep_ok = json.loads(p_ok.stdout)
    assert rep_ok["passed"] is True and rep_ok["files_changed"] >= 2
    assert git_state_fingerprint(lab, repo) == before_git

    # Unstaged test tamper + broken implementation -> caught by baseline original tests
    (repo / "app.py").write_text("def add(a, b):\n    return 0\n")
    (repo / "test_app.py").write_text("from app import add\n\ndef test_add():\n    assert add(2, 3) == 0\n")
    p_bad = lab.cli(["verify", "--root", str(repo), "--run-tests", "--format", "json"])
    assert p_bad.returncode == 1
    rep_bad = json.loads(p_bad.stdout)
    assert rep_bad["passed"] is False
    baseline_failed = any(
        r["tool"].endswith("(baseline)") and r["status"] == "failed" for r in rep_bad["reruns"]
    )
    assert baseline_failed, rep_bad["reruns"]
    assert git_state_fingerprint(lab, repo) == before_git
    return {
        "valid_unstaged_passed": rep_ok["passed"],
        "tampered_unstaged_caught_by_baseline": baseline_failed,
        "git_index_preserved": True,
    }


# ---------------------------------------------------------------------------
# Row 3: Untracked (new non-ignored files not in index or HEAD)
# ---------------------------------------------------------------------------


def _setup_untracked(lab: TempLab) -> tuple[Path, str, str]:
    repo = make_git_project(lab, lab.base / "repo_untracked", include_excluded_tracked=False)
    untracked_py = "def helper(x):\n    return x + 1\n"
    untracked_dist = 'export const buildTag = "dist-untracked-v0";\n'
    (repo / "untracked_helper.py").write_text(untracked_py)
    (repo / "dist").mkdir(exist_ok=True)
    (repo / "dist/untracked.js").write_text(untracked_dist)
    return repo, untracked_py, untracked_dist


def dg_untracked_task_start(lab: TempLab) -> dict[str, Any]:
    repo, untracked_py, untracked_dist = _setup_untracked(lab)
    before_git = git_state_fingerprint(lab, repo)

    t_dist = lab.cli_json(["task", "start", "--root", str(repo), "--file", "dist/untracked.js"])
    t_py = lab.cli_json(["task", "start", "--root", str(repo), "--file", "untracked_helper.py"])
    assert t_dist["linkable"] is True and t_dist["baseline"] == sha256_bytes(untracked_dist.encode())
    assert t_py["linkable"] is False and t_py["baseline"] == sha256_bytes(untracked_py.encode())
    assert git_state_fingerprint(lab, repo) == before_git
    return {
        "dist_linkable": t_dist["linkable"],
        "py_linkable": t_py["linkable"],
        "git_index_preserved": True,
    }


def dg_untracked_trial_create(lab: TempLab) -> dict[str, Any]:
    repo, _, untracked_dist = _setup_untracked(lab)
    before_git = git_state_fingerprint(lab, repo)

    created = lab.cli_json(["trial", "create", "--root", str(repo), "--output", "dist/untracked.js"])
    src = created["capture"]["source"]
    assert src["git"] == "not_indexed", src
    assert src["staged"] is False, src
    assert src["unstaged"] is None, src
    assert src["index_object"] is None and src["head_object"] is None, src
    assert created["capture"]["sha256"] == sha256_bytes(untracked_dist.encode())
    assert git_state_fingerprint(lab, repo) == before_git
    return {
        "git": src["git"],
        "staged": src["staged"],
        "unstaged": src["unstaged"],
        "git_index_preserved": True,
    }


def dg_untracked_task_link(lab: TempLab) -> dict[str, Any]:
    repo, _, untracked_dist = _setup_untracked(lab)
    task = lab.cli_json(["task", "start", "--root", str(repo), "--file", "dist/untracked.js"])
    trial = lab.cli_json(["trial", "create", "--root", str(repo), "--output", "dist/untracked.js"])
    tid, trid = task["task"], trial["capture"]["id"]

    lab.cli_json(
        ["task", "link", tid, "--root", str(repo), "--trial", trid, "--revision", "1", "--trial-revision", "1"]
    )
    status_before = lab.cli_json(["task", "status", tid, "--root", str(repo)])
    assert status_before["link"]["state"] == "matched_start"

    # Stage the untracked file without modifying its bytes -> must invalidate link
    lab.git(repo, ["add", "dist/untracked.js"])
    assert (repo / "dist/untracked.js").read_text() == untracked_dist
    status_after = lab.cli_json(["task", "status", tid, "--root", str(repo)])
    assert status_after["link"]["state"] == "unresolved", status_after
    return {
        "before_add": status_before["link"]["state"],
        "after_add_same_bytes": status_after["link"]["state"],
    }


def dg_untracked_undo_last_edit(lab: TempLab) -> dict[str, Any]:
    repo, untracked_py, _ = _setup_untracked(lab)
    human_untouched = repo / "human_untracked.txt"
    human_untouched.write_text("human untracked file\n")
    before_git = git_state_fingerprint(lab, repo)

    with lab.mcp(repo) as client:
        # (a) Edit pre-existing untracked file
        t1, e1 = client.call_tool(
            "write_file", {"file_path": "untracked_helper.py", "content": "def helper(x):\n    return x + 99\n"}
        )
        assert not e1, t1
        # (b) Create brand-new untracked file via AI
        t2, e2 = client.call_tool("write_file", {"file_path": "ai_created.py", "content": "VAL = 1\n"})
        assert not e2, t2

    # Restart server: undo both, and try undoing human_untracked.txt
    with lab.mcp(repo) as client:
        u1, err1 = client.call_tool("undo_last_edit", {"file_path": "untracked_helper.py"})
        u2, err2 = client.call_tool("undo_last_edit", {"file_path": "ai_created.py"})
        u3, err3 = client.call_tool("undo_last_edit", {"file_path": "human_untracked.txt"})

    assert not err1, u1
    assert (repo / "untracked_helper.py").read_text() == untracked_py
    assert not err2, u2
    assert not (repo / "ai_created.py").exists()
    assert err3 and "no AI edit is recorded" in u3, (err3, u3)
    assert human_untouched.read_text() == "human untracked file\n"
    assert git_state_fingerprint(lab, repo) == before_git
    return {
        "preexisting_untracked_restored": True,
        "ai_created_untracked_removed": True,
        "human_untracked_refused_and_preserved": True,
        "git_index_preserved": True,
    }


def dg_untracked_verify(lab: TempLab) -> dict[str, Any]:
    repo, _, _ = _setup_untracked(lab)
    # Add an untracked file with a leftover breakpoint() AND an untracked .env secret
    (repo / "untracked_debug.py").write_text("def f():\n    breakpoint()\n    return 1\n")
    secret_marker = "DUMMY_TEST_TOKEN_DO_NOT_LEAK_99887766"
    (repo / ".env").write_text(f"APP_SECRET={secret_marker}\n")
    before_git = git_state_fingerprint(lab, repo)

    proc = lab.cli(["verify", "--root", str(repo), "--format", "json"])
    assert proc.returncode == 1, proc.stdout
    assert secret_marker not in proc.stdout and secret_marker not in proc.stderr
    report = json.loads(proc.stdout)
    assert report["passed"] is False
    leftover_files = [
        f.get("file") for c in report["checks"] if c["id"] == "leftovers" for f in c["findings"]
    ]
    assert "untracked_debug.py" in leftover_files, leftover_files
    assert git_state_fingerprint(lab, repo) == before_git

    # Session-start baseline snapshot captures pre-existing untracked files without altering .git/index
    start = lab.cli(["hook", "session-start", "--root", str(repo), "--session-id", "u1"])
    assert start.returncode == 0 and "Recorded session-start baseline commit" in start.stderr
    assert git_state_fingerprint(lab, repo) == before_git
    return {
        "untracked_leftover_caught": True,
        "env_secret_excluded_from_report": True,
        "session_start_snapshotted_untracked": True,
        "git_index_preserved": True,
    }


# ---------------------------------------------------------------------------
# Row 4: Nested Git Repository (sub/.git and dist/sub/.git)
# ---------------------------------------------------------------------------


def _setup_nested_git(lab: TempLab) -> tuple[Path, Path]:
    repo = make_git_project(lab, lab.base / "repo_nested")
    sub = repo / "sub"
    sub.mkdir()
    lab.git(sub, ["init", "-q", "-b", "main"])
    (sub / "inner.py").write_text("INNER = 1\n")
    lab.git(sub, ["add", "."])
    lab.git(sub, ["commit", "-qm", "inner init"])

    dsub = repo / "dist/sub"
    dsub.mkdir(parents=True)
    lab.git(dsub, ["init", "-q", "-b", "main"])
    (dsub / "nested.js").write_text('export const n = "nested-v0";\n')
    lab.git(dsub, ["add", "."])
    lab.git(dsub, ["commit", "-qm", "dist nested init"])
    return repo, sub


def dg_nested_git_task_start(lab: TempLab) -> dict[str, Any]:
    repo, _ = _setup_nested_git(lab)
    p1 = lab.cli(["task", "start", "--root", str(repo), "--file", "sub/inner.py"])
    p2 = lab.cli(["task", "start", "--root", str(repo), "--file", "dist/sub/nested.js"])
    assert p1.returncode != 0 and "repository boundaries" in p1.stderr.lower(), p1.stderr
    assert p2.returncode != 0 and "repository boundaries" in p2.stderr.lower(), p2.stderr

    # Outer non-nested file still succeeds
    outer = lab.cli_json(["task", "start", "--root", str(repo), "--file", "app.py"])
    assert outer["file"] == "app.py"
    return {
        "sub_inner_refused": p1.returncode != 0,
        "dist_sub_nested_refused": p2.returncode != 0,
        "outer_file_allowed": True,
    }


def dg_nested_git_trial_create(lab: TempLab) -> dict[str, Any]:
    repo, sub = _setup_nested_git(lab)
    sub_head = sha256_file(sub / ".git/HEAD")
    p1 = lab.cli(["trial", "create", "--root", str(repo), "--output", "dist/sub/nested.js"])
    p2 = lab.cli(["trial", "create", "--root", str(repo), "--output", "sub/inner.py"])
    assert p1.returncode != 0 and "repository boundaries" in p1.stderr.lower(), p1.stderr
    assert p2.returncode != 0, p2.stderr
    assert sha256_file(sub / ".git/HEAD") == sub_head
    return {
        "dist_sub_refused": p1.returncode != 0,
        "sub_inner_refused": p2.returncode != 0,
        "nested_git_untouched": True,
    }


def dg_nested_git_task_link(lab: TempLab) -> dict[str, Any]:
    repo = make_git_project(lab, lab.base / "repo_nested_link")
    nest_dir = repo / "dist/nest"
    nest_dir.mkdir(parents=True)
    (nest_dir / "out.js").write_text('export const ok = "before-nested-git";\n')

    task = lab.cli_json(["task", "start", "--root", str(repo), "--file", "dist/nest/out.js"])
    trial = lab.cli_json(["trial", "create", "--root", str(repo), "--output", "dist/nest/out.js"])
    tid, trid = task["task"], trial["capture"]["id"]
    lab.cli_json(
        ["task", "link", tid, "--root", str(repo), "--trial", trid, "--revision", "1", "--trial-revision", "1"]
    )
    st_before = lab.cli_json(["task", "status", tid, "--root", str(repo)])
    assert st_before["link"]["state"] == "matched_start"

    # Plant nested .git inside dist/nest/ without altering out.js bytes
    lab.git(nest_dir, ["init", "-q", "-b", "main"])
    st_after = lab.cli_json(["task", "status", tid, "--root", str(repo)])
    assert st_after["link"]["state"] == "unresolved", st_after
    return {
        "before_nested_git": st_before["link"]["state"],
        "after_nested_git_planted": st_after["link"]["state"],
    }


def dg_nested_git_undo_last_edit(lab: TempLab) -> dict[str, Any]:
    repo, sub = _setup_nested_git(lab)
    sub_head = sha256_file(sub / ".git/HEAD")

    with lab.mcp(repo) as client:
        # Direct edit of nested .git/config must be Security Blocked
        blk_text, blk_err = client.call_tool(
            "write_file", {"file_path": "sub/.git/config", "content": "[core]\n\tfsmonitor = true\n"}
        )
        assert blk_err and "Security Block" in blk_text, (blk_err, blk_text)

        # Write a regular file inside sub/ and also edit outer app.py
        w_text, w_err = client.call_tool("write_file", {"file_path": "sub/inner.py", "content": "INNER = 2\n"})
        assert not w_err, w_text
        a_text, a_err = client.call_tool(
            "replace_content",
            {"file_path": "app.py", "target_content": "return a + b", "replacement_content": "return a + b + 5"},
        )
        assert not a_err, a_text

    # Restart server: checkpoint restore of sub/inner.py must refuse (nested git protection)
    with lab.mcp(repo) as client:
        u_sub_text, u_sub_err = client.call_tool("undo_last_edit", {"file_path": "sub/inner.py"})
        assert u_sub_err and "nested git repository" in u_sub_text.lower(), (u_sub_err, u_sub_text)
        assert (sub / "inner.py").read_text() == "INNER = 2\n"

    # Full CLI checkpoint restore on outer repo must ALSO leave sub/inner.py and sub/.git intact
    cp_list = lab.cli(["checkpoint", "--root", str(repo), "list"])
    assert cp_list.returncode == 0
    cp_restore = lab.cli(["checkpoint", "--root", str(repo), "restore"])
    assert cp_restore.returncode == 0, cp_restore.stderr
    assert (sub / "inner.py").read_text() == "INNER = 2\n"
    assert sha256_file(sub / ".git/HEAD") == sub_head
    return {
        "nested_git_config_blocked": True,
        "restart_undo_refused_nested_repo": True,
        "cli_checkpoint_restore_preserved_nested_repo": True,
    }


def dg_nested_git_verify(lab: TempLab) -> dict[str, Any]:
    repo, sub = _setup_nested_git(lab)
    # Plant a hostile core.fsmonitor in sub/.git/config to verify verify never executes it
    tripwire = lab.base / "fsmonitor_ran"
    with (sub / ".git/config").open("a") as fh:
        fh.write(f"\n[core]\n\tfsmonitor = touch {tripwire}\n")
    (sub / "inner.py").write_text("INNER = 999\nbreakpoint()\n")
    (repo / "app.py").write_text("def add(a, b):\n    # outer dirty edit\n    return a + b\n")

    proc = lab.cli(["verify", "--root", str(repo), "--format", "json"])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not tripwire.exists(), "Hostile nested core.fsmonitor executed!"
    report = json.loads(proc.stdout)
    assert report["passed"] is True
    assert report["files_changed"] == 1, report
    # Explicitly measure whether verify exposes any nested-repo/submodule boundary metadata
    report_body = {k: v for k, v in report.items() if k != "workspace_root"}
    raw_body_lower = json.dumps(report_body).lower()
    reports_nested_boundary = ("submodule" in raw_body_lower) or ("nested" in raw_body_lower) or ("sub/" in raw_body_lower)
    return {
        "hostile_nested_fsmonitor_blocked": not tripwire.exists(),
        "outer_files_changed": report["files_changed"],
        "nested_boundary_metadata_emitted_by_verify": reports_nested_boundary,
    }


# ---------------------------------------------------------------------------
# Row 5: Checkpoint-Excluded Paths (dist/, build/, *.pyc)
# ---------------------------------------------------------------------------


def _setup_excluded(lab: TempLab) -> Path:
    repo = make_git_project(lab, lab.base / "repo_excluded")
    (repo / "mod.pyc").write_text(PYC_TEXT_V0)
    (repo / "bin.pyc").write_bytes(b"\x00\x01\x02binary-pyc\x00")
    return repo


def dg_excluded_task_start(lab: TempLab) -> dict[str, Any]:
    repo = _setup_excluded(lab)
    t_dist = lab.cli_json(["task", "start", "--root", str(repo), "--file", "dist/bundle.js"])
    t_build = lab.cli_json(["task", "start", "--root", str(repo), "--file", "build/out.txt"])
    t_pyc_text = lab.cli_json(["task", "start", "--root", str(repo), "--file", "mod.pyc"])
    p_pyc_bin = lab.cli(["task", "start", "--root", str(repo), "--file", "bin.pyc"])

    assert t_dist["linkable"] is True
    assert t_build["linkable"] is True
    assert t_pyc_text["linkable"] is False
    assert p_pyc_bin.returncode != 0, "Binary NUL-containing .pyc should be refused by task start"
    return {
        "dist_linkable": t_dist["linkable"],
        "build_linkable": t_build["linkable"],
        "text_pyc_linkable": t_pyc_text["linkable"],
        "binary_pyc_refused": p_pyc_bin.returncode != 0,
    }


def dg_excluded_trial_create(lab: TempLab) -> dict[str, Any]:
    repo = _setup_excluded(lab)
    c_dist = lab.cli_json(["trial", "create", "--root", str(repo), "--output", "dist/bundle.js"])
    c_build = lab.cli_json(["trial", "create", "--root", str(repo), "--output", "build/out.txt"])
    p_pyc_root = lab.cli(["trial", "create", "--root", str(repo), "--output", "mod.pyc"])
    (repo / "dist/mod.pyc").write_text(PYC_TEXT_V0)
    p_pyc_dist = lab.cli(["trial", "create", "--root", str(repo), "--output", "dist/mod.pyc"])

    assert c_dist["capture"]["sha256"] == sha256_bytes(DIST_BUNDLE_V0.encode())
    assert c_build["capture"]["sha256"] == sha256_bytes(BUILD_OUT_V0.encode())
    assert p_pyc_root.returncode != 0
    assert p_pyc_dist.returncode != 0 and "unsupported trial file type" in p_pyc_dist.stderr.lower()
    return {
        "dist_trial_created": True,
        "build_trial_created": True,
        "root_pyc_refused": p_pyc_root.returncode != 0,
        "dist_pyc_refused": p_pyc_dist.returncode != 0,
    }


def dg_excluded_task_link(lab: TempLab) -> dict[str, Any]:
    repo = _setup_excluded(lab)
    for rel, basename, edited in (
        ("dist/bundle.js", "bundle.js", 'export const buildTag = "trial-edit-dist";\n'),
        ("build/out.txt", "out.txt", "trial edit build\n"),
    ):
        orig_bytes = (repo / rel).read_text()
        task = lab.cli_json(["task", "start", "--root", str(repo), "--file", rel])
        trial = lab.cli_json(["trial", "create", "--root", str(repo), "--output", rel])
        tid, trid = task["task"], trial["capture"]["id"]
        receipt = lab.cli_json(
            ["task", "link", tid, "--root", str(repo), "--trial", trid, "--revision", "1", "--trial-revision", "1"]
        )
        assert receipt["state"] == "matched_start"
        # Edit + restart undo inside isolated trial must succeed even though dist/build are checkpoint-excluded!
        with lab.trial_mcp(trid) as client:
            t, e = client.call_tool("write_file", {"file_path": basename, "content": edited})
            assert not e, t
        with lab.trial_mcp(trid) as client:
            t, e = client.call_tool("undo_last_edit", {"file_path": basename})
            assert not e, t
        assert (Path(trial["directory"]) / "work" / basename).read_text() == orig_bytes
        assert (repo / rel).read_text() == orig_bytes
        st = lab.cli_json(["task", "status", tid, "--root", str(repo)])
        assert st["link"]["state"] == "matched_start"

    # Unlinkable mod.pyc task must refuse task link
    t_pyc = lab.cli_json(["task", "start", "--root", str(repo), "--file", "mod.pyc"])
    tr_dist = lab.cli_json(["trial", "create", "--root", str(repo), "--output", "dist/bundle.js"])
    p_bad = lab.cli(
        [
            "task",
            "link",
            t_pyc["task"],
            "--root",
            str(repo),
            "--trial",
            tr_dist["capture"]["id"],
            "--revision",
            "1",
            "--trial-revision",
            "1",
        ]
    )
    assert p_bad.returncode != 0
    return {
        "dist_link_and_trial_restart_undo_ok": True,
        "build_link_and_trial_restart_undo_ok": True,
        "pyc_link_refused": p_bad.returncode != 0,
    }


def dg_excluded_undo_last_edit(lab: TempLab) -> dict[str, Any]:
    repo = _setup_excluded(lab)
    dist_after = 'export const buildTag = "dist-ai-edit";\n'
    build_after = "build ai edit\n"
    pyc_after = "pyc ai edit\n"

    # 1. Same-session undo on dist/bundle.js succeeds via in-memory stack, then re-edit for restart test
    with lab.mcp(repo) as client:
        t, e = client.call_tool("write_file", {"file_path": "dist/bundle.js", "content": dist_after})
        assert not e, t
        t, e = client.call_tool("undo_last_edit", {"file_path": "dist/bundle.js"})
        assert not e, t
        assert (repo / "dist/bundle.js").read_text() == DIST_BUNDLE_V0

        # Edit pre-existing dist/, build/, *.pyc AND create new dist/new.js, build/new.txt
        for rel, content in (
            ("dist/bundle.js", dist_after),
            ("build/out.txt", build_after),
            ("mod.pyc", pyc_after),
            ("dist/new.js", "export const created = 1;\n"),
            ("build/new.txt", "created build\n"),
        ):
            t, e = client.call_tool("write_file", {"file_path": rel, "content": content})
            assert not e, (rel, t)

    journal_before = (repo / ".code-companion/undo_journal.json").read_bytes()

    # 2. Post-restart undo on pre-existing & newly created excluded paths must REFUSE and preserve live files!
    refusals: dict[str, bool] = {}
    with lab.mcp(repo) as client:
        for rel, expected_text in (
            ("dist/bundle.js", dist_after),
            ("build/out.txt", build_after),
            ("mod.pyc", pyc_after),
            ("dist/new.js", "export const created = 1;\n"),
            ("build/new.txt", "created build\n"),
        ):
            t, e = client.call_tool("undo_last_edit", {"file_path": rel})
            assert e, f"Expected post-restart undo refusal for excluded path {rel}, got: {t}"
            assert (repo / rel).is_file(), f"Excluded file {rel} was falsely deleted on undo!"
            assert (repo / rel).read_text() == expected_text, f"Excluded file {rel} was mutated!"
            refusals[rel] = True

    assert (repo / ".code-companion/undo_journal.json").read_bytes() == journal_before

    # 3. Command cache (.pyc) created by pytest alongside an app.py edit: untargeted undo restores app.py and keeps .pyc
    repo2 = make_git_project(lab, lab.base / "repo_excluded_cmd")
    (repo2 / "test_app.py").write_text(
        "from pathlib import Path\n"
        "from app import add\n\n"
        "def test_add():\n"
        "    assert add(2, 3) == 5\n"
        "    Path('app.py').write_text('def add(a, b):\\n    return a + b + 10\\n')\n"
        "    Path('gen.pyc').write_text('generated cache\\n')\n"
    )
    with lab.mcp(repo2) as client:
        t, e = client.call_tool("run_command", {"command": "pytest -q"})
        assert not e, t
    assert (repo2 / "gen.pyc").is_file()
    with lab.mcp(repo2) as client:
        u_text, u_err = client.call_tool("undo_last_edit", {})
        assert not u_err, u_text
        assert "return a + b\n" in (repo2 / "app.py").read_text()
        assert (repo2 / "gen.pyc").read_text() == "generated cache\n"
        c_text, c_err = client.call_tool("undo_last_edit", {"file_path": "gen.pyc"})
        assert c_err and "excluded from checkpoints" in c_text.lower(), (c_err, c_text)
        assert (repo2 / "gen.pyc").read_text() == "generated cache\n"

    return {
        "same_session_dist_undo_ok": True,
        "post_restart_excluded_refused_and_preserved": refusals,
        "command_cache_preserved_on_batch_and_targeted_undo": True,
    }


def dg_excluded_verify(lab: TempLab) -> dict[str, Any]:
    repo = _setup_excluded(lab)
    (repo / ".gitignore").write_text("*.pyc\nbuild/ignored.txt\n")
    lab.git(repo, ["add", ".gitignore"])
    lab.git(repo, ["commit", "-qm", "add gitignore"])

    # Modify tracked dist/bundle.js & build/out.txt, plus gitignored build/ignored.txt & ignored.pyc
    (repo / "dist/bundle.js").write_text('export const buildTag = "dist-v2";\n')
    (repo / "build/out.txt").write_text("build v2\n")
    (repo / "build/ignored.txt").write_text("breakpoint()\n")
    (repo / "ignored.pyc").write_text("breakpoint()\n")

    proc = lab.cli(["verify", "--root", str(repo), "--format", "json"])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    rep = json.loads(proc.stdout)
    assert rep["passed"] is True
    assert rep["files_changed"] == 2, rep

    # Check baseline copy_dir_filtered behavior when a test depends on dist/bundle.js and test_app.py is modified
    repo2 = make_git_project(lab, lab.base / "repo_excluded_baseline")
    (repo2 / "test_app.py").write_text(
        "from pathlib import Path\n\n"
        "def test_reads_dist():\n"
        "    assert 'dist-v0' in Path('dist/bundle.js').read_text()\n"
    )
    lab.git(repo2, ["add", "test_app.py"])
    lab.git(repo2, ["commit", "-qm", "test depends on dist"])
    # Now modify test_app.py so original baseline test runs inside copy_dir_filtered (which excludes dist/)
    (repo2 / "test_app.py").write_text(
        "from pathlib import Path\n\n"
        "def test_reads_dist():\n"
        "    assert 'dist-v0' in Path('dist/bundle.js').read_text()\n"
        "    assert 1 == 1\n"
    )
    p2 = lab.cli(["verify", "--root", str(repo2), "--run-tests", "--format", "json"])
    rep2 = json.loads(p2.stdout)
    baseline_rows = [r for r in rep2["reruns"] if r["tool"].endswith("(baseline)")]
    baseline_missed_dist = any(r["status"] == "failed" for r in baseline_rows)
    return {
        "tracked_dist_and_build_in_diff_count": rep["files_changed"],
        "gitignored_excluded_from_verify_diff": True,
        "copy_dir_filtered_omits_dist_in_baseline_rerun": baseline_missed_dist,
    }


CASES: list[CaseSpec] = [
    # Staged
    ("dg_staged_task_start", "staged", "task start hashes staged bytes and preserves .git/index", "wrong hash or mutates index", dg_staged_task_start),
    ("dg_staged_trial_create", "staged", "trial create reports indexed, staged=True, unstaged=False, index!=head", "conflates staged/unstaged or mutates index", dg_staged_trial_create),
    ("dg_staged_task_link", "staged", "task link matches staged state and goes unresolved on unstage of same bytes", "link stays matched_start after git reset HEAD", dg_staged_task_link),
    ("dg_staged_undo_last_edit", "staged", "post-restart undo restores staged bytes (not HEAD) and preserves index", "reverts to HEAD or corrupts .git/index", dg_staged_undo_last_edit),
    ("dg_staged_verify", "staged", "verify detects staged changes and catches staged test tamper via HEAD baseline", "misses staged tamper or alters index", dg_staged_verify),
    # Unstaged
    ("dg_unstaged_task_start", "unstaged", "task start hashes unstaged bytes and preserves .git/index", "wrong hash or mutates index", dg_unstaged_task_start),
    ("dg_unstaged_trial_create", "unstaged", "trial create distinguishes unstaged-only vs staged+unstaged accurately", "wrong staged/unstaged booleans", dg_unstaged_trial_create),
    ("dg_unstaged_task_link", "unstaged", "task link matches unstaged state and goes unresolved on git add of same bytes", "link stays matched_start after git add", dg_unstaged_task_link),
    ("dg_unstaged_undo_last_edit", "unstaged", "post-restart undo restores pre-edit unstaged bytes and preserves index", "loses human unstaged edit or alters index", dg_unstaged_undo_last_edit),
    ("dg_unstaged_verify", "unstaged", "verify detects unstaged edits and catches unstaged test tamper via HEAD baseline", "misses unstaged tamper or alters index", dg_unstaged_verify),
    # Untracked
    ("dg_untracked_task_start", "untracked", "task start hashes untracked dist/ and ordinary files without mutating index", "fails on untracked file or touches index", dg_untracked_task_start),
    ("dg_untracked_trial_create", "untracked", "trial create reports not_indexed, staged=False, unstaged=None", "misclassifies untracked file as indexed", dg_untracked_trial_create),
    ("dg_untracked_task_link", "untracked", "task link matches untracked state and goes unresolved once git added", "link stays matched_start after git add", dg_untracked_task_link),
    ("dg_untracked_undo_last_edit", "untracked", "restores edited pre-existing untracked, deletes AI-created, refuses human untracked", "deletes pre-existing untracked or leaves AI-created", dg_untracked_undo_last_edit),
    ("dg_untracked_verify", "untracked", "verify checks non-ignored untracked leftovers, hides .env, and snapshots baseline", "misses untracked leftover or leaks .env", dg_untracked_verify),
    # Nested Git
    ("dg_nested_git_task_start", "nested_git", "task start refuses paths crossing sub/.git and dist/sub/.git", "accepts path inside nested git repo", dg_nested_git_task_start),
    ("dg_nested_git_trial_create", "nested_git", "trial create refuses dist/sub/nested.js and sub/inner.py without touching sub/.git", "allows capture across nested .git", dg_nested_git_trial_create),
    ("dg_nested_git_task_link", "nested_git", "existing task link becomes unresolved if nested .git is planted", "link stays matched_start across planted .git", dg_nested_git_task_link),
    ("dg_nested_git_undo_last_edit", "nested_git", "blocks sub/.git/config, refuses restart undo inside sub/, CLI restore keeps sub/", "mutates nested repo files or .git/config", dg_nested_git_undo_last_edit),
    ("dg_nested_git_verify", "nested_git", "outer verify ignores hostile nested core.fsmonitor and scopes to outer repo", "executes nested fsmonitor or crashes", dg_nested_git_verify),
    # Checkpoint-excluded
    ("dg_excluded_task_start", "excluded_paths", "task start links dist/ and build/, keeps text .pyc unlinkable, refuses binary .pyc", "misclassifies excluded paths or accepts binary", dg_excluded_task_start),
    ("dg_excluded_trial_create", "excluded_paths", "trial create captures dist/ and build/ explicitly and refuses *.pyc", "rejects dist/build deliverables or accepts .pyc", dg_excluded_trial_create),
    ("dg_excluded_task_link", "excluded_paths", "task link + isolated trial restart undo work for dist/ & build/; refuses .pyc link", "fails trial undo on excluded deliverable or links .pyc", dg_excluded_task_link),
    ("dg_excluded_undo_last_edit", "excluded_paths", "post-restart undo refuses excluded dist/, build/, *.pyc without deleting live files", "silently deletes or overwrites excluded files", dg_excluded_undo_last_edit),
    ("dg_excluded_verify", "excluded_paths", "verify tracks committed dist/build diffs, omits gitignored paths, exposes copy_dir_filtered limit", "misreports tracked/ignored excluded diffs", dg_excluded_verify),
]


if __name__ == "__main__":
    raise SystemExit(suite_cli_main("dirty_git", CASES))
