"""Stage 1 capture-failure, digest-collection, snapshot-verification, and restart suite.

Tests PRODUCT_PLAN.md §5.3 line 495 over real MCP stdio sessions on disposable `/var/tmp`
fixtures (outside any ancestor `.git` directory). Runs every case individually — never
fail-fast — and records explicit expected outcomes, falsifiers, and observed evidence.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import stat
import sys
import traceback
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from mcp_fixture import (  # noqa: E402
    AFTER,
    BEFORE,
    OTHER,
    RELEASE_BINARY,
    REPO_ROOT,
    WorkspaceFixture,
    sha256_file,
    sha256_text,
    wait_for_flock,
)

META_CAPTURE = "code-companion/capture"
META_COMPLETION = "code-companion/completion"
META_RECOVERABLE = "code-companion/recoverable"

PYTEST_NO_CACHE_TOML = '[tool.pytest.ini_options]\naddopts = ["-p", "no:cacheprovider"]\n'


def first_text(result: dict[str, Any]) -> str:
    content = result.get("content") or []
    if not content:
        return ""
    return content[0].get("text", "")


def all_text(result: dict[str, Any]) -> str:
    return "\n".join(block.get("text", "") for block in (result.get("content") or []))


def meta(result: dict[str, Any]) -> dict[str, Any]:
    return result.get("_meta") or {}


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


# ===========================================================================
# GROUP A: Digest Collection & Capture Classification (7 cases)
# ===========================================================================

def case_digest_complete_clean_command(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        fx.write("pyproject.toml", PYTEST_NO_CACHE_TOML)
        fx.write(
            "test_edit.py",
            f"from pathlib import Path\ndef test_edit():\n    Path('target.txt').write_text({AFTER!r})\n",
        )
        task = fx.task_start("target.txt")
        with fx.client(observe_task=task["task"]) as c:
            res = c.call_tool("run_command", {"command": "pytest -q test_edit.py"})
        entries = fx.ledger_entries()
        status = fx.task_status(task["task"])
        m = meta(res)
        observed = {
            "isError": bool(res.get("isError")),
            "capture": m.get(META_CAPTURE),
            "recoverable": m.get(META_RECOVERABLE),
            "ledger_status": entries[0]["status"] if entries else None,
            "files_written": [w["path"] for w in entries[0]["files_written"]] if entries else [],
            "task_completion": status["calls"][0]["completion"],
        }
        require(not res.get("isError"), f"expected success, got error: {first_text(res)}")
        require(m.get(META_CAPTURE) == "complete", f"expected capture=complete, got {m}")
        require(m.get(META_RECOVERABLE) is True, f"expected recoverable=true, got {m}")
        require(fx.read("target.txt") == AFTER, "target.txt not updated")
        require(len(entries) == 1 and entries[0]["status"] == "allowed", f"unexpected ledger: {entries}")
        require("target.txt" in observed["files_written"], f"target.txt missing from ledger: {observed}")
        require(status["calls"][0]["completion"] == "completed", f"unexpected task status: {status}")
        return observed


def case_digest_excluded_dir_command(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        fx.write("dist/bundle.js", "old bundle\n")
        os.symlink(fx.project / "target.txt", fx.project / "link.txt")
        fx.write("pyproject.toml", PYTEST_NO_CACHE_TOML)
        fx.write(
            "test_edit.py",
            "from pathlib import Path\n"
            "def test_edit():\n"
            f"    Path('target.txt').write_text({AFTER!r})\n"
            "    Path('dist/bundle.js').write_text('new bundle\\n')\n",
        )
        with fx.client() as c:
            res = c.call_tool("run_command", {"command": "pytest -q test_edit.py"})
        entries = fx.ledger_entries()
        m = meta(res)
        observed = {
            "isError": bool(res.get("isError")),
            "capture": m.get(META_CAPTURE),
            "files_written": [w["path"] for w in entries[0]["files_written"]] if entries else [],
        }
        require(not res.get("isError"), f"expected success with excluded status, got: {first_text(res)}")
        require(m.get(META_CAPTURE) == "excluded", f"expected capture=excluded, got {m}")
        require("target.txt" in observed["files_written"], f"covered write missing: {observed}")
        require("dist/bundle.js" not in observed["files_written"], f"excluded dist leaked: {observed}")
        return observed


def case_digest_partial_unreadable_file_created(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        fx.write("pyproject.toml", PYTEST_NO_CACHE_TOML)
        fx.write(
            "test_edit.py",
            "import os\nfrom pathlib import Path\n"
            "def test_edit():\n"
            f"    Path('target.txt').write_text({AFTER!r})\n"
            "    p = Path('locked.txt')\n"
            "    p.write_text('unreadable payload\\n')\n"
            "    os.chmod(p, 0o000)\n",
        )
        task = fx.task_start("target.txt")
        with fx.client(observe_task=task["task"]) as c:
            res = c.call_tool("run_command", {"command": "pytest -q test_edit.py"})
        entries = fx.ledger_entries()
        status = fx.task_status(task["task"])
        m = meta(res)
        txt0 = first_text(res)
        observed = {
            "isError": bool(res.get("isError")),
            "capture": m.get(META_CAPTURE),
            "completion_meta": m.get(META_COMPLETION),
            "recoverable": m.get(META_RECOVERABLE),
            "first_block_warns": "capture gap" in txt0.lower() or "incomplete" in txt0.lower(),
            "ledger_status": entries[0]["status"] if entries else None,
            "files_written": [w["path"] for w in entries[0]["files_written"]] if entries else [],
            "task_completion": status["calls"][0]["completion"],
        }
        require(res.get("isError") is True, f"partial digest capture must return isError=true: {res}")
        require(m.get(META_CAPTURE) == "partial", f"expected capture=partial, got {m}")
        require(m.get(META_RECOVERABLE) is False, f"expected recoverable=false, got {m}")
        require(observed["first_block_warns"], f"first text block must warn of capture gap: {txt0}")
        require(entries and entries[0]["status"] == "error", f"ledger must not be allowed: {entries}")
        require("target.txt" in observed["files_written"], f"readable sibling edit lost: {observed}")
        require("locked.txt" not in observed["files_written"], f"unreadable file fabricated in diff: {observed}")
        require(status["calls"][0]["completion"] != "completed", f"task status falsely completed: {status}")
        return observed


def case_digest_partial_existing_file_chmod_0000(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        fx.write("note.txt", "still present on disk\n")
        fx.write("pyproject.toml", PYTEST_NO_CACHE_TOML)
        fx.write(
            "test_chmod.py",
            "import os\n"
            "def test_lock_existing():\n"
            "    os.chmod('note.txt', 0o000)\n",
        )
        task = fx.task_start("target.txt")
        with fx.client(observe_task=task["task"]) as c:
            res = c.call_tool("run_command", {"command": "pytest -q test_chmod.py"})
        entries = fx.ledger_entries()
        status = fx.task_status(task["task"])
        m = meta(res)
        writes = entries[0]["files_written"] if entries else []
        fabricated_delete = any(w["path"] == "note.txt" and w["operation"] == "delete" for w in writes)
        observed = {
            "isError": bool(res.get("isError")),
            "capture": m.get(META_CAPTURE),
            "completion_meta": m.get(META_COMPLETION),
            "recoverable": m.get(META_RECOVERABLE),
            "fabricated_delete": fabricated_delete,
            "ledger_status": entries[0]["status"] if entries else None,
            "task_completion": status["calls"][0]["completion"],
        }
        require(res.get("isError") is True, f"must error when existing file becomes unreadable: {res}")
        require(m.get(META_CAPTURE) == "partial", f"expected capture=partial, got {m}")
        require(m.get(META_RECOVERABLE) is False, f"expected recoverable=false, got {m}")
        require(not fabricated_delete, f"unreadable file falsely reported as deleted: {writes}")
        require(entries and entries[0]["status"] == "error", f"ledger must not treat gap as allowed: {entries}")
        require(status["calls"][0]["completion"] == "unknown", f"expected completion=unknown, got {status}")
        return observed


def case_digest_partial_unreadable_subdir(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        fx.write("pyproject.toml", PYTEST_NO_CACHE_TOML)
        fx.write(
            "test_dir.py",
            "import os\nfrom pathlib import Path\n"
            "def test_lock_dir():\n"
            "    d = Path('opaque')\n"
            "    d.mkdir()\n"
            "    (d / 'inner.txt').write_text('hidden\\n')\n"
            "    os.chmod(d, 0o000)\n",
        )
        task = fx.task_start("target.txt")
        with fx.client(observe_task=task["task"]) as c:
            res = c.call_tool("run_command", {"command": "pytest -q test_dir.py"})
        entries = fx.ledger_entries()
        status = fx.task_status(task["task"])
        m = meta(res)
        observed = {
            "isError": bool(res.get("isError")),
            "capture": m.get(META_CAPTURE),
            "recoverable": m.get(META_RECOVERABLE),
            "ledger_status": entries[0]["status"] if entries else None,
            "task_completion": status["calls"][0]["completion"],
        }
        require(res.get("isError") is True, f"unreadable subdir must cause error: {res}")
        require(m.get(META_CAPTURE) == "partial", f"expected capture=partial, got {m}")
        require(m.get(META_RECOVERABLE) is False, f"expected recoverable=false, got {m}")
        require(entries and entries[0]["status"] == "error", f"ledger must be error: {entries}")
        require(status["calls"][0]["completion"] != "completed", f"task falsely completed: {status}")
        return observed


def case_digest_partial_readonly_preexisting_unreadable(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        locked = fx.write("locked.txt", "opaque\n")
        os.chmod(locked, 0o000)
        task = fx.task_start("target.txt")
        with fx.client(profile="read-only", observe_task=task["task"]) as c:
            res = c.call_tool("run_command", {"command": "ls"})
        entries = fx.ledger_entries()
        status = fx.task_status(task["task"])
        m = meta(res)
        observed = {
            "isError": bool(res.get("isError")),
            "capture": m.get(META_CAPTURE),
            "completion_meta": m.get(META_COMPLETION),
            "recoverable": m.get(META_RECOVERABLE),
            "ledger_status": entries[0]["status"] if entries else None,
            "task_completion": status["calls"][0]["completion"],
        }
        require(res.get("isError") is True, f"pre-existing unreadable file must flag capture gap: {res}")
        require(m.get(META_CAPTURE) == "partial", f"expected capture=partial, got {m}")
        require(m.get(META_RECOVERABLE) is False, f"expected recoverable=false, got {m}")
        require(entries and entries[0]["status"] == "error", f"ledger must not be allowed: {entries}")
        require(status["calls"][0]["completion"] == "unknown", f"expected completion=unknown: {status}")
        return observed


def case_digest_failed_zero_readable_files(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        locked = fx.write("only_locked.txt", "opaque\n")
        os.chmod(locked, 0o000)
        with fx.client(profile="read-only") as c:
            res = c.call_tool("run_command", {"command": "ls"})
        entries = fx.ledger_entries()
        m = meta(res)
        txt0 = first_text(res)
        observed = {
            "isError": bool(res.get("isError")),
            "capture": m.get(META_CAPTURE),
            "completion_meta": m.get(META_COMPLETION),
            "recoverable": m.get(META_RECOVERABLE),
            "first_block_warns": "capture gap" in txt0.lower() and "failed" in txt0.lower(),
            "ledger_status": entries[0]["status"] if entries else None,
        }
        require(res.get("isError") is True, f"0-readable capture failure must return isError=true: {res}")
        require(m.get(META_CAPTURE) == "failed", f"expected capture=failed, got {m}")
        require(m.get(META_RECOVERABLE) is False, f"expected recoverable=false, got {m}")
        require(observed["first_block_warns"], f"first text block must report failed capture gap: {txt0}")
        require(entries and entries[0]["status"] == "error", f"ledger must be error: {entries}")
        return observed


# ===========================================================================
# GROUP B: Pre-Edit Capture & Excluded vs Failed Distinction (9 cases)
# ===========================================================================

def case_preedit_complete_write_and_replace(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        with fx.client() as c:
            r1 = c.call_tool("write_file", {"file_path": "target.txt", "content": AFTER})
            r2 = c.call_tool(
                "replace_lines",
                {
                    "file_path": "target.txt",
                    "start_line": 1,
                    "end_line": 1,
                    "replacement_content": "line 1 updated\n",
                },
            )
        with fx.client() as c2:
            u1 = c2.call_tool("undo_last_edit", {"file_path": "target.txt"})
            mid = fx.read("target.txt")
            u2 = c2.call_tool("undo_last_edit", {"file_path": "target.txt"})
            final = fx.read("target.txt")
        observed = {
            "write_capture": meta(r1).get(META_CAPTURE),
            "write_recoverable": meta(r1).get(META_RECOVERABLE),
            "replace_capture": meta(r2).get(META_CAPTURE),
            "replace_recoverable": meta(r2).get(META_RECOVERABLE),
            "undo1_err": bool(u1.get("isError")),
            "undo2_err": bool(u2.get("isError")),
            "restored_mid": mid == AFTER,
            "restored_final": final == BEFORE,
        }
        require(not r1.get("isError") and not r2.get("isError"), f"edits failed: {r1} {r2}")
        require(meta(r1).get(META_CAPTURE) == "complete" and meta(r1).get(META_RECOVERABLE) is True, f"r1 meta: {meta(r1)}")
        require(meta(r2).get(META_CAPTURE) == "complete" and meta(r2).get(META_RECOVERABLE) is True, f"r2 meta: {meta(r2)}")
        require(not u1.get("isError") and not u2.get("isError"), f"undo failed: {u1} {u2}")
        require(mid == AFTER and final == BEFORE, f"unexpected restored bytes: mid={mid!r} final={final!r}")
        return observed


def _broken_checkpoints_edit_case(
    binary: Path,
    workers: int,
    file_rel: str,
    initial_text: str,
    tool: str,
    args: dict[str, Any],
) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write(file_rel, initial_text)
        with fx.client() as c:
            # Break shadow-git repository by placing a regular file where checkpoints.git belongs.
            cp_git = fx.state_dir() / "checkpoints.git"
            if cp_git.exists():
                import shutil
                shutil.rmtree(cp_git)
            cp_git.write_text("not a git directory\n")
            res = c.call_tool(tool, args)
        live = fx.read(file_rel)
        entries = fx.ledger_entries()
        m = meta(res)
        observed = {
            "tool": tool,
            "isError": bool(res.get("isError")),
            "capture": m.get(META_CAPTURE),
            "recoverable": m.get(META_RECOVERABLE),
            "file_untouched": live == initial_text,
            "ledger_writes": len(entries[0]["files_written"]) if entries else None,
            "journal_exists": fx.undo_journal_data() is not None,
        }
        require(res.get("isError") is True, f"{tool} must fail when pre-edit checkpoint fails: {res}")
        require(live == initial_text, f"{tool} mutated live file despite failed pre-edit capture! live={live!r}")
        require(m.get(META_CAPTURE) == "failed", f"expected capture=failed, got {m}")
        require(m.get(META_RECOVERABLE) is False, f"expected recoverable=false, got {m}")
        require(entries and len(entries[0]["files_written"]) == 0, f"expected 0 writes in ledger: {entries}")
        require(fx.undo_journal_data() is None, "unexpected undo_journal.json created on failed capture")
        return observed


def case_preedit_failed_write_file(binary: Path, workers: int) -> dict[str, Any]:
    return _broken_checkpoints_edit_case(
        binary, workers, "target.txt", BEFORE, "write_file", {"file_path": "target.txt", "content": AFTER}
    )


def case_preedit_failed_replace_content(binary: Path, workers: int) -> dict[str, Any]:
    return _broken_checkpoints_edit_case(
        binary,
        workers,
        "target.txt",
        BEFORE,
        "replace_content",
        {"file_path": "target.txt", "target_content": "baseline", "replacement_content": "changed"},
    )


def case_preedit_failed_replace_lines(binary: Path, workers: int) -> dict[str, Any]:
    return _broken_checkpoints_edit_case(
        binary,
        workers,
        "target.txt",
        BEFORE,
        "replace_lines",
        {"file_path": "target.txt", "start_line": 1, "end_line": 1, "replacement_content": AFTER},
    )


def case_preedit_failed_replace_symbol(binary: Path, workers: int) -> dict[str, Any]:
    src = "def greet():\n    return 'before'\n"
    return _broken_checkpoints_edit_case(
        binary,
        workers,
        "app.py",
        src,
        "replace_symbol",
        {
            "file_path": "app.py",
            "symbol_name": "greet",
            "replacement_content": "def greet():\n    return 'after'\n",
        },
    )


def case_preedit_failed_run_command(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        fx.write("pyproject.toml", PYTEST_NO_CACHE_TOML)
        fx.write(
            "test_edit.py",
            f"from pathlib import Path\ndef test_edit():\n    Path('target.txt').write_text({AFTER!r})\n",
        )
        with fx.client() as c:
            (fx.state_dir() / "checkpoints.git").write_text("corrupt-checkpoint-placeholder\n")
            res = c.call_tool("run_command", {"command": "pytest -q test_edit.py"})
        live = fx.read("target.txt")
        m = meta(res)
        observed = {
            "isError": bool(res.get("isError")),
            "capture": m.get(META_CAPTURE),
            "recoverable": m.get(META_RECOVERABLE),
            "file_untouched": live == BEFORE,
        }
        require(res.get("isError") is True, f"writable run_command must refuse on failed pre-edit capture: {res}")
        require(live == BEFORE, f"run_command executed and mutated disk despite failed pre-edit capture! live={live!r}")
        require(m.get(META_CAPTURE) == "failed", f"expected capture=failed, got {m}")
        require(m.get(META_RECOVERABLE) is False, f"expected recoverable=false, got {m}")
        return observed


def _excluded_preedit_case(
    binary: Path,
    workers: int,
    rel: str,
    setup_gitignore: str | None = None,
    before_text: str = BEFORE,
    after_text: str = AFTER,
) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        if setup_gitignore is not None:
            fx.write(".gitignore", setup_gitignore)
        fx.write(rel, before_text)
        with fx.client() as c:
            res = c.call_tool("write_file", {"file_path": rel, "content": after_text})
        live = fx.read(rel)
        m = meta(res)
        journal = fx.undo_journal_data()
        observed = {
            "target": rel,
            "isError": bool(res.get("isError")),
            "capture": m.get(META_CAPTURE),
            "recoverable": m.get(META_RECOVERABLE),
            "file_untouched": live == before_text,
            "false_journal_created": journal is not None and len(journal.get("records", [])) > 0,
        }
        require(res.get("isError") is True, f"excluded target {rel} must not falsely succeed as recoverable: {res}")
        require(live == before_text, f"excluded file {rel} was overwritten without verified capture")
        require(not observed["false_journal_created"], f"misleading undo journal created for excluded {rel}: {journal}")
        require(m.get(META_CAPTURE) == "excluded", f"expected capture=excluded (distinct from failed), got {m}")
        require(m.get(META_RECOVERABLE) is False, f"expected recoverable=false, got {m}")
        return observed


def case_preedit_excluded_gitignored(binary: Path, workers: int) -> dict[str, Any]:
    return _excluded_preedit_case(binary, workers, "ignored.txt", setup_gitignore="ignored.txt\n")


def case_preedit_excluded_dist(binary: Path, workers: int) -> dict[str, Any]:
    # Valid JS syntax so tree-sitter never masks the missing pre-edit exclusion guard!
    return _excluded_preedit_case(
        binary,
        workers,
        "dist/app.js",
        before_text="const version = 1;\n",
        after_text="const version = 2;\n",
    )


def case_preedit_excluded_pyc(binary: Path, workers: int) -> dict[str, Any]:
    return _excluded_preedit_case(binary, workers, "cache.pyc")


# ===========================================================================
# GROUP C: Snapshot Readability & Identity Verification (5 cases)
# ===========================================================================

def _reused_head_blob_damage_case(binary: Path, workers: int, damage: str) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        target_p = fx.write("target.txt", BEFORE)
        # Backdate mtime by 10s before seeding the checkpoint so checkpoints.index records a
        # non-racy stat entry and `git add -A` does NOT re-hash target.txt on the second edit.
        old_ts = target_p.stat().st_mtime - 10.0
        os.utime(target_p, (old_ts, old_ts))
        fx.write("helper.txt", "helper v1\n")
        with fx.client() as c:
            seed = c.call_tool("write_file", {"file_path": "helper.txt", "content": "helper v2\n"})
            require(not seed.get("isError"), f"seed edit failed: {seed}")
            blob_path = fx.shadow_blob_path("HEAD", "target.txt")
            require(blob_path.exists(), f"expected loose blob at {blob_path}")
            os.chmod(blob_path, 0o644)
            if damage == "delete":
                blob_path.unlink()
            elif damage == "corrupt":
                blob_path.write_bytes(b"corrupted-zlib-payload-not-valid")
            else:
                raise ValueError(damage)
            res = c.call_tool("write_file", {"file_path": "target.txt", "content": AFTER})
        live = fx.read("target.txt")
        m = meta(res)
        observed = {
            "damage": damage,
            "isError": bool(res.get("isError")),
            "capture": m.get(META_CAPTURE),
            "recoverable": m.get(META_RECOVERABLE),
            "file_untouched": live == BEFORE,
        }
        require(res.get("isError") is True, f"damaged reused-HEAD blob ({damage}) was NOT caught before edit: {res}")
        require(live == BEFORE, f"live file overwritten despite {damage} snapshot blob!")
        require(m.get(META_CAPTURE) == "failed", f"expected capture=failed, got {m}")
        require(m.get(META_RECOVERABLE) is False, f"expected recoverable=false, got {m}")
        return observed


def case_snapshot_reused_head_missing_blob(binary: Path, workers: int) -> dict[str, Any]:
    return _reused_head_blob_damage_case(binary, workers, "delete")


def case_snapshot_reused_head_corrupt_blob(binary: Path, workers: int) -> dict[str, Any]:
    return _reused_head_blob_damage_case(binary, workers, "corrupt")


def case_snapshot_undo_targeted_missing_blob(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        with fx.client() as c:
            w = c.call_tool("write_file", {"file_path": "target.txt", "content": AFTER})
            require(not w.get("isError"), f"write failed: {w}")
        journal_before = (fx.state_dir() / "undo_journal.json").read_bytes()
        cp_id = fx.undo_journal_data()["records"][0]["checkpoint_id"]
        blob_path = fx.shadow_blob_path(cp_id, "target.txt")
        os.chmod(blob_path, 0o644)
        blob_path.unlink()
        with fx.client() as c2:
            res = c2.call_tool("undo_last_edit", {"file_path": "target.txt"})
        m = meta(res)
        observed = {
            "isError": bool(res.get("isError")),
            "capture": m.get(META_CAPTURE),
            "recoverable": m.get(META_RECOVERABLE),
            "file_preserved": fx.read("target.txt") == AFTER,
            "journal_unchanged": (fx.state_dir() / "undo_journal.json").read_bytes() == journal_before,
        }
        require(res.get("isError") is True, f"undo must refuse missing blob: {res}")
        require(m.get(META_CAPTURE) == "failed", f"expected capture=failed, got {m}")
        require(m.get(META_RECOVERABLE) is False, f"expected recoverable=false, got {m}")
        require(observed["file_preserved"] and observed["journal_unchanged"], f"state altered: {observed}")
        return observed


def _batch_undo_second_file_damage_case(binary: Path, workers: int, mode: str) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("a.txt", "a before\n")
        fx.write("b.txt", "b before\n")
        fx.write("pyproject.toml", PYTEST_NO_CACHE_TOML)
        fx.write(
            "test_pair.py",
            "from pathlib import Path\n"
            "def test_pair():\n"
            "    Path('a.txt').write_text('a after\\n')\n"
            "    Path('b.txt').write_text('b after\\n')\n",
        )
        with fx.client() as c:
            run_res = c.call_tool("run_command", {"command": "pytest -q test_pair.py"})
            require(not run_res.get("isError"), f"setup run_command failed: {run_res}")
        jpath = fx.state_dir() / "undo_journal.json"
        jdata = json.loads(jpath.read_text())
        cp_id = jdata["records"][0]["checkpoint_id"]
        if mode == "corrupt-blob":
            blob_b = fx.shadow_blob_path(cp_id, "b.txt")
            os.chmod(blob_b, 0o644)
            blob_b.write_bytes(b"corrupted-second-file-blob")
        elif mode == "identity-mismatch":
            for f in jdata["records"][0]["files"]:
                if f["path"] == "b.txt":
                    f["before_sha256"] = "0" * 64
            jpath.write_text(json.dumps(jdata))
        else:
            raise ValueError(mode)
        journal_before = jpath.read_bytes()
        with fx.client() as c2:
            res = c2.call_tool("undo_last_edit", {})
        entries = fx.ledger_entries()
        m = meta(res)
        observed = {
            "mode": mode,
            "isError": bool(res.get("isError")),
            "capture": m.get(META_CAPTURE),
            "recoverable": m.get(META_RECOVERABLE),
            "a_untouched": fx.read("a.txt") == "a after\n",
            "b_untouched": fx.read("b.txt") == "b after\n",
            "undo_writes": len(entries[-1]["files_written"]) if entries else None,
            "journal_unchanged": jpath.read_bytes() == journal_before,
        }
        require(res.get("isError") is True, f"batch undo must fail on {mode}: {res}")
        require(observed["a_untouched"], f"first file a.txt was mutated BEFORE verifying b.txt! {observed}")
        require(observed["b_untouched"], f"b.txt was mutated! {observed}")
        require(observed["undo_writes"] == 0, f"expected 0 files_written on upfront refusal: {entries[-1]}")
        require(observed["journal_unchanged"], "journal changed despite upfront refusal")
        require(m.get(META_CAPTURE) == "failed" and m.get(META_RECOVERABLE) is False, f"unexpected meta: {m}")
        return observed


def case_snapshot_undo_batch_corrupt_second_blob(binary: Path, workers: int) -> dict[str, Any]:
    return _batch_undo_second_file_damage_case(binary, workers, "corrupt-blob")


def case_snapshot_undo_batch_identity_mismatch(binary: Path, workers: int) -> dict[str, Any]:
    return _batch_undo_second_file_damage_case(binary, workers, "identity-mismatch")


# ===========================================================================
# GROUP D: Missing / Truncated Journal Append & Honest Recovery Refusal (4 cases)
# ===========================================================================

def case_journal_missing_append_write_file(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        journal_path = fx.state_dir() / "undo_journal.json"
        with fx.client() as c:
            journal_path.mkdir(parents=True)
            res = c.call_tool("write_file", {"file_path": "target.txt", "content": AFTER})
        journal_path.rmdir()
        with fx.client() as c2:
            undo_res = c2.call_tool("undo_last_edit", {"file_path": "target.txt"})
        undo_msg = first_text(undo_res)
        m_write = meta(res)
        m_undo = meta(undo_res)
        observed = {
            "write_isError": bool(res.get("isError")),
            "write_completion": m_write.get(META_COMPLETION),
            "write_recoverable": m_write.get(META_RECOVERABLE),
            "undo_isError": bool(undo_res.get("isError")),
            "undo_recoverable": m_undo.get(META_RECOVERABLE),
            "undo_lied_no_ai_edit": "no ai edit is recorded" in undo_msg.lower(),
            "undo_mentions_journal_gap": "without a confirmed undo journal" in undo_msg.lower()
            or "undo journal" in undo_msg.lower(),
            "file_preserved": fx.read("target.txt") == AFTER,
        }
        require(res.get("isError") is True and m_write.get(META_COMPLETION) == "partial", f"bad write reply: {res}")
        require(undo_res.get("isError") is True, f"post-restart undo must refuse: {undo_res}")
        require(not observed["undo_lied_no_ai_edit"], f"undo lied 'no AI edit is recorded': {undo_msg}")
        require(observed["undo_mentions_journal_gap"], f"undo message should cite missing journal: {undo_msg}")
        require(m_write.get(META_RECOVERABLE) is False, f"expected write recoverable=false: {m_write}")
        require(m_undo.get(META_RECOVERABLE) is False, f"expected undo recoverable=false: {m_undo}")
        require(observed["file_preserved"], "target.txt was unexpectedly modified")
        return observed


def case_journal_missing_append_command(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        fx.write("pyproject.toml", PYTEST_NO_CACHE_TOML)
        fx.write(
            "test_edit.py",
            f"from pathlib import Path\ndef test_edit():\n    Path('target.txt').write_text({AFTER!r})\n",
        )
        journal_path = fx.state_dir() / "undo_journal.json"
        with fx.client() as c:
            journal_path.mkdir(parents=True)
            res = c.call_tool("run_command", {"command": "pytest -q test_edit.py"})
        journal_path.rmdir()
        with fx.client() as c2:
            undo_res = c2.call_tool("undo_last_edit", {"file_path": "target.txt"})
        undo_msg = first_text(undo_res)
        observed = {
            "cmd_isError": bool(res.get("isError")),
            "cmd_completion": meta(res).get(META_COMPLETION),
            "cmd_recoverable": meta(res).get(META_RECOVERABLE),
            "undo_isError": bool(undo_res.get("isError")),
            "undo_recoverable": meta(undo_res).get(META_RECOVERABLE),
            "undo_lied_no_ai_edit": "no ai edit is recorded" in undo_msg.lower(),
            "file_preserved": fx.read("target.txt") == AFTER,
        }
        require(res.get("isError") is True and meta(res).get(META_COMPLETION) == "partial", f"bad cmd reply: {res}")
        require(undo_res.get("isError") is True, f"undo must refuse: {undo_res}")
        require(not observed["undo_lied_no_ai_edit"], f"undo lied 'no AI edit is recorded': {undo_msg}")
        require(meta(res).get(META_RECOVERABLE) is False, f"expected cmd recoverable=false: {meta(res)}")
        require(meta(undo_res).get(META_RECOVERABLE) is False, f"expected undo recoverable=false: {meta(undo_res)}")
        require(observed["file_preserved"], "target.txt unexpectedly altered")
        return observed


def case_journal_truncated_zero_bytes(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        fx.write("other.txt", "other v1\n")
        with fx.client() as c:
            w = c.call_tool("write_file", {"file_path": "target.txt", "content": AFTER})
            require(not w.get("isError"), f"seed write failed: {w}")
        jpath = fx.state_dir() / "undo_journal.json"
        jpath.write_bytes(b"")  # Truncated 0-byte journal!
        with fx.client() as c2:
            undo_res = c2.call_tool("undo_last_edit", {"file_path": "target.txt"})
            write_res = c2.call_tool("write_file", {"file_path": "other.txt", "content": "other v2\n"})
        undo_msg = first_text(undo_res)
        still_zero = jpath.read_bytes() == b""
        observed = {
            "undo_isError": bool(undo_res.get("isError")),
            "undo_cites_truncated_or_failed_read": "failed to read undo journal" in undo_msg.lower()
            and ("empty" in undo_msg.lower() or "truncated" in undo_msg.lower()),
            "write_isError": bool(write_res.get("isError")),
            "write_completion": meta(write_res).get(META_COMPLETION),
            "write_recoverable": meta(write_res).get(META_RECOVERABLE),
            "journal_not_silently_overwritten": still_zero,
        }
        require(undo_res.get("isError") is True, f"undo must reject 0-byte journal: {undo_res}")
        require(
            observed["undo_cites_truncated_or_failed_read"],
            f"undo treated 0-byte journal as empty instead of damaged: {undo_msg}",
        )
        require(write_res.get("isError") is True, f"write silently treated 0-byte journal as empty and succeeded: {write_res}")
        require(meta(write_res).get(META_COMPLETION) == "partial", f"expected partial completion: {meta(write_res)}")
        require(meta(write_res).get(META_RECOVERABLE) is False, f"expected recoverable=false: {meta(write_res)}")
        require(still_zero, "0-byte truncated journal was silently overwritten as id=1!")
        return observed


def case_journal_deleted_after_allowed_write(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        task = fx.task_start("target.txt")
        with fx.client(observe_task=task["task"]) as c:
            w = c.call_tool("write_file", {"file_path": "target.txt", "content": AFTER})
            require(not w.get("isError"), f"write failed: {w}")
        (fx.state_dir() / "undo_journal.json").unlink()
        status = fx.task_status(task["task"])
        with fx.client(observe_task=task["task"]) as c2:
            undo_res = c2.call_tool("undo_last_edit", {"file_path": "target.txt"})
        observed = {
            "task_completion": status["calls"][0]["completion"],
            "journal_conflict": bool(status["calls"][0].get("journal_conflict")),
            "undo_isError": bool(undo_res.get("isError")),
            "undo_recoverable": meta(undo_res).get(META_RECOVERABLE),
            "file_preserved": fx.read("target.txt") == AFTER,
        }
        require(status["calls"][0]["completion"] == "unknown", f"expected task completion=unknown: {status}")
        require(status["calls"][0].get("journal_conflict") is True, f"expected journal_conflict=true: {status}")
        require(undo_res.get("isError") is True, f"undo must fail with deleted journal: {undo_res}")
        require(meta(undo_res).get(META_RECOVERABLE) is False, f"expected recoverable=false: {meta(undo_res)}")
        require(observed["file_preserved"], "target.txt unexpectedly changed")
        return observed


# ===========================================================================
# GROUP E: Restart Mid-Operation & Marking Interrupted Ops Incomplete (5 cases)
# ===========================================================================

def case_restart_mid_op_ordinary_before_write(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        c = fx.client()
        lock_path = fx.state_dir() / "checkpoints.lock"
        try:
            with lock_path.open("ab") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                c.send_tool_call("write_file", {"file_path": "target.txt", "content": AFTER})
                wait_for_flock(lock, c.proc)
                before_kill_ops = fx.operations_data()
                sig = c.kill()
                fcntl.flock(lock, fcntl.LOCK_UN)
        finally:
            c.close()

        # Restart a fresh server on the same workspace; restart must mark op incomplete.
        with fx.client() as restarted:
            v = restarted.call_tool("view_file", {"file_path": "target.txt"})
            require(not v.get("isError"), f"view_file after restart failed: {v}")
        after_restart_ops = fx.operations_data()
        before_states = [r["state"] for r in (before_kill_ops or {}).get("records", [])]
        after_records = (after_restart_ops or {}).get("records", [])
        observed = {
            "kill_rc": sig,
            "before_kill_states": before_states,
            "after_restart_states": [r["state"] for r in after_records],
            "interrupted_flags": [bool(r.get("interrupted_on_restart")) for r in after_records],
            "file_still_before": fx.read("target.txt") == BEFORE,
        }
        require(before_states == ["in_progress"], f"expected in_progress before kill, got {before_kill_ops}")
        require(len(after_records) == 1, f"expected 1 operation record, got {after_restart_ops}")
        require(after_records[0]["state"] == "incomplete", f"expected state=incomplete after restart: {after_records[0]}")
        require(after_records[0].get("interrupted_on_restart") is True, f"missing interrupted_on_restart flag: {after_records[0]}")
        require(observed["file_still_before"], "target.txt should still match BEFORE")
        return observed


def case_restart_mid_op_ordinary_after_write(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        c = fx.client()
        lock_path = fx.state_dir() / "undo_journal.json.lock"
        try:
            with lock_path.open("ab") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                c.send_tool_call("write_file", {"file_path": "target.txt", "content": AFTER})
                wait_for_flock(lock, c.proc)
                require(fx.read("target.txt") == AFTER, "expected disk mutation before journal lock")
                before_kill_ops = fx.operations_data()
                sig = c.kill()
                fcntl.flock(lock, fcntl.LOCK_UN)
        finally:
            c.close()

        with fx.client() as restarted:
            after_restart_ops = fx.operations_data()
            undo_res = restarted.call_tool("undo_last_edit", {"file_path": "target.txt"})
        undo_msg = first_text(undo_res)
        after_records = (after_restart_ops or {}).get("records", [])
        observed = {
            "kill_rc": sig,
            "before_kill_states": [r["state"] for r in (before_kill_ops or {}).get("records", [])],
            "reconciled_state": after_records[0]["state"] if after_records else None,
            "interrupted_on_restart": after_records[0].get("interrupted_on_restart") if after_records else None,
            "undo_isError": bool(undo_res.get("isError")),
            "undo_recoverable": meta(undo_res).get(META_RECOVERABLE),
            "undo_mentions_incomplete": "incomplete" in undo_msg.lower() and "interrupted" in undo_msg.lower(),
            "undo_lied_no_ai_edit": "no ai edit is recorded" in undo_msg.lower(),
            "file_preserved": fx.read("target.txt") == AFTER,
        }
        require(observed["before_kill_states"] == ["in_progress"], f"expected in_progress before kill: {before_kill_ops}")
        require(observed["reconciled_state"] == "incomplete", f"expected state=incomplete after restart: {after_records}")
        require(observed["interrupted_on_restart"] is True, f"expected interrupted_on_restart=true: {after_records}")
        require(undo_res.get("isError") is True, f"undo after interrupted op must refuse: {undo_res}")
        require(observed["undo_mentions_incomplete"], f"undo should cite incomplete interrupted op: {undo_msg}")
        require(not observed["undo_lied_no_ai_edit"], f"undo lied 'no AI edit is recorded': {undo_msg}")
        require(meta(undo_res).get(META_RECOVERABLE) is False, f"expected recoverable=false: {meta(undo_res)}")
        require(observed["file_preserved"], "target.txt unexpectedly changed")
        return observed


def case_restart_mid_op_ordinary_command(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        fx.write("pyproject.toml", PYTEST_NO_CACHE_TOML)
        fx.write(
            "test_edit.py",
            f"from pathlib import Path\ndef test_edit():\n    Path('target.txt').write_text({AFTER!r})\n",
        )
        c = fx.client()
        lock_path = fx.state_dir() / "undo_journal.json.lock"
        try:
            with lock_path.open("ab") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                c.send_tool_call("run_command", {"command": "pytest -q test_edit.py"})
                wait_for_flock(lock, c.proc)
                before_kill_ops = fx.operations_data()
                sig = c.kill()
                fcntl.flock(lock, fcntl.LOCK_UN)
        finally:
            c.close()

        with fx.client() as restarted:
            after_restart_ops = fx.operations_data()
            undo_res = restarted.call_tool("undo_last_edit", {"file_path": "target.txt"})
        after_records = (after_restart_ops or {}).get("records", [])
        observed = {
            "kill_rc": sig,
            "before_kill_states": [r["state"] for r in (before_kill_ops or {}).get("records", [])],
            "reconciled_tool": after_records[0]["tool"] if after_records else None,
            "reconciled_state": after_records[0]["state"] if after_records else None,
            "interrupted_on_restart": after_records[0].get("interrupted_on_restart") if after_records else None,
            "undo_isError": bool(undo_res.get("isError")),
            "undo_mentions_incomplete": "incomplete" in first_text(undo_res).lower(),
        }
        require(observed["before_kill_states"] == ["in_progress"], f"expected in_progress: {before_kill_ops}")
        require(observed["reconciled_tool"] == "run_command", f"unexpected tool: {after_records}")
        require(observed["reconciled_state"] == "incomplete", f"expected incomplete: {after_records}")
        require(observed["interrupted_on_restart"] is True, f"expected interrupted_on_restart=true: {after_records}")
        require(undo_res.get("isError") is True and observed["undo_mentions_incomplete"], f"undo reply: {undo_res}")
        return observed


def case_restart_mid_op_observed_task(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        task = fx.task_start("target.txt")
        c = fx.client(observe_task=task["task"])
        lock_path = fx.state_dir() / "undo_journal.json.lock"
        try:
            with lock_path.open("ab") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                c.send_tool_call("write_file", {"file_path": "target.txt", "content": AFTER})
                wait_for_flock(lock, c.proc)
                sig = c.kill()
                fcntl.flock(lock, fcntl.LOCK_UN)
        finally:
            c.close()

        # Restart a new server attached to the same task, then issue a read-only view_file.
        with fx.client(observe_task=task["task"]) as restarted:
            v = restarted.call_tool("view_file", {"file_path": "target.txt"})
            require(not v.get("isError"), f"view_file failed: {v}")
        status = fx.task_status(task["task"])
        ops_records = (fx.operations_data() or {}).get("records", [])
        c0 = status["calls"][0]
        c1 = status["calls"][1]
        observed = {
            "kill_rc": sig,
            "task_incomplete_count": status.get("incomplete"),
            "task_unresolved_count": status.get("unresolved"),
            "call0_completion": c0["completion"],
            "call0_interrupted_on_restart": c0.get("interrupted_on_restart"),
            "call0_outcome_is_none": c0["operation"]["outcome"] is None,
            "call1_overlaps": c1["overlaps"],
            "call1_completion": c1["completion"],
            "ops_state": ops_records[0]["state"] if ops_records else None,
        }
        require(status.get("incomplete") == 1, f"expected task status incomplete=1, got {status}")
        require(status.get("unresolved") == 1, f"expected unresolved=1, got {status}")
        require(c0["completion"] == "incomplete", f"expected call0 completion=incomplete, got {c0}")
        require(c0.get("interrupted_on_restart") is True, f"expected call0 interrupted_on_restart=true: {c0}")
        require(c0["operation"]["outcome"] is None, f"expected call0 outcome=None: {c0}")
        require(c1["overlaps"] is False, f"post-restart call falsely marked overlaps=true with dead process: {c1}")
        require(c1["completion"] == "completed", f"expected post-restart view_file completed: {c1}")
        require(ops_records and ops_records[0]["state"] == "incomplete", f"operations.json not incomplete: {ops_records}")
        return observed


def case_restart_concurrent_live_peer_preserved(binary: Path, workers: int) -> dict[str, Any]:
    with WorkspaceFixture(binary, workers=workers) as fx:
        fx.write("target.txt", BEFORE)
        c1 = fx.client()
        lock_path = fx.state_dir() / "checkpoints.lock"
        try:
            with lock_path.open("ab") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                req_id = c1.send_tool_call("write_file", {"file_path": "target.txt", "content": AFTER})
                wait_for_flock(lock, c1.proc)

                # Start peer server 2 while server 1 is STILL ALIVE holding its session lock.
                with fx.client() as c2:
                    v = c2.call_tool("view_file", {"file_path": "target.txt"})
                    require(not v.get("isError"), f"peer view_file failed: {v}")
                    during_ops = fx.operations_data()

                fcntl.flock(lock, fcntl.LOCK_UN)
            reply = c1.recv_by_id(req_id)["result"]
            require(not reply.get("isError"), f"peer 1 write failed after unlock: {reply}")
        finally:
            c1.close()

        after_ops = fx.operations_data()
        during_records = (during_ops or {}).get("records", [])
        after_records = (after_ops or {}).get("records", [])
        observed = {
            "during_states": [r["state"] for r in during_records],
            "during_interrupted": [bool(r.get("interrupted_on_restart")) for r in during_records],
            "after_states": [r["state"] for r in after_records],
            "file_final": fx.read("target.txt") == AFTER,
        }
        require(
            observed["during_states"] == ["in_progress"] and observed["during_interrupted"] == [False],
            f"live peer server's active op was falsely marked incomplete! {during_ops}",
        )
        require(observed["after_states"] == ["completed"], f"expected completed after finish: {after_ops}")
        require(observed["file_final"], "target.txt was not updated")
        return observed


CASES: list[tuple[str, str, str, str, Callable[[Path, int], dict[str, Any]]]] = [
    # Group A: digest
    (
        "digest_complete_clean_command",
        "digest",
        "Clean command reports capture=complete, recoverable=true, allowed ledger, and completed task status.",
        "Any error, missing capture=complete metadata, or unrecorded target.txt write disproves it.",
        case_digest_complete_clean_command,
    ),
    (
        "digest_excluded_dir_command",
        "digest",
        "Command in workspace with dist/ and symlink reports capture=excluded while recording covered writes.",
        "Reporting capture=complete or leaking dist/bundle.js into covered writes disproves it.",
        case_digest_excluded_dir_command,
    ),
    (
        "digest_partial_unreadable_file_created",
        "digest",
        "Command modifying target.txt and creating chmod-0000 locked.txt reports isError=true, capture=partial, recoverable=false, preserves target.txt write, and never marks task completed.",
        "Returning isError=false, status=allowed, completion=completed, or fabricating locked.txt diff disproves it.",
        case_digest_partial_unreadable_file_created,
    ),
    (
        "digest_partial_existing_file_chmod_0000",
        "digest",
        "Command making existing note.txt unreadable (chmod 0000) reports capture=partial error and NEVER emits a fabricated deletion or unchanged/completed status.",
        "Emitting delete for note.txt, returning isError=false, or reporting completion=completed disproves it.",
        case_digest_partial_existing_file_chmod_0000,
    ),
    (
        "digest_partial_unreadable_subdir",
        "digest",
        "Command creating an unreadable chmod-0000 subdirectory reports isError=true, capture=partial, recoverable=false, and non-completed task status.",
        "Returning isError=false or completion=completed disproves it.",
        case_digest_partial_unreadable_subdir,
    ),
    (
        "digest_partial_readonly_preexisting_unreadable",
        "digest",
        "Read-only command in workspace with readable target.txt and chmod-0000 locked.txt reports isError=true, capture=partial, completion=unknown.",
        "Returning isError=false, status=allowed, or completion=completed disproves it.",
        case_digest_partial_readonly_preexisting_unreadable,
    ),
    (
        "digest_failed_zero_readable_files",
        "digest",
        "Workspace with only chmod-0000 unreadable file reports isError=true, capture=failed, recoverable=false, never empty-map allowed success.",
        "Returning isError=false, capture!=failed, or status=allowed disproves it.",
        case_digest_failed_zero_readable_files,
    ),
    # Group B: preedit
    (
        "preedit_complete_write_and_replace",
        "preedit",
        "Normal write_file and replace_lines verify pre-edit snapshot readability/identity, report capture=complete + recoverable=true, and undo cleanly after restart.",
        "Missing capture/recoverable metadata or failed post-restart restore disproves it.",
        case_preedit_complete_write_and_replace,
    ),
    (
        "preedit_failed_write_file",
        "preedit",
        "Broken checkpoints.git causes write_file to refuse BEFORE mutating target.txt with capture=failed, recoverable=false, and 0 writes.",
        "Mutating target.txt on disk or omitting capture=failed disproves it.",
        case_preedit_failed_write_file,
    ),
    (
        "preedit_failed_replace_content",
        "preedit",
        "Broken checkpoints.git causes replace_content to refuse BEFORE mutating target.txt with capture=failed, recoverable=false.",
        "Mutating target.txt on disk or omitting capture=failed disproves it.",
        case_preedit_failed_replace_content,
    ),
    (
        "preedit_failed_replace_lines",
        "preedit",
        "Broken checkpoints.git causes replace_lines to refuse BEFORE mutating target.txt with capture=failed, recoverable=false.",
        "Mutating target.txt on disk or omitting capture=failed disproves it.",
        case_preedit_failed_replace_lines,
    ),
    (
        "preedit_failed_replace_symbol",
        "preedit",
        "Broken checkpoints.git causes replace_symbol to refuse BEFORE mutating app.py with capture=failed, recoverable=false.",
        "Mutating app.py on disk or omitting capture=failed disproves it.",
        case_preedit_failed_replace_symbol,
    ),
    (
        "preedit_failed_run_command",
        "preedit",
        "Broken checkpoints.git causes writable run_command to refuse BEFORE spawning command, leaving target.txt untouched with capture=failed.",
        "Spawning command and mutating target.txt disproves it.",
        case_preedit_failed_run_command,
    ),
    (
        "preedit_excluded_gitignored",
        "preedit",
        "write_file targeting .gitignore-excluded existing file refuses with capture=excluded (distinct from failed), recoverable=false, file untouched, no false journal.",
        "Overwriting ignored.txt, creating a misleading journal record, or misclassifying as failed/complete disproves it.",
        case_preedit_excluded_gitignored,
    ),
    (
        "preedit_excluded_dist",
        "preedit",
        "write_file targeting checkpoint-excluded dist/app.js refuses with capture=excluded, recoverable=false, file untouched, no false journal.",
        "Overwriting dist/app.js or promising recovery via journal disproves it.",
        case_preedit_excluded_dist,
    ),
    (
        "preedit_excluded_pyc",
        "preedit",
        "write_file targeting checkpoint-excluded cache.pyc refuses with capture=excluded, recoverable=false, file untouched, no false journal.",
        "Overwriting cache.pyc or promising recovery via journal disproves it.",
        case_preedit_excluded_pyc,
    ),
    # Group C: snapshot
    (
        "snapshot_reused_head_missing_blob",
        "snapshot",
        "Deleting target.txt loose blob from cached HEAD in checkpoints.git is caught BEFORE write_file mutates target.txt (capture=failed, recoverable=false).",
        "Accepting cached HEAD without blob readback and overwriting target.txt disproves it.",
        case_snapshot_reused_head_missing_blob,
    ),
    (
        "snapshot_reused_head_corrupt_blob",
        "snapshot",
        "Corrupting target.txt loose blob in cached HEAD is caught BEFORE write_file mutates target.txt (capture=failed, recoverable=false).",
        "Accepting corrupt cached blob and overwriting target.txt disproves it.",
        case_snapshot_reused_head_corrupt_blob,
    ),
    (
        "snapshot_undo_targeted_missing_blob",
        "snapshot",
        "Targeted post-restart undo_last_edit refuses when target.txt blob is missing in checkpoints.git (capture=failed, recoverable=false, disk & journal unchanged).",
        "Mutating disk, mutating journal, or omitting capture=failed/recoverable=false disproves it.",
        case_snapshot_undo_targeted_missing_blob,
    ),
    (
        "snapshot_undo_batch_corrupt_second_blob",
        "snapshot",
        "Untargeted post-restart batch undo verifies ALL blobs upfront; corrupt b.txt blob refuses BEFORE modifying a.txt (0 writes, both files & journal untouched).",
        "Restoring a.txt before discovering b.txt's corrupt blob disproves it.",
        case_snapshot_undo_batch_corrupt_second_blob,
    ),
    (
        "snapshot_undo_batch_identity_mismatch",
        "snapshot",
        "Untargeted post-restart batch undo verifies pre-image SHA-256 identity upfront; tampered b.txt before_sha256 refuses BEFORE modifying a.txt.",
        "Restoring a.txt before discovering b.txt's identity mismatch disproves it.",
        case_snapshot_undo_batch_identity_mismatch,
    ),
    # Group D: journal
    (
        "journal_missing_append_write_file",
        "journal",
        "Blocked undo_journal.json append reports partial + recoverable=false, and post-restart undo refuses honestly citing missing journal (never 'no AI edit is recorded').",
        "Post-restart undo claiming 'no AI edit is recorded' or omitting recoverable=false disproves it.",
        case_journal_missing_append_write_file,
    ),
    (
        "journal_missing_append_command",
        "journal",
        "Blocked undo_journal.json append on run_command reports partial + recoverable=false, and post-restart undo refuses honestly (never 'no AI edit is recorded').",
        "Post-restart undo claiming 'no AI edit is recorded' or omitting recoverable=false disproves it.",
        case_journal_missing_append_command,
    ),
    (
        "journal_truncated_zero_bytes",
        "journal",
        "0-byte truncated undo_journal.json is rejected as empty/truncated on both undo and write_file (never silently treated as empty or overwritten as id=1).",
        "Treating 0-byte undo_journal.json as empty history or overwriting it with id=1 disproves it.",
        case_journal_truncated_zero_bytes,
    ),
    (
        "journal_deleted_after_allowed_write",
        "journal",
        "Deleting undo_journal.json after an Allowed write flags task status unknown + journal_conflict=true and refuses post-restart undo with recoverable=false.",
        "Task status remaining completed or undo omitting recoverable=false disproves it.",
        case_journal_deleted_after_allowed_write,
    ),
    # Group E: restart
    (
        "restart_mid_op_ordinary_before_write",
        "restart",
        "SIGKILL mid-operation at checkpoints.lock leaves in_progress in operations.json, and restarting a server durably transitions it to state=incomplete + interrupted_on_restart=true.",
        "Missing operations.json record or failing to mark state=incomplete on restart disproves it.",
        case_restart_mid_op_ordinary_before_write,
    ),
    (
        "restart_mid_op_ordinary_after_write",
        "restart",
        "SIGKILL after disk write at undo_journal.json.lock is marked state=incomplete on restart, and undo_last_edit refuses citing the interrupted incomplete op (never 'no AI edit is recorded').",
        "Failing to mark state=incomplete or undo lying 'no AI edit is recorded' disproves it.",
        case_restart_mid_op_ordinary_after_write,
    ),
    (
        "restart_mid_op_ordinary_command",
        "restart",
        "SIGKILL mid-run_command at undo_journal.json.lock is marked state=incomplete on restart and blocks false recovery claims on undo_last_edit.",
        "Failing to mark run_command incomplete on restart disproves it.",
        case_restart_mid_op_ordinary_command,
    ),
    (
        "restart_mid_op_observed_task",
        "restart",
        "SIGKILL under --observe-task marks killed call completion=incomplete + interrupted_on_restart=true + status.incomplete=1 on restart without falsely setting overlaps=true on post-restart calls.",
        "Leaving completion=unknown, missing incomplete=1, or falsely marking post-restart view_file overlaps=true disproves it.",
        case_restart_mid_op_observed_task,
    ),
    (
        "restart_concurrent_live_peer_preserved",
        "restart",
        "Starting a second server while peer 1 is alive mid-operation does NOT falsely mark peer 1's active op incomplete; peer 1 later settles to completed.",
        "Falsely marking a live peer's in_progress operation as incomplete disproves it.",
        case_restart_concurrent_live_peer_preserved,
    ),
]


def display_binary_path(binary: Path) -> str:
    resolved = binary.resolve()
    try:
        return str(resolved.relative_to(REPO_ROOT.resolve()))
    except ValueError:
        pass
    for tmp_root in (Path("/var/tmp").resolve(), Path("/tmp").resolve()):
        try:
            resolved.relative_to(tmp_root)
            return f"<tmp>/{resolved.name}"
        except ValueError:
            pass
    return resolved.name


def run_suite(binary: Path, workers: int, groups: set[str] | None = None) -> dict[str, Any]:
    results = []
    for case_id, group, expected, falsifier, fn in CASES:
        if groups and group not in groups:
            continue
        try:
            observed = fn(binary, workers)
            results.append(
                {
                    "id": case_id,
                    "group": group,
                    "passed": True,
                    "expected": expected,
                    "falsifier": falsifier,
                    "observed": observed,
                }
            )
        except AssertionError as exc:
            results.append(
                {
                    "id": case_id,
                    "group": group,
                    "passed": False,
                    "expected": expected,
                    "falsifier": falsifier,
                    "error": str(exc)[:400],
                }
            )
        except Exception as exc:  # pragma: no cover - defensive reporting without aborting remaining cases
            results.append(
                {
                    "id": case_id,
                    "group": group,
                    "passed": False,
                    "expected": expected,
                    "falsifier": falsifier,
                    "error": f"{type(exc).__name__}: {exc}"[:400],
                    "traceback_tail": traceback.format_exc().splitlines()[-3:],
                }
            )

    by_group: dict[str, dict[str, int]] = {}
    for r in results:
        g = by_group.setdefault(r["group"], {"passed": 0, "failed": 0, "total": 0})
        g["total"] += 1
        if r["passed"]:
            g["passed"] += 1
        else:
            g["failed"] += 1

    passed_count = sum(1 for r in results if r["passed"])
    failed_count = len(results) - passed_count
    return {
        "binary": display_binary_path(binary),
        "binary_sha256": sha256_file(binary),
        "workers": workers,
        "summary": {
            "total": len(results),
            "passed": passed_count,
            "failed": failed_count,
            "unverified": 0,
            "ignored": 0,
            "by_group": by_group,
        },
        "cases": results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Stage 1 capture-gap verification suite (all cases individually)")
    parser.add_argument(
        "--bin",
        type=Path,
        default=Path(os.environ.get("STAGE1_BIN", str(RELEASE_BINARY))),
        help="Path to code-companion binary under test",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=int(os.environ.get("TRIAL_TEST_WORKERS", "4")),
        help="Tokio worker thread count (1 or 4)",
    )
    parser.add_argument(
        "--group",
        action="append",
        choices=["digest", "preedit", "snapshot", "journal", "restart"],
        help="Optional group filter (omit to run all 30 cases)",
    )
    parser.add_argument("--output", type=Path, help="Optional JSON output path")
    parser.add_argument(
        "--allow-failures",
        action="store_true",
        help="Exit 0 even when cases fail (useful for baseline/control recording)",
    )
    args = parser.parse_args()

    binary = args.bin.resolve()
    if not binary.is_file():
        raise SystemExit(f"Binary not found: {binary}")

    report = run_suite(binary, workers=args.workers, groups=set(args.group) if args.group else None)
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")

    if report["summary"]["failed"] > 0 and not args.allow_failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
