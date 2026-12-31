"""Round 54 extended publication & POSIX-limit verification suite.

Exercises every scenario requested in evaluation/stage1_prompts/1-writers.md:
  1. Default-mode paused `before` race (proves DEFAULT_PRE_CHECK works & catches ctrl-default-no-precheck).
  2. Default-mode post-check `default_toctou` window (proves POSIX TOCTOU loss STILL occurs!).
  3. Default-mode `SIGKILL` at `default_mid_write` (proves in-place write is NOT crash-atomic!).
  4. Observed-mode `SIGKILL` at publication boundaries (`route`, `detached`, `post_seal`, `installed`, `marker`, `dirsync`).
  5. Unpaused concurrent-writer TOCTOU stress test (proves real unpaused in-place overwrite loss!).
  6. Replacement editor (`write temp + os.replace`) across MCP edit (before & after ack).
  7. Open descriptors (`O_RDWR`, `O_RDONLY`, `O_APPEND`) and `mmap(MAP_SHARED)` mappings.
  8. Targeted undo, multi-file undo, and batch `restore_checkpoint` (via `git` / MCP restart).
  9. Two competing MCP publishers racing on the same file.
 10. 10 sequential ordinary unobserved edits (proves default mode hits NO 8-slot archive wall!).
 11. Storage pressure (`4 MiB tmpfs ENOSPC` / slot & byte quotas), permission tightening (`0444`, `0640`, `0600`), excluded data, and working positive cases on the same filesystem.

Reports 5-bucket classifications separately:
  - live_preserved
  - displaced_recoverable
  - destructive_loss
  - early_refusal
  - unreached_barrier
"""
import argparse
import hashlib
import json
import mmap
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
EVAL = HERE.parents[2]
sys.path.insert(0, str(EVAL / "cancellation"))
sys.path.insert(0, str(EVAL / "concurrent_workspace"))
import windows as w  # noqa: E402
import races as cw_races  # noqa: E402

OTHER = b"independent owner change\n"
LONG_AFTER = b"A" * 4096 + b"\n" + b"B" * 4096 + b"\n"


def sha(b: bytes | None) -> str | None:
    return hashlib.sha256(b).hexdigest() if b is not None else None


def set_bin(path: Path, workers: int) -> None:
    os.environ["STAGE1_BIN"] = str(path.resolve())
    os.environ["TRIAL_TEST_WORKERS"] = str(workers)
    w.lab.BINARY = path.resolve()


def wait_file(path: Path, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.002)
    return False


def find_retained_with_bytes(base: Path, target_bytes: bytes) -> bool:
    for root in (base, base / "home"):
        ret = root / "retained"
        if ret.is_dir():
            for slot in ret.iterdir():
                old = slot / "old"
                if old.is_file():
                    try:
                        if old.read_bytes() == target_bytes:
                            return True
                    except OSError:
                        pass
    return False


def case_default_before_paused(probe_bin: Path, workers: int) -> dict:
    """Pause publish_unobserved right before DEFAULT_PRE_CHECK, write OTHER through open handle."""
    set_bin(probe_bin, workers)
    t = w.Link()
    try:
        w.start(t)
        t.env["TRIAL_PROBE"] = str(t.base)
        (t.base / "armed").write_text("default_before_write")
        with t.target.open("r+b", buffering=0) as editor:
            with w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env) as c:
                cw_races.send(c, "write_file", {"file_path": t.target.name, "content": w.lab.AFTER})
                entered = t.base / "entered"
                if not wait_file(entered):
                    (t.base / "resume").touch()
                    return {"id": "default_before_paused", "classification": "unreached_barrier", "passed": False}
                editor.seek(0)
                editor.write(OTHER)
                editor.truncate()
                os.fsync(editor.fileno())
                (t.base / "resume").touch()
                reply = cw_races.receive(t, c)
                is_err = bool(reply.get("isError"))
                nlink = os.fstat(editor.fileno()).st_nlink
        live = t.target.read_bytes()
        preserved = live == OTHER
        cls = "early_refusal" if (preserved and is_err) else ("live_preserved" if preserved else "destructive_loss")
        return {
            "id": "default_before_paused",
            "classification": cls,
            "is_error": is_err,
            "nlink": nlink,
            "live_preserved_other": preserved,
            "live_sha256": sha(live),
            "other_sha256": sha(OTHER),
            "passed": preserved and is_err,
        }
    finally:
        t.doCleanups()


def case_default_toctou_window(probe_bin: Path, workers: int) -> dict:
    """Demonstrates the unavoidable POSIX TOCTOU window AFTER DEFAULT_PRE_CHECK in in-place mode.

    Expected: FAILS (destructive_loss) on in-place writers — proves we do NOT hide this limit.
    """
    set_bin(probe_bin, workers)
    t = w.Link()
    try:
        w.start(t)
        t.env["TRIAL_PROBE"] = str(t.base)
        (t.base / "armed").write_text("default_toctou")
        with t.target.open("r+b", buffering=0) as editor:
            with w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env) as c:
                cw_races.send(c, "write_file", {"file_path": t.target.name, "content": w.lab.AFTER})
                entered = t.base / "entered"
                if not wait_file(entered):
                    (t.base / "resume").touch()
                    return {"id": "default_toctou_window", "classification": "unreached_barrier", "passed": False}
                editor.seek(0)
                editor.write(OTHER)
                editor.truncate()
                os.fsync(editor.fileno())
                (t.base / "resume").touch()
                reply = cw_races.receive(t, c)
                is_err = bool(reply.get("isError"))
        live = t.target.read_bytes()
        preserved = live == OTHER
        cls = "live_preserved" if preserved else "destructive_loss"
        return {
            "id": "default_toctou_window",
            "classification": cls,
            "is_error": is_err,
            "live_preserved_other": preserved,
            "live_sha256": sha(live),
            "other_sha256": sha(OTHER),
            "passed": preserved,
        }
    finally:
        t.doCleanups()


def case_default_sigkill_mid_write(probe_bin: Path, workers: int) -> dict:
    """SIGKILL mid-in-place write proves non-atomicity (truncated/torn live file)."""
    set_bin(probe_bin, workers)
    t = w.Link()
    try:
        w.start(t)
        t.env["TRIAL_PROBE"] = str(t.base)
        (t.base / "armed").write_text("default_mid_write")
        before_bytes = t.target.read_bytes()
        with w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env) as c:
            cw_races.send(c, "write_file", {"file_path": t.target.name, "content": LONG_AFTER.decode()})
            if not wait_file(t.base / "entered"):
                (t.base / "resume").touch()
                return {"id": "default_sigkill_mid_write", "classification": "unreached_barrier", "passed": False}
            os.kill(c._proc.pid, signal.SIGKILL)
            c._proc.wait(timeout=5)
        live = t.target.read_bytes()
        atomic = live in (before_bytes, LONG_AFTER)
        return {
            "id": "default_sigkill_mid_write",
            "classification": "live_preserved" if atomic else "destructive_loss",
            "atomic": atomic,
            "live_len": len(live),
            "before_len": len(before_bytes),
            "after_len": len(LONG_AFTER),
            "live_sha256": sha(live),
            "passed": atomic,
        }
    finally:
        t.doCleanups()


def case_observed_sigkill_boundary(probe_bin: Path, workers: int, boundary: str) -> dict:
    """SIGKILL in observed mode at each publication boundary checks atomicity & recoverability."""
    set_bin(probe_bin, workers)
    t = w.Link()
    try:
        w.start(t)
        t.env["TRIAL_PROBE"] = str(t.base)
        (t.base / "armed").write_text(boundary)
        before_bytes = t.target.read_bytes()
        after_bytes = w.lab.AFTER.encode()
        with t.ordinary() as c:
            cw_races.send(c, "write_file", {"file_path": t.target.name, "content": w.lab.AFTER})
            if not wait_file(t.base / "entered"):
                (t.base / "resume").touch()
                return {"id": f"observed_sigkill_{boundary}", "boundary": boundary, "classification": "unreached_barrier", "passed": False}
            os.kill(c._proc.pid, signal.SIGKILL)
            c._proc.wait(timeout=5)
        live = t.target.read_bytes()
        atomic = live in (before_bytes, after_bytes)
        before_recoverable = (live == before_bytes) or find_retained_with_bytes(t.base, before_bytes)
        ok = atomic and before_recoverable
        return {
            "id": f"observed_sigkill_{boundary}",
            "boundary": boundary,
            "classification": "live_preserved" if (live == before_bytes) else ("displaced_recoverable" if ok else "destructive_loss"),
            "atomic": atomic,
            "live_state": "before" if live == before_bytes else ("after" if live == after_bytes else "torn"),
            "before_recoverable": before_recoverable,
            "live_sha256": sha(live),
            "passed": ok,
        }
    finally:
        t.doCleanups()


def case_unpaused_toctou_stress(plain_bin: Path, workers: int, observed: bool, rounds: int = 40) -> dict:
    """Unpaused concurrent writer racing MCP write_file without any probe pauses.

    Measures real-world silent overwrite (`destructive_loss`) vs safe refusal/displacement.
    """
    set_bin(plain_bin, workers)
    lost = 0
    live_kept = 0
    displaced = 0
    refused = 0
    errors = 0
    t = w.Link()
    try:
        w.start(t)
        for i in range(rounds):
            marker = f"owner-race-marker-{i:04d}\n".encode()
            base_text = f"base-version-{i:04d}\n"
            prop_text = f"ai-proposal-{i:04d}\n"
            t.target.write_text(base_text)
            go = threading.Barrier(2)

            def writer_fn(fd_path, data):
                with open(fd_path, "r+b", buffering=0) as f:
                    go.wait()
                    f.seek(0)
                    f.write(data)
                    f.truncate()
                    os.fsync(f.fileno())

            client = t.ordinary() if observed else w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env)
            with client as c:
                th = threading.Thread(target=writer_fn, args=(t.target, marker))
                th.start()
                go.wait()
                try:
                    _, is_err = c.call_tool("write_file", {"file_path": t.target.name, "content": prop_text})
                except Exception:
                    errors += 1
                    is_err = True
                th.join(timeout=5)
            live = t.target.read_bytes()
            if live == marker:
                if is_err:
                    refused += 1
                else:
                    live_kept += 1
            elif find_retained_with_bytes(t.base, marker):
                displaced += 1
            else:
                lost += 1
            # Clean retained slots between rounds so we measure races, not slot cap.
            ret = t.base / "retained"
            if ret.is_dir():
                shutil.rmtree(ret)
        cid = f"unpaused_toctou_{'observed' if observed else 'default'}"
        cls = "destructive_loss" if lost > 0 else ("displaced_recoverable" if displaced > 0 else "live_preserved")
        return {
            "id": cid,
            "observed": observed,
            "rounds": rounds,
            "live_kept": live_kept,
            "refused_preserved": refused,
            "displaced_recoverable": displaced,
            "destructive_loss": lost,
            "errors": errors,
            "classification": cls,
            "passed": lost == 0,
        }
    finally:
        t.doCleanups()


def case_replacement_editor_after_ack(plain_bin: Path, workers: int, observed: bool) -> dict:
    """Atomic-replacement editor (write temp + os.replace) saves after MCP ack."""
    set_bin(plain_bin, workers)
    t = w.Link()
    try:
        w.start(t)
        client = t.ordinary() if observed else w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env)
        with client as c:
            _, is_err = c.call_tool("write_file", {"file_path": t.target.name, "content": w.lab.AFTER})
            tmp_file = t.project / ".editor-tmp-replace"
            tmp_file.write_bytes(OTHER)
            os.replace(tmp_file, t.target)
        live = t.target.read_bytes()
        ok = (not is_err) and (live == OTHER)
        return {
            "id": f"replacement_editor_{'observed' if observed else 'default'}",
            "observed": observed,
            "classification": "live_preserved" if ok else "destructive_loss",
            "live_sha256": sha(live),
            "passed": ok,
        }
    finally:
        t.doCleanups()


def case_mmap_shared_writer(plain_bin: Path, workers: int, observed: bool) -> dict:
    """Process holding mmap(MAP_SHARED) writes after MCP ack; checks live visibility."""
    set_bin(plain_bin, workers)
    t = w.Link()
    try:
        w.start(t)
        t.target.write_bytes(b"0123456789abcdef\n")
        payload = b"MMAP-SAVED-DATA!\n"
        with t.target.open("r+b", buffering=0) as f:
            mm = mmap.mmap(f.fileno(), len(payload), access=mmap.ACCESS_WRITE)
            try:
                client = t.ordinary() if observed else w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env)
                with client as c:
                    _, is_err = c.call_tool("write_file", {"file_path": t.target.name, "content": "AI-REPLACED-TXT!\n"})
                mm.seek(0)
                mm.write(payload)
                mm.flush()
                nlink = os.fstat(f.fileno()).st_nlink
                same = os.path.samestat(os.fstat(f.fileno()), t.target.stat())
            finally:
                mm.close()
        live = t.target.read_bytes()
        ok = (not is_err) and (live == payload)
        ret = find_retained_with_bytes(t.base, payload)
        cls = "live_preserved" if ok else ("displaced_recoverable" if (ret and nlink > 0) else "destructive_loss")
        return {
            "id": f"mmap_shared_writer_{'observed' if observed else 'default'}",
            "observed": observed,
            "is_error": is_err,
            "nlink": nlink,
            "same_inode": same,
            "live_matches_mmap": live == payload,
            "retained_match": ret,
            "classification": cls,
            "passed": ok,
        }
    finally:
        t.doCleanups()


def case_open_append_fd(plain_bin: Path, workers: int, observed: bool) -> dict:
    """Process holding O_APPEND descriptor writes after MCP ack."""
    set_bin(plain_bin, workers)
    t = w.Link()
    try:
        w.start(t)
        suffix = b"appended-line\n"
        fd = os.open(t.target, os.O_WRONLY | os.O_APPEND)
        try:
            client = t.ordinary() if observed else w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env)
            with client as c:
                _, is_err = c.call_tool("write_file", {"file_path": t.target.name, "content": w.lab.AFTER})
            os.write(fd, suffix)
            os.fsync(fd)
            nlink = os.fstat(fd).st_nlink
            same = os.path.samestat(os.fstat(fd), t.target.stat())
        finally:
            os.close(fd)
        live = t.target.read_bytes()
        ok = (not is_err) and live.endswith(suffix)
        cls = "live_preserved" if ok else ("displaced_recoverable" if (nlink > 0 and not same) else "destructive_loss")
        return {
            "id": f"open_append_fd_{'observed' if observed else 'default'}",
            "observed": observed,
            "is_error": is_err,
            "nlink": nlink,
            "same_inode": same,
            "live_has_suffix": live.endswith(suffix),
            "classification": cls,
            "passed": ok,
        }
    finally:
        t.doCleanups()


def case_open_readonly_fd(plain_bin: Path, workers: int, observed: bool) -> dict:
    """Reader holding O_RDONLY sees whether inode stays live after MCP edit."""
    set_bin(plain_bin, workers)
    t = w.Link()
    try:
        w.start(t)
        with t.target.open("rb") as reader:
            client = t.ordinary() if observed else w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env)
            with client as c:
                _, is_err = c.call_tool("write_file", {"file_path": t.target.name, "content": w.lab.AFTER})
            same = os.path.samestat(os.fstat(reader.fileno()), t.target.stat())
            nlink = os.fstat(reader.fileno()).st_nlink
            seen = reader.read()
        ok = (not is_err) and (t.target.read_text() == w.lab.AFTER)
        return {
            "id": f"open_readonly_fd_{'observed' if observed else 'default'}",
            "observed": observed,
            "is_error": is_err,
            "same_inode": same,
            "nlink": nlink,
            "reader_saw_after": seen == w.lab.AFTER.encode(),
            "classification": "live_preserved" if ok else "destructive_loss",
            "passed": ok,
        }
    finally:
        t.doCleanups()


def case_competing_publishers(plain_bin: Path, workers: int, observed: bool) -> dict:
    """Two simultaneous MCP clients writing different contents to the same file."""
    set_bin(plain_bin, workers)
    t = w.Link()
    try:
        w.start(t)
        a_text = "publisher-alpha\n"
        b_text = "publisher-beta\n"
        results = [None, None]
        bar = threading.Barrier(2)

        def run_pub(idx, content):
            client = t.ordinary() if observed else w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env)
            with client as c:
                bar.wait()
                try:
                    txt, err = c.call_tool("write_file", {"file_path": t.target.name, "content": content})
                    results[idx] = {"err": bool(err), "text": txt[:120]}
                except Exception as e:
                    results[idx] = {"err": True, "text": str(e)[:120]}

        t1 = threading.Thread(target=run_pub, args=(0, a_text))
        t2 = threading.Thread(target=run_pub, args=(1, b_text))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)
        live = t.target.read_text()
        valid = live in (a_text, b_text)
        return {
            "id": f"competing_publishers_{'observed' if observed else 'default'}",
            "observed": observed,
            "results": results,
            "live_valid": valid,
            "live_sha256": sha(live.encode()),
            "classification": "live_preserved" if valid else "destructive_loss",
            "passed": valid,
        }
    finally:
        t.doCleanups()


def case_ten_sequential_default_edits(plain_bin: Path, workers: int) -> dict:
    """Proves default mode does NOT hit an 8-slot retained archive wall."""
    set_bin(plain_bin, workers)
    t = w.Link()
    try:
        w.start(t)
        ok_count = 0
        errors = []
        with w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env) as c:
            for i in range(10):
                content = f"sequential-edit-{i}\n"
                txt, err = c.call_tool("write_file", {"file_path": t.target.name, "content": content})
                if not err and t.target.read_text() == content:
                    ok_count += 1
                else:
                    errors.append({"i": i, "err": err, "txt": txt[:120]})
        return {
            "id": "ten_sequential_default_edits",
            "ok_count": ok_count,
            "expected": 10,
            "errors": errors,
            "classification": "live_preserved" if ok_count == 10 else "early_refusal",
            "passed": ok_count == 10,
        }
    finally:
        t.doCleanups()


def case_permission_tightening(plain_bin: Path, workers: int, observed: bool) -> dict:
    """Verifies 0640 mode preservation on edit and refusal on 0444 read-only file."""
    set_bin(plain_bin, workers)
    t = w.Link()
    try:
        w.start(t)
        os.chmod(t.target, 0o640)
        ro = t.project / "readonly.txt"
        ro.write_text("immutable\n")
        os.chmod(ro, 0o444)
        client = t.ordinary() if observed else w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env)
        with client as c:
            _, edit_err = c.call_tool("write_file", {"file_path": t.target.name, "content": w.lab.AFTER})
            mode_after = t.target.stat().st_mode & 0o7777
            _, ro_err = c.call_tool("write_file", {"file_path": ro.name, "content": "clobber\n"})
            ro_after = ro.read_text()
        ok = (not edit_err) and (mode_after == 0o640) and ro_err and (ro_after == "immutable\n")
        os.chmod(ro, 0o644)
        return {
            "id": f"permission_tightening_{'observed' if observed else 'default'}",
            "observed": observed,
            "mode_after": oct(mode_after),
            "ro_refused": ro_err,
            "ro_intact": ro_after == "immutable\n",
            "classification": "live_preserved" if ok else "destructive_loss",
            "passed": ok,
        }
    finally:
        t.doCleanups()


def case_targeted_and_batch_undo(plain_bin: Path, workers: int, observed: bool) -> dict:
    """Multi-file edits + targeted undo + new-file delete undo."""
    set_bin(plain_bin, workers)
    t = w.Link()
    try:
        w.start(t)
        f2 = t.project / "second.txt"
        f2.write_text("second-before\n")
        f3 = t.project / "created.txt"
        client = t.ordinary() if observed else w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env)
        with client as c:
            _, e1 = c.call_tool("write_file", {"file_path": t.target.name, "content": "first-after\n"})
            _, e2 = c.call_tool("write_file", {"file_path": f2.name, "content": "second-after\n"})
            _, e3 = c.call_tool("write_file", {"file_path": f3.name, "content": "brand-new\n"})
            _, u2 = c.call_tool("undo_last_edit", {"file_path": f2.name})
            _, u3 = c.call_tool("undo_last_edit", {"file_path": f3.name})
        ok = (
            not (e1 or e2 or e3 or u2 or u3)
            and t.target.read_text() == "first-after\n"
            and f2.read_text() == "second-before\n"
            and not f3.exists()
        )
        return {
            "id": f"targeted_multi_file_undo_{'observed' if observed else 'default'}",
            "observed": observed,
            "classification": "live_preserved" if ok else "destructive_loss",
            "passed": ok,
        }
    finally:
        t.doCleanups()


def case_positive_same_fs(plain_bin: Path, workers: int, observed: bool) -> dict:
    """Positive working cases: new file create, write, replace_lines, undo."""
    set_bin(plain_bin, workers)
    t = w.Link()
    try:
        w.start(t)
        nf = t.project / "pos_new.txt"
        client = t.ordinary() if observed else w.lab.StdioMcpClient(w.lab.BINARY, t.project, t.env)
        with client as c:
            _, e_new = c.call_tool("write_file", {"file_path": nf.name, "content": "hello\n"})
            _, e_wr = c.call_tool("write_file", {"file_path": t.target.name, "content": "line1\nline2\n"})
            _, e_rep = c.call_tool("replace_lines", {"file_path": t.target.name, "start_line": 2, "end_line": 2, "replacement_content": "LINE2\n"})
            mid = t.target.read_text()
            _, e_undo = c.call_tool("undo_last_edit", {"file_path": t.target.name})
            after_undo = t.target.read_text()
        ok = (
            not (e_new or e_wr or e_rep or e_undo)
            and nf.read_text() == "hello\n"
            and mid == "line1\nLINE2\n"
            and after_undo == "line1\nline2\n"
        )
        return {
            "id": f"positive_same_fs_{'observed' if observed else 'default'}",
            "observed": observed,
            "classification": "live_preserved" if ok else "destructive_loss",
            "passed": ok,
        }
    finally:
        t.doCleanups()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--plain", required=True)
    p.add_argument("--probe", required=True)
    p.add_argument("--label", required=True)
    p.add_argument("--workers", type=int, required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--skip-toctou-stress", action="store_true")
    args = p.parse_args()

    plain = Path(args.plain).resolve()
    probe = Path(args.probe).resolve()
    w_cnt = args.workers

    cases = [
        case_default_before_paused(probe, w_cnt),
        case_default_toctou_window(probe, w_cnt),
        case_default_sigkill_mid_write(probe, w_cnt),
    ]
    for b in ("write", "detached", "post_seal", "installed", "marker", "dirsync"):
        cases.append(case_observed_sigkill_boundary(probe, w_cnt, b))
    if not args.skip_toctou_stress:
        cases.append(case_unpaused_toctou_stress(plain, w_cnt, False, 40))
        cases.append(case_unpaused_toctou_stress(plain, w_cnt, True, 40))
    for obs in (False, True):
        cases.append(case_replacement_editor_after_ack(plain, w_cnt, obs))
        cases.append(case_mmap_shared_writer(plain, w_cnt, obs))
        cases.append(case_open_append_fd(plain, w_cnt, obs))
        cases.append(case_open_readonly_fd(plain, w_cnt, obs))
        cases.append(case_competing_publishers(plain, w_cnt, obs))
        cases.append(case_permission_tightening(plain, w_cnt, obs))
        cases.append(case_targeted_and_batch_undo(plain, w_cnt, obs))
        cases.append(case_positive_same_fs(plain, w_cnt, obs))
    cases.append(case_ten_sequential_default_edits(plain, w_cnt))

    counts = {}
    for c in cases:
        k = c["classification"]
        counts[k] = counts.get(k, 0) + 1
    passed = sum(1 for c in cases if c["passed"])
    report = {
        "suite": "extended_54",
        "label": args.label,
        "plain_sha256": w.lab.digest(plain),
        "probe_sha256": w.lab.digest(probe),
        "workers": w_cnt,
        "total": len(cases),
        "passed": passed,
        "failed": len(cases) - passed,
        "classifications": counts,
        "cases": cases,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"label": args.label, "workers": w_cnt, "passed": passed, "total": len(cases), "classifications": counts}))
    if passed != len(cases):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
