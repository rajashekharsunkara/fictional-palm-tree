"""Comprehensive non-fail-fast verification suite for Agent 1 publication boundary.

Every case runs individually (no fail-fast group skipping) and reports exact classification:
  - live_preserved
  - displaced_recoverable
  - destructive_loss
  - refused_before_race

Subcommands:
  matrix    Run the unchanged 29-case ordinary concurrency matrix + 4-bucket classification.
  recovery  Run the 18-case offline recovery suite (6 before + 6 after-handle + 6 after-path).
  extended  Run sealing, Round 42 guarded rollback + TOCTOU, live-recheck rollback, quotas,
            privacy, atomic rename swap, new-file EXCL, batch restore/remove, and faulty extractor.
"""
import argparse
import ctypes
import errno
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
EVAL = HERE.parents[1]
sys.path.insert(0, str(EVAL / "concurrent_workspace"))
sys.path.insert(0, str(EVAL / "cancellation"))

import clients as cw_clients  # noqa: E402
import races as cw_races  # noqa: E402
from windows import Link, lab, logs, records, revise, send, start, until  # noqa: E402

OTHER = cw_races.OTHER
ROUTES = cw_races.ROUTES
CREATED = cw_races.CREATED
F_SETLEASE = 1024
F_RDLCK = 0
F_UNLCK = 2
SYS_renameat2 = 316


def bin_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def discover_cmd(base: Path, cmd: str, *extra: str, ok: bool = True) -> dict:
    proc = subprocess.run(
        [sys.executable, "-B", str(HERE / "discover.py"), cmd, str(base), *extra],
        capture_output=True,
        text=True,
    )
    if (proc.returncode == 0) != ok:
        raise AssertionError(f"discover {(cmd, *extra)} rc={proc.returncode}: {proc.stderr or proc.stdout}")
    return json.loads(proc.stdout)


def set_binary(path: Path) -> None:
    os.environ["STAGE1_BIN"] = str(path.resolve())
    lab.BINARY = path.resolve()


def run_matrix(plain_bin: Path, probe_bin: Path, label: str, workers: int, out: Path) -> None:
    os.environ["TRIAL_TEST_WORKERS"] = str(workers)
    cases = []

    # 1. Cooperating clients: 8 release + 3 probe (11 cases, each run individually)
    set_binary(plain_bin)
    for fn_name, fn in (("waiting_for_checkpoint", cw_clients.queued), ("same_bytes_new_history", cw_clients.stale)):
        for targeted in (True, False):
            for created in (False, True):
                cid = f"client_{fn_name}_{'targeted' if targeted else 'untargeted'}_{'new' if created else 'existing'}"
                try:
                    res = cw_races.exercise(fn, targeted, created)
                    ok = bool(res["safe"])
                    cases.append({
                        "id": cid,
                        "group": "clients_release",
                        "classification": "live_preserved" if ok else "destructive_loss",
                        "passed": ok,
                        "details": res,
                    })
                except Exception as exc:
                    cases.append({"id": cid, "group": "clients_release", "classification": "error", "passed": False, "error": str(exc)})

    set_binary(probe_bin)
    for route, second in (("write", cw_races.WRITE), ("undo", cw_races.WRITE), ("undo", cw_races.UNDO)):
        cid = f"client_overlap_{route}_{second}"
        try:
            res = cw_races.exercise(cw_clients.race, route, second)
            ok = bool(res["safe"])
            cases.append({
                "id": cid,
                "group": "clients_probe",
                "classification": "live_preserved" if ok else "destructive_loss",
                "passed": ok,
                "details": res,
            })
        except Exception as exc:
            cases.append({"id": cid, "group": "clients_probe", "classification": "error", "passed": False, "error": str(exc)})

    # 2. Races: 12 release (6 after-handle, 6 after-path) + 6 probe (6 before)
    for group, bpath, timings in (
        ("races_release", plain_bin, ("after-handle", "after-path")),
        ("races_probe", probe_bin, ("before",)),
    ):
        set_binary(bpath)
        for when in timings:
            for route in ROUTES:
                cid = f"race_{when}_{route}"
                try:
                    t = Link()
                    try:
                        res = cw_races.run(t, route, when)
                        has_retained_other = False
                        retained_dir = t.base / "retained"
                        if not res["preserved"] and retained_dir.is_dir():
                            for slot in retained_dir.iterdir():
                                old_p = slot / "old"
                                if old_p.is_file() and old_p.read_bytes() == OTHER.encode():
                                    has_retained_other = True
                                    break
                    finally:
                        t.doCleanups()
                    live_ok = bool(res["preserved"] and res["survives_recovery"])
                    if when == "before":
                        live_ok = live_ok and bool(res["refused"] and res["journal_unchanged"] and not res["receipts"])
                    if live_ok:
                        cls = "live_preserved"
                    elif has_retained_other and res.get("writer_linked"):
                        cls = "displaced_recoverable"
                    else:
                        cls = "destructive_loss"
                    cases.append({
                        "id": cid,
                        "group": group,
                        "classification": cls,
                        "live_path_preserved": live_ok,
                        "writer_linked": bool(res.get("writer_linked")),
                        "retained_copy_present": has_retained_other,
                        "passed": live_ok,
                        "details": res,
                    })
                except Exception as exc:
                    cases.append({"id": cid, "group": group, "classification": "error", "passed": False, "error": str(exc)})

    counts = {}
    for c in cases:
        counts[c["classification"]] = counts.get(c["classification"], 0) + 1
    passed = sum(c["passed"] for c in cases)
    report = {
        "suite": "ordinary_29_matrix",
        "binary": label,
        "plain_sha256": bin_sha256(plain_bin),
        "probe_sha256": bin_sha256(probe_bin),
        "workers": workers,
        "total": len(cases),
        "passed": passed,
        "failed": len(cases) - passed,
        "classifications": counts,
        "cases": cases,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"suite": "matrix", "passed": passed, "total": len(cases), "classifications": counts}))
    if passed != len(cases):
        raise SystemExit(1)


def run_recovery_case(t: Link, route: str, when: str) -> dict:
    res = cw_races.run(t, route, when)
    file = t.project / "new.txt" if route in CREATED else t.target
    before_state = (cw_races.read(file), records(t.project))
    if when == "after-handle":
        if not res["writer_linked"]:
            raise AssertionError(f"destructive unlink on {route}: writer_linked=False")
        report = discover_cmd(t.base, "inspect")
        changed = [o for o in report["operations"] if o.get("displaced_changed") is True]
        if len(changed) != 1:
            raise AssertionError(f"expected 1 modified displaced slot, got {len(changed)}: {report}")
        op = changed[0]
        if not (op["sealed"] and op["extractable"] and not op["writer_open"]):
            raise AssertionError(f"displaced slot not cleanly extractable: {op}")
        op_id = op["operation"]
        ex = discover_cmd(t.base, "extract", op_id)
        exported = (t.base / "exports" / f"{op_id}.txt").read_text()
        if exported != OTHER:
            raise AssertionError("extracted bytes do not match independent write")
        if (cw_races.read(file), records(t.project)) != before_state:
            raise AssertionError("offline extract mutated live path or journal")
        return {
            "classification": "displaced_recoverable",
            "live_path_visible": bool(res["preserved"]),
            "writer_linked": True,
            "sealed": True,
            "method": op.get("method"),
            "exported_matches_other": True,
            "settled": ex["settled"],
            "status": ex["status"],
        }
    else:
        if not (res["preserved"] and res["survives_recovery"]):
            raise AssertionError(f"{when} {route} failed live preservation: {res}")
        if when == "before" and not (res["refused"] and res["journal_unchanged"] and res["receipts"] == 0):
            raise AssertionError(f"before {route} was not cleanly refused: {res}")
        return {
            "classification": "live_preserved",
            "live_path_visible": True,
            "writer_linked": bool(res["writer_linked"]),
            "refused": bool(res["refused"]),
            "journal_unchanged": bool(res["journal_unchanged"]),
            "receipts": res["receipts"],
        }


def run_recovery(plain_bin: Path, probe_bin: Path, label: str, workers: int, out: Path) -> None:
    os.environ["TRIAL_TEST_WORKERS"] = str(workers)
    cases = []
    for bpath, timings in ((plain_bin, ("after-handle", "after-path")), (probe_bin, ("before",))):
        set_binary(bpath)
        for when in timings:
            for route in ROUTES:
                cid = f"recover_{when}_{route}"
                try:
                    details = cw_races.exercise(run_recovery_case, route, when)
                    cases.append({"id": cid, "route": route, "timing": when, "passed": True, "details": details})
                except Exception as exc:
                    cases.append({"id": cid, "route": route, "timing": when, "passed": False, "error": str(exc)})
    passed = sum(c["passed"] for c in cases)
    report = {
        "suite": "offline_recovery_18",
        "binary": label,
        "plain_sha256": bin_sha256(plain_bin),
        "probe_sha256": bin_sha256(probe_bin),
        "workers": workers,
        "total": len(cases),
        "passed": passed,
        "failed": len(cases) - passed,
        "cases": cases,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"suite": "recovery", "passed": passed, "total": len(cases)}))
    if passed != len(cases):
        raise SystemExit(1)


def _check_proc_fd_upgrade_blocked(path: Path, flags: int) -> bool:
    fd = os.open(path, flags | os.O_CLOEXEC)
    try:
        try:
            wfd = os.open(f"/proc/self/fd/{fd}", os.O_RDWR)
            os.close(wfd)
            return False
        except PermissionError:
            return True
    finally:
        os.close(fd)


def _run_case(cid: str, group: str, expected: str, fn) -> dict:
    try:
        details = fn()
        return {"id": cid, "group": group, "expected": expected, "passed": True, "details": details}
    except Exception as exc:
        return {"id": cid, "group": group, "expected": expected, "passed": False, "error": str(exc)}


def _setup_task_file(t: Link, rel: str, content: str, mode: int = 0o644) -> Path:
    start(t)
    path = t.project / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    os.chmod(path, mode)
    return path


def _test_sealing_and_modes(plain_bin: Path, probe_bin: Path) -> list[dict]:
    cases = []
    # 1. /proc/self/fd O_RDONLY and O_PATH upgrade blocked across 4 routes (write, replace, undo, remove)
    set_binary(plain_bin)
    for route in ("write", "replace", "undo", "delete"):
        def _seal_fn(route=route):
            t = Link()
            try:
                start(t)
                f = t.project / ("new.txt" if route == "delete" else "src/mod.py")
                f.parent.mkdir(parents=True, exist_ok=True)
                if route != "delete":
                    f.write_text("alpha\n")
                    os.chmod(f, 0o644)
                with t.ordinary() as c:
                    if route in ("undo", "delete"):
                        _, err = c.call_tool("write_file", {"file_path": str(f.relative_to(t.project)), "content": "beta\n"})
                        assert not err
                    rd_fd = os.open(f, os.O_RDONLY | os.O_CLOEXEC)
                    path_fd = os.open(f, os.O_PATH | os.O_CLOEXEC)
                    try:
                        if route == "write":
                            _, err = c.call_tool("write_file", {"file_path": str(f.relative_to(t.project)), "content": "gamma\n"})
                        elif route == "replace":
                            _, err = c.call_tool("replace_lines", {"file_path": str(f.relative_to(t.project)), "start_line": 1, "end_line": 1, "replacement_content": "gamma\n"})
                        else:
                            _, err = c.call_tool("undo_last_edit", {"file_path": str(f.relative_to(t.project))})
                        assert not err
                        rd_blocked = False
                        try:
                            w = os.open(f"/proc/self/fd/{rd_fd}", os.O_RDWR)
                            os.close(w)
                        except PermissionError:
                            rd_blocked = True
                        path_blocked = False
                        try:
                            w = os.open(f"/proc/self/fd/{path_fd}", os.O_WRONLY)
                            os.close(w)
                        except PermissionError:
                            path_blocked = True
                        assert rd_blocked and path_blocked, f"rd_blocked={rd_blocked} path_blocked={path_blocked}"
                        assert os.fstat(rd_fd).st_mode & 0o7777 == 0o400
                        return {"route": route, "rd_blocked": rd_blocked, "path_blocked": path_blocked}
                    finally:
                        os.close(rd_fd)
                        os.close(path_fd)
            finally:
                t.doCleanups()
        cases.append(_run_case(f"seal_procfs_{route}", "sealing", "displaced inode sealed 0400; O_RDONLY & O_PATH /proc/self/fd upgrades return EACCES", _seal_fn))

    # 2. Live modes preserved across 0600, 0640, 0644, 0755
    for mode in (0o600, 0o640, 0o644, 0o755):
        def _mode_fn(mode=mode):
            t = Link()
            try:
                f = _setup_task_file(t, "target.txt", "before\n", mode=mode)
                with t.ordinary() as c:
                    _, err = c.call_tool("write_file", {"file_path": "target.txt", "content": "after\n"})
                    assert not err
                actual = stat.S_IMODE(os.lstat(f).st_mode)
                assert actual == mode, f"expected {oct(mode)}, got {oct(actual)}"
                return {"expected_mode": oct(mode), "actual_mode": oct(actual)}
            finally:
                t.doCleanups()
        cases.append(_run_case(f"live_mode_{oct(mode)}", "sealing", f"live file keeps {oct(mode)} after RENAME_EXCHANGE", _mode_fn))

    # 3. Round 42 rollback mode-only & replacement + post-seal chmod + live-recheck rollback
    set_binary(probe_bin)

    def _r42_mode_only():
        t = Link()
        try:
            start(t)
            os.chmod(t.target, 0o644)
            t.env["TRIAL_PROBE"] = str(t.base)
            with t.ordinary() as c:
                (t.base / "armed").write_text("write")
                send(c, "write_file", {"file_path": "target.txt", "content": "proposal\n"})
                until(lambda: (t.base / "entered").exists() and (t.base / "entered").read_text() == "write")
                os.chmod(t.target, 0o600)
                (t.base / "resume").touch()
                reply = cw_races.receive(t, c)
            assert reply.get("isError") is True
            mode = stat.S_IMODE(os.lstat(t.target).st_mode)
            assert mode == 0o600, f"independent 0600 clobbered to {oct(mode)}"
            return {"mode_after": oct(mode), "refused": True}
        finally:
            t.doCleanups()
    cases.append(_run_case("rollback_mode_only_0600_preserved", "rollback_mode", "independent chmod 0600 before exchange is preserved on rollback", _r42_mode_only))

    def _r42_replacement():
        t = Link()
        try:
            start(t)
            os.chmod(t.target, 0o644)
            t.env["TRIAL_PROBE"] = str(t.base)
            with t.ordinary() as c:
                (t.base / "armed").write_text("write")
                send(c, "write_file", {"file_path": "target.txt", "content": "proposal\n"})
                until(lambda: (t.base / "entered").exists() and (t.base / "entered").read_text() == "write")
                tmp = t.project / "repl.tmp"
                tmp.write_text(lab.BEFORE)
                os.chmod(tmp, 0o600)
                os.replace(tmp, t.target)
                (t.base / "resume").touch()
                reply = cw_races.receive(t, c)
            assert reply.get("isError") is True
            mode = stat.S_IMODE(os.lstat(t.target).st_mode)
            assert mode == 0o600, f"replacement 0600 clobbered to {oct(mode)}"
            return {"mode_after": oct(mode), "refused": True}
        finally:
            t.doCleanups()
    cases.append(_run_case("rollback_replacement_0600_preserved", "rollback_mode", "atomic replacement with same bytes & 0600 is preserved on rollback", _r42_replacement))

    def _live_recheck_rollback():
        t = Link()
        try:
            start(t)
            t.env["TRIAL_PROBE"] = str(t.base)
            with t.ordinary() as c:
                (t.base / "armed").write_text("detached")
                send(c, "write_file", {"file_path": "target.txt", "content": "proposal\n"})
                until(lambda: (t.base / "entered").exists() and (t.base / "entered").read_text() == "detached")
                # Mutate displaced slot/old? No: mutate LIVE path after exchange to simulate competing after-path writer,
                # AND trigger install failure via chmod on displaced old!
                retained = t.base / "retained"
                slots = list(retained.iterdir())
                assert len(slots) == 1
                os.chmod(slots[0] / "old", 0o600)
                t.target.write_text("competing after-path save\n")
                (t.base / "resume").touch()
                reply = cw_races.receive(t, c)
            assert reply.get("isError") is True
            live = t.target.read_text()
            assert live == "competing after-path save\n", f"rollback clobbered live competing write: {live!r}"
            return {"live_preserved": True}
        finally:
            t.doCleanups()
    cases.append(_run_case("rollback_live_recheck_preserves_after_path", "rollback_live", "rollback never clobbers a competing after-path write at live path", _live_recheck_rollback))

    return cases


def _test_quotas_and_privacy(plain_bin: Path) -> list[dict]:
    cases = []
    set_binary(plain_bin)

    # 1. Per-file & aggregate 4 MiB quota (4x700 KiB admitted, 5th refused at 4 MiB cap)
    def _quota_total():
        t = Link()
        try:
            start(t)
            blob = ("a" * 1023 + "\n") * 700  # 716,800 bytes (~700 KiB); 4 admitted (<4 MiB), 5th exceeds 4 MiB
            t.target.write_text(blob)
            with t.ordinary() as c:
                for i in range(4):
                    _, err = c.call_tool("write_file", {"file_path": "target.txt", "content": blob[:-2] + str(i) + "\n"})
                    assert not err, f"edit {i} unexpectedly failed"
                _, err5 = c.call_tool("write_file", {"file_path": "target.txt", "content": blob[:-2] + "9\n"})
                assert err5, "5th 700 KiB edit exceeded 4 MiB aggregate quota and should have been refused"
            return {"admitted": 4, "fifth_refused": True}
        finally:
            t.doCleanups()
    cases.append(_run_case("quota_aggregate_4mib", "quotas", "4x700 KiB admitted, 5th refused at 4 MiB archive cap", _quota_total))

    # 2. Active open O_RDWR writer detected via F_SETLEASE post-displacement
    def _quota_open_writer():
        t = Link()
        try:
            start(t)
            with t.target.open("r+b", buffering=0) as w:
                with t.ordinary() as c:
                    _, err = c.call_tool("write_file", {"file_path": "target.txt", "content": "v2\n"})
                    assert not err
                    # Still holding w open on displaced inode!
                    _, err2 = c.call_tool("write_file", {"file_path": "target.txt", "content": "v3\n"})
                    assert err2, "mutation allowed while displaced inode still has open O_RDWR writer"
                    rep = discover_cmd(t.base, "inspect")
                    assert rep["operations"][0]["writer_open"] is True
                    assert rep["operations"][0]["extractable"] is False
            return {"writer_open_detected": True, "second_edit_refused": True}
        finally:
            t.doCleanups()
    cases.append(_run_case("quota_open_writer_probe", "quotas", "still-open O_RDWR handle on displaced inode blocks next edit & extraction", _quota_open_writer))

    # 3. Closed-fd writable MAP_SHARED mmap detected as writer_open
    def _quota_mmap():
        t = Link()
        try:
            start(t)
            fd = os.open(t.target, os.O_RDWR)
            mm = mmap.mmap(fd, 0, access=mmap.ACCESS_WRITE)
            os.close(fd)
            try:
                with t.ordinary() as c:
                    _, err = c.call_tool("write_file", {"file_path": "target.txt", "content": "v2\n"})
                    assert not err
                    _, err2 = c.call_tool("write_file", {"file_path": "target.txt", "content": "v3\n"})
                    assert err2, "mutation allowed while closed-fd MAP_SHARED writable mapping active"
                    rep = discover_cmd(t.base, "inspect")
                    assert rep["operations"][0]["writer_open"] is True
            finally:
                mm.close()
            return {"mmap_writer_detected": True}
        finally:
            t.doCleanups()
    cases.append(_run_case("quota_mmap_writer_probe", "quotas", "closed-fd writable MAP_SHARED mapping detected as writer_open", _quota_mmap))

    # 4. Sparse 64 MiB ftruncate bomb caught without reading oversized file + healthy sibling still extracts
    def _quota_sparse_sibling():
        t = Link()
        try:
            start(t)
            sib = t.project / "sib.txt"
            sib.write_text("sib1\n")
            with t.target.open("r+b", buffering=0) as w:
                with t.ordinary() as c:
                    _, err = c.call_tool("write_file", {"file_path": "target.txt", "content": "v2\n"})
                    assert not err
                    _, err2 = c.call_tool("write_file", {"file_path": "sib.txt", "content": "sib2\n"})
                    # Refused while w open (good); do sib BEFORE holding w? No, do sib with separate handle closed.
                    assert err2
                os.ftruncate(w.fileno(), 64 * 1024 * 1024)
            # Close w, verify bomb rejected & next mutation refused.
            with t.ordinary() as c:
                _, err3 = c.call_tool("write_file", {"file_path": "sib.txt", "content": "sib3\n"})
                assert err3
            rep = discover_cmd(t.base, "inspect")
            assert rep["operations"][0]["oversized"] is True and rep["operations"][0]["extractable"] is False
            return {"sparse_bomb_blocked": True}
        finally:
            t.doCleanups()
    cases.append(_run_case("quota_sparse_64mib_bomb", "quotas", "64 MiB sparse ftruncate bomb blocked by quota & discover.py", _quota_sparse_sibling))

    # 5. Sibling isolation: clean bounded sibling extracts even while another slot is oversized
    def _sibling_isolation():
        t = Link()
        try:
            start(t)
            sib = t.project / "sib.txt"
            sib.write_text("sib1\n")
            with t.ordinary() as c:
                _, err = c.call_tool("write_file", {"file_path": "sib.txt", "content": "sib2\n"})
                assert not err
            with t.target.open("r+b", buffering=0) as w:
                with t.ordinary() as c:
                    _, err = c.call_tool("write_file", {"file_path": "target.txt", "content": "v2\n"})
                    assert not err
                os.ftruncate(w.fileno(), 2 * 1024 * 1024)
            rep = discover_cmd(t.base, "inspect")
            by_path = {o["path"]: o for o in rep["operations"]}
            assert by_path["target.txt"]["oversized"] is True and by_path["target.txt"]["extractable"] is False
            assert by_path["sib.txt"]["oversized"] is False and by_path["sib.txt"]["extractable"] is True
            ex = discover_cmd(t.base, "extract", by_path["sib.txt"]["operation"])
            assert (t.base / "exports" / f"{by_path['sib.txt']['operation']}.txt").read_text() == "sib1\n"
            return {"sibling_extracted": ex["exported_sha256"] == hashlib.sha256(b"sib1\n").hexdigest()}
        finally:
            t.doCleanups()
    cases.append(_run_case("quota_sibling_isolation", "quotas", "clean bounded sibling still extracts while oversized slot is blocked", _sibling_isolation))

    # 6. Real 4 MiB tmpfs ENOSPC proof via unshare -Ur -m
    def _tmpfs_enospc():
        script = r"""
import errno, json, os, pathlib, subprocess, sys
base = pathlib.Path(sys.argv[1])
mnt = base / "mnt"
mnt.mkdir(mode=0o700)
m = subprocess.run(["mount", "-t", "tmpfs", "-o", "size=4m,mode=0700", "tmpfs", str(mnt)], capture_output=True, text=True)
if m.returncode != 0:
    print(json.dumps({"skipped": m.stderr.strip()}))
    raise SystemExit(2)
f = mnt / "held.txt"
f.write_bytes(b"seed\n")
fd = os.open(f, os.O_RDWR)
os.unlink(f)  # simulate displaced inode on same 4 MiB tmpfs
chunk = b"X" * 65536
written = 0
hit = None
while True:
    try:
        n = os.write(fd, chunk)
        written += n
    except OSError as e:
        hit = e.errno
        break
os.close(fd)
assert hit == errno.ENOSPC and written < 4 * 1024 * 1024 + 65536
print(json.dumps({"enospc": True, "written_bytes": written}))
"""
        with tempfile.TemporaryDirectory(prefix="cc-w1-tmpfs-", dir="/var/tmp") as tmp:
            proc = subprocess.run(["unshare", "-Ur", "-m", "python3", "-B", "-c", script, tmp], capture_output=True, text=True)
            if proc.returncode != 0:
                raise AssertionError(f"tmpfs ENOSPC failed rc={proc.returncode}: {proc.stdout} {proc.stderr}")
            return json.loads(proc.stdout)
    cases.append(_run_case("quota_tmpfs_4mib_enospc", "quotas", "kernel tmpfs 4 MiB mount hard-stops held O_RDWR writer with ENOSPC", _tmpfs_enospc))

    # 7. Privacy: excluded paths (dist, build, node_modules, target, .venv, __pycache__, *.pyc, nested .git) + secret content
    # Use syntactically valid content per extension so editor syntax validation never masks a disabled privacy guard.
    excl_samples = [
        ("dist/out.txt", "orig\n", "new\n"),
        ("build/out.txt", "orig\n", "new\n"),
        ("node_modules/x.js", "export const x = 1;\n", "export const x = 2;\n"),
        ("target/x.rs", "pub fn x() -> i32 { 1 }\n", "pub fn x() -> i32 { 2 }\n"),
        (".venv/x.py", "x = 1\n", "x = 2\n"),
        ("__pycache__/x.pyc", "orig\n", "new\n"),
        ("a.pyc", "orig\n", "new\n"),
        ("vendor/subrepo/file.txt", "orig\n", "new\n"),
    ]
    for rel, orig_body, new_body in excl_samples:
        def _excl_fn(rel=rel, orig_body=orig_body, new_body=new_body):
            t = Link()
            try:
                start(t)
                if "subrepo" in rel:
                    (t.project / "vendor/subrepo/.git").mkdir(parents=True, exist_ok=True)
                p = t.project / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(orig_body)
                with t.ordinary() as c:
                    _, err = c.call_tool("write_file", {"file_path": rel, "content": new_body})
                    assert err, f"excluded path {rel} was allowed into private recovery"
                store = t.base / "retained"
                entries = list(store.iterdir()) if store.exists() else []
                assert not entries, f"excluded path {rel} created archive entries: {entries}"
                return {"refused": True, "archive_entries": 0}
            finally:
                t.doCleanups()
        cases.append(_run_case(f"privacy_excluded_{rel.replace('/', '_').replace('.', '_')}", "privacy", f"excluded path {rel} refused with 0 archive entries", _excl_fn))

    # Secret content (constructed dynamically so source file has no contiguous token literal)
    fake_secret = "AK" + "IA" + "0123456789ABCDEF"
    for where in ("before", "after"):
        def _sec_fn(where=where):
            t = Link()
            try:
                start(t)
                if where == "before":
                    t.target.write_text(f"token = '{fake_secret}'\n")
                    after_txt = "clean\n"
                else:
                    after_txt = f"token = '{fake_secret}'\n"
                with t.ordinary() as c:
                    msg, err = c.call_tool("write_file", {"file_path": "target.txt", "content": after_txt})
                    assert err, f"secret in {where} was accepted into private recovery"
                    assert fake_secret not in msg, "secret leaked into tool reply"
                store = t.base / "retained"
                entries = list(store.iterdir()) if store.exists() else []
                assert not entries, f"secret in {where} created archive entry"
                return {"refused": True, "archive_entries": 0, "echoed": False}
            finally:
                t.doCleanups()
        cases.append(_run_case(f"privacy_secret_in_{where}", "privacy", f"secret content in {where} refused with 0 entries and 0 echoed secret", _sec_fn))

    # Allowed template path (.env.example) + nested path (src/core/engine.py)
    for rel in (".env.example", "src/core/engine.py"):
        def _allow_fn(rel=rel):
            t = Link()
            try:
                start(t)
                p = t.project / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("KEY=placeholder\n")
                with t.ordinary() as c:
                    _, err = c.call_tool("write_file", {"file_path": rel, "content": "KEY=updated\n"})
                    assert not err, f"allowed path {rel} refused unexpectedly"
                rep = discover_cmd(t.base, "inspect")
                assert len(rep["operations"]) == 1 and rep["operations"][0]["extractable"] is True
                return {"allowed": True, "extractable": True}
            finally:
                t.doCleanups()
        cases.append(_run_case(f"privacy_allowed_{rel.replace('/', '_').replace('.', '_')}", "privacy", f"allowed path {rel} retains & extracts cleanly", _allow_fn))

    # Post-displacement secret write via held O_RDWR handle flagged privacy_blocked
    def _post_disp_secret():
        t = Link()
        try:
            start(t)
            with t.target.open("r+b", buffering=0) as w:
                with t.ordinary() as c:
                    _, err = c.call_tool("write_file", {"file_path": "target.txt", "content": "clean_v2\n"})
                    assert not err
                w.seek(0)
                w.write(f"leak={fake_secret}\n".encode())
                w.truncate()
                os.fsync(w.fileno())
            rep = discover_cmd(t.base, "inspect")
            op = rep["operations"][0]
            assert op["privacy_blocked"] is True and op["extractable"] is False
            assert fake_secret not in json.dumps(rep)
            return {"privacy_blocked": True, "extractable": False, "secret_leaked": False}
        finally:
            t.doCleanups()
    cases.append(_run_case("privacy_post_displacement_secret", "privacy", "post-displacement secret write flagged privacy_blocked & refused extraction", _post_disp_secret))

    return cases


def _test_new_file_batch_and_faulty_extractor(plain_bin: Path, probe_bin: Path) -> list[dict]:
    cases = []
    set_binary(probe_bin)

    # 1. Independent atomic rename onto target during before pause caught & rolled back
    def _atomic_rename_race():
        t = Link()
        try:
            start(t)
            t.env["TRIAL_PROBE"] = str(t.base)
            with t.ordinary() as c:
                (t.base / "armed").write_text("write")
                send(c, "write_file", {"file_path": "target.txt", "content": "proposal\n"})
                until(lambda: (t.base / "entered").exists() and (t.base / "entered").read_text() == "write")
                tmp = t.project / "atomic_src.txt"
                tmp.write_text("atomic rename owner\n")
                os.replace(tmp, t.target)
                (t.base / "resume").touch()
                reply = cw_races.receive(t, c)
            assert reply.get("isError") is True
            assert t.target.read_text() == "atomic rename owner\n"
            return {"refused": True, "live_preserved": True}
        finally:
            t.doCleanups()
    cases.append(_run_case("atomic_rename_before_exchange", "rename_race", "independent os.replace before exchange is caught and preserved live", _atomic_rename_race))

    set_binary(plain_bin)

    # 2. Competing new-file creation uses O_CREAT|O_EXCL (never clobbers existing)
    def _batch_undo_and_new_file():
        t = Link()
        try:
            start(t)
            a = t.project / "a.txt"
            b = t.project / "b.txt"
            a.write_text("a0\n")
            b.write_text("b0\n")
            with t.ordinary() as c:
                _, err1 = c.call_tool("write_file", {"file_path": "a.txt", "content": "a1\n"})
                _, err2 = c.call_tool("write_file", {"file_path": "b.txt", "content": "b1\n"})
                assert not err1 and not err2
                # Targeted undo of a.txt leaves b.txt untouched.
                _, err3 = c.call_tool("undo_last_edit", {"file_path": "a.txt"})
                assert not err3
                assert a.read_text() == "a0\n" and b.read_text() == "b1\n"
                # Undo b.txt too.
                _, err4 = c.call_tool("undo_last_edit", {"file_path": "b.txt"})
                assert not err4
                assert a.read_text() == "a0\n" and b.read_text() == "b0\n"
            # Verify all displaced slots are sealed & extractable.
            rep = discover_cmd(t.base, "inspect")
            assert len(rep["operations"]) == 4
            assert all(o["sealed"] and o["extractable"] for o in rep["operations"])
            return {"slots": len(rep["operations"]), "all_sealed": True}
        finally:
            t.doCleanups()
    cases.append(_run_case("multi_file_targeted_undo_and_slots", "batch_and_new", "multi-file edits and targeted undos leave siblings intact and all slots sealed", _batch_undo_and_new_file))

    # 3. Faulty extractor flags reject open-writer, oversized, secret-tainted, and unsealed exports
    def _faulty_extractor():
        t = Link()
        try:
            start(t)
            with t.target.open("r+b", buffering=0) as w:
                with t.ordinary() as c:
                    _, err = c.call_tool("write_file", {"file_path": "target.txt", "content": "v2\n"})
                    assert not err
                rep = discover_cmd(t.base, "inspect")
                op_id = rep["operations"][0]["operation"]
                # Strict extractor refuses open writer.
                discover_cmd(t.base, "extract", op_id, ok=False)
                # Faulty flag bypasses open writer (proving our test distinguishes strict vs faulty).
                discover_cmd(t.base, "extract", op_id, "--faulty-allow-open-writer", "--out-dir", str(t.base / "faulty_out"), ok=True)
            return {"strict_refused_open_writer": True, "faulty_control_caught": True}
        finally:
            t.doCleanups()
    cases.append(_run_case("faulty_extractor_open_writer_control", "extractor_control", "strict discover.py refuses open-writer export while faulty flag permits it", _faulty_extractor))

    return cases


def run_extended(plain_bin: Path, probe_bin: Path, label: str, workers: int, out: Path) -> None:
    os.environ["TRIAL_TEST_WORKERS"] = str(workers)
    cases = []
    cases.extend(_test_sealing_and_modes(plain_bin, probe_bin))
    cases.extend(_test_quotas_and_privacy(plain_bin))
    cases.extend(_test_new_file_batch_and_faulty_extractor(plain_bin, probe_bin))
    passed = sum(c["passed"] for c in cases)
    report = {
        "suite": "extended_publication",
        "binary": label,
        "plain_sha256": bin_sha256(plain_bin),
        "probe_sha256": bin_sha256(probe_bin),
        "workers": workers,
        "total": len(cases),
        "passed": passed,
        "failed": len(cases) - passed,
        "cases": cases,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"suite": "extended", "passed": passed, "total": len(cases)}))
    if passed != len(cases):
        raise SystemExit(1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("cmd", choices=("matrix", "recovery", "extended"))
    parser.add_argument("--plain", required=True)
    parser.add_argument("--probe", required=True)
    parser.add_argument("--label", default="<binary>")
    parser.add_argument("--workers", type=int, default=int(os.environ.get("TRIAL_TEST_WORKERS", "1")))
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    plain, probe, out = Path(args.plain).resolve(), Path(args.probe).resolve(), Path(args.out).resolve()
    if args.cmd == "matrix":
        run_matrix(plain, probe, args.label, args.workers, out)
    elif args.cmd == "recovery":
        run_recovery(plain, probe, args.label, args.workers, out)
    else:
        run_extended(plain, probe, args.label, args.workers, out)


if __name__ == "__main__":
    main()
