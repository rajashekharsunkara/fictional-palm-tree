"""Round 41 bounded storage, active-writer detection, late open-writer growth,
healthy-sibling isolation, and kernel-enforced size-capped mount tests (7 scenarios).
"""
import errno
import json
import mmap
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "stage0"))
from baseline import StdioMcpClient, digest as file_digest


def setup_base(binary, tmp):
    base = Path(tmp).resolve()
    base.chmod(0o700)
    project = base / "project"
    (project / "src").mkdir(parents=True)
    (project / "pkg").mkdir(parents=True)
    (project / "src/anchor.txt").write_text("anchor\n")
    cfg = base / "private"
    cfg.mkdir(mode=0o700)
    env = {k: os.environ[k] for k in ("PATH", "USER", "LANG") if k in os.environ}
    env.update(HOME=str(base), CODE_COMPANION_CONFIG_DIR=str(cfg))
    proc = subprocess.run(
        [str(binary), "task", "start", "--root", str(project), "--file", "src/anchor.txt"],
        env=env,
        cwd=base,
        capture_output=True,
        text=True,
        check=True,
    )
    task_id = json.loads(proc.stdout)["task"]
    launch = base / "launch"
    launch.write_text(f'#!/bin/sh\nexec "{binary}" "$@" --observe-task "{task_id}"\n')
    launch.chmod(0o700)
    return base, project, env, launch


def inspect_vault(base, faulty=False):
    cmd = [sys.executable, "-B", str(HERE / "discover.py"), "inspect", str(base)]
    if faulty:
        cmd.append("--faulty-control")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


def extract_op(base, op_id, ok=True, faulty=False):
    cmd = [sys.executable, "-B", str(HERE / "discover.py"), "extract", str(base), op_id]
    if faulty:
        cmd.append("--faulty-control")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if (proc.returncode == 0) != ok:
        raise AssertionError(f"extract({op_id}) rc={proc.returncode} stderr={proc.stderr}")
    return json.loads(proc.stdout) if ok else proc.stderr


def logs(root):
    p = root / ".code-companion/logs/activity.jsonl"
    return [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []


def test_total_byte_quota_admission(binary):
    with tempfile.TemporaryDirectory(prefix="r41-q1-") as tmp:
        base, project, env, launch = setup_base(binary, tmp)
        blob = ("a" * 63 + "\n") * (900 * 1024 // 64)  # exact 900 KiB
        for i in range(1, 6):
            (project / f"src/f{i}.txt").write_text(blob)
        with StdioMcpClient(launch, project, env) as c:
            for i in range(1, 5):
                msg, err = c.call_tool("write_file", {"file_path": f"src/f{i}.txt", "content": f"after {i}\n"})
                if err:
                    raise AssertionError(f"edit {i} failed under 4 MiB cap: {msg}")
            # 5th 900 KiB edit would exceed 4 MiB total archive budget despite only 4/8 slots used.
            pre_logs = len(logs(project))
            msg, err = c.call_tool("write_file", {"file_path": "src/f5.txt", "content": "after 5\n"})
            if not err:
                raise AssertionError("5th 900 KiB edit exceeded 4 MiB archive byte quota but was accepted")
            if (project / "src/f5.txt").read_text() != blob:
                raise AssertionError("refused quota edit changed live file")
            if logs(project)[pre_logs]["files_written"]:
                raise AssertionError("refused quota edit recorded a write")
        rep = inspect_vault(base)
        st = rep["storage"]
        if st["slots_used"] != 4 or st["quota_exceeded"] or rep["frozen"]:
            raise AssertionError(f"unexpected storage state after quota refusal: {st}")
        return {"scenario": "total_byte_quota_admission", "slots_used": st["slots_used"],
                "total_effective_bytes": st["total_effective_bytes"], "refused_fifth": True}


def test_open_rdwr_writer(binary):
    with tempfile.TemporaryDirectory(prefix="r41-q2-") as tmp:
        base, project, env, launch = setup_base(binary, tmp)
        app = project / "src/app.txt"
        app.write_text("before open writer\n")
        other_file = project / "src/other.txt"
        other_file.write_text("sibling\n")
        with app.open("r+b", buffering=0) as writer:
            with StdioMcpClient(launch, project, env) as c:
                msg, err = c.call_tool("write_file", {"file_path": "src/app.txt", "content": "proposed\n"})
                if err:
                    raise AssertionError(f"initial displacement failed: {msg}")
                rep_open = inspect_vault(base)
                op = next(o for o in rep_open["operations"] if o["path"] == "src/app.txt")
                if not (op["writer_open"] and not op["extractable"] and rep_open["frozen"]):
                    raise AssertionError(f"open writer not detected: {op}")
                # Premature extraction must be refused while writer is open.
                extract_op(base, op["operation"], ok=False)
                # Subsequent server mutation must also be refused while retained writer is open.
                msg2, err2 = c.call_tool("write_file", {"file_path": "src/other.txt", "content": "blocked\n"})
                if not err2:
                    raise AssertionError("server accepted edit while retained file still had open writer")
                if other_file.read_text() != "sibling\n":
                    raise AssertionError("refused edit while writer open mutated sibling")
            # Writer flushes independent save and closes.
            writer.seek(0)
            writer.write(b"late independent save\n")
            writer.truncate()
            os.fsync(writer.fileno())
        rep_closed = inspect_vault(base)
        op_closed = next(o for o in rep_closed["operations"] if o["operation"] == op["operation"])
        if op_closed["writer_open"] or not op_closed["extractable"] or not op_closed["displaced_changed"]:
            raise AssertionError(f"closed writer not extractable: {op_closed}")
        out = extract_op(base, op["operation"], ok=True)
        exported = (base / "exports" / f"{op['operation']}.txt").read_text()
        if exported != "late independent save\n" or app.read_text() != "proposed\n":
            raise AssertionError("exported content or live file mismatch")
        return {"scenario": "open_rdwr_writer", "blocked_while_open": True, "extracted_after_close": True,
                "sha256": out["sha256"]}


def test_closed_fd_writable_mmap(binary):
    with tempfile.TemporaryDirectory(prefix="r41-q3-") as tmp:
        base, project, env, launch = setup_base(binary, tmp)
        app = project / "src/mapped.txt"
        before = "mapped initial bytes 1234567890.\n"
        late = "mapped late save data 999999999.\n"
        app.write_text(before)
        fd = os.open(app, os.O_RDWR)
        mm = mmap.mmap(fd, len(before), access=mmap.ACCESS_WRITE)
        os.close(fd)
        try:
            with StdioMcpClient(launch, project, env) as c:
                msg, err = c.call_tool("write_file", {"file_path": "src/mapped.txt", "content": "proposed\n"})
                if err:
                    raise AssertionError(f"mmap displacement failed: {msg}")
            rep_mapped = inspect_vault(base)
            op = next(o for o in rep_mapped["operations"] if o["path"] == "src/mapped.txt")
            if not (op["writer_open"] and not op["extractable"]):
                raise AssertionError(f"writable mmap not detected as writer_open: {op}")
            extract_op(base, op["operation"], ok=False)
            mm[:len(late)] = late.encode()
            mm.flush()
        finally:
            mm.close()
        rep_done = inspect_vault(base)
        op2 = next(o for o in rep_done["operations"] if o["operation"] == op["operation"])
        if op2["writer_open"] or not op2["extractable"]:
            raise AssertionError(f"unmapped file still blocked: {op2}")
        extract_op(base, op["operation"], ok=True)
        if (base / "exports" / f"{op['operation']}.txt").read_text() != late:
            raise AssertionError("mmap late save did not extract cleanly")
        return {"scenario": "closed_fd_writable_mmap", "blocked_while_mapped": True, "extracted_after_unmap": True}


def test_dense_late_growth_and_sibling(binary):
    with tempfile.TemporaryDirectory(prefix="r41-q4-") as tmp:
        base, project, env, launch = setup_base(binary, tmp)
        clean = project / "pkg/clean.txt"
        grow = project / "src/grow.txt"
        clean.write_text("healthy sibling bytes\n")
        grow.write_text("initial small\n")
        with StdioMcpClient(launch, project, env) as c:
            _, err = c.call_tool("write_file", {"file_path": "pkg/clean.txt", "content": "clean after\n"})
            if err:
                raise AssertionError("clean sibling edit failed")
            with grow.open("r+b", buffering=0) as w:
                _, err = c.call_tool("write_file", {"file_path": "src/grow.txt", "content": "grow after\n"})
                if err:
                    raise AssertionError("grow file edit failed")
                w.seek(0)
                w.write(b"x" * (1024 * 1024 + 8192))
                os.fsync(w.fileno())
            # Server must now freeze new mutations.
            _, err_next = c.call_tool("write_file", {"file_path": "src/anchor.txt", "content": "blocked\n"})
            if not err_next:
                raise AssertionError("server accepted edit after dense late growth past 1 MiB")
        rep = inspect_vault(base)
        op_clean = next(o for o in rep["operations"] if o["path"] == "pkg/clean.txt")
        op_grow = next(o for o in rep["operations"] if o["path"] == "src/grow.txt")
        if not (op_grow["oversized"] and not op_grow["extractable"] and rep["frozen"]):
            raise AssertionError(f"dense growth not flagged oversized: {op_grow}")
        extract_op(base, op_grow["operation"], ok=False)
        # Healthy sibling must still remain extractable!
        if not op_clean["extractable"]:
            raise AssertionError(f"healthy sibling wrongly blocked: {op_clean}")
        extract_op(base, op_clean["operation"], ok=True)
        if (base / "exports" / f"{op_clean['operation']}.txt").read_text() != "healthy sibling bytes\n":
            raise AssertionError("healthy sibling export mismatch")
        return {"scenario": "dense_late_growth", "oversized_refused": True, "healthy_sibling_extracted": True,
                "grown_logical_bytes": op_grow["logical_bytes"]}


def test_sparse_ftruncate_bomb_and_sibling(binary):
    with tempfile.TemporaryDirectory(prefix="r41-q5-") as tmp:
        base, project, env, launch = setup_base(binary, tmp)
        clean = project / "pkg/clean.txt"
        bomb = project / "src/sparse.txt"
        clean.write_text("clean sibling sparse\n")
        bomb.write_text("small start\n")
        with StdioMcpClient(launch, project, env) as c:
            _, err = c.call_tool("write_file", {"file_path": "pkg/clean.txt", "content": "clean after\n"})
            if err:
                raise AssertionError("clean edit failed")
            with bomb.open("r+b", buffering=0) as w:
                _, err = c.call_tool("write_file", {"file_path": "src/sparse.txt", "content": "after\n"})
                if err:
                    raise AssertionError("bomb edit failed")
                os.ftruncate(w.fileno(), 64 * 1024 * 1024)
            _, err_next = c.call_tool("write_file", {"file_path": "src/anchor.txt", "content": "blocked\n"})
            if not err_next:
                raise AssertionError("server accepted edit after 64 MiB sparse ftruncate bomb")
        rep = inspect_vault(base)
        op_clean = next(o for o in rep["operations"] if o["path"] == "pkg/clean.txt")
        op_bomb = next(o for o in rep["operations"] if o["path"] == "src/sparse.txt")
        if not (op_bomb["oversized"] and op_bomb["logical_bytes"] >= 64 * 1024 * 1024 and not op_bomb["extractable"]):
            raise AssertionError(f"sparse bomb not caught: {op_bomb}")
        extract_op(base, op_bomb["operation"], ok=False)
        extract_op(base, op_clean["operation"], ok=True)
        if (base / "exports" / f"{op_clean['operation']}.txt").read_text() != "clean sibling sparse\n":
            raise AssertionError("healthy sibling failed after sparse bomb")
        return {"scenario": "sparse_ftruncate_bomb", "bomb_logical_bytes": op_bomb["logical_bytes"],
                "oversized_refused": True, "healthy_sibling_extracted": True}


def test_aggregate_late_growth_exceeds_archive_quota(binary):
    with tempfile.TemporaryDirectory(prefix="r41-q6-") as tmp:
        base, project, env, launch = setup_base(binary, tmp)
        chunk_750k = ("b" * 63 + "\n") * (750 * 1024 // 64)
        chunk_990k = ("c" * 63 + "\n") * (990 * 1024 // 64)
        for i in range(1, 6):
            (project / f"src/m{i}.txt").write_text(chunk_750k)
        with StdioMcpClient(launch, project, env) as c:
            for i in range(1, 4):
                msg, err = c.call_tool("write_file", {"file_path": f"src/m{i}.txt", "content": f"ok {i}\n"})
                if err:
                    raise AssertionError(f"edit {i} failed: {msg}")
            with (project / "src/m4.txt").open("r+b", buffering=0) as w4:
                msg, err = c.call_tool("write_file", {"file_path": "src/m4.txt", "content": "ok 4\n"})
                if err:
                    raise AssertionError(f"edit 4 failed: {msg}")
                w4.seek(0)
                w4.write(chunk_990k.encode())
                w4.truncate()
                os.fsync(w4.fileno())
            # Close w4 before edit 5, wait: after w4 modified old, audit freezes on modified old!
            # Instead hold w4 AND w5 open across edits 4 and 5? Audit checks writer_open on 4 before 5!
            # So open w4 & w5 BEFORE edit 4, keep w4 open only during edit 4? No: to have BOTH admitted
            # cleanly under 4 MiB and THEN grow past 4 MiB, open w4 and w5 before their edits is blocked
            # by audit_writer between 4 and 5! That's GOOD: open w1..w5? Wait: let's test single-handle
            # aggregate overflow cleanly: 5 x 760 KiB = 3,800 KiB admitted cleanly, with w5 held ONLY on
            # edit 5 (last edit!), and w5 grows from 760 KiB to 1,020 KiB -> 4*760 + 1020 + 40 = 4,100 KiB > 4,096 KiB!
        # Let's run the exact clean single-last-writer aggregate overflow case:
    with tempfile.TemporaryDirectory(prefix="r41-q6b-") as tmp:
        base, project, env, launch = setup_base(binary, tmp)
        chunk_760k = ("b" * 63 + "\n") * (760 * 1024 // 64)
        chunk_1020k = ("c" * 63 + "\n") * (1020 * 1024 // 64)
        for i in range(1, 6):
            (project / f"src/m{i}.txt").write_text(chunk_760k)
        with StdioMcpClient(launch, project, env) as c:
            for i in range(1, 5):
                msg, err = c.call_tool("write_file", {"file_path": f"src/m{i}.txt", "content": f"ok {i}\n"})
                if err:
                    raise AssertionError(f"edit {i} failed: {msg}")
            with (project / "src/m5.txt").open("r+b", buffering=0) as w5:
                msg, err = c.call_tool("write_file", {"file_path": "src/m5.txt", "content": "ok 5\n"})
                if err:
                    raise AssertionError(f"edit 5 failed: {msg}")
                w5.seek(0)
                w5.write(chunk_1020k.encode())
                w5.truncate()
                os.fsync(w5.fileno())
            _, err_next = c.call_tool("write_file", {"file_path": "src/anchor.txt", "content": "blocked\n"})
            if not err_next:
                raise AssertionError("server accepted edit after aggregate late growth exceeded 4 MiB")
        rep = inspect_vault(base)
        st = rep["storage"]
        op5 = next(o for o in rep["operations"] if o["path"] == "src/m5.txt")
        if not (st["quota_exceeded"] and rep["frozen"] and not op5["oversized"] and op5["extractable"]):
            raise AssertionError(f"unexpected aggregate overflow state: storage={st} op5={op5}")
        extract_op(base, op5["operation"], ok=True)
        if (base / "exports" / f"{op5['operation']}.txt").read_text() != chunk_1020k:
            raise AssertionError("aggregate overflow bounded file did not extract cleanly")
        return {"scenario": "aggregate_late_growth", "slots_used": st["slots_used"],
                "total_effective_bytes": st["total_effective_bytes"], "quota_exceeded": True,
                "individual_bounded_save_extracted": True}


def test_kernel_enforced_mount_cap(binary):
    stage0 = str(HERE.parent / "stage0")
    disc = str(HERE / "discover.py")
    with tempfile.TemporaryDirectory(prefix="r41-mntcap-", dir="/tmp") as tmp:
        child = f"""
import errno, json, os, subprocess, sys
from pathlib import Path
sys.path.insert(0, {stage0!r})
from baseline import StdioMcpClient

mnt = Path({tmp!r}).resolve()
subprocess.check_call(["mount", "-t", "tmpfs", "-o", "size=4M", "tmpfs", str(mnt)])
try:
    mnt.chmod(0o700)
    proj = mnt / "project"
    (proj / "src").mkdir(parents=True)
    app = proj / "src/app.txt"
    app.write_text("before bounded mount\\n")
    priv = mnt / "private"
    priv.mkdir(mode=0o700)
    env = {{k: os.environ[k] for k in ("PATH", "USER", "LANG") if k in os.environ}}
    env.update(HOME=str(mnt), CODE_COMPANION_CONFIG_DIR=str(priv))
    tproc = subprocess.run(
        [{str(binary)!r}, "task", "start", "--root", str(proj), "--file", "src/app.txt"],
        env=env, cwd=mnt, capture_output=True, text=True, check=True,
    )
    tid = json.loads(tproc.stdout)["task"]
    launch = mnt / "launch"
    launch.write_text(f'#!/bin/sh\\nexec "{str(binary)}" "$@" --observe-task "{{tid}}"\\n')
    launch.chmod(0o700)

    enospc_hit = False
    written_before_enospc = 0
    with app.open("r+b", buffering=0) as writer:
        with StdioMcpClient(launch, proj, env) as c:
            msg, err = c.call_tool("write_file", {{"file_path": "src/app.txt", "content": "live published ok\\n"}})
            assert not err, f"mount write failed: {{msg}}"
        writer.seek(0)
        chunk = b"Z" * (256 * 1024)
        for _ in range(24):  # attempt 6 MiB on a 4 MiB tmpfs mount
            try:
                n = writer.write(chunk)
                written_before_enospc += n
            except OSError as exc:
                if exc.errno == errno.ENOSPC:
                    enospc_hit = True
                    break
                raise
    assert enospc_hit, "held writer was not stopped by 4 MiB tmpfs mount cap"
    assert app.read_text() == "live published ok\\n", "live workspace bytes corrupted under ENOSPC"
    iproc = subprocess.run(
        [sys.executable, "-B", {disc!r}, "inspect", str(mnt)],
        capture_output=True, text=True, check=True,
    )
    rep = json.loads(iproc.stdout)
    op = next(o for o in rep["operations"] if o["path"] == "src/app.txt")
    assert op["oversized"] and not op["extractable"] and rep["frozen"], f"unexpected mount inspect: {{op}}"
    print(json.dumps({{
        "scenario": "kernel_enforced_mount_cap",
        "mount_limit_mib": 4,
        "enospc_hit": True,
        "written_before_enospc": written_before_enospc,
        "live_file_intact": True,
        "inspect_oversized": True,
    }}))
finally:
    subprocess.call(["umount", str(mnt)])
"""
        proc = subprocess.run(
            ["unshare", "-Ur", "-m", sys.executable, "-B", "-c", child],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise AssertionError(f"mount cap test failed:\nstdout={proc.stdout}\nstderr={proc.stderr}")
        return json.loads(proc.stdout.strip())


def main():
    binary = Path(os.environ["STAGE1_BIN"]).resolve()
    tests = [
        test_total_byte_quota_admission,
        test_open_rdwr_writer,
        test_closed_fd_writable_mmap,
        test_dense_late_growth_and_sibling,
        test_sparse_ftruncate_bomb_and_sibling,
        test_aggregate_late_growth_exceeds_archive_quota,
        test_kernel_enforced_mount_cap,
    ]
    passed, failed = [], []
    for fn in tests:
        try:
            passed.append(fn(binary))
        except AssertionError as exc:
            failed.append({"scenario": fn.__name__, "assertion": str(exc)[:260]})
    print(json.dumps({
        "binary": file_digest(binary),
        "total": len(tests),
        "passed": passed,
        "failed": failed,
    }, indent=2))
    if failed:
        raise AssertionError(f"{len(failed)} failed quota scenarios")


if __name__ == "__main__":
    main()
