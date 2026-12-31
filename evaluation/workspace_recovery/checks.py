"""Interrupted publication, refusals, extraction and negative controls in synthetic projects."""
import json
import os
from pathlib import Path
import tempfile

from recover import extracted, rescue
from races import OTHER, ROUTES, WRITE, exercise, lab, read, receive, records, run
from windows import logs, send, start, until

PROPOSAL = {"file_path": "target.txt", "content": lab.AFTER}


def barrier(t, point):
    t.env["TRIAL_PROBE"] = str(t.base)
    (t.base / "armed").write_text(point)
    client = t.ordinary()
    send(client, WRITE, PROPOSAL)
    entered = t.base / "entered"
    until(lambda: entered.exists() and entered.read_text() == point)
    return client


def interrupted(t, point):
    start(t)
    (t.base / "interrupt").touch()
    with t.target.open("r+b", buffering=0) as writer, barrier(t, point) as c:
        t.assertEqual(read(t.target), None if point == "detached" else lab.AFTER)
        c._proc.kill()
        t.assertEqual(c._proc.wait(timeout=5), -9)
        writer.seek(0)
        writer.write(OTHER.encode())
        writer.truncate()
        os.fsync(writer.fileno())
    t.assertFalse(records(t.project))
    state = t.status()
    t.assertEqual(state["unresolved"], 1)
    t.assertIsNone(state["calls"][0]["operation"]["outcome"])
    t.assertFalse(state["verified_behavior"])
    del t.env["TRIAL_PROBE"]
    with t.ordinary() as c:
        _, error = c.call_tool(WRITE, PROPOSAL)
        t.assertTrue(error)
    row = extracted(t, 0, OTHER, complete=False)
    t.assertTrue(row["changed"])
    t.assertEqual(read(t.target), None if point == "detached" else lab.AFTER)
    return dict(point=point, incomplete=True, late_save_exported=True, retry_refused=True)


def race(t, point):
    start(t)
    with barrier(t, point) as c:
        try:
            if point == "write":
                # Same bytes, different identity. Roll back the actual displaced file.
                new = t.base / "substitution"
                new.write_text(lab.BEFORE)
                identity = new.stat().st_ino
                new.replace(t.target)
            elif point == "publish":
                t.assertFalse(t.target.exists())
                t.target.write_text(OTHER)
                identity = t.target.stat().st_ino
            else:
                raise ValueError(point)
        finally:
            (t.base / "resume").touch()
        result = receive(t, c)
    t.assertTrue(result.get("isError"), "unverified publication accepted")
    t.assertEqual(t.target.stat().st_ino, identity)
    t.assertEqual(read(t.target), lab.BEFORE if point == "write" else OTHER)
    t.assertFalse(records(t.project))
    entry, = logs(t.project)
    t.assertEqual(entry["files_written"], [])
    t.assertNotEqual(entry["status"], "allowed")
    if point == "publish":
        extracted(t, 0, lab.BEFORE, complete=False)
    return {"barrier": point, "refused": True, "independent_inode_preserved": True}


def refuse(t, cause):
    start(t)
    if cause == "cross_device":
        volume = tempfile.TemporaryDirectory(dir="/tmp")
        t.addCleanup(volume.cleanup)
        t.assertNotEqual(Path(volume.name).stat().st_dev, t.project.stat().st_dev)
        t.env["LAB_OTHER_FS"] = volume.name
    store = t.base / "retained"
    with t.ordinary() as c:
        if cause == "capacity":
            for i in range(8):
                _, error = c.call_tool(WRITE, dict(PROPOSAL, content=f"change {i}\n"))
                t.assertFalse(error)
            t.assertEqual(len(records(t.project)), 8)
        elif cause == "permissions":
            store.mkdir(mode=0o700)
            store.chmod(0o755)
        elif cause == "xattr":
            os.setxattr(t.target, "user.recovery", b"must remain")
        elif cause == "linked":
            os.link(t.target, t.base / "also")
        elif cause == "readonly":
            t.target.chmod(0o400)
        elif cause == "cross_device":
            t.assertEqual(t.env["LAB_OTHER_FS"], volume.name)
        elif cause == "linked_store":
            other = tempfile.TemporaryDirectory(dir="/tmp")
            t.addCleanup(other.cleanup)
            remote = Path(other.name)
            t.assertNotEqual(remote.stat().st_dev, t.project.stat().st_dev)
            store.symlink_to(remote, target_is_directory=True)
        else:
            raise ValueError(cause)
        (t.base / "fallback").touch()
        before = t.target.stat(), t.target.read_bytes(), records(t.project)
        _, error = c.call_tool(WRITE, PROPOSAL)
        t.assertTrue(error, "unsafe write accepted")
    original, data, journal = before
    t.assertEqual((t.target.stat().st_ino, t.target.stat().st_mode), (original.st_ino, original.st_mode))
    t.assertEqual(t.target.read_bytes(), data)
    t.assertEqual(records(t.project), journal)
    t.assertEqual(logs(t.project)[-1]["files_written"], [])
    if cause == "linked_store":
        t.assertEqual(list(remote.iterdir()), [])
    if cause == "cross_device":
        t.assertEqual(list((Path(volume.name) / "retained").iterdir()), [])
    if cause == "xattr":
        t.assertEqual(os.getxattr(t.target, "user.recovery"), b"must remain")
    return {"cause": cause, "refused": True, "unchanged": True}


def permissions(t, mode):
    start(t)
    (t.base / "force-mode").touch()
    t.target.chmod(mode)
    with t.ordinary() as c:
        t.assertFalse(c.call_tool(WRITE, PROPOSAL)[1])
        saved = t.base / "retained/0/old"
        t.assertEqual(t.target.stat().st_mode & 0o7777, mode)
        t.assertEqual(saved.stat().st_mode & 0o7777, mode)
        t.assertEqual(read(saved), lab.BEFORE)
        t.assertEqual(read(t.target), lab.AFTER)
        t.assertTrue(c.call_tool("view_file", {"file_path": str(saved)})[1])
        t.assertTrue(c.call_tool("view_file", {"file_path": "../retained/0/old"})[1])
    extracted(t, 0, lab.BEFORE)
    return {"mode": oct(mode), "unchanged": True, "mcp_private_read_refused": True}


def substitution(t, kind):
    start(t)
    with t.ordinary() as c:
        t.assertFalse(c.call_tool(WRITE, PROPOSAL)[1])
    saved = t.base / "retained/0/old"
    decoy = t.base / "other"
    decoy.write_text(OTHER)
    if kind == "identity":
        decoy.replace(saved)
    elif kind == "symlink":
        saved.rename(t.base / "held")
        saved.symlink_to(decoy)
    elif kind == "destination":
        (t.base / "exports").mkdir(mode=0o700)
        (t.base / "exports/0.txt").symlink_to(decoy)
    elif kind == "grow":
        with saved.open("ab") as writer:
            writer.truncate(1024 * 1024 + 1)
    else:
        raise ValueError(kind)
    proc = rescue(t, 0)
    t.assertEqual(proc.returncode, 1)
    t.assertIn("Extraction refused", proc.stderr)
    t.assertEqual(read(t.target), lab.AFTER)
    if kind == "destination":
        t.assertEqual(read(decoy), OTHER)
    else:
        t.assertFalse((t.base / "exports/0.txt").exists())
    return {"substitution": kind, "refused": True}


def old_handle(t, route):
    row = run(t, route, "after-handle")
    t.assertTrue(row["writer_linked"], "old handle detached")
    return {"route": route, "linked": True}


if __name__ == "__main__":
    rows = []
    failures = []
    for fn, cases in [(race, ["write", "publish"]), (refuse, ["capacity", "permissions", "xattr",
                       "linked", "readonly", "linked_store", "cross_device"]), (permissions, [0o600, 0o640, 0o644, 0o755]),
                      (interrupted, ["detached", "installed"]),
                      (substitution, ["identity", "symlink", "destination", "grow"]),
                      (old_handle, ROUTES)]:
        for arg in cases:
            try:
                rows.append(exercise(fn, arg))
            except AssertionError as exc:
                failures.append(dict(test=fn.__name__, case=arg, assertion=str(exc)[:180]))
    print(json.dumps(dict(binary=lab.digest(lab.BINARY), passed=rows, failed=failures), indent=2))
    if failures:
        raise AssertionError(f"{len(failures)} failed checks")
