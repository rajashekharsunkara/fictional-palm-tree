"""Use an instrumented writer, real kernel waits and an uninstrumented peer."""

import json
import os
from pathlib import Path
import signal

from scenarios import w, write, connect, kill, run, snapshot, outside


def stopped(pid):
    child, status = os.waitpid(pid, os.WUNTRACED | os.WNOHANG)
    if child and not os.WIFSTOPPED(status):
        raise RuntimeError("writer exited before the selected boundary")
    return child == pid and os.WSTOPSIG(status) == signal.SIGSTOP


def blocked(owner, waiter, head):
    # The kernel reports waiters immediately following their holder.
    holder = None
    inode = f":{head.stat().st_ino}"
    for row in Path("/proc/locks").read_text().splitlines():
        parts = row.split()
        if parts[1] != "->":
            holder = parts
        elif (
            holder
            and holder[1] == "FLOCK"
            and holder[4] == str(owner)
            and holder[5].endswith(inode)
            and parts[5] == str(waiter)
            and parts[6] == holder[5]
            and parts[2] == "FLOCK"
        ):
            return True
    return False


def exercise(t, case):
    phase, edge = case.split("/")
    w.start(t)
    with connect(t) as c:
        t.assertFalse(write(c, "seed.txt", "seed\n")[1])
    folder = t.project / ".code-companion"
    history = folder / "operations.json"
    head = outside(t)
    t.assertTrue(head.is_file())
    with connect(t) as peer:
        env = dict(t.env, CC53_STOP=edge)
        with w.lab.StdioMcpClient(Path(os.environ["PROBE"]), t.project, env) as c:
            w.send(c, "write_file", dict(file_path=t.target.name, content=w.lab.AFTER))
            proc = c._proc
            try:
                w.until(lambda: stopped(proc.pid))
                if phase == "finish":
                    os.kill(proc.pid, signal.SIGCONT)
                    w.until(lambda: stopped(proc.pid))
                t.assertEqual(
                    t.target.read_text(),
                    w.lab.AFTER if phase == "finish" else w.lab.BEFORE,
                )
                t.assertEqual(len(w.records(t.project)), 2 if phase == "finish" else 1)
                t.assertEqual(
                    len([r for r in w.logs(t.project) if r["tool"] == "write_file"]),
                    2 if phase == "finish" else 1,
                )
                w.send(peer, "write_file", dict(file_path="peer.txt", content="peer\n"))
                w.until(lambda: blocked(proc.pid, peer._proc.pid, head))
                t.assertFalse((t.project / "peer.txt").exists())
            finally:
                if proc.poll() is None:
                    kill(c)
            t.assertIsNone(c._lines.get(timeout=5))
        reply = json.loads(peer._lines.get(timeout=10))
        t.assertEqual(reply["id"], w.REQUEST)
        result = reply["result"]
        refused = bool(result.get("isError"))
        mismatch = edge in ("directory", "local")
        t.assertEqual(refused, mismatch)
        if refused:
            t.assertIn("unavailable", result["content"][0]["text"])
        else:
            t.assertEqual((t.project / "peer.txt").read_text(), "peer\n")
    t.target.write_text("later independent save\n")
    snap = snapshot(t.target)
    disk = history.read_bytes()
    for _ in range(2):
        with connect(t) as reopened:
            t.assertFalse(
                reopened.call_tool("view_file", dict(file_path=t.target.name))[1]
            )
            if mismatch:
                _, err = write(reopened, "retry.txt", "unwanted\n")
                t.assertTrue(err)
                t.assertFalse((t.project / "retry.txt").exists())
        t.assertEqual(snapshot(t.target), snap)
    if mismatch:
        t.assertEqual(history.read_bytes(), disk)
    else:
        rows = json.loads(history.read_text())["records"]
        chosen = [r["state"] for r in rows if r["target_paths"] == [t.target.name]]
        expected = (
            []
            if phase == "begin" and edge == "file"
            else ["completed"]
            if phase == "finish" and edge == "external"
            else ["incomplete"]
        )
        t.assertEqual(chosen, expected)
        t.assertEqual(sum(r["target_paths"] == ["peer.txt"] for r in rows), 1)
    return dict(
        lock_contention=True,
        peer_decision_correct=refused == mismatch,
        no_false_acknowledgement=True,
        independent_safe=snapshot(t.target) == snap,
        peer_effect=((t.project / "peer.txt").exists() != mismatch),
        no_replayed_write=len(
            [
                r
                for r in w.logs(t.project)
                if r["tool"] == "write_file"
                and r["files_written"]
                and r["files_written"][0]["path"] == t.target.name
            ]
        )
        == int(phase == "finish"),
    )


if __name__ == "__main__":
    run(
        [
            f"{step}/{edge}"
            for step in ("begin", "finish")
            for edge in ("file", "directory", "local", "external")
        ],
        exercise,
    )
