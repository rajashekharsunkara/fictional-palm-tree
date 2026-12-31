"""Guest PID 1 only. Exercise the real Round 54 storage candidate over stdio."""

import contextlib
import fcntl
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import time
import types

import authority as a
import prior as g
import witness as w
from prior import done, require

registration = None
original_provision = g.provision


def provision():
    a.choose(1)
    original_provision()
    a.choose(0)
    original_provision()


def spawn(uid, target, keep):
    pid = os.fork()
    if not pid:
        for name in os.listdir("/proc/self/fd"):
            fd = int(name)
            if fd > 2 and fd not in keep:
                with contextlib.suppress(OSError):
                    os.close(fd)
        os.setgroups([])
        os.setgid(uid)
        os.setuid(uid)
        target()
        os._exit(0)
    return pid


@contextlib.contextmanager
def service(disable=None, pause=None):
    global registration
    registration, control = socket.socketpair(type=socket.SOCK_SEQPACKET)
    left, right = socket.socketpair(type=socket.SOCK_SEQPACKET)
    parent, ready = socket.socketpair(type=socket.SOCK_SEQPACKET)
    registration.settimeout(10)
    parent.settimeout(30)
    with registration, control, left, right, parent, ready:
        supervisor = spawn(
            0,
            lambda: a.supervise(control, left, disable),
            [control.fileno(), left.fileno()],
        )
        witness = spawn(
            1,
            lambda: a.serve(ready, right, disable, pause),
            [ready.fileno(), right.fileno()],
        )
        control.close()
        ready.close()
        left.close()
        right.close()
        try:
            require(registration.recv(16) == parent.recv(16) == b"ready", "startup")
            yield parent
        finally:
            # Stop monitor first so service EOF cannot race its shutdown.
            g.kill(supervisor)
            g.kill(witness)


def register(pid, index):
    registration.send(struct.pack("ii", pid, index))
    require(registration.recv(16) == b"registered", "enrollment")


def launch(args, **kwargs):
    # Trusted fixed bootstrap waits for PID 1 before exec. No new PID.
    index = a.ROOTS.index(Path(args[-1]))
    script = 'IFS= read -r launch && test "$launch" = go && exec "$@"'
    p = subprocess.Popen(["/bin/sh", "-c", script, "launch", *args], **kwargs)
    if registration.fileno() >= 0:
        register(p.pid, index)  # The no-service fixture has no monitor.
    p.stdin.write(b"go\n")
    p.stdin.flush()
    return p


def client(index):
    a.choose(index)
    try:
        return g.Client(config=g.HOME / str(index))
    finally:
        a.choose(0)


def probe(fn, index=0):
    def worker(sock):
        require(sock.recv(1) == b"G", "release")
        sock.send(json.dumps(fn()).encode())

    pid, sock = g.spawn(2, worker)
    with sock:
        register(pid, index)
        sock.send(b"G")
        data = sock.recv(1024)
        require(os.waitpid(pid, 0) == (pid, 0), "probe exited")
        return json.loads(data)


def inherited():
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(5)
        peer.connect(w.ADDR)
        peer.sendall(w.identity())
        require(w.receive(peer, 40) == w.ZERO, "first frame")
        peer.sendall(w.ZERO[:10])
        pid = os.fork()
        if not pid:
            try:
                peer.sendall(w.ZERO[10:] + w.digest(b"child"))
                ack = w.receive(peer, 40)
                os._exit(0 if ack == (1).to_bytes(8, "big") + w.digest(b"child") else 2)
            except (EOFError, BrokenPipeError, ConnectionResetError):
                os._exit(1)
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        require(code in (0, 1), "child reply")
        return "accepted" if code == 0 else "refused"


def roles():
    for guard in ("member", "root", "sender"):
        for fault in (guard, None):
            provision()
            with service(fault):
                if guard == "member":
                    answer = g.child(2, lambda: g.publish(w.identity(), w.ZERO))
                elif guard == "root":
                    a.choose(1)
                    answer = probe(lambda: g.publish(w.identity(), w.ZERO))
                else:
                    answer = probe(inherited)
                require(answer == ("accepted" if fault else "refused"), guard)
                require(w.generation(g.head()) == int(bool(fault)), "actual head")
                a.choose(0)
                if guard == "root":
                    require(g.head() == w.ZERO, "other root")
            done(guard + ("_disabled" if fault else "_guarded"), answer)
    provision()
    with service():
        require(
            probe(lambda: g.publish(w.digest(b"unknown"), w.ZERO)) == "refused",
            "unknown",
        )
        require(
            g.child(3, lambda: g.publish(w.identity(), w.ZERO)) == "refused", "UID3"
        )
        require(g.head() == w.ZERO, "no changes")
    done("unknown_and_worker")


def stale():
    for fault in ("recheck", None):
        provision()
        with service(fault, ("prepared", 1)) as barrier:

            def send(sock):
                require(sock.recv(1) == b"G", "release")
                g.publish(w.identity(), w.ZERO)

            pid, sock = g.spawn(2, send)
            with sock:
                register(pid, 0)
                sock.send(b"G")
                require(barrier.recv(16) == b"paused", "prepared")
                g.kill(pid)
                next_pid, other = g.spawn(2, send)
                with other:
                    register(next_pid, 0)
                    barrier.send(b"G")
                    # A queued request on the other root proves the first exchange ended.
                    a.choose(1)
                    require(
                        probe(lambda: g.publish(w.identity(), w.ZERO), 1) == "accepted",
                        "second",
                    )
                    a.choose(0)
                    require(w.generation(g.head()) == int(bool(fault)), "stale effect")
                    g.kill(next_pid)
        done("recheck_disabled" if fault else "recheck_guarded", w.generation(g.head()))


def parallel():
    provision()
    with service(), client(0) as first, client(1) as second:
        for c in (first, second):
            c.write("source.txt", False)
        for i, c in enumerate((first, second)):
            require(c.result() == "ok", "parallel write")
            a.choose(i)
            require((w.ROOT / "source.txt").read_bytes() == b"edit\n", "changed")
            journal = w.ROOT / ".code-companion/operations.json"
            require(
                w.generation(g.head()) == 2
                and g.head()[8:]
                == w.digest(journal.read_bytes())
                == journal.with_suffix(".json.lock").read_bytes(),
                "parallel head",
            )
        saved = g.head()
        a.choose(0)
        first.send(
            "tools/call",
            dict(name="undo_last_edit", arguments=dict(file_path="source.txt")),
        )
        require(first.result() == "ok" and w.generation(g.head()) == 4, "first undo")
        first.read()
        g.consistent()
        a.choose(1)
        require(
            g.head() == saved and (w.ROOT / "source.txt").read_bytes() == b"edit\n",
            "independence",
        )
        second.send(
            "tools/call",
            dict(name="undo_last_edit", arguments=dict(file_path="source.txt")),
        )
        require(second.result() == "ok" and w.generation(g.head()) == 4, "second undo")
        second.read()
        require(
            g.head()[8:]
            == w.digest((w.ROOT / ".code-companion/operations.json").read_bytes()),
            "undo history",
        )
        a.choose(0)
    done("parallel_roots")


def lock_case(fault):
    provision()
    with service(fault):
        with g.Client() as seed:
            require(seed.write("source.txt") == "ok", "seed")
        with g.Client() as owner, g.J.with_name("checkpoints.lock").open("ab") as gate:
            fcntl.flock(gate, fcntl.LOCK_EX)
            owner.send(
                "tools/call",
                dict(name="undo_last_edit", arguments=dict(file_path="source.txt")),
            )
            meta = os.fstat(gate.fileno())
            key = (
                f"{os.major(meta.st_dev):02x}:{os.minor(meta.st_dev):02x}:{meta.st_ino}"
            )
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if any(
                    "-> FLOCK" in line and key in line.split()
                    for line in Path("/proc/locks").read_text().splitlines()
                ):
                    break
                time.sleep(0.01)
            else:
                raise AssertionError("no waiting undo")
            row = g.rows()[-1]
            require(
                row["state"] == "in_progress" and row["tool"] == "undo_last_edit",
                "live undo",
            )
            path = g.J.parent / "op_sessions" / (row["session_id"] + ".lock")
            old = path.with_suffix(".held")
            path.rename(old)
            path.touch()
            g.owned(path, 2, 0o600)
            with old.open("rb") as original, path.open("rb") as replacement:
                fcntl.flock(replacement, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(replacement, fcntl.LOCK_UN)
                try:
                    fcntl.flock(original, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    raise AssertionError("original unlocked")
                with g.Client() as peer:
                    current = g.rows()[-1]
                    require(
                        owner.p.poll() is None
                        and current["operation_id"] == row["operation_id"],
                        "same owner",
                    )
                    require(
                        current["state"] == ("incomplete" if fault else "in_progress"),
                        "classification",
                    )
                    require(
                        current["interrupted_on_restart"] == bool(fault),
                        "interrupted flag",
                    )
                    if not fault:
                        require(
                            peer.write("forbidden.txt") == "blocked"
                            and not (w.ROOT / "forbidden.txt").exists(),
                            "unknown",
                        )
                old.replace(path)
            fcntl.flock(gate, fcntl.LOCK_UN)
            reply = owner.reply()
            require((w.ROOT / "source.txt").read_text() == "original\n", "undo bytes")
            if not fault:
                require(
                    not reply.get("isError") and g.rows()[-1]["state"] == "completed",
                    "completed",
                )
                g.consistent()
            done(
                "lock_disabled" if fault else "lock_guarded",
                dict(
                    during=current["state"],
                    after=g.rows()[-1]["state"],
                    error=bool(reply.get("isError")),
                ),
            )


def main():
    require(
        os.getpid() == 1
        and os.getuid() == 0
        and os.path.ismount("/run")
        and g.WORKERS in ("1", "4"),
        "guest only",
    )
    Path("/run").chmod(0o755)
    g.provision = provision
    g.service = service
    g.subprocess = types.SimpleNamespace(
        Popen=launch, PIPE=subprocess.PIPE, DEVNULL=subprocess.DEVNULL
    )
    roles()
    stale()
    parallel()
    g.baseline()
    for fault in ("lock", None):
        lock_case(fault)
    g.competition()
    g.busy()
    g.faults()
    g.interrupt("committed", 1, "receipt")
    for phase in ("prepared", "committed"):
        for seq in (1, 2):
            g.interrupt(phase, seq)
    for kind in ("rollback", "guarded", "all"):
        g.restore(kind)
    print(
        "LAB_RESULT " + json.dumps(dict(workers=int(g.WORKERS), cases=g.RESULTS)),
        flush=True,
    )
