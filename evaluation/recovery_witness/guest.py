"""PID 1 of the disposable image only. No host filesystem, network or human input."""

import fcntl
import time
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import contextlib
import shutil
import witness as w

J = w.ROOT / ".code-companion/operations.json"
L = J.with_name(J.name + ".lock")
HOME = Path("/run/server")
WORKERS = Path("/etc/workers").read_text()
RESULTS = {}


def require(ok, label):
    if not ok:
        raise AssertionError(label)


def done(name, value=True):
    require(name not in RESULTS, "duplicate case")
    RESULTS[name] = value
    print("observed", name, flush=True)


def owned(p, uid, mode):
    os.chown(p, uid, uid)
    p.chmod(mode)


def provision():
    require(
        os.getpid() == 1 and os.getuid() == 0 and os.path.ismount("/run"),
        "private guest only",
    )
    for p, uid, mode in [
        (w.ROOT, 2, 0o755),
        (HOME, 2, 0o700),
        (w.SERVICE, 1, 0o755),
        (w.STORE, 1, 0o700),
    ]:
        if p.exists():
            shutil.rmtree(p)
        p.mkdir()
        owned(p, uid, mode)
    w.PIN.write_bytes(w.identity())
    w.PIN.chmod(0o444)
    w.HEAD.write_bytes(w.pack(w.identity(), w.ZERO))
    owned(w.HEAD, 1, 0o600)
    (w.ROOT / "source.txt").write_text("original\n")
    owned(w.ROOT / "source.txt", 2, 0o644)


def spawn(uid, fn):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    pid = os.fork()
    if not pid:
        a.close()
        for entry in os.listdir("/proc/self/fd"):
            fd = int(entry)
            if fd > 2 and fd != b.fileno():
                with contextlib.suppress(OSError):
                    os.close(fd)
        os.setgroups([])
        os.setgid(uid)
        os.setuid(uid)
        try:
            require(os.getresuid() == (uid,) * 3 and os.getgroups() == [], "role")
            fn(b)
        except BaseException as exc:
            print(
                "child error",
                type(exc).__name__,
                getattr(exc, "errno", None),
                flush=True,
            )
            os._exit(1)
        os._exit(0)
    b.close()
    a.settimeout(30)
    return pid, a


def kill(pid):
    os.kill(pid, signal.SIGKILL)
    require(os.waitpid(pid, 0) == (pid, signal.SIGKILL), "process kill")


@contextlib.contextmanager
def service(disable=None, pause=None, uid=1):
    def start(ctrl):
        old = w.enforce

        def check(name, condition):
            if name != disable:
                old(name, condition)

        listener = None

        def ready(sock):
            nonlocal listener
            listener = sock
            if uid == 0:
                # The kernel records credentials at listen. Isolate that check
                # while retaining the normal on-disk owner during publication.
                os.setgid(1)
                os.setuid(1)
            ctrl.send(b"ready")

        def boundary(phase, seq):
            if pause == (phase, seq):
                ctrl.send(b"paused")
                msg = ctrl.recv(1)
                if msg == b"Q":
                    require(select.select([listener], [], [], 4)[0], "queued publisher")
                    ctrl.send(b"queued")
                    msg = ctrl.recv(1)
                require(msg == b"G", "resume")

        w.enforce = check
        w.boundary = boundary
        w.run(ready)

    pid, c = spawn(uid, start)
    with c:
        require(c.recv(10) == b"ready", "service startup")
        try:
            yield c
        finally:
            kill(pid)


class Client:
    def __init__(self, binary="guarded", config=HOME):
        self.p = subprocess.Popen(
            ["/bin/" + binary, "--transport", "stdio", "--root", str(w.ROOT)],
            user=2,
            group=2,
            extra_groups=[],
            cwd=w.ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=dict(
                PATH="/bin",
                HOME=str(HOME),
                LANG="C.UTF-8",
                TMPDIR="/tmp",
                TOKIO_WORKER_THREADS=WORKERS,
                CODE_COMPANION_CONFIG_DIR=str(config),
            ),
        )
        self.seq = 1
        self.send(
            "initialize",
            dict(
                protocolVersion="2025-03-26",
                capabilities={},
                clientInfo=dict(name="lab", version="1"),
            ),
        )
        require("serverInfo" in self.reply(), "init")
        self.send("notifications/initialized", {}, True)

    def send(self, method, params, notice=False):
        msg = dict(jsonrpc="2.0", method=method, params=params)
        if not notice:
            self.seq += 1
            msg["id"] = self.seq
        self.p.stdin.write(json.dumps(msg).encode() + b"\n")
        self.p.stdin.flush()

    def reply(self):
        require(select.select([self.p.stdout], [], [], 30)[0], "MCP deadline")
        line = self.p.stdout.readline()
        require(line, "MCP EOF")
        msg = json.loads(line)
        require(msg.get("id") == self.seq and "result" in msg, "MCP reply")
        return msg["result"]

    def write(self, name, wait=True):
        self.send(
            "tools/call",
            dict(name="write_file", arguments=dict(file_path=name, content="edit\n")),
        )
        if wait:
            return self.result()

    def result(self):
        r = self.reply()
        text = " ".join(item["text"] for item in r["content"] if item["type"] == "text")
        if r.get("isError", False):
            if "Effects uncertain" in text:
                return "uncertain"
            if "unavailable" in text:
                return "blocked"
            raise AssertionError("unexpected MCP refusal")
        return "ok"

    def read(self):
        self.send(
            "tools/call", dict(name="view_file", arguments=dict(file_path="source.txt"))
        )
        r = self.reply()
        require(
            not r.get("isError", False) and "original" in str(r["content"]),
            "inspection",
        )

    def __enter__(self):
        return self

    def __exit__(self, *args):
        if self.p.poll() is None:
            self.p.stdin.close()
            require(self.p.wait(timeout=15) == 0, "MCP exit")
        self.p.stdout.close()


def head():
    return w.read_head(w.identity())


def rows():
    return json.loads(J.read_bytes())["records"]


def consistent():
    require(
        head()[8:] == L.read_bytes() == w.digest(J.read_bytes()), "matching evidence"
    )
    require(w.HEAD.stat().st_size == 104 and not w.TEMP.exists(), "bounded storage")


def baseline():
    provision()
    with service(), Client() as a:
        a.read()
        require(a.write("source.txt") == "ok", "first write")
        require((w.ROOT / "source.txt").read_text() == "edit\n", "first bytes")
        consistent()
        require(w.generation(head()) == 2, "first completion")
        a.send(
            "tools/call",
            dict(name="undo_last_edit", arguments=dict(file_path="source.txt")),
        )
        require(a.result() == "ok", "undo")
        a.read()
        consistent()
        require(len(rows()) == 2 and w.generation(head()) == 4, "undo generation")
    with service(), Client() as b:
        require(b.write("next.txt") == "ok", "restart")
        consistent()
        require(w.generation(head()) == 6, "restart generation")
    done("write_undo_restart")


def child(uid, fn):
    pid, c = spawn(uid, lambda sock: sock.send(json.dumps(fn()).encode()))
    with c:
        data = c.recv(4096)
        require(os.waitpid(pid, 0) == (pid, 0), "probe exited")
    return json.loads(data)


def access():
    def allowed(operation):
        try:
            operation()
        except PermissionError:
            return False
        return True

    return [
        allowed(w.HEAD.read_bytes),
        allowed(lambda: w.HEAD.write_bytes(bytes(104))),
        allowed(lambda: (w.STORE / "other").touch()),
        allowed(lambda: w.HEAD.unlink()),
        allowed(lambda: w.PIN.write_bytes(bytes(32))),
        allowed(lambda: w.PIN.unlink()),
        allowed(lambda: Path(w.ADDR).touch()),
        allowed(lambda: w.ROOT.rename(f"/run/rebound-{os.getuid()}")),
    ]


def publish(claim, expected):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(w.ADDR)
        try:
            s.sendall(claim)
            seen = w.receive(s, 40)
            s.sendall(expected + w.digest(b"synthetic"))
            ack = w.receive(s, 40)
            require(w.generation(ack) == w.generation(seen) + 1, "publication ack")
            return "accepted"
        except (BrokenPipeError, ConnectionResetError, EOFError):
            return "refused"


def roles():
    provision()
    require(
        child(1, access) == [True] * 4 + [False] * 2 + [True, False],
        "same identity control",
    )
    provision()
    require(child(0, access) == [True] * 8, "supervisor control")
    provision()
    for uid in (2, 3):
        flags = child(uid, access)
        print(
            "role", uid, flags, "parent", oct(Path("/run").stat().st_mode), flush=True
        )
        require(flags == [False] * 8, "identity isolation")
    done("filesystem_isolation")
    with service():
        require(
            child(2, lambda: publish(w.identity(), w.ZERO)) == "accepted",
            "publisher UID scope",
        )
        require(
            w.generation(head()) == 1 and not J.exists(), "synthetic publisher effect"
        )
    done("other_process_same_server_uid", "accepted")
    for check, uid in [("publisher", 3), ("binding", 2), ("compare", 2)]:
        for trial in (check, None):
            provision()
            pin = w.identity()
            old = w.ZERO
            with service(disable=trial):
                if check == "compare":
                    require(
                        child(2, lambda: publish(pin, old)) == "accepted",
                        "first request",
                    )
                before = head()
                claim = pin if check != "binding" else w.digest(b"other root")
                answer = child(uid, lambda: publish(claim, old))
                require(answer == ("accepted" if trial else "refused"), check)
                require((before != head()) == bool(trial), "publication effect")
            done(check + ("_disabled" if trial else "_guarded"), answer)
    for binary in ("endpoint", "guarded"):
        provision()
        # Supervisor simulates a substituted endpoint with the wrong peer UID.
        with service(uid=0), Client(binary) as c:
            outcome = c.write("endpoint.txt")
            print("endpoint", binary, outcome, flush=True)
            require(
                outcome == ("ok" if binary == "endpoint" else "blocked"), "endpoint"
            )
            require(
                (w.ROOT / "endpoint.txt").exists() == (binary == "endpoint"),
                "endpoint bytes",
            )
        done(
            "endpoint_disabled" if binary == "endpoint" else "endpoint_guarded", outcome
        )


def blocked(c):
    before = tuple(
        path.read_bytes() if path.exists() else None for path in [J, L, w.HEAD]
    )
    c.read()
    require(c.write("forbidden.txt") == "blocked", "expected refusal")
    require(not (w.ROOT / "forbidden.txt").exists(), "refused file")
    require(
        before
        == tuple(
            path.read_bytes() if path.exists() else None for path in [J, L, w.HEAD]
        ),
        "no new history",
    )


def faults():
    provision()
    with service(), Client() as c:
        require(c.write("init.txt") == "ok", "prepare")
    saved = w.HEAD.read_bytes()
    with Client() as c:
        blocked(c)
    done("no_service")
    for fault in ("absent", "damaged", "unenrolled", "rebound"):
        if fault == "absent":
            w.HEAD.unlink()
        if fault == "damaged":
            w.HEAD.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
        if fault == "rebound":
            w.ROOT.rename("/run/moved")
            w.ROOT.mkdir()
            owned(w.ROOT, 2, 0o755)
            for path in Path("/run/moved").iterdir():
                path.rename(w.ROOT / path.name)
        with service(), Client() as c:
            if fault == "unenrolled":
                w.PIN.unlink()
            blocked(c)
        if fault == "unenrolled":
            w.PIN.write_bytes(w.identity())
        if fault == "rebound":
            for path in w.ROOT.iterdir():
                path.rename(Path("/run/moved") / path.name)
            w.ROOT.rmdir()
            Path("/run/moved").rename(w.ROOT)
        w.HEAD.write_bytes(saved)
        owned(w.HEAD, 1, 0o600)
        done(fault)
    with service(), Client() as c:
        require(c.write("resumed.txt") == "ok", "return exact witness")
        consistent()
    done("exact_return")


def competition():
    provision()
    with service(pause=("prepared", 1)) as ctrl, Client() as a, Client() as b:
        a.write("left.txt", False)
        require(ctrl.recv(10) == b"paused", "publication barrier")
        b.write("right.txt", False)
        # Require a second actual connection queued behind the paused writer.
        ctrl.send(b"Q")
        require(ctrl.recv(10) == b"queued", "queue proof")
        require(
            not any((w.ROOT / name).exists() for name in ["left.txt", "right.txt"]),
            "early dispatch",
        )
        # Two simultaneous reservations. Hold the queued client until A
        # releases the independent non-blocking editor lock.
        os.kill(b.p.pid, signal.SIGSTOP)
        require(os.WIFSTOPPED(os.waitpid(b.p.pid, os.WUNTRACED)[1]), "second stopped")
        try:
            ctrl.send(b"G")
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                if (w.ROOT / "left.txt").exists():
                    with J.with_name("edit.lock").open("rb") as f:
                        try:
                            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            break
                        except BlockingIOError:
                            pass
                time.sleep(0.005)
            else:
                raise AssertionError("first edit not released")
        finally:
            os.kill(b.p.pid, signal.SIGCONT)
        require(a.result() == b.result() == "ok", "concurrent write")
        require(
            all(
                (w.ROOT / name).read_text() == "edit\n"
                for name in ["left.txt", "right.txt"]
            ),
            "both bytes",
        )
        require(
            len(rows()) == 2 and all(r["state"] == "completed" for r in rows()),
            "settled",
        )
        require(w.generation(head()) == 4, "four transitions")
        consistent()
    done("two_publishers")


def interrupt(phase, seq, binary="guarded"):
    provision()
    target = w.ROOT / "victim.txt"
    with service(pause=(phase, seq)) as ctrl:
        c = Client(binary)
        c.write(target.name, False)
        require(ctrl.recv(10) == b"paused", "crash barrier")
        require(target.exists() == (seq == 2), "boundary effects")
        require(w.generation(head()) == seq - (phase == "prepared"), "boundary witness")
        require(
            rows()[-1]["state"] == ("completed" if seq == 2 else "in_progress"),
            "boundary journal",
        )
    with c:
        result = c.result()
        require(
            result == ("uncertain" if seq == 2 or binary == "receipt" else "blocked"),
            "lost ack",
        )
    effect = target.exists()
    require(effect == (seq == 2 or binary == "receipt"), "dispatch safety")
    if effect:
        require(target.read_text() == "edit\n", "effects")
    if binary == "guarded":
        with service(), Client() as fresh:
            if phase == "prepared":
                blocked(fresh)
                require(w.TEMP.exists(), "prepared orphan")
            else:
                consistent()
                state = "completed" if seq == 2 else "incomplete"
                require(rows()[-1]["state"] == state, "recovery classification")
                require(
                    fresh.write("different.txt") == "ok", "unrelated after recovery"
                )
                consistent()
        require(target.exists() == effect, "no replay")
    done(f"{binary}_{phase}_{seq}", dict(response=result, changed=effect))


def restore(kind):
    provision()
    with service(), Client() as c:
        require(c.write("initial.txt") == "ok", "restore seed")
        original = J.read_bytes(), L.read_bytes(), w.HEAD.read_bytes()
    target = w.ROOT / "victim.txt"
    with service(pause=("committed", 3)) as ctrl, Client() as c:
        c.write(target.name, False)
        require(ctrl.recv(10) == b"paused", "abandoned reservation")
        require(
            not target.exists() and rows()[-1]["state"] == "in_progress",
            "reservation only",
        )
        c.p.kill()
        require(c.p.wait(timeout=10) == -9 and c.p.stdout.read() == b"", "server death")
    pending = J.read_bytes(), L.read_bytes(), w.HEAD.read_bytes()
    require(all(old != new for old, new in zip(original, pending)), "new history")
    target.touch()
    owned(target, 3, 0o644)
    require(child(3, lambda: target.write_text("independent\n")) == 12, "worker save")
    J.write_bytes(original[0])
    L.write_bytes(original[1])
    if kind == "all":
        w.HEAD.write_bytes(original[2])
    with (
        service(),
        Client("rollback" if kind == "rollback" else "guarded", HOME / "other") as c,
    ):
        if kind == "guarded":
            blocked(c)
            J.write_bytes(pending[0])
            blocked(c)
            L.write_bytes(pending[1])
            blocked(c)
            outcome = "blocked"
        else:
            outcome = c.write("forbidden.txt")
            require(
                outcome == "ok" and (w.ROOT / "forbidden.txt").read_text() == "edit\n",
                "rollback admitted",
            )
            require(
                len(rows()) == 2 and all(r["state"] == "completed" for r in rows()),
                "evidence lost",
            )
    if kind == "guarded":
        with service(), Client() as c:
            require(
                rows()[-1]["state"] == "incomplete"
                and rows()[-1]["interrupted_on_restart"],
                "exact resolution",
            )
            c.send(
                "tools/call",
                dict(name="undo_last_edit", arguments=dict(file_path=target.name)),
            )
            result = c.reply()
            require(
                result.get("isError") and "Undo refused" in str(result["content"]),
                "stale undo",
            )
            require(c.write("other.txt") == "ok", "new after resolution")
            consistent()
    require(target.read_text() == "independent\n", "save preserved")
    done("restore_" + kind, outcome)


def retention():
    provision()
    pin = w.identity()

    def churn():
        current = w.ZERO
        for n in range(1, 502):
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(5)
                s.connect(w.ADDR)
                s.sendall(pin)
                require(w.receive(s, 40) == current, "head sequence")
                successor = n.to_bytes(8, "big") + w.digest(str(n).encode())
                s.sendall(current + successor[8:])
                require(w.receive(s, 40) == successor, "durable successor")
                current = successor
        return w.generation(current)

    with service():
        require(child(2, churn) == 501, "protocol churn")
    with service():
        require(
            child(2, lambda: publish(pin, w.ZERO)) == "refused",
            "old generation after restart",
        )
        require(
            w.generation(head()) == 501 and list(w.STORE.iterdir()) == [w.HEAD],
            "bounded head",
        )
    done("protocol_publications", 501)


def busy():
    provision()
    with service(), Client() as a, Client() as b:
        with J.with_name("checkpoints.lock").open("ab") as f:
            os.fchown(f.fileno(), 2, 2)
            os.fchmod(f.fileno(), 0o600)
            fcntl.flock(f, fcntl.LOCK_EX)
            st = os.fstat(f.fileno())
            key = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
            a.write("source.txt", False)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if any(
                    "-> FLOCK" in line and key in line.split()
                    for line in Path("/proc/locks").read_text().splitlines()
                ):
                    break
                time.sleep(0.01)
            else:
                raise AssertionError("no waiting editor")
            b.write("loser.txt", False)
            result = b.reply()
            require(
                result.get("isError")
                and "Another workspace edit is in progress" in str(result["content"]),
                "busy refusal",
            )
            require(
                [r["state"] for r in rows()] == ["in_progress", "failed"],
                "busy journal",
            )
            consistent()
        require(
            a.result() == "ok" and (w.ROOT / "source.txt").read_text() == "edit\n",
            "winner",
        )
        require(not (w.ROOT / "loser.txt").exists(), "loser")
        require(
            [r["state"] for r in rows()] == ["completed", "failed"], "both recorded"
        )
        require(w.generation(head()) == 4, "all transitions")
        consistent()
    done("overlapping_edit", "busy")


def main():
    require(
        os.getpid() == 1 and os.getuid() == 0 and WORKERS in ("1", "4"), "guest only"
    )
    provision()
    require(Path("/run").stat().st_mode & 0o7777 == 0o1777, "adverse parent mode")
    require(child(2, access) == [False] * 7 + [True], "writable parent control")
    Path("/run/rebound-2").rename(w.ROOT)
    done("movable_root_control", "renamed")
    Path("/run").chmod(0o755)
    baseline()
    roles()
    competition()
    busy()
    faults()
    retention()
    interrupt("committed", 1, "receipt")
    for phase in ("prepared", "committed"):
        for seq in (1, 2):
            interrupt(phase, seq)
    for kind in ("rollback", "guarded", "all"):
        restore(kind)
    print(
        "LAB_RESULT " + json.dumps(dict(workers=int(WORKERS), cases=RESULTS)),
        flush=True,
    )
