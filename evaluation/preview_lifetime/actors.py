"""Unprivileged role servers in the offline guest. No physical input."""

import json
import os
from pathlib import Path
import signal
import socket
import sys

import protocol as p
import participant as old
from windows import window


def source(t, serve):
    initial = old.prepare(t)
    Path("target").write_text(str(t.target))

    def request(command):
        if command == "start":
            return initial
        if command == "sample":
            return old.observe(t)
        if command == "revision":
            return t.task("revise", t.id, "--revision", "1")["revision"]
        raise AssertionError("source command")

    serve(request)


def broker(serve):
    session = None
    reviewer, worker = object(), object()

    def request(command, *args):
        nonlocal session
        if command == "bind":
            scope, pair, request = args
            session = p.Preview(reviewer, worker, scope, pair)
            session.originate(reviewer, request)
        elif command == "compare":
            session.propose(worker, args[0])
        elif command == "render":
            session.show(reviewer, args[0])
        elif command == "finish":
            answer, snapshot, live, stored = args
            try:
                return session.finish(
                    reviewer, answer, lambda: snapshot, lambda: live, lambda: stored
                )
            except p.Refused as exc:
                return str(exc)
        else:
            raise AssertionError("broker command")
        return session.state

    serve(request)


def serve_actor(name, wire):
    def serve(fn):
        while True:
            data = wire.recv(32768)
            if not data:
                break
            run, step, operation, mode = json.loads(data)
            if mode == "silent":
                # The coordinator waits for this barrier, then kills us before a reply.
                wire.sendall(b"ready")
                signal.pause()
                raise AssertionError("unexpected release")
            if mode == "no-ack":
                old.require(
                    name == "reviewer"
                    and operation["scope"] == "historical"
                    and not operation["authority"],
                    "receipt",
                )
                Path("delivered").write_text(run)
                wire.sendall(b"received")
                signal.pause()
                raise AssertionError("unexpected receipt release")
            if mode == "inject":
                response = operation
            else:
                if mode == "mcp":
                    old.require(
                        name == "worker" and operation[0] == "write", "server test"
                    )
                    _, request, event, boundary = operation
                    old.require(
                        (request["before"], request["after"])
                        == (old.lab.BEFORE, old.lab.AFTER),
                        "fixture",
                    )
                    evidence = old.exercise(window, False, event, boundary)
                    result = {
                        "evidence": evidence,
                        "delivery": "unknown",
                        "proposal": request,
                    }
                else:
                    result = fn(*operation)
                    if name == "worker" and operation[0] == "write":
                        result = {"delivery": "observed", "proposal": result}
                response = [run, step, result]
            wire.sendall(p.canon(response).encode())
            if mode == "disconnect":
                wire.shutdown(socket.SHUT_WR)
                # Keep the process alive until the supervisor closes its end.
                if wire.recv(1):
                    raise AssertionError("unexpected data after disconnect")
                break

    if name == "source":
        old.exercise(lambda t: source(t, serve))
    if name == "broker":
        broker(serve)
    if name in ("reviewer", "worker"):
        old.serve = serve
        (old.review if name == "reviewer" else old.worker)()


def factory(name, uid, control):
    # Fork only from a clean, role-specific parent created before any task data.
    os.setgroups([])
    os.setresgid(uid, uid, uid)
    os.setresuid(uid, uid, uid)
    old.require(
        os.getresuid() == (uid,) * 3
        and os.getresgid() == (uid,) * 3
        and not os.getgroups(),
        "uid",
    )
    home = Path("/run") / name
    os.chdir(home)
    old.HOME = home
    os.environ["HOME"] = str(home)
    os.umask(0o077)
    while control.recv(1):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        pid = os.fork()
        if pid == 0:
            a.close()
            control.close()
            try:
                serve_actor(name, b)
                b.close()
            except BaseException:
                trace = sys.exc_info()[2]
                while trace:
                    print(
                        "role error",
                        name,
                        Path(trace.tb_frame.f_code.co_filename).name,
                        trace.tb_lineno,
                        flush=True,
                    )
                    trace = trace.tb_next
                os._exit(1)
            os._exit(0)
        b.close()
        socket.send_fds(control, [str(pid).encode()], [a.fileno()])
        a.close()
        action = control.recv(1)
        if action == b"K":
            os.kill(pid, signal.SIGKILL)
        _, status = os.waitpid(pid, 0)
        control.sendall(str(os.waitstatus_to_exitcode(status)).encode())
