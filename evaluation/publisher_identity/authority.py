"""Offline guest only. The supervisor owns registration, the witness owns storage."""

import contextlib
import fcntl
import os
from pathlib import Path
import select
import socket
import stat
import struct

import witness as w

ROOTS = (w.ROOT, Path("/run/second"))
STORES = (w.STORE, Path("/run/vault2"))
PINS = (w.PIN, Path("/run/enrollment2"))
U = socket.SOL_SOCKET


def choose(index):
    # Single-threaded service, one transaction at a time.
    w.ROOT, w.STORE, w.PIN = ROOTS[index], STORES[index], PINS[index]
    w.HEAD = w.STORE / "head"
    w.TEMP = w.STORE / "pending"


def alive(fd):
    return not select.select([fd], [], [], 0)[0]


def check_locks(pid, root, known):
    # Learn only held locks from the supervised process. Never open a path
    # supplied over the protocol. Retain the first identity until process exit.
    directory = root / ".code-companion" / "op_sessions"
    current = {}
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            path = Path(os.readlink(fd))
            if path.parent != directory:
                continue
            info = (fd.parent.parent / "fdinfo" / fd.name).read_text()
            if "FLOCK" not in info or "WRITE" not in info:
                continue
            meta = fd.stat()
            named = path.lstat()
        except FileNotFoundError:
            continue
        w.enforce(
            "identity", stat.S_ISREG(named.st_mode) and os.path.samestat(meta, named)
        )
        current[path] = (meta.st_dev, meta.st_ino)
    if not known:
        w.enforce(
            "session", len(current) <= 1 and all(p.suffix == ".lock" for p in current)
        )
        known.update(current)
    w.enforce("original", current == known)


def supervise(control, checks, disable):
    # Private channels created by guest PID 1, never inherited by the server.
    members = {}
    control.send(b"ready")
    while True:
        for channel in select.select([control, checks], [], [])[0]:
            packet = channel.recv(64)
            if not packet:
                return
            pid, index = struct.unpack("ii", packet)
            for key, (fd, _, _) in list(members.items()):
                if not alive(fd):
                    os.close(fd)
                    del members[key]
            if channel is control:
                w.enforce("registration", pid not in members and index in (0, 1))
                members[pid] = os.pidfd_open(pid), index, {}
                channel.send(b"registered")
            else:
                try:
                    if disable != "member":
                        fd, assigned, _ = members[pid]
                        w.enforce("root", assigned == index or disable == "root")
                        if disable != "lock":
                            for other, (_, slot, known) in members.items():
                                if slot == index:
                                    check_locks(other, ROOTS[index], known)
                        w.enforce("live", alive(fd))
                    channel.send(b"Y")
                except (KeyError, ValueError, OSError):
                    channel.send(b"N")


def receive(peer, size, owner, disable):
    data = bytearray()
    while len(data) < size:
        chunk, anc, flags, _ = peer.recvmsg(size - len(data), socket.CMSG_SPACE(12))
        if not chunk:
            raise EOFError
        w.enforce("ancillary", not flags and len(anc) == 1)
        level, kind, raw = anc[0]
        w.enforce("credentials", level == U and kind == socket.SCM_CREDENTIALS)
        w.enforce("sender", struct.unpack("3i", raw) == owner or disable == "sender")
        data.extend(chunk)
    return bytes(data)


def serve(ready, checks, disable, pause):
    os.umask(0o077)
    folders = []
    pins = []
    for i in range(2):
        choose(i)
        fd = os.open(w.STORE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        folders.append(fd)
        pins.append(w.PIN.read_bytes())
    w.enforce("distinct", len(set(pins)) == 2)
    Path(w.ADDR).unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.setsockopt(U, socket.SO_PASSCRED, 1)
        listener.bind(w.ADDR)
        os.chmod(w.ADDR, 0o666)
        listener.listen(16)
        ready.send(b"ready")
        while True:
            peer, _ = listener.accept()
            with peer, contextlib.suppress(EOFError, OSError, ValueError):
                peer.settimeout(5)
                owner = struct.unpack("3i", peer.getsockopt(U, socket.SO_PEERCRED, 12))
                pid, uid, gid = owner
                w.enforce("publisher", uid == gid == 2)
                pin = receive(peer, 32, owner, disable)
                index = pins.index(pin)
                choose(index)

                def authorize():
                    checks.send(struct.pack("ii", pid, index))
                    w.enforce("process", checks.recv(2) == b"Y")
                    w.enforce("pin", pin == w.identity() == w.PIN.read_bytes())

                def boundary(phase, seq):
                    if index == 0 and pause == (phase, seq):
                        ready.send(b"paused")
                        msg = ready.recv(1)
                        if msg == b"Q":
                            w.enforce("queue", select.select([listener], [], [], 4)[0])
                            ready.send(b"queued")
                            msg = ready.recv(1)
                        w.enforce("resume", msg == b"G")
                    if phase == "prepared" and disable != "recheck":
                        authorize()

                w.boundary = boundary
                authorize()
                current = w.read_head(pin)
                peer.sendall(current)
                request = receive(peer, 72, owner, disable)
                w.enforce("compare", request[:40] == current)
                peer.sendall(w.publish(folders[index], pin, current, request[40:]))
