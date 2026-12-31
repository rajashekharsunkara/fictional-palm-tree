"""Single-workspace Linux guest witness. No client-selected path or enrollment API."""

import fcntl
import hashlib
import os
from pathlib import Path
import socket
import stat
import struct

ROOT = Path("/run/project")
SERVICE = Path("/run/cc-service")
STORE = Path("/run/cc-vault")
HEAD = STORE / "head"
PIN = Path("/run/cc-enrollment")
ADDR = str(SERVICE / "head.sock")
TEMP = STORE / "pending"
ZERO = bytes(40)


def digest(data):
    return hashlib.sha256(data).digest()


def identity():
    meta = ROOT.lstat()
    if not stat.S_ISDIR(meta.st_mode):
        raise ValueError
    return digest(
        b"cc-witness-v1\0" + struct.pack("<QQ", meta.st_dev, meta.st_ino) + bytes(ROOT)
    )


def pack(pin, head):
    return pin + head + digest(pin + head)


def read_head(pin):
    meta = HEAD.lstat()
    if (
        not stat.S_ISREG(meta.st_mode)
        or meta.st_uid != 1
        or meta.st_nlink != 1
        or meta.st_mode & 0o077
        or meta.st_size != 104
    ):
        raise ValueError
    raw = HEAD.read_bytes()
    head = raw[32:72]
    if raw != pack(pin, head) or (head[:8] == bytes(8) and head != ZERO):
        raise ValueError
    return head


def receive(peer, size):
    data = bytearray()
    while len(data) < size:
        part = peer.recv(size - len(data))
        if not part:
            raise EOFError
        data.extend(part)
    return bytes(data)


def generation(head):
    return int.from_bytes(head[:8], "big")


def enforce(name, condition):
    if not condition:
        raise ValueError(name)


def boundary(phase, seq):
    """The guest harness instruments these two durability boundaries."""


def publish(folder, pin, previous, new):
    seq = generation(previous) + 1
    if seq >= 2**64 or new == bytes(32):
        raise ValueError
    result = seq.to_bytes(8, "big") + new
    TEMP.unlink(missing_ok=True)
    with TEMP.open("xb") as f:
        f.write(pack(pin, result))
        f.flush()
        os.fsync(f)
    boundary("prepared", seq)
    enforce("binding", pin == identity() == PIN.read_bytes())
    if previous != read_head(pin):
        raise ValueError
    TEMP.replace(HEAD)
    os.fsync(folder)
    if result != read_head(pin):
        raise ValueError
    boundary("committed", seq)
    return result


def exchange(peer, folder, pin):
    peer.settimeout(5)
    _, uid, _ = struct.unpack(
        "3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )
    enforce("publisher", uid == 2)
    claimed = receive(peer, 32)
    enforce("binding", pin == claimed == identity() == PIN.read_bytes())
    current = read_head(pin)
    peer.sendall(current)
    request = receive(peer, 72)
    enforce("compare", request[:40] == current)
    peer.sendall(publish(folder, pin, current, request[40:]))


def run(ready):
    os.umask(0o077)
    folder = os.open(STORE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(folder, fcntl.LOCK_EX | fcntl.LOCK_NB)
    pin = PIN.read_bytes()
    if len(pin) != 32:
        raise ValueError
    Path(ADDR).unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(ADDR)
        # Allow untrusted connections to reach the kernel peer-identity check.
        os.chmod(ADDR, 0o666)
        listener.listen(16)
        ready(listener)
        while True:
            peer, _ = listener.accept()
            with peer:
                try:
                    exchange(peer, folder, pin)
                except (EOFError, OSError, ValueError):
                    # No acknowledgement on any incomplete or invalid exchange.
                    peer.close()
