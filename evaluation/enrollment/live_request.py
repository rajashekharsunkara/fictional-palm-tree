"""Guest-only, single-request in-memory reviewer. No restore or chosen nonce API."""

import os
import signal
import socket
from identity import REVIEWER, child, require
import secrets


# CLOEXEC alone does not protect a channel from a fork without exec.
active = set()


def drop_inherited():
    for sock in active:
        sock.close()
    active.clear()


os.register_at_fork(after_in_child=drop_inherited)


class Live:
    def __init__(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)

        def review():
            left.close()
            code = secrets.token_hex(16)
            right.sendall(code.encode())
            pending = None
            while True:
                raw = right.recv(512)
                if not raw:
                    break
                operation, request, pin = raw.decode().split()
                if request != code:
                    status = "unknown"
                elif operation == "pair" and pending is None:
                    pending = pin
                    status = "paired"
                elif operation == "finish" and pin == pending:
                    # Burn before sending. A lost reply cannot resurrect the slot.
                    pending = False
                    status = "reserved"
                else:
                    status = "closed"
                right.sendall(status.encode())
            right.close()

        self.pid = child(REVIEWER, review)
        right.close()
        self.conn = left
        active.add(left)
        self.conn.settimeout(5)
        self.code = left.recv(128).decode()
        require(len(self.code) == 32, "live startup")

    def call(self, op, code, pin):
        self.conn.sendall(f"{op} {code} {pin}".encode())
        return self.conn.recv(128).decode()

    def close(self, kill=False):
        if kill:
            os.kill(self.pid, signal.SIGKILL)
        active.remove(self.conn)
        self.conn.close()
        status = os.waitstatus_to_exitcode(os.waitpid(self.pid, 0)[1])
        require(status == (-signal.SIGKILL if kill else 0), "reviewer exit")
