"""Standalone observer daemon speaking newline-delimited JSON over a private AF_UNIX socket.

Used to exercise real process death (SIGKILL), restart (in-memory pending requests lost),
real socket hangup/connection loss, and optional Bubblewrap process isolation.
"""

import json
import os
import select
import signal
import socket
import sys
from pathlib import Path

from observer import EnrollmentStore, ObserverSession


def handle_conn(conn, session, state_dir):
    buf = b""
    while b"\n" not in buf:
        r, _, _ = select.select([conn], [], [], 10.0)
        if not r:
            return
        chunk = conn.recv(65536)
        if not chunk:
            return
        buf += chunk
    line, _ = buf.split(b"\n", 1)
    msg = json.loads(line.decode("utf-8"))
    cmd = msg.get("cmd")
    if cmd == "ping":
        reply = {"ok": True, "pid": os.getpid(), "pending_count": len(session.pending)}
    elif cmd == "create":
        req = session.create_request(
            msg["ctx"],
            msg["reviewer_id"],
            msg["goal_text"],
            ttl_seconds=float(msg.get("ttl_seconds", 60.0)),
        )
        req.rendered_screen_verified = bool(msg.get("rendered_screen_verified", True))
        req.rendered_screen_sha256 = msg.get("rendered_screen_sha256")
        reply = {"ok": True, "payload": req.bound_payload("display"), "request_id": req.request_id}
    elif cmd == "submit":
        # Check live peer socket before committing if requested.
        channel_alive = True
        if msg.get("check_peer", False):
            poll = select.poll()
            poll.register(conn.fileno(), select.POLLHUP | select.POLLERR | select.POLLRDHUP | select.POLLIN)
            events = dict(poll.poll(int(msg.get("settle_ms", 150))))
            ev = events.get(conn.fileno(), 0)
            if ev & (select.POLLHUP | select.POLLERR | select.POLLRDHUP):
                channel_alive = False
            elif ev & select.POLLIN:
                peek = conn.recv(1, socket.MSG_PEEK)
                if peek == b"":
                    channel_alive = False
        rec = session.submit_decision(
            msg["request_id"],
            msg["signed_envelope"],
            current_checker=lambda: msg["fresh_ctx"],
            channel_alive=channel_alive,
            faults=msg.get("faults", ()),
        )
        out_path = state_dir / "last_record.json"
        out_path.write_text(json.dumps(rec, sort_keys=True, indent=1) + "\n", encoding="utf-8")
        os.chmod(out_path, 0o600)
        reply = {"ok": True, "record": rec}
    elif cmd == "shutdown":
        reply = {"ok": True, "stopping": True}
        conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
        raise SystemExit(0)
    else:
        reply = {"ok": False, "error": "unknown_cmd"}
    try:
        conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
    except OSError:
        pass


def main():
    sock_path = Path(sys.argv[1])
    enrollment_dir = Path(sys.argv[2])
    state_dir = Path(sys.argv[3])
    isolated = sys.argv[4] == "1" if len(sys.argv) > 4 else False
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()
    store = EnrollmentStore(enrollment_dir)
    session = ObserverSession(store, isolated_process=isolated)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    os.chmod(sock_path, 0o600)
    srv.listen(8)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    # Signal readiness on stdout.
    sys.stdout.write(json.dumps({"ready": True, "pid": os.getpid()}) + "\n")
    sys.stdout.flush()
    try:
        while True:
            conn, _ = srv.accept()
            with conn:
                handle_conn(conn, session, state_dir)
    finally:
        srv.close()
        if sock_path.exists():
            sock_path.unlink()


if __name__ == "__main__":
    main()
