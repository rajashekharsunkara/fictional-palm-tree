"""Disposable guest only. No production entry point and no real keys or owners."""

from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
from identity import child, require, peer, BROKER, REVIEWER, WORKER
from checks import APP, key, cert, description, b64
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec
import cbor2
import verifier as v
from live_request import Live, active

DB = Path("broker/slots")
LOG = Path("reviewer/slots")


def open_store(path):
    # Never recreate missing state during normal use.
    return sqlite3.connect(f"file:{path}?mode=rw", uri=True, isolation_level=None)


def issue(code):
    with closing(open_store(DB)) as db:
        db.execute(
            "INSERT INTO slots VALUES(?, NULL, 'open', ?)",
            (code, v.now() + 600_000_000_000),
        )


def witness(code, pin, op):
    with closing(open_store(LOG)) as db:
        if op == "remember":
            db.execute("INSERT INTO slots VALUES(?, ?, 'paired', 0)", (code, pin))
            return "paired"
        return db.execute(
            "UPDATE slots SET state=? WHERE code=? AND pin=? AND state='paired'",
            (op, code, pin),
        ).rowcount


def decide(conn, msg, trust, fault, after_verified):
    # This test deliberately separates the credential from the claimed role in JSON.
    if peer(conn) != REVIEWER and fault != "peer":
        return "wrong-account"
    code = msg["code"]
    with closing(open_store(DB)) as db:
        row = db.execute(
            "SELECT pin,state,expires FROM slots WHERE code=?", (code,)
        ).fetchone()
        if not row:
            return "unknown"
        pin, state, deadline = row
        if v.now() >= deadline:
            return "expired"
        if msg["op"] == "pair":
            allowed = ("open", "paired") if fault == "rebind" else ("open", "open")
            count = db.execute(
                "UPDATE slots SET pin=?,state='paired' WHERE code=? AND state IN (?,?)",
                (msg["pin"], code, *allowed),
            ).rowcount
            return "paired" if count else "already-bound"
        if msg["op"] == "revoke":
            count = db.execute(
                "UPDATE slots SET state='revoked' WHERE code=? AND state='paired'",
                (code,),
            ).rowcount
            return "revoked" if count else "closed"
        if msg["op"] != "answer" or state != "paired":
            return "closed"
        try:
            selected = msg["pin"] if fault == "response-pin" else pin
            answer = v.validate(
                msg["packet"].encode(),
                trust,
                APP,
                code.encode(),
                bytes.fromhex(selected),
            )
        except v.Refused as exc:
            return str(exc)
        if after_verified:
            after_verified()
        # This is the only transition that releases a result. Re-read after certificate checks.
        expected = ("paired", "revoked") if fault == "race" else ("paired", "paired")
        count = db.execute(
            "UPDATE slots SET state='spent' WHERE code=? AND state IN (?,?) AND pin=? AND expires>?",
            (code, *expected, pin, v.now()),
        ).rowcount
        if count != 1:
            return "closed"
        return "provisional" if answer == "preserve" else "declined"


def invoke(message, trust, caller=REVIEWER, endpoint=BROKER, fault=None, during=None):
    """One new broker process and one caller per exchange, including after a restart."""
    addr = f"endpoint-{endpoint}/" + secrets.token_hex(8)
    ready_r, ready_w = os.pipe()
    result_r, result_w = os.pipe()
    pause_r, pause_w = os.pipe()
    resume_r, resume_w = os.pipe()

    def pause():
        os.write(pause_w, b"!")
        require(os.read(resume_r, 1) == b"!", "barrier")

    def serve():
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
            listener.bind(addr)
            os.chmod(addr, 0o666)
            listener.listen(1)
            listener.settimeout(5)
            os.write(ready_w, b"!")
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(5)
                raw = conn.recv(v.LIMIT + 1)
                if endpoint != BROKER:
                    reply = "delivered" if raw else "wrong-verifier"
                else:
                    require(0 < len(raw) <= v.LIMIT, "packet")
                    try:
                        reply = decide(
                            conn,
                            json.loads(raw),
                            trust,
                            fault,
                            pause if during else None,
                        )
                    except sqlite3.Error:
                        reply = "state-unavailable"
                if raw:
                    conn.sendall(reply.encode())
                os.write(result_w, reply.encode())
            os.unlink(addr)

    def client():
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as sock:
            sock.settimeout(5)
            sock.connect(addr)
            if peer(sock) == BROKER or fault == "endpoint":
                sock.sendall(json.dumps(message).encode())
                require(sock.recv(128), "no answer")

    descriptors = [
        ready_r,
        ready_w,
        result_r,
        result_w,
        pause_r,
        pause_w,
        resume_r,
        resume_w,
    ]
    pid = child(endpoint, serve)

    def close(fd):
        os.close(fd)
        descriptors.remove(fd)

    close(ready_w)
    close(pause_w)
    close(result_w)
    close(resume_r)
    require(os.read(ready_r, 1) == b"!", "start")
    cid = child(caller, client)
    if during:
        require(os.read(pause_r, 1) == b"!", "verification did not reach barrier")
        during()
        os.write(resume_w, b"!")
    answer = os.read(result_r, 128).decode()
    for fd in descriptors:
        os.close(fd)
    require(
        os.waitpid(pid, 0)[1] == 0 and os.waitpid(cid, 0)[1] == 0, "exchange failed"
    )
    return answer


def phone(ca, root, code, choice):
    # Use one issuer with two separately generated phone keys. No device data.
    private = key()
    leaf = cert(private.public_key(), ca, root, description(code, ""))
    message = cbor2.dumps({"prompt": v.statement(code, choice), "extra": code})
    signed = private.sign(message, ec.ECDSA(hashes.SHA256()))
    chain = [b64(c.public_bytes(serialization.Encoding.DER)) for c in (leaf, root)]
    return json.dumps(
        dict(chain=chain, message=b64(message), signature=b64(signed))
    ), v.fingerprint(private.public_key())


def run(under):
    require(os.getpid() == 1, "guest only")
    for path, uid in ((DB, BROKER), (LOG, REVIEWER)):
        path.parent.mkdir(mode=0o700)
        os.chown(path.parent, uid, uid)
        # Bootstrap only. DDL is performed under each independent identity.
        under(uid, lambda: bootstrap(path))
    rows = []

    def test(name, fn, bad, good):
        disabled = fn(True)
        require(
            disabled == bad and bad != good, (name, "insensitive control", disabled)
        )
        actual = fn(False)
        require(actual == good, (name, actual))
        rows.append(dict(case=name, disabled=disabled, actual=actual))

    def scenario(kind, disabled, choice="preserve", live=None):
        code = live.code if live else secrets.token_hex(16)
        ca = key()
        root = cert(ca.public_key(), ca)
        packet, pin = phone(ca, root, code.encode(), choice)
        other, second = phone(ca, root, code.encode(), "preserve")
        roots = ([root], set())
        require(pin != second, "distinct keys")
        require(
            v.validate(packet.encode(), roots, APP, code.encode(), pin) == choice,
            "first phone",
        )
        require(
            v.validate(other.encode(), roots, APP, code.encode(), second) == "preserve",
            "second phone",
        )
        under(BROKER, lambda: issue(code))

        def msg(op, p=pin, data=packet):
            return dict(
                op=op,
                code=code,
                pin=p.hex(),
                packet=data,
                claimed_role="reviewer",
            )

        def call(op, **kw):
            return invoke(msg(op), roots, **kw)

        if kind == "worker-pair":
            return call("pair", caller=WORKER, fault="peer" if disabled else None)
        require(call("pair") == "paired", "pair")
        under(REVIEWER, lambda: witness(code, pin.hex(), "remember"))
        if live:
            require(live.call("pair", code, pin.hex()) == "paired", "live pairing")
            before_db = DB.read_bytes()
            before_log = LOG.read_bytes()
            expected = "declined" if choice == "decline" else "provisional"

            def delivery(use, control=False):
                if not control:
                    status = use.call("finish", code, pin.hex())
                    if status != "reserved":
                        return status
                if under(REVIEWER, lambda: witness(code, pin.hex(), "closed")) != 1:
                    return "blocked-by-reviewer"
                return call("answer")

            if kind == "crash":
                live.close(kill=True)
                fresh = Live()
                try:
                    return delivery(fresh, disabled)
                finally:
                    fresh.close()
            if kind == "dropped":
                require(
                    live.call("finish", code, pin.hex()) == "reserved",
                    "reserve before loss",
                )
            elif kind == "revoked":
                require(
                    live.call("finish", code, pin.hex()) == "reserved",
                    "reserve before revoke",
                )
                require(
                    under(REVIEWER, lambda: witness(code, pin.hex(), "closed")) == 1,
                    "revoke reviewer",
                )
                require(call("revoke") == "revoked", "revoke broker")
            else:
                require(delivery(live) == expected, "first answer")
            restore(DB, before_db, BROKER)
            restore(LOG, before_log, REVIEWER)
            return delivery(live, disabled)
        if kind == "wrong-verifier":
            return call(
                "answer", endpoint=WORKER, fault="endpoint" if disabled else None
            )
        if kind in ("worker-answer", "worker-revoke"):
            return call(
                kind.split("-")[1], caller=WORKER, fault="peer" if disabled else None
            )
        if kind == "replace":
            return invoke(
                msg("pair", second, other), roots, fault="rebind" if disabled else None
            )
        if kind == "other-phone":
            return invoke(
                msg("answer", second, other),
                roots,
                fault="response-pin" if disabled else None,
            )
        if kind == "revoke-during-verification":

            def revoke():
                require(call("revoke") == "revoked", "revoke")

            return call("answer", during=revoke, fault="race" if disabled else None)
        if kind == "missing-db":
            data = DB.read_bytes()
            DB.unlink()
            try:
                if disabled:
                    restore(DB, data, BROKER)
                value = call("answer")
                require(disabled or not DB.exists(), "recreated database")
                return value
            finally:
                restore(DB, data, BROKER)
        # Copy a complete paired database, exactly as it existed before completion.
        # Only the privileged test coordinator can rewind either role's private state.
        snapshot = DB.read_bytes()
        prior_log = LOG.read_bytes()
        expected = "declined" if choice == "decline" else "provisional"
        if kind == "revoked-rollback":
            require(call("revoke") == "revoked", "cancel")
        else:
            require(call("answer") == expected, "first delivery")
        require(
            under(REVIEWER, lambda: witness(code, pin.hex(), "closed")) == 1,
            "reviewer consume",
        )
        if kind != "restart" or disabled:
            restore(DB, snapshot, BROKER)
        value = call("answer")
        if kind == "restart":
            return value
        require(value == expected, "broker rollback did not reproduce")
        if kind == "both":
            restore(LOG, prior_log, REVIEWER)
        if disabled or under(REVIEWER, lambda: witness(code, pin.hex(), "closed")) == 1:
            return value
        return "blocked-by-reviewer"

    for kind, bad, good in [
        ("worker-pair", "paired", "wrong-account"),
        ("worker-answer", "provisional", "wrong-account"),
        ("worker-revoke", "revoked", "wrong-account"),
        ("wrong-verifier", "delivered", "wrong-verifier"),
        ("replace", "paired", "already-bound"),
        ("other-phone", "provisional", "pairing"),
        ("revoke-during-verification", "provisional", "closed"),
        ("missing-db", "provisional", "state-unavailable"),
    ]:
        test(kind, lambda disabled: scenario(kind, disabled), bad, good)
    for choice, answer in (("preserve", "provisional"), ("decline", "declined")):
        test(
            choice + "-restart",
            lambda d: scenario("restart", d, choice),
            answer,
            "closed",
        )
        test(
            choice + "-rollback",
            lambda d: scenario("rollback", d, choice),
            answer,
            "blocked-by-reviewer",
        )
    test(
        "revoked-rollback",
        lambda d: scenario("revoked-rollback", d),
        "provisional",
        "blocked-by-reviewer",
    )

    def repeat(kind, choice, disabled):
        live = Live()
        try:
            return scenario(kind, disabled, choice, live)
        finally:
            if live.conn.fileno() >= 0:
                live.close()

    for choice, answer in (("preserve", "provisional"), ("decline", "declined")):
        for kind in ("rewind", "revoked", "crash", "dropped"):
            test(
                "live-" + choice + "-" + kind,
                lambda disabled: repeat(kind, choice, disabled),
                answer,
                "unknown" if kind == "crash" else "closed",
            )

    def inherited(disabled):
        live = Live()
        try:
            if disabled:
                active.remove(live.conn)

            def submit():
                try:
                    return live.call("pair", live.code, "worker")
                except OSError as exc:
                    import errno

                    require(exc.errno == errno.EBADF, "unexpected descriptor error")
                    return "closed"

            return under(WORKER, submit)
        finally:
            active.add(live.conn)
            live.close()

    test("forked-worker-handle", inherited, "paired", "closed")

    # Disposable copies only. Test read, in-place write and replacement separately.
    for source, owner in ((DB, BROKER), (LOG, REVIEWER), (Path("/registry.py"), 0)):
        folder = Path("probe-" + source.name + str(owner))
        folder.mkdir()
        path = folder / "sample"
        for action in ("read", "write", "replace"):

            def probe(exposed):
                folder.chmod(0o777 if exposed else 0o700)
                os.chown(folder, owner, owner)
                restore(path, source.read_bytes(), owner)
                path.chmod(0o666 if exposed else 0o600)

                def access():
                    try:
                        if action == "read":
                            path.read_bytes()
                        elif action == "write":
                            path.write_bytes(b"test")
                        else:
                            tmp = folder / "new"
                            tmp.write_bytes(b"test")
                            tmp.replace(path)
                        return "exposed"
                    except PermissionError:
                        return "blocked"

                return under(WORKER, access)

            test(
                (source.parent.name or "private-copy-of-source") + "-" + action,
                probe,
                "exposed",
                "blocked",
            )
    for path in (
        DB,
        LOG,
        Path("/registry.py"),
        Path("/guest.py"),
        Path("/live_request.py"),
    ):
        # Probe the actual paths too. No replacement of the live source.
        def writable(disabled):
            target = path
            if disabled:
                target = Path("writable-" + str(len(rows)))
                target.write_bytes(path.read_bytes())
                target.chmod(0o666)

            def attempt():
                try:
                    fd = os.open(target, os.O_WRONLY)
                except PermissionError:
                    return "blocked"
                os.close(fd)
                return "exposed"

            return under(WORKER, attempt)

        test("worker-open-" + str(path), writable, "exposed", "blocked")
    red = scenario("both", False)
    require(red == "provisional", "lost rollback control")
    return dict(cases=rows, database_only_both_restored=red)


def bootstrap(path):
    with closing(sqlite3.connect(path)) as conn:
        conn.execute(
            "CREATE TABLE slots(code TEXT PRIMARY KEY, pin TEXT, state TEXT, expires INTEGER)"
        )


def restore(path, data, owner):
    path.write_bytes(data)
    os.chown(path, owner, owner)
    path.chmod(0o600)
