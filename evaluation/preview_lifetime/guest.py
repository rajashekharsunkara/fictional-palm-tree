"""Trusted Linux guest supervisor. Keep all decisions scripted and all evidence coarse."""

import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket

import actors
import channel as ch
import protocol as p

ROOT = Path("/run")
ROLES = ("source", "reviewer", "worker", "broker")
PAIR = ROOT / "pair"
HISTORICAL = {
    "result": "unverified-preview",
    "scope": "historical",
    "current": "unknown",
    "human": "unverified",
    "authority": False,
}


def insist(ok, why):
    if not ok:
        raise AssertionError(why)


def ready(sock, mask):
    poll = select.poll()
    poll.register(sock, mask)
    events = poll.poll(30000)
    insist(events and events[0][1] & mask, "missing transport event")


def receive(sock):
    ready(sock, select.POLLIN)
    data = sock.recv(32768)
    if not data:
        raise EOFError("missing reply")
    return json.loads(data)


def payload(packet):
    return packet[2]["proposal"] if ch.STEPS[packet[1]][1] == "write" else packet[2]


def value(fn):
    try:
        return fn()
    except p.Refused as refused:
        return str(refused)


def without(guard, fn):
    # Fault only the verifier's local check in this single-threaded lab supervisor.
    def disabled(name, ok):
        if name != guard:
            p.check(name, ok)

    ch.check = disabled
    try:
        return value(fn)
    finally:
        ch.check = p.check


class Service:
    def __init__(self, name, uid):
        home = ROOT / name
        home.mkdir(mode=0o700)
        os.chown(home, uid, uid)
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.factory = os.fork()
        if not self.factory:
            a.close()
            for filename in os.listdir("/proc/self/fd"):
                fd = int(filename)
                if (
                    fd > 2
                    and fd != b.fileno()
                    and os.path.exists("/proc/self/fd/" + filename)
                ):
                    os.close(fd)
            try:
                actors.factory(name, uid, b)
            except BaseException:
                print("factory failure", name, flush=True)
                os._exit(1)
            os._exit(0)
        b.close()
        self.ctrl = a
        self.pid = None

    def start(self):
        old = self.pid
        self.ctrl.sendall(b"S")
        ready(self.ctrl, select.POLLIN)
        data, fds, _, _ = socket.recv_fds(self.ctrl, 32, 1)
        insist(len(fds) == 1 and int(data) != old, "fresh process")
        self.pid = int(data)
        self.wire = socket.socket(fileno=fds[0])
        self.killed = False

    def end(self, kill):
        self.ctrl.sendall(b"K" if kill else b"E")
        ready(self.ctrl, select.POLLIN)
        status = int(self.ctrl.recv(32))
        insist(status == (-signal.SIGKILL if kill else 0), "unexpected exit")
        self.killed = kill

    def stop(self):
        self.wire.close()
        if not self.killed:
            self.end(False)

    def close(self):
        self.stop()
        self.ctrl.close()
        insist(os.waitpid(self.factory, 0)[1] == 0, "factory exit")

    def call(self, operation, run="", step=-1, mode="ok"):
        self.wire.sendall(p.canon([run, step, operation, mode]).encode())
        ready(self.wire, select.POLLIN)
        if mode == "silent":
            insist(self.wire.recv(16) == b"ready", "wrong barrier")
            self.end(True)
            ready(self.wire, select.POLLRDHUP)
            insist(self.wire.recv(1) == b"", "reply present")
            return None
        if mode == "kill":
            self.end(True)
        if mode in ("kill", "disconnect"):
            ready(self.wire, select.POLLRDHUP)
            if mode == "disconnect":
                os.kill(self.pid, 0)
        packet = receive(self.wire)
        if mode in ("kill", "disconnect"):
            insist(self.wire.recv(1) == b"", "unread tail")
        return packet


class Rig:
    def __init__(self):
        self.roles = {name: Service(name, i) for i, name in enumerate(ROLES, 1)}
        for r in self.roles.values():
            r.start()
        self.edits = 0
        self.restarts = 0
        self.reset_pair()
        self.scope = self.source("start")

    def reset_pair(self):
        self.live = secrets.token_hex(32)
        PAIR.write_text(self.live)

    def source(self, op):
        return self.roles["source"].call([op])[2]

    def restart(self, name):
        role = self.roles[name]
        role.stop()
        role.start()
        if name == "source":
            self.scope = self.source("start")
        self.restarts += 1

    def new(self):
        return ch.Request({name: r.wire for name, r in self.roles.items()}, self.live)

    def publish(self, req):
        return req.publish(self.live, PAIR.read_text())

    def replay(self, name, step, packet):
        # A matching restored packet traverses the replacement process's new socket.
        fresh = self.new()
        role = self.roles[name]
        restored = role.call(packet, mode="inject")
        insist(restored == packet and restored[0] != fresh.id, "replay fixture")
        # Isolate the lifetime check even if a stored step counter was restored.
        fresh.next = step
        before = without("request", lambda: copy.copy(fresh).take(role.wire, restored))
        after = value(lambda: fresh.take(role.wire, restored))
        insist(
            before == payload(packet) and after == "request" and fresh.terminal,
            "restart guard",
        )

    def review(self, fault="", at=-1, change="", selection="keep-preview", stale=None):
        req = self.new()
        results = []
        for step, (name, op) in enumerate(ch.STEPS):
            role = self.roles[name]
            mode = fault if at == step else "ok"
            args = {
                "new": lambda: [self.scope, "first"],
                "bind": lambda: [self.scope, self.live, results[0]],
                "write": lambda: [results[0]],
                "compare": lambda: [results[2]],
                "show": lambda: [],
                "render": lambda: [results[4]],
                "choose": lambda: [selection],
                "sample": lambda: [],
                "finish": lambda: [results[6], results[7], self.live, PAIR.read_text()],
            }[op]()
            if mode == "mcp":
                args.extend(change)
            packet = role.call([op, *args], req.id, step, mode)
            if mode == "mcp":
                unsafe = without(
                    "delivery", lambda: copy.copy(req).take(role.wire, packet)
                )
                actual = value(lambda: req.take(role.wire, packet))
                insist(
                    unsafe == results[0] and actual == "delivery" and req.terminal,
                    "server evidence",
                )
                row = packet[2]["evidence"]
                insist(
                    row["restart_separate"] and self.source("sample") == self.scope,
                    "restart status",
                )
                return dict(
                    event=row["event"],
                    boundary=row["boundary"],
                    changed=row["changed"],
                    journal=row["journal"],
                    written=row["written"],
                    restart_separate=True,
                    disabled="forwarded",
                    actual="blocked",
                )
            if op == "write" and packet is not None:
                self.edits += 1
            if mode == "silent":
                insist(ch.disconnected(req.channels), "silent death unseen")
                insist(
                    value(lambda: self.publish(req)) == "lost" and req.terminal,
                    "silent delivery",
                )
                self.restart(name)
                return "no-reply"
            if mode in ("kill", "disconnect"):
                insist(packet[:2] == [req.id, step], "no complete pending packet")
                unsafe = without("lost", lambda: copy.copy(req).take(role.wire, packet))
                safe = value(lambda: req.take(role.wire, packet))
                insist(
                    unsafe == payload(packet) and safe == "lost" and req.terminal,
                    "lost guard",
                )
                self.restart(name)
                self.replay(name, step, packet)
                return "lost"
            if step == 0:
                first = packet
            if change == "duplicate" and step == 4:
                packet = role.call(first, mode="inject")
                bad = without(
                    "sequence", lambda: copy.copy(req).take(role.wire, packet)
                )
                insist(
                    bad == packet[2]
                    and value(lambda: req.take(role.wire, packet)) == "sequence",
                    "duplicate",
                )
                return "sequence"
            if change == "wrong-channel" and step == 0:
                wrong = self.roles["worker"]
                relayed = wrong.call(packet, mode="inject")
                bad = without(
                    "channel", lambda: copy.copy(req).take(wrong.wire, relayed)
                )
                insist(
                    bad == packet[2]
                    and value(lambda: req.take(wrong.wire, relayed)) == "channel",
                    "sender",
                )
                return "channel"
            if op == "finish":
                self.final = packet
                if stale is not None:
                    insist(
                        packet[0] != stale[0] and packet[1:] == stale[1:],
                        "different recovery context",
                    )
                    old = role.call(stale, mode="inject")
                    bad = without(
                        "request", lambda: copy.copy(req).take(role.wire, old)
                    )
                    safe = value(lambda: req.take(role.wire, old))
                    insist(
                        bad == "unverified-preview"
                        and safe == "request"
                        and req.terminal,
                        "coordinator replay",
                    )
                    return safe
            results.append(req.take(role.wire, packet))
            if op == "choose" and change == "before":
                self.mutate("replace")
            if op == "sample" and change in (
                "save",
                "replace",
                "restore-bytes",
                "revision",
            ):
                insist(results[-1] == self.scope, "wrong initial snapshot")
                self.mutate(change)
        return req

    def mutate(self, kind):
        if kind == "revision":
            insist(self.source("revision") == 2, "revision unchanged")
        else:
            target = Path((ROOT / "source/target").read_text())
            pid = os.fork()
            if not pid:
                os.setgroups([])
                os.setresgid(1, 1, 1)
                os.setresuid(1, 1, 1)
                for fd in os.listdir("/proc/self/fd"):
                    if int(fd) > 2 and os.path.exists("/proc/self/fd/" + fd):
                        os.close(int(fd))
                try:
                    insist(target.read_text() == "owner text\n", "writer baseline")
                    other = "independent save\n"
                    if kind == "replace":
                        temp = target.with_name("editor.tmp")
                        temp.write_text(other)
                        os.replace(temp, target)
                    else:
                        target.write_text(other)
                        if kind == "restore-bytes":
                            target.write_text("owner text\n")
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            insist(os.waitpid(pid, 0)[1] == 0, "external writer")
            expected = (
                "owner text\n" if kind == "restore-bytes" else "independent save\n"
            )
            insist(target.read_text() == expected, "save lost")

    def stop(self):
        for actor in self.roles.values():
            actor.close()


def interrupt(rig):
    rows = []
    for mode in ("disconnect", "kill", "silent"):
        for index, (name, point) in enumerate(ch.STEPS):
            print("interrupt", mode, point, flush=True)
            outcome = rig.review(mode, index)
            insist(
                outcome == ("no-reply" if mode == "silent" else "lost"), "missing loss"
            )
            rows.append(
                dict(
                    mode=mode,
                    point=point,
                    actor=name,
                    result=outcome,
                    queued=mode != "silent",
                    replayed_on_fresh_channel=mode != "silent",
                )
            )
        insist(rig.publish(rig.review()) == HISTORICAL, "fresh start")
    return rows


def controller_recovery(rig):
    # PID 1 retains the original live connections, but no request token from either child.
    # A real reply is saved before release. Rewind to it even after a consumed receipt.
    disk = ROOT / "delivery"
    rows = []
    for stage in ("before", "after"):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        pid = os.fork()
        if not pid:
            left.close()
            try:
                pending = rig.review()
                disk.write_text(p.canon(rig.final))
                if stage == "after":
                    insist(
                        rig.publish(pending) == HISTORICAL and pending.terminal,
                        "first consumption",
                    )
                right.sendall(b"prepared")
                signal.pause()
            except BaseException:
                os._exit(1)
            os._exit(2)
        right.close()
        ready(left, select.POLLIN)
        insist(left.recv(16) == b"prepared", "controller barrier")
        os.kill(pid, signal.SIGKILL)
        insist(
            os.waitpid(pid, 0)[1] == signal.SIGKILL and left.recv(1) == b"",
            "controller kill",
        )
        left.close()
        saved = disk.read_bytes()
        disk.write_text("closed")
        disk.write_bytes(saved)
        # Terminate both child controllers before the launcher sends another command.
        replacement = os.fork()
        if not replacement:
            try:
                verdict = rig.review(stale=json.loads(disk.read_bytes()))
                insist(verdict == "request", "stale response")
                insist(rig.publish(rig.review()) == HISTORICAL, "manual fresh request")
            except BaseException:
                os._exit(1)
            os._exit(0)
        insist(
            replacement != pid and os.waitpid(replacement, 0)[1] == 0,
            "replacement controller",
        )
        rows.append(
            dict(stage=stage, disabled="accepted", actual="request", fresh=True)
        )
    return rows


def missing_ack(rig):
    req = rig.review()
    result = rig.publish(req)
    insist(result == HISTORICAL, "first delivery")
    peer = rig.roles["reviewer"]
    peer.wire.sendall(p.canon([req.id, req.next, result, "no-ack"]).encode())
    ready(peer.wire, select.POLLIN)
    insist(
        peer.wire.recv(16) == b"received"
        and (ROOT / "reviewer/delivered").read_text() == req.id,
        "receipt barrier",
    )
    # Even before a hangup is visible, the reply must already be consumed.
    bad = without("terminal", lambda: rig.publish(copy.copy(req)))
    insist(
        bad == HISTORICAL and value(lambda: rig.publish(req)) == "terminal",
        "receipt retry",
    )
    peer.end(True)
    ready(peer.wire, select.POLLRDHUP)
    insist(peer.wire.recv(1) == b"", "unexpected acknowledgement")
    rig.restart("reviewer")
    fresh = rig.review()
    insist(
        fresh.id != req.id and rig.publish(fresh) == HISTORICAL, "recovery after loss"
    )
    return dict(
        delivered=True,
        acknowledged=False,
        disabled="duplicated",
        actual="terminal",
        fresh_request=True,
    )


def lifetime(rig):
    rows = []
    for name, guard in (
        ("cancel", "cancelled"),
        ("expiry", "expired"),
        ("stored", "record"),
        ("rotate", "pair"),
        ("rewind", "pair"),
        ("duplicate-result", "terminal"),
        ("reviewer-gone", "lost"),
        ("worker-gone", "lost"),
        ("broker-gone", "lost"),
        ("source-gone", "lost"),
    ):
        q = rig.review()
        if name == "cancel":
            q.cancelled = True
        elif name == "expiry":
            q.expiry = ch.time_ns()
        elif name == "stored":
            PAIR.write_text(secrets.token_hex(32))
        elif name in ("rotate", "rewind"):
            saved = PAIR.read_bytes()
            rig.live = secrets.token_hex(32)
            if name == "rewind":
                PAIR.write_text(rig.live)
                PAIR.write_bytes(saved)
        elif name == "duplicate-result":
            insist(rig.publish(q) == HISTORICAL, "initial receipt")
        else:
            who = name.split("-")[0]
            actor = rig.roles[who]
            actor.end(True)
            ready(actor.wire, select.POLLRDHUP)
        bad = without(guard, lambda: rig.publish(copy.copy(q)))
        good = value(lambda: rig.publish(q))
        insist(bad == HISTORICAL and good == guard and q.terminal, name)
        rows.append(dict(case=name, disabled="released", actual=good))
        if name.endswith("-gone"):
            rig.restart(who)
        rig.reset_pair()
    for case, guard in (("duplicate", "sequence"), ("wrong-channel", "channel")):
        insist(rig.review(change=case) == guard, case)
        rows.append(dict(case=case, disabled="accepted", actual=guard))
    return rows


def race(rig):
    rows = []
    for change in (
        "before",
        "save",
        "replace",
        "restore-bytes",
        "revision",
        "publication",
        "after-validation",
    ):
        q = rig.review(change=change)
        if change == "publication":
            rig.mutate("save")
        if change == "before":
            bad = without("verdict", lambda: rig.publish(copy.copy(q)))
            insist(bad["result"] == "current", "insensitive stale control")
        else:
            original = ch.historical
            try:
                ch.historical = lambda verdict: dict(
                    original(verdict), scope="current", current=True
                )
                bad = rig.publish(copy.copy(q))
            finally:
                ch.historical = original
            insist(bad["current"] is True, "missing unsafe claim")
        if change == "after-validation":
            # Interrupt inside publication after all checks, immediately before constructing the output.
            def last_window(verdict):
                nonlocal bad
                rig.mutate("replace")
                bad = dict(original(verdict), scope="current", current=True)
                return original(verdict)

            ch.historical = last_window
        try:
            result = value(lambda: rig.publish(q))
        finally:
            if change == "after-validation":
                ch.historical = original
        # Independent post-delivery oracle. Never use this later sample for the verdict.
        changed = rig.source("sample") != rig.scope
        insist(changed, "no source change")
        if change == "before":
            insist(
                q.verdict == "current" and result == "verdict", "stale input released"
            )
        else:
            insist(result == HISTORICAL, "overclaim")
        rows.append(
            dict(
                case=change,
                changed=changed,
                actual="blocked" if change == "before" else "historical",
                last_read_would_claim_current=bad["current"] is True,
            )
        )
        rig.restart("source")
    return rows


def main():
    insist(os.getpid() == 1 and os.getuid() == 0, "guest only")
    workers = int(Path("/etc/workers").read_text())
    os.environ["TRIAL_TEST_WORKERS"] = str(workers)
    os.umask(0o077)
    rig = Rig()
    interruptions = interrupt(rig)
    print("delivery", flush=True)
    checks = lifetime(rig)
    missing = missing_ack(rig)
    print("controller", flush=True)
    controllers = controller_recovery(rig)
    servers = []
    for event in ("kill", "eof"):
        for point in ("before", "after"):
            print("MCP", event, point, flush=True)
            servers.append(rig.review("mcp", 2, (event, point)))
    print("race", flush=True)
    saves = race(rig)
    insist(rig.publish(rig.review()) == HISTORICAL, "scripted")
    decline = rig.publish(rig.review(selection="decline"))
    insist(decline == dict(HISTORICAL, result="declined"), "decline")
    rig.stop()
    data = dict(
        workers=workers,
        binary=hashlib.sha256(actors.old.lab.BINARY.read_bytes()).hexdigest(),
        interruptions=interruptions,
        delivery=checks,
        missing_ack=missing,
        controllers=controllers,
        servers=servers,
        changes=saves,
        scripted_preview=True,
        supervisor_edits_and_undo=rig.edits,
        restarts=rig.restarts,
        decline_observed=True,
        human_verified=False,
        authority=False,
    )
    print("LAB_RESULT " + p.canon(data), flush=True)
