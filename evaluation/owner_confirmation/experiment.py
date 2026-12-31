"""Round 43, Linux only. Scripted choices, disposable fixture, no product authority."""

import hashlib
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "round42_review"))
from audit import lab, start, exercise as exercise  # noqa: E402


def require(condition, name):
    if not condition:
        raise AssertionError(name)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def identity(path):
    s = path.lstat()
    return (s.st_dev, s.st_ino, s.st_ctime_ns, s.st_mtime_ns, s.st_size)


def observe(t):
    """One read on a known disposable fixture. Missing or conflicting evidence is unusable."""
    ledger = t.project / ".code-companion/logs/activity.jsonl"
    paths = (t.project, t.target, t.record, ledger)
    try:
        if any(p.is_symlink() for p in paths) or not t.target.is_file():
            return None
        before = [identity(p) for p in paths]
        raw = t.target.read_bytes()
        record = t.record.read_bytes()
        lines = ledger.read_bytes()
        proc = subprocess.run(
            [lab.BINARY, "task", "status", t.id, "--root", t.project],
            env=t.env,
            cwd=t.base,
            capture_output=True,
            timeout=15,
            stdin=subprocess.DEVNULL,
        )
        if proc.returncode:
            return None
        s = json.loads(proc.stdout)
        (call,) = s["calls"]
        (entry,) = [json.loads(line) for line in lines.splitlines()]
        op = call["operation"]
        end = op["outcome"]
        if not all(
            (
                s["schema"] == 1,
                s["task"] == t.id,
                s["file"] == t.target.name,
                s["roots"] == [call["origin"]],
                not s["unresolved"],
                not s["authority_granted"],
                not s["verified_behavior"],
                not s["current_gap"],
                not s["observation_gap_recorded"],
                call["ledger_matched"],
                call["completion"] == "completed",
                not call["overlaps"],
                not call["prior_gap"],
                not end["cancellation_observed"],
                op["tool"] == entry["tool"] == "view_file",
                end["status"] == entry["status"] == "allowed",
                end["ledger_hash"] == entry["entry_hash"],
                op["session"] == entry["session_id"],
                s["current"]
                == digest(raw)
                == op["before"]
                == end["after"]
                == s["baseline"],
                s["revision"] == op["revision"] == end["finish_revision"],
                before == [identity(p) for p in paths],
            )
        ):
            return None
        snapshot = digest(
            json.dumps(
                [before, digest(record), digest(lines)], separators=(",", ":")
            ).encode()
        )
        return dict(
            task=t.id,
            revision=str(s["revision"]),
            workspace=call["origin"],
            file=s["file"],
            digest=s["current"],
            snapshot=snapshot,
            client=op["client"],
            session=op["session"],
            operation=op["id"],
            ledger=end["ledger_hash"],
        )
    except (OSError, KeyError, ValueError, TypeError, subprocess.TimeoutExpired):
        return None


def prepare(t):
    start(t)
    read_call(t)
    result = observe(t)
    require(result is not None, "initial live evidence unavailable")
    return result


def read_call(t):
    with t.ordinary() as client:
        _, error = client.call_tool("view_file", {"file_path": t.target.name})
        require(not error, "real stdio read refused")


# Faults are in-memory source substitutions on disposable lab participants only.
FAULTS = {
    "channel": ("display !== ['show','choose'].includes(m.op)", "false"),
    "crash": ("console.log(check(JSON.parse(line)))", "process.exit(73)"),
    "silence": ("!row.choice", "!(row.choice ??= 'preserve')"),
    "unseen": ("!row.displayed", "false"),
    "display": ("row.screen !== m.shown", "false"),
    "schema": ("entries.some(([k, re]) => !valid(m.scope[k], re))", "false"),
    "allow-input": ("!['preserve','decline'].includes(m.choice)", "false"),
    "choice": ("row.choice !== undefined", "false"),
    "consume": ("pending.delete(m.nonce); // Consume", "// Consume"),
    "signature": ("!crypto.verify(", "false && !crypto.verify("),
    "binding": ("shown !== screen", "false"),
    "challenge": ("challenge !== ticket", "false"),
    "expiry": ("now() >= row.until", "false"),
}


def altered(source, name):
    old, new = FAULTS[name]
    require(source.count(old) == 1, "unknown or ambiguous mutation")
    return source.replace(old, new)


@contextmanager
def role(name, fault=None, fixture=None, expired=False, exit_code=0):
    source = (HERE / (name + ".cjs")).read_text()
    if expired:
        require("now() + 60000" in source, "expiry injection")
        source = source.replace("now() + 60000", "now() - 1")
    if fault:
        source = altered(source, fault)
    cmd = [
        "/usr/bin/bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--symlink",
        "usr/lib",
        "/lib",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--chdir",
        "/",
    ]
    if fixture:
        cmd.extend(["--ro-bind", str(fixture), "/fixture"])
    if name == "reviewer":
        # Move the inherited socket away from stderr before Node claims its stdio.
        # Any diagnostic on stdout makes the protocol check fail.
        cmd.extend(
            [
                "/usr/bin/sh",
                "-c",
                'exec /usr/bin/node -e "$1" 3<&2 2>&1',
                "reviewer",
                source,
            ]
        )
    else:
        cmd.extend(["/usr/bin/node", "-e", source])
    local, remote = socket.socketpair()
    local.settimeout(10)
    with (
        local,
        remote,
        subprocess.Popen(
            cmd,
            stderr=remote if name == "reviewer" else None,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            env={"PATH": "/usr/bin"},
            cwd="/",
        ) as child,
    ):
        try:
            remote.close()
            child.device = local.makefile("rw", encoding="utf-8")
            yield child
        finally:
            child.device.close()
            if name == "reviewer":
                local.shutdown(socket.SHUT_WR)
            child.stdin.close()
            try:
                code = child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
            require(code == exit_code, f"{name} failed ({code})")


def line(proc):
    require(select.select([proc.stdout], [], [], 10)[0], "participant timeout")
    value = proc.stdout.readline()
    require(value and len(value) <= 8192, "lost or oversized message")
    return value.rstrip("\n")


def send(proc, message):
    proc.stdin.write(json.dumps(message) + "\n")
    proc.stdin.flush()


def screen(scope, request):
    # Independent expectation. Compare all lines, their order, and the exact consequence.
    return "\n".join(
        [
            "cc-owner-lab-v1",
            "Preserve target.txt during this preview only.",
            "Record a provisional preference only. No edits, permissions or learning.",
            *(
                k + "=" + scope[k]
                for k in (
                    "task",
                    "revision",
                    "workspace",
                    "file",
                    "digest",
                    "snapshot",
                    "client",
                    "session",
                    "operation",
                    "ledger",
                )
            ),
            "request=" + request["nonce"],
            "expires-boot-ms=" + str(request["until"]),
        ]
    )


class Reviewer:
    def __init__(self, proc):
        self.proc = proc
        self.lock = threading.Lock()
        hello = json.loads(line(proc))
        self.pin = hello["pin"]
        self.visible = hello["fixtureVisible"]

    def rpc(self, **message):
        with self.lock:
            send(self.proc, message)
            return json.loads(line(self.proc))

    def device(self, **message):
        with self.lock:
            self.proc.device.write(json.dumps(message) + "\n")
            self.proc.device.flush()
            return json.loads(self.proc.device.readline(8192))

    def issue(self, scope):
        req = self.rpc(op="issue", scope=scope)
        require(
            isinstance(req, dict) and screen(scope, req) == req["screen"],
            "screen mismatch",
        )
        return req

    def show(self, req):
        shown = self.device(op="show", nonce=req["nonce"])
        require(shown == req["screen"], "device did not present expected text")

    def choose(self, req, choice="preserve", shown=None):
        return self.device(
            op="choose",
            nonce=req["nonce"],
            shown=req["screen"] if shown is None else shown,
            choice=choice,
        )

    def collect(self, req, ticket):
        return self.rpc(op="collect", nonce=req["nonce"], ticket=ticket)


def verify(proc, pin, shown, receipt):
    send(proc, dict(pin=pin, screen=shown, receipt=receipt))
    return line(proc)


def collect(reviewer, req, pin, fault=None, intercept=lambda x: x, barrier=None):
    with role("verify", None if fault == "unsigned" else fault) as verifier:
        ticket = line(verifier)
        if barrier:
            barrier.wait(timeout=10)
        receipt = intercept(reviewer.collect(req, ticket))
        if isinstance(receipt, str):
            if fault == "unsigned" or receipt in {"unknown", "expired", "unanswered"}:
                return receipt
            return "invalid"
        if not isinstance(receipt, dict) or set(receipt) != {"payload", "signature"}:
            return "invalid"
        return verify(verifier, pin, req["screen"], receipt)


@dataclass(frozen=True)
class Pending:
    """Retained by the trusted lab driver at issuance, never rebuilt from a reply."""

    nonce: str
    pin: str
    context: tuple

    @classmethod
    def open(cls, reviewer, scope):
        req = reviewer.issue(scope)
        return cls(req["nonce"], reviewer.pin, tuple(scope.items())), req


def decide(t, reviewer, req, pending, between=lambda: None, fault=None, clock=None):
    if fault != "pending" and pending.nonce != req["nonce"]:
        return "wrong-request"
    original = dict(pending.context)
    # Burn even when the first sample is stale. Never retry or authorize an action.
    matched = screen(original, req) == req["screen"]
    fresh = observe(t)
    answer = collect(reviewer, req, pending.pin)
    between()
    final = observe(t)
    if fault != "request" and not matched:
        return "wrong-request"
    if fault != "live" and (fresh != original or final != original):
        return "stale"
    now = (
        clock
        if clock is not None
        else time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
    )
    if fault != "deadline" and now >= req["until"]:
        return "expired"
    return answer


def result(rows):
    return dict(
        binary=lab.digest(lab.BINARY),
        workers=int(os.environ["TRIAL_TEST_WORKERS"]),
        cases=rows,
        human_input=False,
        owner_proven=False,
        authority_granted=False,
    )
