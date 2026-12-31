"""Trusted PID 1 lab driver. Only synthetic commands, choices and fault injection."""

import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Lock, Event

import protocol as p

VIEW = "unverified-preview"
DIR = Path("/run/reviewer")
BINARY = Path("/code-companion-rs/target/release/code-companion")


def require(ok, label):
    if not ok:
        raise AssertionError(label)


class Participant:
    def __init__(self, name):
        uid = {"source": 1, "reviewer": 2, "worker": 3}[name]
        home = Path("/run") / name
        home.mkdir(exist_ok=True, mode=0o700)
        os.chown(home, uid, uid)
        env = dict(
            PATH="/bin",
            HOME=str(home),
            TRIAL_TEST_WORKERS=Path("/etc/workers").read_text(),
        )
        self.lock = Lock()
        self.edits = 0
        self.process = subprocess.Popen(
            ["/bin/python3", "-IB", "/participant.py", name],
            cwd="/",
            env=env,
            user=uid,
            group=uid,
            extra_groups=[],
            close_fds=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def ask(self, *args):
        with self.lock:
            return self.exchange(*args)

    def exchange(self, *args):
        proc = self.process
        proc.stdin.write((p.canon(args) + "\n").encode())
        proc.stdin.flush()
        require(select.select([proc.stdout], [], [], 30)[0], "participant timeout")
        data = proc.stdout.readline(16384)
        require(data.endswith(b"\n"), "incomplete participant reply")
        if args[0] == "write":
            self.edits += 1
        return json.loads(data)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        proc = self.process
        proc.stdin.close()
        status = proc.wait(timeout=15)
        if status:
            print("Participant failed", status, flush=True)
            # Locations only. Never print exception details from the live participant.
            for line in proc.stderr.read().decode(errors="replace").splitlines():
                if line.startswith(
                    (
                        "Fatal Python error",
                        "ModuleNotFoundError:",
                        "ImportError:",
                        "/bin/python3:",
                        "Could not find",
                        '  File "',
                    )
                ):
                    print(line, flush=True)
        require(status == 0, "participant exit")


def probes(reviewer, worker, scope):
    results = []
    for name in ("screen", "input", "request"):
        for kind in ("read", "write", "replace"):
            row = dict(case=name + "-" + kind)
            for disabled in (True, False):
                reviewer.ask("new", scope, "first")
                reviewer.ask("choose", "decline")
                path = DIR / name
                # Disposable guest-only comparison. Never run the replaced files.
                path.chmod(0o666 if disabled else 0o600)
                DIR.chmod(0o777 if disabled else 0o700)
                try:
                    changed = worker.ask("probe", name, kind)
                finally:
                    DIR.chmod(0o700)
                require(changed == disabled, "file guard " + row["case"])
                row["disabled" if disabled else "actual"] = changed
                path.unlink()
            results.append(row)
    return results


def controlled(fault, source, reviewer, worker, scope, variant):
    # The launcher owns the two private channels. Peer identity is the channel
    # read by this launcher, never a role claimed in the message.
    generation = secrets.token_hex(32)
    live = generation
    pair = Path("/run/pair")
    pair.write_text(generation)
    pair.chmod(0o600)
    backup = pair.read_bytes()
    preview = p.Preview(reviewer, worker, scope, generation)
    request = reviewer.ask("new", scope, variant)
    if fault == "baseline":
        request["scope"]["revision"] = "2"
    if fault == "fixture":
        request["effect"] = "Apply immediately"
    if fault in ("baseline", "fixture"):
        # Inject an internally consistent but inapplicable reviewer request.
        (DIR / "request").write_text(json.dumps(request))
    emitter = reviewer
    if fault == "origin":
        emitter = worker
        request = worker.ask("echo", request)
    if fault == "once":
        preview.originate(reviewer, dict(request, id="old"))
    preview.originate(emitter, request)
    proposal = worker.ask("write", request)
    if fault.startswith("scope-"):
        proposal["scope"][fault[6:]] = "other"
    if fault.startswith("field-"):
        proposal[fault[6:]] = "other"
    if fault == "suffix":
        proposal["after"] += "hidden addition"
    if fault == "foreign":
        proposal["extra"] = True
    if fault == "retry":
        try:
            preview.propose(worker, dict(proposal, id="wrong"))
        except p.Refused as exc:
            require(str(exc) == "proposal", "wrong first failure")
        else:
            raise AssertionError("bad proposal accepted")
    if fault != "compared":
        preview.propose(reviewer if fault == "worker" else worker, proposal)
    text = reviewer.ask("show")
    surface = reviewer
    if fault == "surface":
        surface = worker
        text = worker.ask("echo", text)
    if fault == "wording":
        text = text.replace("Preview only.", "Apply now.")
    if fault != "shown":
        preview.show(surface, text)
    selection = {"decline": "decline", "silence": None, "unknown": "yes"}.get(
        fault, "keep-preview"
    )
    answer = reviewer.ask("choose", selection)
    responder = reviewer
    if fault == "input":
        responder = worker
        answer = worker.ask("echo", answer)
    if fault == "answer":
        answer[0]["after"] = "wrong"
    if fault == "old-answer":
        # A genuine answer from the previous live session has no place in a new one.
        new = reviewer.ask("new", scope, variant)
        preview = p.Preview(reviewer, worker, scope, generation)
        preview.originate(reviewer, new)
        preview.propose(worker, worker.ask("write", new))
        preview.show(reviewer, reviewer.ask("show"))
    if fault == "cancelled":
        preview.cancel()
    if fault == "lost-before":
        # Supervisor closes the request on channel loss. Deliver the delayed packet below.
        waiting = [answer]
        preview.cancel()
        answer = waiting.pop()

    paused, resume = Event(), Event()

    def current():
        nonlocal live
        if fault == "cancel-during":
            paused.set()
            require(resume.wait(15), "pending cancellation")
        if fault == "stored":
            pair.write_text("replaced")
        if fault == "expiry":
            preview.deadline = p.now()
        if fault in ("revoke", "replace", "restore"):
            live = None if fault == "revoke" else secrets.token_hex(32)
            if fault == "restore":
                # Restore the previously valid record without resetting live memory.
                pair.write_text(live)
                pair.write_bytes(backup)
                require(pair.read_text() == generation, "restore")
        if fault == "revision":
            require(source.ask("revise") == 2, "revision did not advance")
        if fault == "save":
            require(source.ask("save"), "save did not land")
        return source.ask("current")

    def complete(packet):
        try:
            return preview.finish(
                responder, packet, current, lambda: live, pair.read_text
            )
        except p.Refused as exc:
            return str(exc)

    if fault == "cancel-during":
        with ThreadPoolExecutor(1) as pool:
            pending = pool.submit(complete, answer)
            try:
                require(paused.wait(15), "never reached current check")
                preview.cancel()
            finally:
                resume.set()
            return pending.result(timeout=30)
    if fault == "concurrent":
        gate = Barrier(8)

        def run(_):
            gate.wait(timeout=15)
            return complete(answer)

        # Serialize only source reads over the single source pipe.
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(run, range(8)))
        require(set(results) <= {VIEW, "spent"}, "unexpected race")
        return results.count(VIEW)
    if fault in ("lost-after", "replay"):
        require(complete(answer) == VIEW, "first attempt")
    if fault == "failed":
        require(complete([answer[0], ""]) == "explicit", "first failed attempt")
    return complete(answer)


def run(source, reviewer, worker, scope, case, disabled, variant="first"):
    original = p.check

    def checked(name, ok):
        if name != disabled:
            original(name, ok)

    p.check = checked
    try:
        return controlled(case, source, reviewer, worker, scope, variant)
    except p.Refused as exc:
        return str(exc)
    finally:
        p.check = original


def main():
    require(os.getpid() == 1 and os.getuid() == 0, "guest only")
    outcomes = []
    with (
        Participant("source") as source,
        Participant("reviewer") as reviewer,
        Participant("worker") as worker,
    ):
        scope = source.ask("start")
        tests = probes(reviewer, worker, scope)
        guards = {
            n: n
            for n in (
                "stored",
                "origin",
                "once",
                "baseline",
                "fixture",
                "worker",
                "compared",
                "shown",
                "surface",
                "wording",
                "input",
                "answer",
                "cancelled",
            )
        }
        guards.update({"scope-" + k: "proposal" for k in scope})
        guards.update(
            {
                "field-" + k: "proposal"
                for k in ("project", "id", "before", "after", "effect")
            }
        )
        guards.update(
            dict(
                suffix="proposal",
                foreign="proposal",
                retry="issued",
                silence="explicit",
                unknown="explicit",
                expiry="expired",
                revoke="pairing",
                replace="pairing",
                restore="pairing",
                replay="spent",
                concurrent="spent",
                failed="spent",
            )
        )
        guards.update(
            {
                "lost-before": "cancelled",
                "lost-after": "spent",
                "cancel-during": "cancelled",
                "old-answer": "answer",
            }
        )
        for case, guard in guards.items():
            print("LAB_CHECK", case, flush=True)
            before = run(source, reviewer, worker, scope, case, guard)
            after = run(source, reviewer, worker, scope, case, None)
            require(
                before == (8 if case == "concurrent" else VIEW),
                "insensitive " + case + " " + str(before),
            )
            require(
                after == (1 if case == "concurrent" else guard),
                "result " + case + " " + str(after),
            )
            outcomes.append(dict(case=case, disabled=before, actual=after))
        for case, variant in (
            ("automated", "first"),
            ("alternate", "second"),
            ("decline", "first"),
        ):
            result = run(source, reviewer, worker, scope, case, None, variant)
            require(
                result == ("declined" if case == "decline" else VIEW), "positive path"
            )
            outcomes.append(dict(case=case, actual=result))
        require(
            source.ask("original") and source.ask("current") == scope,
            "original changed",
        )
        for fault in ("revision", "save"):
            row = dict(case=fault)
            for disabled in ("current", None):
                with Participant("source") as separate:
                    value = run(
                        separate,
                        reviewer,
                        worker,
                        separate.ask("start"),
                        fault,
                        disabled,
                    )
                    require(value == (VIEW if disabled else "current"), fault)
                    row["disabled" if disabled else "actual"] = value
            outcomes.append(row)
    result = dict(
        workers=int(Path("/etc/workers").read_text()),
        binary=hashlib.sha256(BINARY.read_bytes()).hexdigest(),
        write_undo_pairs=worker.edits,
        channels=tests,
        cases=outcomes,
        original_unchanged=True,
        physical_input=False,
        owner_proven=False,
        authority_granted=False,
    )
    print("LAB_RESULT " + p.canon(result), flush=True)
