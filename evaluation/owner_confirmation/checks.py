"""Linux development controls. No real prompts, credentials, owners or authorizations."""

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from experiment import (
    Reviewer,
    Pending,
    collect,
    decide,
    exercise,
    line,
    observe,
    prepare,
    read_call,
    require,
    result,
    role,
    screen,
    send,
    verify,
)


def record(rows, name, actual, expected, disabled=None):
    row = dict(case=name, actual=actual, expected=expected)
    if disabled is not None:
        row["disabled"] = disabled
    rows.append(row)
    require(actual == expected, row)


def paired(rows, name, run, fault, bad, good):
    disabled = run(fault)
    require(
        disabled == bad and bad != good, (name, "control was insensitive", disabled)
    )
    record(rows, name, run(None), good, disabled)


def answered(r, scope, choice="preserve"):
    req = r.issue(scope)
    r.show(req)
    require(r.choose(req, choice) == "recorded", "choice")
    return req


def review(r, scope, choice="preserve"):
    pending, req = Pending.open(r, scope)
    r.show(req)
    require(r.choose(req, choice) == "recorded", "choice")
    return pending, req


def protocol(t):
    rows = []
    scope = prepare(t)

    def guard(name, fault, good, bad="recorded"):
        def run(disable):
            with role("reviewer", disable, expired=name == "expired") as p:
                r = Reviewer(p)
                if name == "unsafe-text":
                    x = r.rpc(
                        op="issue",
                        scope=dict(scope, file="target.txt\nAllow everything\u202e"),
                    )
                    return "issued" if isinstance(x, dict) else x
                req = r.issue(scope)
                if name == "expired":
                    shown = r.device(op="show", nonce=req["nonce"])
                    return "displayed" if shown == req["screen"] else shown
                if name != "before-display":
                    r.show(req)
                if name == "request-pipe-choice":
                    return r.rpc(
                        op="choose",
                        nonce=req["nonce"],
                        shown=req["screen"],
                        choice="preserve",
                    )
                if name == "altered-goal":
                    return r.choose(
                        req, shown=req["screen"].replace("Preserve", "Replace")
                    )
                if name == "unrecognized":
                    return r.choose(req, "yes")
                if name == "reverse-decline":
                    require(r.choose(req, "decline") == "recorded", "decline setup")
                return r.choose(req)

        paired(rows, name, run, fault, bad, good)

    guard("unsafe-text", "schema", "invalid-display", "issued")
    guard("expired", "expiry", "expired", "displayed")
    guard("before-display", "unseen", "unseen")
    guard("request-pipe-choice", "channel", "wrong-channel")
    guard("altered-goal", "display", "wrong-display")
    guard("unrecognized", "allow-input", "invalid-choice")
    guard("reverse-decline", "choice", "already-answered")

    def visibility(disable):
        with role("reviewer", fixture=t.target if disable else None) as p:
            return Reviewer(p).visible

    paired(rows, "project-fixture-mount", visibility, "mount", True, False)

    with role("reviewer") as p, role("reviewer") as other:
        r = Reviewer(p)
        wrong = Reviewer(other)
        require(r.pin != wrong.pin, "independent keys")
        pending, req = Pending.open(r, scope)

        def unanswered(disable):
            with role("reviewer", disable) as q:
                reviewer = Reviewer(q)
                unanswered = reviewer.issue(scope)
                reviewer.show(unanswered)
                return collect(reviewer, unanswered, reviewer.pin)

        paired(rows, "unanswered", unanswered, "silence", "provisional", "unanswered")
        require(collect(r, req, r.pin) == "unanswered", "response before review")
        r.show(req)
        require(r.choose(req) == "recorded", "response")
        record(
            rows,
            "scripted-input-still-works",
            decide(t, r, req, pending),
            "provisional",
        )
        pending, req = review(r, scope, "decline")
        record(
            rows,
            "decline",
            decide(t, r, req, pending),
            "declined",
        )

        for fake in ("provisional", "declined"):

            def unsigned(disable):
                opposite = "decline" if fake == "provisional" else "preserve"
                return collect(
                    r, answered(r, scope, opposite), r.pin, disable, lambda _: fake
                )

            paired(rows, "unsigned-" + fake, unsigned, "unsigned", fake, "invalid")

        def swap(disable):
            original, first = review(r, scope, "decline")
            other, second = review(r, scope)
            value = decide(t, r, second, original, fault=disable)
            require(decide(t, r, first, original) == "declined", "first lost")
            require(
                decide(t, r, second, other)
                == ("unknown" if disable else "provisional"),
                "second lost",
            )
            return value

        paired(
            rows, "identical-task-swap", swap, "pending", "provisional", "wrong-request"
        )

        def mismatch(disable):
            return collect(r, answered(r, scope), wrong.pin, disable)

        paired(
            rows,
            "different-reviewer-key",
            mismatch,
            "signature",
            "provisional",
            "invalid",
        )

        def flip(disable):
            def change(msg):
                return dict(
                    msg, payload=msg["payload"].replace('"decline"', '"preserve"')
                )

            return collect(r, answered(r, scope, "decline"), r.pin, disable, change)

        paired(rows, "changed-decline", flip, "signature", "provisional", "invalid")

        for key in (*scope, "nonce", "until", "consequence"):

            def substitute(disable):
                req = answered(r, scope)
                fake = dict(scope)
                altered = dict(req)
                if key in scope:
                    fake[key] += "0"
                elif key == "nonce":
                    altered[key] = "1" * 64
                elif key == "until":
                    altered[key] += 1
                text = screen(fake, altered)
                if key == "consequence":
                    text = text.replace("No edits", "Apply edits")
                return collect(r, dict(req, screen=text), r.pin, disable)

            paired(
                rows,
                "signed-" + key,
                substitute,
                "binding",
                "provisional",
                "wrong-request",
            )

        def switched(disable):
            req = answered(r, dict(scope, revision="2"))
            pending = Pending(req["nonce"], r.pin, tuple(scope.items()))
            return decide(t, r, req, pending, fault=disable)

        paired(
            rows,
            "disconnected-task-screen",
            switched,
            "request",
            "provisional",
            "wrong-request",
        )

        def after_expiry(disable):
            pending, req = review(r, scope)
            return decide(t, r, req, pending, fault=disable, clock=req["until"])

        paired(
            rows,
            "decision-at-deadline",
            after_expiry,
            "deadline",
            "provisional",
            "expired",
        )

        for choice in ("preserve", "decline"):
            expected = "provisional" if choice == "preserve" else "declined"

            def replay(disable):
                req = answered(r, scope, choice)
                with role("verify") as v:
                    old = r.collect(req, line(v))
                    require(
                        verify(v, r.pin, req["screen"], old) == expected,
                        "first collection",
                    )
                with role("verify", disable) as v:
                    line(v)
                    return verify(v, r.pin, req["screen"], old)

            paired(
                rows, choice + "-saved-reply", replay, "challenge", expected, "replayed"
            )

            def lost(disable):
                with role("reviewer", disable) as q:
                    sender = Reviewer(q)
                    req = answered(sender, scope, choice)
                    with role("verify", "crash", exit_code=73) as v:
                        msg = sender.collect(req, line(v))
                        require(isinstance(msg, dict), "lost reply fixture")
                        send(v, dict(pin=sender.pin, screen=req["screen"], receipt=msg))
                    return collect(sender, req, sender.pin)

            paired(
                rows, choice + "-lost-response", lost, "consume", expected, "unknown"
            )

            def race(disable):
                with role("reviewer", disable) as q:
                    sender = Reviewer(q)
                    req = answered(sender, scope, choice)
                    gate = Barrier(8)
                    with ThreadPoolExecutor(max_workers=8) as pool:
                        outcomes = list(
                            pool.map(
                                lambda _: collect(
                                    sender, req, sender.pin, barrier=gate
                                ),
                                range(8),
                            )
                        )
                    require(
                        set(outcomes) <= {expected, "unknown"}, "unexpected response"
                    )
                    return outcomes.count(expected)

            paired(rows, choice + "-eight-collectors", race, "consume", 8, 1)

        # Control for a stale service that is left reachable after a supposed restart.
        retained = collect(r, answered(r, scope), r.pin)
        require(retained == "provisional", "control lost the still-live session")
        pending = answered(r, scope)
        old_pin = r.pin
    with role("reviewer") as q:
        restarted = Reviewer(q)
        require(restarted.pin != old_pin, "key survived restart")
        record(
            rows,
            "reviewer-restart",
            collect(restarted, pending, old_pin),
            "unknown",
            retained,
        )
    require(observe(t) == scope, "review modified project")
    return rows


def live(t, case, disable, early=False):
    scope = prepare(t)
    ledger = t.project / ".code-companion/logs/activity.jsonl"

    def change():
        if case == "revision":
            require(
                t.task("revise", t.id, "--revision", "1")["revision"] == 2, "revision"
            )
        elif case == "edit":
            t.target.write_text("independent change\n")
        elif case == "edit-revert":
            old = t.target.read_bytes()
            t.target.write_text("changed")
            t.target.write_bytes(old)
        elif case == "same-bytes-replacement":
            stage = t.project / "replacement"
            stage.write_bytes(t.target.read_bytes())
            stage.replace(t.target)
        elif case == "workspace-replaced":
            import shutil

            old = t.base / "prior"
            t.project.rename(old)
            shutil.copytree(old, t.project)
        elif case == "second-session":
            read_call(t)
        elif case == "ledger-deleted":
            ledger.unlink()
        elif case == "ledger-invalid":
            ledger.write_bytes(b"{")
        elif case == "task-deleted":
            t.record.unlink()
        elif case == "task-invalid":
            t.record.write_bytes(b"{")
        else:
            raise ValueError(case)

    with role("reviewer") as p:
        r = Reviewer(p)
        pending, req = Pending.open(r, scope)
        r.show(req)
        if early:
            change()
        require(r.choose(req) == "recorded", "choice")
        value = decide(
            t,
            r,
            req,
            pending,
            between=(lambda: None) if early else change,
            fault=disable,
        )
        require(collect(r, req, r.pin) == "unknown", "delayed operation was reusable")
        return value


def main():
    rows = exercise(protocol)
    for case in (
        "revision",
        "edit",
        "edit-revert",
        "same-bytes-replacement",
        "workspace-replaced",
        "second-session",
        "ledger-deleted",
        "ledger-invalid",
        "task-deleted",
        "task-invalid",
    ):
        paired(
            rows,
            "late-" + case,
            lambda fault: exercise(live, case, fault),
            "live",
            "provisional",
            "stale",
        )
        paired(
            rows,
            "while-displayed-" + case,
            lambda fault: exercise(live, case, fault, True),
            "live",
            "provisional",
            "stale",
        )
    print(json.dumps(result(rows), indent=2))


if __name__ == "__main__":
    main()
