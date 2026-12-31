"""Paired controls use disposable verifier copies and ephemeral fixture keys only."""

from concurrent.futures import ThreadPoolExecutor
from itertools import product
import json
import os
from pathlib import Path
import sys
from threading import Barrier, Event
from types import ModuleType
from unittest.mock import patch

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from pyasn1.codec.der.encoder import encode
from pyasn1.type import univ

import review as r
from review import v

sys.path.insert(0, str(Path(v.__file__).parent))
from checks import B, E, Integer as I, group, context, cert, key, require  # noqa: E402
from experiment import lab  # noqa: E402

SIGNER = b"s" * 32


def description(session, fault):
    name = b"other" if fault == "package" else r.PACKAGE
    app = group(
        group(group(B(name), I(1)), as_set=True),
        group(B(b"x" * 32 if fault == "signer" else SIGNER), as_set=True),
    )
    sw = [context(709, B(encode(app)))]
    if fault == "software":
        sw.insert(0, context(503, univ.Null("")))
    auth = {
        "wrong-method": 3 - session.method,
        "mixed-method": 3,
    }.get(fault, session.method)
    hw = {
        1: group(I(0 if fault == "sign-only" else 2), as_set=True),
        2: I(3),
        3: I(256),
        5: group(I(4), as_set=True),
        10: I(1),
        504: I(auth),
        702: I(2 if fault == "parameters" else 0),
        704: group(
            B(b"a" * 32),
            univ.Boolean(fault != "unlocked"),
            E(2 if fault == "boot" else 0),
            B(b"b" * 32),
        ),
    }
    if fault == "missing-method":
        del hw[504]
    if fault in ("timeout", "zero-timeout"):
        hw[505] = I(30 if fault == "timeout" else 0)
    for case, tag in (("unauthenticated", 503), ("on-body", 506), ("unexpected", 600)):
        if fault == case:
            hw[tag] = univ.Null("")
    return encode(
        group(
            I(4 if fault == "versions" else 100),
            E(0 if fault == "hardware" else 1),
            I(100),
            E(0 if fault == "software-key" else 1),
            B(b"different" if fault == "challenge" else session.challenge),
            B(b"id" if fault == "identifier" else b""),
            group(*sw),
            group(*(context(k, x) for k, x in sorted(hw.items()))),
        )
    )


def mutant(guard):
    # Remove exactly one assertion from an isolated copy. Never modify the original.
    src = Path(r.__file__).read_text()
    import ast

    tree = ast.parse(src)
    hits = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Expr)
        and isinstance(n.value, ast.Call)
        and isinstance(n.value.func, ast.Name)
        and n.value.func.id == "check"
        and n.value.args[0].value == guard
    ]
    require(len(hits) == 1, guard)
    hits[0].value = ast.copy_location(ast.Constant(None), hits[0].value)
    m = ModuleType("disabled")
    m.__file__ = r.__file__
    exec(compile(tree, "<disposable>", "exec"), m.__dict__)
    return m


def answer(k, ticket, role, choice, consequence):
    msg = r.message(ticket, role, choice, consequence)
    return choice, k.sign(msg, ec.ECDSA(hashes.SHA256())), consequence


def build(mod, t, scope, method, fault="", left=0, right=0, effects=(0, 0)):
    ca, desktop, phone = key(), key(), key()
    if fault == "curve":
        phone = ec.generate_private_key(ec.SECP384R1())
    if fault == "distinct":
        phone = desktop
    root = cert(ca.public_key(), ca)
    roots, revoked = [root], set()
    pins = [v.fingerprint(k.public_key()) for k in (desktop, phone)]
    if fault == "phone-pin":
        phone = key()
    if fault == "desktop-pin":
        desktop = key()
    session = mod.Review(
        t,
        scope,
        desktop.public_key(),
        pins,
        method,
        SIGNER,
        lambda: (list(roots), set(revoked)),
    )
    leaf = cert(phone.public_key(), ca, root, description(session, fault))
    ticket = session.ticket
    if fault == "agreement":
        right = 1
    if fault == "explicit":
        left = right = -1
    if fault == "consequence":
        effects = (1, 1)
    mobile = ticket
    if fault.startswith("bind-"):
        fields = cbor2.loads(ticket)
        which = fault[5:]
        if which == "words":
            fields[-1][0] = "Replace target.txt."
        elif which == "context":
            fields[-2] = "Immediate edit."
        elif which == "nonce":
            fields[0] = bytes(32)
        elif which == "other-session":
            mobile = mod.Review(
                t, scope, desktop.public_key(), pins, method, SIGNER, session.trust
            ).ticket
        else:
            require(which in scope, "unknown field")
            fields[1][which] = "changed"
        if which != "other-session":
            mobile = cbor2.dumps(fields, canonical=True)
    args = (
        [leaf, root],
        answer(
            desktop,
            ticket,
            "phone" if fault == "desktop-signature" else "desktop",
            left,
            effects[0],
        ),
        answer(
            phone,
            mobile,
            "desktop" if fault == "phone-signature" else "phone",
            right,
            effects[1],
        ),
    )
    if fault == "changed-effect":
        # Change the consequence after signing. The second guard would accept
        # the altered index, so only signature verification can catch this.
        original = answer(phone, ticket, "phone", right, 1)
        args = (args[0], args[1], (right, original[1], 0))
    return session, args, roots, revoked


def finish(s, args):
    try:
        return s.finish(*args)
    except v.Refused as exc:
        return str(exc)


def change(t, s, args, roots, revoked, fault):
    if fault == "cancel":
        s.close()
    elif fault == "revoke":
        revoked.add(args[0][0].serial_number)
    elif fault == "root":
        roots.clear()
    elif fault == "expiry":
        s.expires = v.now()
    elif fault == "file":
        t.target.write_text("independent save\n")
    elif fault == "revision":
        require(t.task("revise", t.id, "--revision", "1")["revision"] == 2, "revision")
    else:
        raise AssertionError(fault)


def delayed(t, s, args, roots, revoked, fault):
    entered, resume = Event(), Event()
    observe = v.observe

    def pause(task):
        entered.set()
        require(resume.wait(15), "paused")
        return observe(task)

    with patch.object(v, "observe", pause), ThreadPoolExecutor(1) as pool:
        pending = pool.submit(finish, s, args)
        try:
            require(entered.wait(15), "never reached final check")
            change(t, s, args, roots, revoked, fault)
        finally:
            resume.set()
        return pending.result(timeout=15)


def race(s, args):
    barrier = Barrier(8)

    def compete(_):
        barrier.wait(timeout=15)
        return finish(s, args)

    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(compete, range(8)))
    require(set(results) <= {r.RESULT, "spent"}, "unexpected concurrent result")
    return results.count(r.RESULT)


def attempt(t, scope, mod, method, fault):
    s, args, roots, revoked = build(mod, t, scope, method, fault)
    if fault == "race":
        return race(s, args)
    if fault == "lost":
        require(finish(s, args) == r.RESULT, "initial response")
    if fault == "after-failure":
        invalid = (args[0], args[1], (0, b"", 0))
        require(finish(s, invalid) == "phone-signature", "invalid first packet")
    if fault in ("revoke", "root", "expiry", "cancel"):
        return delayed(t, s, args, roots, revoked, fault)
    if fault in ("revision", "file"):
        change(t, s, args, roots, revoked, fault)
    if fault == "closed":
        s.close()
    return finish(s, args)


def stale(t, mod, method, fault):
    return attempt(t, v.prepare(t), mod, method, fault)


def controls(t):
    scope = v.prepare(t)
    cases = {
        k: k
        for k in (
            "curve",
            "versions",
            "hardware",
            "challenge",
            "identifier",
            "software",
            "unexpected",
            "sign-only",
            "parameters",
            "boot",
            "package",
            "signer",
            "desktop-pin",
            "phone-pin",
            "distinct",
            "explicit",
            "desktop-signature",
            "phone-signature",
            "consequence",
            "agreement",
            "closed",
        )
    }
    cases.update(
        {
            "software-key": "hardware",
            "changed-effect": "phone-signature",
            "wrong-method": "method",
            "mixed-method": "method",
            "missing-method": "method",
            "unlocked": "boot",
            "timeout": "per-use",
            "zero-timeout": "per-use",
            "unauthenticated": "per-use",
            "on-body": "per-use",
            "file": "current",
            "revision": "current",
            "cancel": "closed",
            "expiry": "expired",
            "revoke": "trust",
            "root": "trust",
            "race": "spent",
            "lost": "spent",
            "after-failure": "spent",
        }
    )
    for field in [*scope, "nonce", "words", "context", "other-session"]:
        cases["bind-" + field] = "phone-signature"
    rows = []
    for method in (1, 2):
        for fault, guard in cases.items():

            def run(mod):
                if fault in ("file", "revision"):
                    return v.exercise(stale, mod, method, fault)
                return attempt(t, scope, mod, method, fault)

            disabled = run(mutant(guard))
            require(
                disabled == (8 if fault == "race" else r.RESULT), "insensitive " + fault
            )
            restored = run(r)
            require(
                restored == (1 if fault == "race" else guard),
                "unexpected " + fault + " " + str(restored),
            )
            rows.append(
                dict(method=method, case=fault, disabled=disabled, restored=restored)
            )
    require(v.observe(t) == scope, "unexpected workspace change")
    return rows


def displays(t):
    scope = v.prepare(t)
    rows = []
    for method, intent, a, b in product((1, 2), (0, 1), (False, True), (False, True)):
        # An idealized scripted person picks the intended label on each view.
        desktop = r.CARDS[::-1] if a else r.CARDS
        phone = r.CARDS[::-1] if b else r.CARDS
        left, right = (view.index(r.CARDS[intent]) for view in (desktop, phone))
        s, args, *_ = build(r, t, scope, method, left=left, right=right)
        result = finish(s, args)
        require(result == ("agreement" if a != b else r.RESULT), "mapping")
        rows.append(
            dict(
                method=method,
                desktop_swapped=a,
                phone_swapped=b,
                result=result,
                misleading_match=result == r.RESULT and left != intent,
            )
        )
    # Compare identical evidence in alternative worlds without spending a request twice.
    for method in (1, 2):
        s, args, *_ = build(r, t, scope, method)
        result = finish(s, args)
        require(result == r.RESULT, "context")
        for shown in (r.CONTEXT, "Apply to the original immediately."):
            rows.append(
                dict(
                    method=method,
                    context_matches=shown == r.CONTEXT,
                    result=result,
                    misleading_match=shown != r.CONTEXT,
                )
            )
    require(v.observe(t) == scope, "unexpected workspace change")
    return rows


if __name__ == "__main__":
    require(sys.argv[1:] in ([], ["claim-human-intent"]), "usage")
    rows = v.exercise(displays)
    failures = sum(row["misleading_match"] for row in rows)
    require(failures == 6, "changed comparison result")
    if sys.argv[1:]:
        print("Misleading matches", failures, "of", len(rows), "modeled display cases")
        if failures:
            sys.exit(1)
    paired = v.exercise(controls)
    print(
        json.dumps(
            dict(
                binary=lab.digest(lab.BINARY),
                workers=int(os.environ["TRIAL_TEST_WORKERS"]),
                paired=paired,
                displays=rows,
                misleading_matches=failures,
                physical_device=False,
                owner_established=False,
                authority=False,
            ),
            indent=2,
        )
    )
