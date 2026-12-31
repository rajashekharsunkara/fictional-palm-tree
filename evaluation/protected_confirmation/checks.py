"""Use ephemeral fake certificates. These never pass the CLI trust policy."""

import base64
import json
import os
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

import cbor2
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from OpenSSL.crypto import X509StoreContextError
from pyasn1.codec.der.encoder import encode
from pyasn1.type import univ, tag
import verifier as v

HERE = Path(__file__).resolve().parent
APP = b"x" * 32
Integer, E, B = univ.Integer, univ.Enumerated, univ.OctetString
ROWS = []


def require(ok, case):
    if not ok:
        raise AssertionError(case)


def group(*items, as_set=False):
    cls = univ.SetOf if as_set else univ.SequenceOf
    data = cls(componentType=univ.Any())
    for item in items:
        data.append(encode(item))
    return data


def context(n, item):
    return univ.Any(encode(item)).subtype(explicitTag=tag.Tag(128, 32, n))


def description(code, defect):
    appid = group(
        group(
            group(B(b"other" if defect == "app" else v.PACKAGE), Integer(1)),
            as_set=True,
        ),
        group(B(b"y" * 32 if defect == "signer" else APP), as_set=True),
    )
    sw = [context(709, B(encode(appid)))]
    hw = [
        context(1, group(Integer(0 if defect == "purpose" else 2), as_set=True)),
        context(2, Integer(3)),
        context(3, Integer(256)),
        context(5, group(Integer(4), as_set=True)),
    ]
    (sw if defect == "confirmation" else hw).append(context(508, univ.Null("")))
    hw.extend(
        [
            context(702, Integer(2 if defect == "generated" else 0)),
            context(
                704,
                group(
                    B(b"b" * 32),
                    univ.Boolean(defect != "locked"),
                    E(2 if defect == "verified-boot" else 0),
                    B(b"h" * 32),
                ),
            ),
        ]
    )
    return encode(
        group(
            Integer(2 if defect == "version" else 4),
            E(0 if defect == "attestation-level" else 1),
            Integer(41),
            E(0 if defect == "key-level" else 1),
            B(b"other" if defect == "enrollment-nonce" else code),
            B(b""),
            group(*sw),
            group(*hw),
        )
    )


def key():
    return ec.generate_private_key(ec.SECP256R1())


def cert(pub, issuer_key, issuer=None, extension=None):
    subject = x509.Name(
        [
            x509.NameAttribute(
                x509.NameOID.COMMON_NAME, "CA" if issuer is None else "fixture"
            )
        ]
    )
    now = datetime.now(timezone.utc)
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if issuer is None else issuer.subject)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), True)
    )
    if extension is not None:
        b = b.add_extension(x509.UnrecognizedExtension(v.ATTEST, extension), False)
    return b.sign(issuer_key, hashes.SHA256())


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def fixture(code, defect="", choice="preserve"):
    ca, device = key(), key()
    ext = description(code, defect)
    root = cert(
        ca.public_key(), ca, extension=ext if defect == "attested-leaf" else None
    )
    leaf = cert(device.public_key(), ca, root, ext)
    msg = {"prompt": v.statement(code, choice), "extra": code}
    if defect == "text":
        msg["prompt"] = msg["prompt"].replace("No edits", "Run edits")
    if defect == "hidden":
        msg["extra"] = b"z" * 32
    if defect == "additional":
        msg["permission"] = True
    raw = cbor2.dumps(msg)
    if defect == "trailing":
        raw += cbor2.dumps(msg)
    signing_key = key() if defect == "signature" else device
    sig = signing_key.sign(raw, ec.ECDSA(hashes.SHA256()))
    chain = [b64(c.public_bytes(serialization.Encoding.DER)) for c in (leaf, root)]
    obj = dict(chain=chain, message=b64(raw), signature=b64(sig))
    packet = json.dumps(obj).encode()
    pin = v.fingerprint(
        key().public_key() if defect == "pairing" else device.public_key()
    )
    trust = ([root], {leaf.serial_number} if defect == "revoked" else set())
    return packet, pin, trust


def rejection(call):
    try:
        return call()
    except v.Refused as e:
        return str(e)
    except InvalidSignature:
        return "invalid-signature"
    except X509StoreContextError:
        return "untrusted-chain"


def disabled(name):
    check = v.check

    def skip(selected, condition):
        check(selected, selected == name or condition)

    return patch.object(v, "check", skip)


def row(name, bad, actual, expected):
    require(actual == expected and bad != actual, (name, bad, actual))
    ROWS.append(dict(case=name, disabled=bad, actual=actual))


def policy(t):
    scope = v.prepare(t)
    code = v.Session(t, scope, APP).code
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(
            [
                "java",
                "-m",
                "jdk.compiler/com.sun.tools.javac.Main",
                "-d",
                tmp,
                HERE / "android/Statement.java",
                HERE / "CheckText.java",
            ],
            check=True,
        )
        lines = subprocess.check_output(
            [
                "java",
                "-cp",
                tmp,
                "org.codecompanion.confirmationlab.CheckText",
                code.decode(),
            ],
            text=True,
        ).splitlines()
    require(
        lines == [v.statement(code, c) for c in ("preserve", "decline")], "phone text"
    )
    for choice in ("preserve", "decline"):
        session = v.Session(t, scope, APP)
        result = session.finish(*fixture(session.code, choice=choice))
        require(result == choice, "synthetic choice")
        ROWS.append(dict(case="synthetic-" + choice, actual="fixture-only"))

    for defect in (
        "version",
        "attestation-level",
        "key-level",
        "enrollment-nonce",
        "confirmation",
        "purpose",
        "generated",
        "locked",
        "verified-boot",
        "app",
        "signer",
        "revoked",
        "attested-leaf",
        "pairing",
        "text",
        "hidden",
        "additional",
        "trailing",
        "signature",
        "untrusted-chain",
    ):
        packet, pin, trust = fixture(code, defect)
        expected = defect
        if defect in ("text", "hidden", "additional", "trailing"):
            fault = patch.object(v, "read_statement", return_value="preserve")
            expected = "signed-message"
        elif defect == "signature":
            fault = patch.object(v, "verify_signature", return_value=None)
            expected = "invalid-signature"
        elif defect == "untrusted-chain":
            trusted = trust
            trust = ([cert((k := key()).public_key(), k)], set())
            actual_path = v.path
            fault = patch.object(
                v, "path", side_effect=lambda c, _: actual_path(c, trusted)
            )
        else:
            fault = disabled(defect)

        def verify():
            return v.validate(packet, trust, APP, code, pin)

        with fault:
            bad = verify()
        require(bad == "preserve", "insensitive " + defect)
        row(defect, bad, rejection(verify), expected)

    for choice in ("preserve", "decline"):

        def race():
            session = v.Session(t, scope, APP)
            args = fixture(session.code, choice=choice)
            gate = Barrier(4)

            def run(_):
                gate.wait(timeout=10)
                return rejection(lambda: session.finish(*args))

            with ThreadPoolExecutor(4) as pool:
                results = list(pool.map(run, range(4)))
            require(set(results) <= {choice, "consumed"}, "race")
            return results.count(choice)

        with disabled("consumed"):
            bad = race()
        require(bad == 4, "race control")
        row("four-" + choice, bad, race(), 1)

    for defect in ("expired", "restart", "late"):

        def run():
            session = v.Session(t, scope, APP)
            args = fixture(session.code)
            if defect == "expired":
                session.expiry = 0
            if defect == "restart":
                session = v.Session(t, scope, APP)
            if defect == "late":
                with patch.object(
                    v, "now", side_effect=[session.expiry - 1, session.expiry]
                ):
                    return session.finish(*args)
            return session.finish(*args)

        if defect == "restart":
            # Compare against an old live session that is incorrectly reused.
            with patch.object(v.secrets, "token_hex", return_value="0" * 32):
                bad = run()
            expected = "enrollment-nonce"
        else:
            with disabled("expired"):
                bad = run()
            expected = "expired"
        require(bad == "preserve", defect)
        row(defect, bad, rejection(run), expected)
    require(v.observe(t) == scope, "lab changed evidence")


def stale(t, when):
    scope = v.prepare(t)
    s = v.Session(t, scope, APP)
    args = fixture(s.code)
    original = v.validate

    def change():
        if when == "revision":
            require(
                t.task("revise", t.id, "--revision", "1")["revision"] == 2, "revise"
            )
        else:
            t.target.write_text("external save\n")

    def delayed(*a):
        answer = original(*a)
        change()
        return answer

    if when == "before":
        change()
        return s.finish(*args)
    with patch.object(v, "validate", delayed):
        return s.finish(*args)


if __name__ == "__main__":
    v.exercise(policy)
    for timing in ("before", "revision", "after"):
        with disabled("current"):
            bad = v.exercise(stale, timing)
        require(bad == "preserve", "stale control")
        row(
            "change-" + timing,
            bad,
            rejection(lambda: v.exercise(stale, timing)),
            "current",
        )
    print(
        json.dumps(
            dict(
                workers=int(os.environ["TRIAL_TEST_WORKERS"]),
                cases=ROWS,
                synthetic_certificates=True,
                real_device_verified=False,
                owner_proven=False,
                authority_granted=False,
            ),
            indent=2,
        )
    )
