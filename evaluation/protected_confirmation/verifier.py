"""Android hardware confirmation lab. One disposable Linux read. Never an authorization."""

import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
import sys
from threading import Lock
import time
import urllib.request

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from OpenSSL import crypto
from pyasn1.codec.der import decoder, encoder
from pyasn1.type import tag, univ

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "owner_confirmation"))
from experiment import observe, prepare, exercise  # noqa: E402

ATTEST = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
PROVISION = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30")
PACKAGE = b"org.codecompanion.confirmationlab"
LIMIT = 131072


class Refused(ValueError):
    pass


def check(name, condition):
    if not condition:
        raise Refused(name)


def unique(pairs):
    result = dict(pairs)
    check("duplicate", len(result) == len(pairs))
    return result


def google():
    # Never send a challenge, serial, file, choice or device information to these endpoints.
    def get(endpoint):
        url = "https://android.googleapis.com/attestation/" + endpoint
        with urllib.request.urlopen(url, timeout=12) as response:
            check("source", response.url == url and response.status == 200)
            data = response.read(4_000_001)
            check("length", len(data) <= 4_000_000)
            return json.loads(data, object_pairs_hook=unique)

    roots = [x509.load_pem_x509_certificate(r.encode()) for r in get("root")]
    entries = get("status")["entries"]
    check("trust-data", bool(roots) and isinstance(entries, dict))
    return roots, {int(k, 16) for k in entries}


def decode(raw, spec):
    data = bytes(raw)
    item, rest = decoder.decode(data, asn1Spec=spec)
    check("der", not rest and encoder.encode(item) == data)
    return item


def fields(raw, count):
    seq = decode(raw, univ.SequenceOf(componentType=univ.Any()))
    check("fields", len(seq) == count)
    return list(seq)


def octets(raw):
    return bytes(decode(raw, univ.OctetString()))


def authorizations(raw):
    # Keep optional vendor fields opaque. Decode required explicit DER tags with pyasn1.
    items = decode(raw, univ.SequenceOf(componentType=univ.Any()))
    values = {}
    for item in items:
        value, rest = decoder.decode(bytes(item))
        check("explicit-der", not rest)
        kind = value.tagSet[-1]
        check(
            "explicit",
            kind.tagClass == tag.tagClassContext
            and kind.tagFormat == tag.tagFormatConstructed,
        )
        check("unique-tag", kind.tagId not in values)
        values[kind.tagId] = bytes(decode(item, univ.Any().subtype(explicitTag=kind)))
    return values


def verify_extension(raw, code, app):
    av, level, version, keylevel, nonce, _, sw, hw = fields(raw, 8)
    check(
        "version",
        int(decode(av, univ.Integer())) >= 3
        and int(decode(version, univ.Integer())) >= 4,
    )
    check("attestation-level", int(decode(level, univ.Enumerated())) in (1, 2))
    check("key-level", int(decode(keylevel, univ.Enumerated())) in (1, 2))
    check("enrollment-nonce", octets(nonce) == code)
    software, hardware = authorizations(sw), authorizations(hw)
    check(
        "confirmation",
        508 in hardware
        and 508 not in software
        and bytes(decode(hardware[508], univ.Null())) == b"",
    )
    check(
        "purpose",
        list(map(int, decode(hardware[1], univ.SetOf(componentType=univ.Integer()))))
        == [2],
    )
    check("generated", int(decode(hardware[702], univ.Integer())) == 0)
    boot_key, locked, state, boot_hash = fields(hardware[704], 4)
    check("locked", bool(decode(locked, univ.Boolean())))
    check(
        "verified-boot",
        int(decode(state, univ.Enumerated())) == 0
        and bool(octets(boot_key))
        and bool(octets(boot_hash)),
    )
    packages, signers = fields(octets(software[709]), 2)
    (package,) = decode(packages, univ.SetOf(componentType=univ.Any()))
    name, version = fields(package, 2)
    check("app", octets(name) == PACKAGE and int(decode(version, univ.Integer())) == 1)
    check(
        "signer",
        list(map(bytes, decode(signers, univ.SetOf(componentType=univ.OctetString()))))
        == [app],
    )


def path(chain, trust):
    roots, revoked = trust
    check("chain-length", 2 <= len(chain) <= 8)
    store = crypto.X509Store()
    for root in roots:
        store.add_cert(crypto.X509.from_cryptography(root))
    leaf, *rest = [crypto.X509.from_cryptography(c) for c in chain]
    ctx = crypto.X509StoreContext(store, leaf, rest)
    verified = [c.to_cryptography() for c in ctx.get_verified_chain()]
    check("anchor", verified[-1] in roots and len(verified) >= 2)
    check("revoked", all(c.serial_number not in revoked for c in verified))
    # Strict subset. Never follow an untrusted extension added below an attested key.
    positions = [
        i for i, c in enumerate(verified) if ATTEST in [ext.oid for ext in c.extensions]
    ]
    check("attested-leaf", positions == [0])
    provisioning = [
        i
        for i, c in enumerate(verified)
        if PROVISION in [ext.oid for ext in c.extensions]
    ]
    check("provisioning", provisioning in ([], [1]))
    return verified[0]


def fingerprint(pub):
    return hashlib.sha256(
        pub.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).digest()


def statement(code, choice):
    action = {
        "preserve": "Preserve target.txt in this preview.",
        "decline": "Decline the request to preserve target.txt in this preview.",
    }[choice]
    return f"CC lab {code[:8].decode('ascii')} / Demo revision 1. {action} No edits or permissions."


def validate(packet, trust, app, code, pin):
    check("size", len(packet) <= LIMIT)
    obj = json.loads(packet, object_pairs_hook=unique)
    check(
        "schema",
        set(obj) == {"chain", "signature", "message"}
        and isinstance(obj["chain"], list),
    )

    def unb64(s):
        return base64.b64decode(s, validate=True)

    leaf = path([x509.load_der_x509_certificate(unb64(s)) for s in obj["chain"]], trust)
    key = leaf.public_key()
    check(
        "key",
        isinstance(key, ec.EllipticCurvePublicKey)
        and isinstance(key.curve, ec.SECP256R1),
    )
    check("pairing", fingerprint(key) == pin)
    verify_extension(
        leaf.extensions.get_extension_for_oid(ATTEST).value.value, code, app
    )
    msg = unb64(obj["message"])
    check("message-size", len(msg) <= 1024)
    verify_signature(key, unb64(obj["signature"]), msg)
    return read_statement(msg, code)


def verify_signature(key, signature, msg):
    key.verify(signature, msg, ec.ECDSA(hashes.SHA256()))


def read_statement(msg, code):
    # Compare to the exact two locally constructed CBOR maps. No untrusted CBOR
    # is decoded. Reject extra fields, ambiguous encodings and invisible differences.
    for choice in ("preserve", "decline"):
        text = statement(code, choice)
        if msg in (
            cbor2.dumps({"prompt": text, "extra": code}),
            cbor2.dumps({"extra": code, "prompt": text}),
        ):
            return choice
    raise Refused("signed-message")


def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


class Session:
    """One attempt. Keep all trusted state in this process. No restart, retry or reissue."""

    def __init__(self, task, scope, app):
        self.task = task
        self.scope = dict(scope)
        self.app = app
        self.code = secrets.token_hex(16).encode("ascii")
        self.expiry = now() + 600_000_000_000
        self.used = False
        self.lock = Lock()

    def finish(self, packet, pin, trust):
        with self.lock:
            check("consumed", not self.used)
            self.used = True
        check("expired", now() < self.expiry)
        check("current", observe(self.task) == self.scope)
        result = validate(packet, trust, self.app, self.code, pin)
        check("current", observe(self.task) == self.scope)
        check("expired", now() < self.expiry)
        return result


def hex_input(s):
    check("fingerprint-format", re.fullmatch("[0-9a-f]{64}", s))
    return bytes.fromhex(s)


def run(t, signer_file):
    app = hex_input(Path(signer_file).read_text().strip())
    session = Session(t, prepare(t), app)
    print("Disposable Demo project. One request expires in 10 minutes.")
    print("Enter this public request on the phone", session.code.decode(), flush=True)
    print(statement(session.code, "preserve"))
    print(statement(session.code, "decline"))
    pin = hex_input(
        input(
            "Enter the public key fingerprint directly from your phone before choosing, or Enter to cancel\n"
        ).strip()
    )
    filename = input(
        "After confirming on the phone, enter the private response file path or Enter to cancel\n"
    )
    check("cancelled", bool(filename))
    with open(filename, "rb") as handle:
        packet = handle.read(LIMIT + 1)
    choice = session.finish(packet, pin, google())
    print("Protected response verified for the paired key.", choice)
    print("Owner identity remains unverified. No action, permission or learning.")


if __name__ == "__main__":
    try:
        exercise(run, sys.argv[1])
    except (Exception, KeyboardInterrupt):
        print(
            "No verified response. Stopped. No action or permission.", file=sys.stderr
        )
        sys.exit(1)
