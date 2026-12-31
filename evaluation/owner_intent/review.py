"""Offline experiment only. No device input, authority or persistence."""

import secrets
import sys
from pathlib import Path
from threading import Lock

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from pyasn1.type import univ

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "protected_confirmation"))
import verifier as v  # noqa: E402
from verifier import check  # noqa: E402

# A fictional app. Never accept these fixtures as physical evidence.
PACKAGE = b"invalid.example.intent.fixture"
CARDS = (
    "Keep target.txt unchanged in this preview.",
    "Decline the request to keep target.txt unchanged in this preview.",
)
CONTEXT = "Demo revision 1. Preview only. No edits or permissions."
CONSEQUENCES = (CONTEXT, "Demo revision 1. Apply changes to the original immediately.")
RESULT = "unverified-match"


def number(raw):
    return int(v.decode(raw, univ.Integer()))


def numbers(raw):
    return list(map(int, v.decode(raw, univ.SetOf(componentType=univ.Integer()))))


def inspect_key(leaf, challenge, method, signer):
    key = leaf.public_key()
    check(
        "curve",
        isinstance(key, ec.EllipticCurvePublicKey)
        and isinstance(key.curve, ec.SECP256R1),
    )
    ext = leaf.extensions.get_extension_for_oid(v.ATTEST).value.value
    av, level, kv, kl, nonce, uid, sw, hw = v.fields(ext, 8)
    check("versions", (number(av), number(kv)) == (100, 100))
    check(
        "hardware",
        all(int(v.decode(t, univ.Enumerated())) in (1, 2) for t in (level, kl)),
    )
    check("challenge", v.octets(nonce) == challenge)
    check("identifier", v.octets(uid) == b"")
    software, hardware = v.authorizations(sw), v.authorizations(hw)
    check("software", set(software) == {709})
    check("per-use", not {503, 505, 506}.intersection(hardware))
    check("unexpected", set(hardware) <= {1, 2, 3, 5, 10, 503, 504, 505, 506, 702, 704})
    check(
        "method",
        method in (1, 2) and 504 in hardware and number(hardware[504]) == method,
    )
    check("sign-only", numbers(hardware[1]) == [2] and numbers(hardware[5]) == [4])
    check(
        "parameters", [number(hardware[i]) for i in (2, 3, 10, 702)] == [3, 256, 1, 0]
    )
    boot, locked, state, digest = v.fields(hardware[704], 4)
    check(
        "boot",
        bool(v.decode(locked, univ.Boolean()))
        and int(v.decode(state, univ.Enumerated())) == 0
        and bool(v.octets(boot))
        and bool(v.octets(digest)),
    )
    packages, signers = v.fields(v.octets(software[709]), 2)
    (package,) = v.decode(packages, univ.SetOf(componentType=univ.Any()))
    name, version = v.fields(package, 2)
    check("package", v.octets(name) == PACKAGE and number(version) == 1)
    check(
        "signer",
        list(
            map(bytes, v.decode(signers, univ.SetOf(componentType=univ.OctetString())))
        )
        == [signer],
    )
    return key


def message(ticket, role, choice, consequence):
    return cbor2.dumps(
        [
            "cc-fixture-v1",
            ticket,
            role,
            choice,
            CARDS[choice],
            consequence,
            CONSEQUENCES[consequence],
        ],
        canonical=True,
    )


def signed(key, signature, data):
    try:
        v.verify_signature(key, signature, data)
    except InvalidSignature:
        return False
    return True


class Review:
    """A single request inside a trusted, disposable coordinator."""

    def __init__(self, task, scope, desktop, pins, method, signer, trust):
        self.task = task
        self.scope = dict(scope)
        self.desktop = desktop
        self.pins = tuple(pins)
        self.method = method
        self.signer = signer
        self.trust = trust
        self.expires = v.now() + 600_000_000_000
        self.challenge = secrets.token_bytes(32)
        self.ticket = cbor2.dumps(
            [
                self.challenge,
                self.scope,
                self.pins,
                method,
                self.expires,
                CONSEQUENCES,
                CARDS,
            ],
            canonical=True,
        )
        self.lock = Lock()
        self.spent = self.closed = False

    def close(self):
        with self.lock:
            self.closed = True

    def finish(self, chain, desktop_answer, phone_answer):
        with self.lock:
            check("spent", not self.spent)
            self.spent = True
        leaf = v.path(chain, self.trust())
        phone = inspect_key(leaf, self.challenge, self.method, self.signer)
        check("desktop-pin", v.fingerprint(self.desktop) == self.pins[0])
        check("phone-pin", v.fingerprint(phone) == self.pins[1])
        check("distinct", self.pins[0] != self.pins[1])
        left, right = desktop_answer[0], phone_answer[0]
        desk_effect, phone_effect = desktop_answer[2], phone_answer[2]
        check(
            "explicit",
            all(
                type(c) is int and c in (0, 1)
                for c in (left, right, desk_effect, phone_effect)
            ),
        )
        check(
            "desktop-signature",
            signed(
                self.desktop,
                desktop_answer[1],
                message(self.ticket, "desktop", left, desk_effect),
            ),
        )
        check(
            "phone-signature",
            signed(
                phone,
                phone_answer[1],
                message(self.ticket, "phone", right, phone_effect),
            ),
        )
        check("agreement", left == right)
        check("consequence", desk_effect == phone_effect == 0)
        check("current", v.observe(self.task) == self.scope)
        with self.lock:
            check("closed", not self.closed)
            check("trust", still_trusted(chain, self.trust()))
            check("expired", v.now() < self.expires)
            return RESULT


def still_trusted(chain, trust):
    from OpenSSL.crypto import X509StoreContextError

    try:
        v.path(chain, trust)
    except (v.Refused, X509StoreContextError):
        return False
    return True
