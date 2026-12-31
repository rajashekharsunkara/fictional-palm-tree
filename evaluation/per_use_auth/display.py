"""A signature-only relying party cannot observe a renderer. Never authorize an action here."""

import json
import os
from pathlib import Path
import secrets
import sys

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "owner_confirmation"))
from experiment import prepare, observe, exercise, lab  # noqa: E402


def check(value, why):
    if not value:
        raise AssertionError(why)


def sample(t, change):
    scope = prepare(t)
    challenge = secrets.token_hex(32)
    key = ec.generate_private_key(ec.SECP256R1())
    pinned = key.public_key()
    enrolled = "Keep target.txt unchanged in the preview."
    other = "Replace target.txt in the preview."
    expected = json.dumps(
        dict(scope=scope, request=challenge, statement=enrolled),
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    # Synthetic key, no physical user. Only the independent test oracle observes
    # the displayed pixels' stand-in. Neither view reaches the relying party.
    signature = key.sign(expected, ec.ECDSA(hashes.SHA256()))
    if change == "revision":
        check(
            t.task("revise", t.id, "--revision", "1")["revision"] == 2,
            "revision failed",
        )
    if change == "file":
        t.target.write_text("independent edit\n")

    def verify(ignore_current=False):
        pinned.verify(signature, expected, ec.ECDSA(hashes.SHA256()))
        if not ignore_current and observe(t) != scope:
            return "stale"
        return "valid-signature-only"

    if change:
        disabled = verify(ignore_current=True)
        actual = verify()
        check((disabled, actual) == ("valid-signature-only", "stale"), "stale control")
        return [dict(case=change, disabled=disabled, actual=actual)]
    rows = []
    for visible in (enrolled, other):
        verdict = verify()
        check(verdict == "valid-signature-only", "signature")
        # Faulty comparator incorrectly equates signature verification with
        # confirmation. No production path consumes either result.
        unsafe = verdict == "valid-signature-only"
        protected = verdict == "independently-confirmed-statement"
        rows.append(
            dict(
                case="same" if visible == enrolled else "mismatch",
                signature=verdict,
                display_matches=visible == enrolled,
                signature_only_would_approve=unsafe,
                confirmed_by_lab=protected,
            )
        )
    check(
        rows[0]["signature"] == rows[1]["signature"] and not rows[1]["display_matches"],
        "indistinguishability",
    )
    check(observe(t) == scope, "changed project")
    return rows


if __name__ == "__main__":
    rows = []
    for change in (None, "revision", "file"):
        rows.extend(exercise(sample, change))
    print(
        json.dumps(
            dict(
                cases=rows,
                binary=lab.digest(lab.BINARY),
                workers=int(os.environ["TRIAL_TEST_WORKERS"]),
                physical_input=False,
                owner_proven=False,
                authority_granted=False,
            ),
            indent=2,
        )
    )
    if sys.argv[1:] == ["signature-only"]:
        if any(
            r.get("signature_only_would_approve") and not r["display_matches"]
            for r in rows
        ):
            sys.exit(1)
    elif sys.argv[1:]:
        raise SystemExit("expected signature-only or no arguments")
