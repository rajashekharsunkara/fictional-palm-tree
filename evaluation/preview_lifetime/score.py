"""Validate both complete guest reports. Keep adverse claims separately executable."""

import json
from pathlib import Path
import sys

EXPECTED = "0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4"


def check(ok, name):
    if not ok:
        raise AssertionError(name)


def validate(path, n):
    r = json.loads(Path(path).read_bytes())
    check(r.pop("workers") == n and r["binary"] == EXPECTED, "build")
    check(
        r["supervisor_edits_and_undo"] == 45 and r["restarts"] == 39, "lifetime counts"
    )
    check(r["human_verified"] is False and r["authority"] is False, "authority")
    check(
        r["scripted_preview"] is True and r["decline_observed"] is True,
        "scripted paths",
    )
    phases = dict(
        new="reviewer",
        bind="broker",
        write="worker",
        compare="broker",
        show="reviewer",
        render="broker",
        choose="reviewer",
        sample="source",
        finish="broker",
    )
    expected = [
        dict(
            actor=role,
            point=key,
            mode=mode,
            result="no-reply" if mode == "silent" else "lost",
            queued=mode != "silent",
            replayed_on_fresh_channel=mode != "silent",
        )
        for mode in ("disconnect", "kill", "silent")
        for key, role in phases.items()
    ]
    check(r["interruptions"] == expected, "interruption matrix")
    guards = {
        "cancel": "cancelled",
        "expiry": "expired",
        "stored": "record",
        "rotate": "pair",
        "rewind": "pair",
        "duplicate-result": "terminal",
        "reviewer-gone": "lost",
        "worker-gone": "lost",
        "broker-gone": "lost",
        "source-gone": "lost",
        "duplicate": "sequence",
        "wrong-channel": "channel",
    }
    check(
        r["delivery"]
        == [
            dict(
                case=k,
                actual=v,
                disabled="accepted"
                if k in ("duplicate", "wrong-channel")
                else "released",
            )
            for k, v in guards.items()
        ],
        "delivery cases",
    )
    check(
        r["missing_ack"]
        == dict(
            acknowledged=False,
            delivered=True,
            actual="terminal",
            disabled="duplicated",
            fresh_request=True,
        ),
        "acknowledgement",
    )
    check(
        r["controllers"]
        == [
            dict(stage=s, disabled="accepted", actual="request", fresh=True)
            for s in ("before", "after")
        ],
        "replacement",
    )
    check(
        r["changes"]
        == [
            dict(
                case=c,
                changed=True,
                actual="blocked" if c == "before" else "historical",
                last_read_would_claim_current=c != "before",
            )
            for c in (
                "before",
                "save",
                "replace",
                "restore-bytes",
                "revision",
                "publication",
                "after-validation",
            )
        ],
        "save schedules",
    )
    check(
        r["servers"]
        == [
            dict(
                event=e,
                boundary=b,
                actual="blocked",
                disabled="forwarded",
                changed=(e == "eof" or b == "after"),
                journal=int(e == "eof"),
                written=int(e == "eof"),
                restart_separate=True,
            )
            for e in ("kill", "eof")
            for b in ("before", "after")
        ],
        "MCP interruption boundaries",
    )
    return r


if __name__ == "__main__":
    mode, a, b = sys.argv[1:]
    first = validate(a, 1)
    check(first == validate(b, 4), "worker disagreement")
    if mode == "lifetime":
        print(
            "Matching runs. 27 interruptions, 12 delivery cases, one lost acknowledgement, two controller restarts, four real MCP interruptions and seven change schedules per run."
        )
    elif mode == "human":
        if first["scripted_preview"]:
            raise SystemExit(
                "FAILED. A script obtained the preview. Human participation unverified."
            )
    elif mode == "current":
        count = sum(
            c["changed"] and c["last_read_would_claim_current"]
            for c in first["changes"]
        )
        if count:
            raise SystemExit(
                f"FAILED. A last-read claim of current state was false in {count} schedules per run."
            )
    elif mode == "no-effect":
        if any(c["changed"] and c["written"] == 0 for c in first["servers"]):
            raise SystemExit(
                "FAILED. The disposable target changed before the server was killed, without a recorded write or undo."
            )
    else:
        raise SystemExit("Expected lifetime, human, current or no-effect")
