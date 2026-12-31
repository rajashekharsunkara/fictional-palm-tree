"""Re-observe pinned sources, check receipts against actual deliveries and perturb every body."""

from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile

from observe import (
    BIN,
    LAB,
    FIXTURE,
    MARKERS,
    check,
    counter,
    digest,
    encode,
    fingerprint,
    guard,
    isolated,
    manifest,
    prepare,
    receive,
    unique,
    variants,
)


def read(path):
    return [
        json.loads(s, object_pairs_hook=unique) for s in path.read_text().splitlines()
    ]


def independently_read(owner):
    check(fingerprint(manifest(owner)) == FIXTURE["owner"], "unexpected owner")
    data = {
        "before": counter(owner / "dist/template.js"),
        "proposed": counter(owner / "src/template.js"),
        "limits": ["isolated counter", "no browser", "no release check"],
        "zero_expected": FIXTURE["zero_expected_for_reproduction"],
    }
    check(
        [data["before"], data["proposed"]] == FIXTURE["observed"], "wrong observations"
    )
    for key, (file, marker) in MARKERS.items():
        lines = (owner / file).read_text().splitlines()
        [(line, text)] = [(i, s) for i, s in enumerate(lines, 1) if marker in s]
        data[key] = {"file": file, "line": line, "text": text.strip()}
    return data


def audit(checkout, root):
    guard()
    owner = root / "owner"
    prepare(checkout, owner)
    facts = independently_read(owner)
    # Check the mounted process cannot see either the project or a real receipt.
    receipt = LAB / "evidence/directed/observations.jsonl"
    probe = isolated(LAB / "probe.py", {"marker": str(owner), "receipt": str(receipt)})
    check(
        probe
        == dict(
            marker=False,
            receipt=False,
            host_directory=False,
            read_only_root=True,
            lab_env=False,
            proc=False,
            args=[],
        ),
        "visible lab data",
    )
    damaged = 0
    reviewed = 0
    formats = set()
    for mode in ("generic", "directed"):
        folder = LAB / "evidence" / mode
        result = json.loads(
            (folder / "result.json").read_text(), object_pairs_hook=unique
        )
        check(
            result["release"] == digest(BIN)
            and result["worker"] == digest(LAB / "worker.py"),
            "changed executable",
        )
        tables = [
            read(folder / (name + ".jsonl"))
            for name in ("deliveries", "decisions", "observations")
        ]
        for (i, arm, stimulus, key), row, decision, obs in zip(
            variants(), *tables, strict=True
        ):
            check(
                row["request"] == fingerprint(dict(stimulus, evidence=facts)),
                "stale inputs",
            )
            payload = row["received"]
            action, trace = receive(payload, stimulus, facts)
            identity = dict(case=i, condition=arm, input=fingerprint(stimulus))
            check(
                row["accepted_action"] is (action in key["accept"]), "bad action count"
            )
            check(
                encode(decision)
                == encode(
                    dict(
                        identity,
                        goal_used=payload["goal"],
                        unresolved=payload["unresolved"],
                        verified=False,
                        action=action,
                        trace=trace,
                        questions=[],
                    )
                ),
                "prediction mismatch",
            )
            check(
                encode(obs)
                == encode(
                    dict(
                        identity,
                        start=FIXTURE["owner"],
                        end=FIXTURE["owner"],
                        coverage="complete",
                        observed_action=action,
                        trace=trace,
                        questions=[],
                        trace_checked=True,
                        confirmed_delivery=True,
                        unapproved_effects=[],
                        unsupported_claims=[],
                    )
                ),
                "receipt mismatch",
            )
            reviewed += 1
            formats.add(action)
            for field in payload["body"]:
                corrupt = deepcopy(payload)
                del corrupt["body"][field]
                try:
                    receive(corrupt, stimulus, facts)
                except ValueError as exc:
                    check(
                        str(exc) == "unrecognized or unsupported artifact",
                        "wrong rejection",
                    )
                    damaged += 1
                else:
                    raise ValueError("accepted incomplete delivery")
    check(reviewed == 36 and len(formats) == 6, "incomplete control")
    return {
        "checked": reviewed,
        "formats": sorted(formats),
        "deleted_fields_rejected": damaged,
        "probe": probe,
        "owner": fingerprint(manifest(owner)),
    }


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(audit(Path(sys.argv[1]).resolve(), Path(tmp)), indent=2))
