"""Cross-check preserved evidence. Joint rollback is a separate, blocking claim."""

from pathlib import Path
from itertools import product
import json
import sys

e = Path(__file__).resolve().parent / "evidence"


def read(name):
    return json.loads((e / name).read_text())


def lines(name):
    return [json.loads(x) for x in (e / name).read_text().splitlines()]


def require(ok, label):
    if not ok:
        raise ValueError(label)


prior = lines("prior-fault1.jsonl")
cases = {x["case"] for x in prior}
require(
    len(cases) == len(prior) == 14
    and all(not x["passed"] and not all(x["checks"].values()) for x in prior),
    "prior controls",
)
binaries = {k: read(f"{k}1.json")["binary"] for k in ("release", "first", "new")}
binaries["prior"] = prior[0]["binary"]
require(len(set(binaries.values())) == 4, "binary identity")
expected = set(
    product((499, 500, 501), ("before", "after"), ("none", "inplace", "replace"))
)
failed = []
for n in (1, 4):
    for name in ("release", "first", "new"):
        data = read(f"{name}{n}.json")
        require(data["workers"] == n and data["binary"] == binaries[name], name)
        rows = data["rows"]
        require(
            len(rows) == len(expected)
            and {(r["later"], r["boundary"], r["save"]) for r in rows} == expected,
            name,
        )
        require(
            all(
                r["unchanged"]
                and r["completion"]
                == ("unknown" if name == "release" else "incomplete")
                for r in rows
            ),
            name,
        )
    for name, prefix, count in [("first", "first-", 29), ("new", "", 30)]:
        data = read(f"{prefix}cap{n}.json")
        summary = data["summary"]
        require(
            data["binary_sha256"] == binaries[name]
            and data["workers"] == n
            and summary["total"] == 30
            and summary["passed"] == count
            and summary["failed"] == 30 - count
            and summary["ignored"] == summary["unverified"] == 0,
            "capture",
        )
    rows = lines(f"new-fault{n}.jsonl")
    require(
        len(rows) == len(cases) and {x["case"] for x in rows} == cases, "fault coverage"
    )
    require(
        all(
            x["binary"] == binaries["new"]
            and x["workers"] == n
            and x["passed"]
            and all(x["checks"].values())
            for x in rows
        ),
        "faults",
    )
    for name in ("prior", "new"):
        data = read(f"{name}-late{n}.json")
        rows = data["rows"]
        require(
            data["workers"] == n
            and data["binary"] == binaries[name]
            and len(rows) == 3
            and {r["save"] for r in rows} == {"none", "equal", "different"},
            "late fixtures",
        )
        require(
            all(
                r["completion"] == "incomplete" and r["ledger"] == "allowed"
                for r in rows
            ),
            "late state",
        )
        if name == "new":
            require(
                all(
                    r["undo_refused"]
                    and r["explained"]
                    and r["unchanged"]
                    and r["still_pending"]
                    for r in rows
                ),
                "late refusal",
            )
        else:
            require(
                all(r["unchanged"] == (r["save"] == "different") for r in rows),
                "late control",
            )
    print(
        f"Worker count {n}. Revised candidate retained 6 unfinished writes across 18 observations. Faults 14/14, late kills 3/3, prior capture tests 30/30."
    )
    joint = read(f"joint{n}.json")
    require(
        joint["binary"] == binaries["new"]
        and joint["workers"] == n
        and joint["later_save_preserved"],
        "rollback setup",
    )
    if not joint["unfinished_found"] and (not joint["refused"] or joint["new_write"]):
        failed.append(n)
if failed:
    sys.exit(
        f"FAIL. Joint rollback lost history and allowed mutation at worker counts {failed}."
    )
