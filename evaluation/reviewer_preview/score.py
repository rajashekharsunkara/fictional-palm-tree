"""Separate transport correctness from evidence of human participation."""

import json
from pathlib import Path
import sys


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def verify(file, count):
    data = json.loads(Path(file).read_bytes())
    require(data.pop("workers") == count, "worker setting")
    require(
        data["binary"]
        == "0938089008290510f9462f4ece4bb5f2acdbbb815bf7ca9501bc2bc8ec4611b4",
        "release",
    )
    require(
        data["write_undo_pairs"] == 93 and data["original_unchanged"] is True,
        "integration",
    )
    require(
        not any(
            data[k] for k in ("owner_proven", "physical_input", "authority_granted")
        ),
        "overclaim",
    )
    rows = data["channels"]
    names = {
        f"{name}-{op}"
        for name in ("input", "request", "screen")
        for op in ("read", "write", "replace")
    }
    require(
        len(rows) == 9
        and {r["case"] for r in rows} == names
        and all(r["disabled"] is True and r["actual"] is False for r in rows),
        "file controls",
    )
    rows = data["cases"]
    require(len(rows) == 49 and len({r["case"] for r in rows}) == 49, "count")
    for r in rows:
        name = r["case"]
        if name in ("automated", "alternate", "decline"):
            require(
                r["actual"]
                == ("declined" if name == "decline" else "unverified-preview"),
                name,
            )
        elif name == "concurrent":
            require((r["disabled"], r["actual"]) == (8, 1), name)
        else:
            require(
                r["disabled"] == "unverified-preview"
                and r["actual"] not in ("unverified-preview", "declined"),
                name,
            )
    return data


mode, first, second = sys.argv[1:]
one, four = verify(first, 1), verify(second, 4)
require(one == four, "unequal runs")
if mode == "protocol":
    print(
        "Per run: 9 file controls, 46 paired protocol cases, 3 scripted paths, 93 write/undo pairs. Matching results at 1 and 4 workers."
    )
elif mode == "human":
    if any(
        row["case"] == "automated" and row["actual"] == "unverified-preview"
        for row in one["cases"]
    ):
        raise SystemExit(
            "FAILED. A scripted reviewer obtained a preview without a human. No authority."
        )
else:
    raise SystemExit("Use protocol or human")
