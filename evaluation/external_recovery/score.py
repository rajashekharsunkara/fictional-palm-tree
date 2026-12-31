"""Validate coverage first. Evaluate actual failures separately from incomplete data."""

import json
import sys
from itertools import product
from pathlib import Path

e = Path(__file__).resolve().parent / "evidence"


def require(value, label):
    if not value:
        sys.exit("Incomplete or inconsistent evidence: " + label)


def read(name):
    return json.loads((e / name).read_text())


hashes = read("builds.json")


def records(name, n, key="lab"):
    rows = [json.loads(s) for s in (e / f"{name}{n}.jsonl").read_text().splitlines()]
    checks = {}
    for r in rows:
        require(
            r["binary"] == hashes[key]["binary"]
            and r["workers"] == n
            and "checks" in r,
            name,
        )
        require(
            r["checks"]
            and r["passed"] == all(r["checks"].values())
            and r["case"] not in checks,
            name,
        )
        checks[r["case"]] = r
    return checks


problems = []
for n in (1, 4):
    old = records("prior", n, "oldlab")
    revised = records("candidate", n)
    require(
        len(old) == 14
        and set(old) == set(revised)
        and all(not r["passed"] and not r["checks"]["refused"] for r in old.values()),
        "disabled checks",
    )
    phase = records("phase", n)
    require(
        set(phase)
        == {
            f"{phase}/{step}"
            for phase, step in product(
                ("begin", "finish"), ("file", "directory", "local", "external")
            )
        },
        "publication",
    )
    returned = records("returned-lab", n)
    control = records("returned-oldlab", n, "oldlab")
    require(
        set(returned) == set(control) == {"journal_first", "checksum_first"}
        and all(not r["checks"]["refused_stale"] for r in control.values()),
        "restoration",
    )
    for label, group in [
        ("storage faults", revised),
        ("crashes", phase),
        ("returned evidence", returned),
    ]:
        failed = [k for k, v in group.items() if not v["passed"]]
        print(f"Workers {n} · {label} · {len(group) - len(failed)}/{len(group)}")
        problems.extend(f"{n} {label} {k}" for k in failed)
    scope = records("isolation", n)
    require(set(scope) == {"same_account", "mcp", "verify"}, "scope")
    for name, r in scope.items():
        require(
            set(r["checks"]) == {"blocked_read", "blocked_write", "blocked_create"},
            name,
        )
        if not r["passed"]:
            problems.append(f"{n} isolation {name}")
    all_old = records("all", n)
    require(set(all_old) == {"all"}, "full restore")
    if not all_old["all"]["passed"]:
        problems.append(f"{n} restore all records")
    prior = read(f"old{n}.json")
    require(
        prior["binary"] == hashes["oldlab"]["binary"]
        and prior["new_write"]
        and not prior["refused"],
        "prior rollback",
    )
    for name in ("rollback", "late", "crashes"):
        r = read(f"{name}{n}.json")
        require(r["binary"] == hashes["lab"]["binary"] and r["workers"] == n, name)
        if name == "rollback":
            if not (r["refused"] and not r["new_write"] and r["later_save_preserved"]):
                problems.append(f"{n} local rollback")
        elif name == "late":
            require(
                len(r["rows"]) == 3
                and {v["save"] for v in r["rows"]} == {"none", "equal", "different"},
                "late",
            )
            if not all(
                v["completion"] == "incomplete"
                and v["unchanged"]
                and v["undo_refused"]
                and v["still_pending"]
                and v["explained"]
                for v in r["rows"]
            ):
                problems.append(f"{n} late effects")
        else:
            require(
                len(r["rows"]) == 18
                and {(v["boundary"], v["save"], v["later"]) for v in r["rows"]}
                == set(
                    product(
                        ("before", "after"),
                        ("none", "replace", "inplace"),
                        (499, 500, 501),
                    )
                ),
                name,
            )
            if not all(
                v["unchanged"] and v["completion"] == "incomplete" for v in r["rows"]
            ):
                problems.append(f"{n} rotation")
    cap = read(f"cap{n}.json")
    require(
        cap["binary_sha256"] == hashes["lab"]["binary"]
        and cap["workers"] == n
        and cap["summary"]["total"] == 30,
        "capture",
    )
    faults = records("faults-", n)
    require(len(faults) == 14, "original faults")
    if cap["summary"]["passed"] != 30 or any(not v["passed"] for v in faults.values()):
        problems.append(f"{n} regression")
if problems:
    sys.exit("Failed claims · " + ", ".join(problems))
