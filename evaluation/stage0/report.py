"""Audit baseline rows before computing nearest-rank p50 and p95. No product pass implied."""

import json
import math
import sys
from pathlib import Path

from baseline import HERE, LIMITS, check

EVIDENCE = HERE / "evidence"
MEASURES = set(
    "doctor start list read refusal command edit static verify_bad stop_bad undo verify_restored stop_restored total".split()
)


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def audit(records, restricted=False):
    sizes = ["small"] if restricted else list(LIMITS["sizes"])
    indices = [0] if restricted else range(-LIMITS["warmups_per_size"], LIMITS["pairs_per_size"])
    check(
        [(r["size"], r["index"]) for r in records] == [(s, i) for i in indices for s in sizes],
        "missing, duplicate or reordered samples",
    )
    check(len({r["binary"] for r in records}) == 1, "mixed binaries")
    for size in sizes:
        check(
            len({(r["manifest"], r["input_bytes"]) for r in records if r["size"] == size}) == 1,
            "workload changed",
        )
    for row in records:
        check(
            "error" not in row and "step" not in row and row["restricted"] is restricted, "incomplete trial"
        )
        check(row["max_child_kib"] > 0 and row["child_cpu_ms"] > 0, "missing resources")
        for phase in ("cold", "warm"):
            data = row[phase]
            ms = data["ms"]
            check(ms.keys() == MEASURES | ({"initialize"} if phase == "cold" else set()), "missing measure")
            check(
                all(math.isfinite(v) and v > 0 for v in ms.values())
                and 2 * ms["total"] + 0.01 >= sum(ms.values())
                and data["retained_bytes"] >= 0,
                "invalid measure",
            )
            expected = dict(
                command="blocked" if restricted else "executed",
                edit_is_error=False,
                edit_lint_blocked=restricted,
                static_passed=True,
                bad="blocked" if restricted else "failed",
                restored="blocked" if restricted else "passed",
                stop=2 if restricted else 0,
            )
            check(data["evidence"] == expected, "unexpected outcome")


def percentiles(samples):
    values = sorted(samples)
    return [values[math.ceil(q * len(values)) - 1] for q in (0.50, 0.95)]


def summarize(records):
    audit(records)
    result = {}
    for size in LIMITS["sizes"]:
        batch = [r for r in records if r["size"] == size and r["index"] >= 0]
        summary = result[size] = {"pairs": len(batch), "bytes": batch[0]["input_bytes"]}
        for name in ["child_cpu_ms", "max_child_kib"]:
            summary[name] = percentiles(x[name] for x in batch)
        for phase in ("cold", "warm"):
            metrics = {k: percentiles(r[phase]["ms"][k] for r in batch) for k in batch[0][phase]["ms"]}
            metrics["retained_bytes"] = percentiles(r[phase]["retained_bytes"] for r in batch)
            summary[phase] = metrics
    return result


if __name__ == "__main__":
    directory = Path(sys.argv[1]) if len(sys.argv) > 1 else EVIDENCE
    active = rows(directory / "linux.jsonl")
    denied = rows(directory / "restricted.jsonl")
    audit(denied, True)
    for field in ("binary", "manifest", "input_bytes"):
        check(denied[0][field] == active[0][field], "restricted control differs")
    print(json.dumps(summarize(active), indent=2))
