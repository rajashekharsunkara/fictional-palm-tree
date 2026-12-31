"""Compare complete release runs without copying temporary paths or raw fixture content."""

import json
import sys
from pathlib import Path

out = Path(sys.argv[1])
evidence = Path(__file__).resolve().parents[1] / "folder_providers" / "evidence"
results = []
for w in (1, 4):
    for mode, count in (
        ("plain_folder", 10),
        ("dirty_git", 25),
        ("rollover_snapshots", 10),
    ):
        filename = f"{mode}-{w}.json"
        reference = json.loads((evidence / filename).read_bytes())
        current = json.loads((out / filename).read_bytes())
        key = (
            "workers",
            "tokio_worker_threads",
            "binary_sha256",
            "total",
            "passed",
            "failed",
        )
        if (
            any(current[k] != reference[k] for k in key)
            or current["total"] != count
            or current["passed"] != count
            or current["workers"] != w
        ):
            raise AssertionError(filename)
        ids = [x["id"] for x in current["cases"] if x["passed"]]
        if len(set(ids)) != count or ids != [x["id"] for x in reference["cases"]]:
            raise AssertionError("missing cases or changed order")
        results.append(dict(suite=mode, cases=ids, **{k: current[k] for k in key}))
print(json.dumps(results, indent=2))
