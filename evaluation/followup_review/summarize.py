"""Collect outcomes only. Check the actual binary and both instrumentation hashes."""

import hashlib
import json
import sys
from pathlib import Path

out = Path(sys.argv[1])


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def binary(key):
    return digest(
        Path((out / key).read_text().strip())
        / "code-companion-rs/target/debug/code-companion"
    )


def load(file):
    return json.loads((out / file).read_text())


def fields(obj, *keys):
    return {k: obj[k] for k in keys}


hashes = {key: binary(key) for key in ["lab", "probe", "route"]}
result = {"hashes": hashes, "runs": {}, "status": {}}
for group in ["integration", "review", "writers"]:
    result["status"][group] = dict(
        row.split() for row in (out / group / "status").read_text().splitlines()
    )
for n in [1, 4]:
    records = {}
    result["runs"][n] = records
    for group, names in [
        (
            "integration",
            ["held", "detail", "live", "overlap", "ordinary", "rollback", "acceptance"],
        ),
        ("writers", ["preview", "matrix", "extended"]),
        ("review", ["goals", "ext", "observer", "actors", "human"]),
        ("", ["route", "attr"]),
    ]:
        for name in names:
            label = name + str(n)
            ext = (
                "stdout"
                if name in ("held", "overlap", "ordinary", "rollback", "human")
                else "json"
            )
            path = Path(group) / f"{label}.{ext}"
            if name == "acceptance":
                path = Path(group) / f"ac{n}/acceptance_v2.json"
            report = load(path)
            if group:
                assert label in result["status"][group]
            if "workers" in report:
                assert report["workers"] == n
            key = "probe" if name == "overlap" else "lab"
            assert (
                report.get(
                    "binary_sha256", report.get("plain_sha256", report.get("binary"))
                )
                == hashes[key]
            ), name
            if name in ("live", "route"):
                assert (
                    report["probe_binary_sha256"]
                    == hashes["probe" if name == "live" else "route"]
                )
            if name in ("matrix", "extended"):
                assert report["probe_sha256"] == hashes["probe"]
            summary = {"source_sha256": digest(out / path)}
            records[name] = summary
            if name == "acceptance":
                assert report["run_complete"] and not report["interrupted"]
                summary.update(
                    fields(
                        report,
                        "original_21_counts",
                        "diagnostic_6_counts",
                        "bwrap",
                        "worker_propagation",
                    )
                )
                summary["cases"] = {
                    c["check_id"]: c["status"] for c in report["checks"]
                }
            elif name in ("held", "rollback", "human"):
                summary.update(report)
            elif name in ("ordinary", "overlap"):
                summary["safe"] = [r["safe"] for r in report["cases"]]
            elif name == "actors":
                summary.update(
                    fields(
                        report, "ok", "cleanroom_ran", "human_evidence", "worker_probe"
                    )
                )
            elif name == "observer":
                summary.update(
                    fields(
                        report,
                        "passed",
                        "failed",
                        "daemon_bwrap_isolated",
                        "worker_probe",
                        "human_evidence",
                    )
                )
                summary["cases"] = {
                    r["case"]: r["holds"]
                    for r in report["results"] + report["paired_controls"]
                }
            else:
                for field in [
                    "counts",
                    "passed",
                    "failed",
                    "total",
                    "classifications",
                    "worker_probe",
                ]:
                    if field in report:
                        summary[field] = report[field]
                keys = [
                    "id",
                    "case",
                    "observed",
                    "route",
                    "classification",
                    "passed",
                    "holds",
                    "live_after_close",
                    "trial_error",
                    "save_fsynced",
                    "links_before_close",
                    "rounds",
                    "destructive_loss",
                    "live_len",
                    "before_len",
                    "after_len",
                ]
                summary["cases"] = [
                    {k: r[k] for k in keys if k in r} for r in report["cases"]
                ]
print(json.dumps(result, indent=2, sort_keys=True))
