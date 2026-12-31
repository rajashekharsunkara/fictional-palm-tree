"""Verify every negative control triggers exact expected assertions, never crashes."""
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "concurrent_workspace"))
from finalization import discover
from races import OTHER, WRITE, exercise, independent, lab, put, read
from windows import send, start, until


def run_finalization_control(folder, mode, expected):
    proc = subprocess.run(
        [sys.executable, "-B", HERE / "finalization.py"],
        text=True,
        capture_output=True,
        env=dict(os.environ, STAGE1_BIN=str(folder / mode)),
    )
    (folder / f"finalization-{mode}.json").write_text(proc.stdout)
    total_expected = sum(expected.values())
    if proc.returncode != 1 or not proc.stderr.rstrip().endswith(
        f"AssertionError: {total_expected} failed outcomes"
    ):
        raise AssertionError((mode, proc.returncode, proc.stderr[-900:]))
    report = json.loads(proc.stdout)
    outcomes = report["passed"] + report["failed"]
    if len({(item["route"], item["scenario"]) for item in outcomes}) != 36:
        raise AssertionError("Missing test case in finalization control")
    errors = Counter()
    for item in report["failed"]:
        if mode == "rollback-fault":
            if item["scenario"] != "compete" or "rollback replaced competitor" not in item["assertion"]:
                raise AssertionError(item)
            errors["competing path overwritten"] += 1
        elif mode == "marker-trust":
            if item["scenario"] not in ("dirsync-enospc", "dirsync-kill") or (
                "creation bypassed incomplete archive" not in item["assertion"]
            ):
                raise AssertionError(item)
            errors["visible marker bypassed freeze"] += 1
        elif mode == "disabled":
            receipt = item["scenario"] in ("marker-enospc", "dirsync-enospc")
            reason = "publication receipt count" if receipt else "creation bypassed incomplete archive"
            if reason not in item["assertion"]:
                raise AssertionError(item)
            errors[reason] += 1
        else:
            raise ValueError(mode)
    if errors != expected:
        raise AssertionError((mode, errors, expected))
    return dict(binary=report["binary"], exit=proc.returncode, passed=len(report["passed"]), detected=dict(errors))


def run_marker_trust_discovery_control(folder):
    """Prove marker-trust bypasses freeze on conflicting ledger/journal and clean dirsync-kill."""
    proc = subprocess.run(
        [sys.executable, "-B", HERE / "discovery.py"],
        text=True,
        capture_output=True,
        env=dict(os.environ, STAGE1_BIN=str(folder / "marker-trust")),
    )
    (folder / "discovery-marker-trust.json").write_text(proc.stdout)
    if proc.returncode != 1:
        raise AssertionError(("marker-trust-discovery", proc.returncode, proc.stderr[-900:]))
    report = json.loads(proc.stdout)
    if len(report["passed"]) + len(report["failed"]) != 23:
        raise AssertionError("Missing discovery cases")
    reasons = Counter()
    for item in report["failed"]:
        text = item["assertion"]
        if "creation bypassed conflicting ledger/journal" in text:
            reasons["conflicting ledger/journal bypassed"] += 1
        elif "creation bypassed visible marker after dirsync kill" in text:
            reasons["clean dirsync-kill visible marker bypassed"] += 1
        elif "creation bypassed damaged archive" in text and item["case"] == "missing-dir":
            reasons["missing-dir archive bypassed"] += 1
        else:
            raise AssertionError(("unexpected marker-trust discovery failure", item))
    expected = {
        "conflicting ledger/journal bypassed": 6,
        "clean dirsync-kill visible marker bypassed": 1,
        "missing-dir archive bypassed": 1,
    }
    if reasons != expected:
        raise AssertionError((reasons, expected))
    return dict(binary=report["binary"], exit=proc.returncode, failed=len(report["failed"]), detected=dict(reasons))


def run_unbound_control(folder):
    proc = subprocess.run(
        [sys.executable, "-B", HERE / "discovery.py"],
        text=True,
        capture_output=True,
        env=dict(os.environ, STAGE1_BIN=str(folder / "unbound")),
    )
    (folder / "discovery-unbound.json").write_text(proc.stdout)
    if proc.returncode != 1:
        raise AssertionError(("unbound", proc.returncode, proc.stderr[-900:]))
    report = json.loads(proc.stdout)
    if len(report["passed"]) + len(report["failed"]) != 23:
        raise AssertionError("Missing discovery cases")
    reasons = Counter()
    for item in report["failed"]:
        text = item["assertion"]
        if "missing durable task binding did not refuse mutation" in text:
            reasons["missing durable task binding"] += 1
        elif "unbound archive record" in text:
            reasons["unbound archive record"] += 1
        elif "bypassed" in text:
            reasons["freeze bypassed"] += 1
        else:
            reasons["other"] += 1
    if reasons["missing durable task binding"] != 1 or reasons["unbound archive record"] < 10 or reasons["other"] != 0:
        raise AssertionError(("unexpected unbound failures", reasons, report["failed"]))
    return dict(binary=report["binary"], exit=proc.returncode, failed=len(report["failed"]), detected=dict(reasons))


def run_extractor_controls(folder):
    """Prove discover.py catches visible-marker-only settlement, substituted inodes and symlink exports."""
    probe = folder / "probe"

    def marker_control(t):
        start(t)
        t.env.update(TRIAL_PROBE=str(t.base), LAB_ROUTE="write")
        with t.ordinary() as client:
            with t.target.open("r+b", buffering=0) as writer:
                (t.base / "armed").write_text("dirsync")
                send(client, WRITE, {"file_path": t.target.name, "content": lab.AFTER})
                entered = t.base / "entered"
                until(lambda: entered.exists() and entered.read_text() == "dirsync")
                client._proc.kill()
                t.assertEqual(client._proc.wait(timeout=5), -9)
                independent(writer)
        del t.env["TRIAL_PROBE"]
        op_id = t.status()["calls"][0]["operation"]["id"]
        real = discover(t, "inspect", str(t.base), ok=True)
        faulty = discover(t, "--faulty-control", "inspect", str(t.base), ok=True)
        real_op = next(o for o in real["operations"] if o["operation"] == op_id)
        faulty_op = next(o for o in faulty["operations"] if o["operation"] == op_id)
        t.assertTrue(real_op["marker_visible"] and not real_op["settled"] and real_op["status"] == "unknown")
        t.assertTrue(faulty_op["settled"] and faulty_op["status"] == "completed")
        return {"real_rejected_visible_marker": True, "faulty_accepted_visible_marker": True}

    def damage_control(t):
        start(t)
        with t.ordinary() as client:
            put(t, client, t.target, lab.AFTER)
        op_id = t.status()["calls"][0]["operation"]["id"]
        old = t.base / "retained" / op_id / "old"
        decoy = t.base / "decoy"
        decoy.write_text(OTHER)
        old.rename(t.base / "real-old")
        old.symlink_to(decoy)
        # Real extractor must refuse symlinked old; faulty extractor follows it.
        t.assertIn("Extraction refused", discover(t, "extract", str(t.base), op_id, ok=False))
        faulty_out = discover(t, "--faulty-control", "extract", str(t.base), op_id, ok=True)
        t.assertEqual(faulty_out["sha256"], lab.digest(decoy))
        return {"real_refused_symlink": True, "faulty_followed_symlink": True}

    old_bin = lab.BINARY
    lab.BINARY = probe
    try:
        return {
            "visible_marker": exercise(marker_control),
            "symlink_damage": exercise(damage_control),
        }
    finally:
        lab.BINARY = old_bin


if __name__ == "__main__":
    folder = Path(sys.argv[1]).resolve()
    result = {
        "marker_trust_finalization": run_finalization_control(
            folder, "marker-trust", {"visible marker bypassed freeze": 6}
        ),
        "marker_trust_discovery": run_marker_trust_discovery_control(folder),
        "disabled": run_finalization_control(
            folder,
            "disabled",
            {"publication receipt count": 12, "creation bypassed incomplete archive": 24},
        ),
        "rollback_fault": run_finalization_control(folder, "rollback-fault", {"competing path overwritten": 6}),
        "unbound": run_unbound_control(folder),
        "extractor_controls": run_extractor_controls(folder),
    }
    print(json.dumps(result, indent=2))
