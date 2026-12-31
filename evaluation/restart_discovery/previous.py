"""Rebuild Round 37's lab probe from target/round37 and demonstrate the pre-Round-38 gaps."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1] / "code-companion-rs"
SAVED = ROOT / "target/round37"


def compile_round37_probe(output):
    manifest = HERE.parent / "partial_operations/evidence/sources.sha256"
    for line in manifest.read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        source = SAVED / Path(name).relative_to(ROOT.name)
        if hashlib.sha256(source.read_bytes()).hexdigest() != digest:
            raise AssertionError(f"Wrong Round 37 source {name}")

    spec = importlib.util.spec_from_file_location("r37_build", HERE.parent / "partial_operations/build.py")
    r37 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(r37)

    with tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="r37-prev-") as tmp:
        r37.prior.lab.ROOT = Path(tmp)
        for name in ("Cargo.toml", "Cargo.lock", "crates"):
            (r37.prior.lab.ROOT / name).symlink_to(SAVED / name)
        (r37.prior.lab.ROOT / "target").mkdir()
        (r37.prior.lab.ROOT / "target/debug").symlink_to(ROOT / "target/debug")
        r37.prior.support.modify = r37.instrument
        r37.prior.support.compile_copy("probe", output)


def demonstrate_prior_gaps(binary):
    """Show Round 37 lacks operation_id binding on identical attempts and trusts visible done."""
    sys.path.insert(0, str(HERE.parent / "concurrent_workspace"))
    from races import OTHER, UNDO, WRITE, exercise, lab, put, read
    from windows import start

    def run_gap(t):
        start(t)
        t.env["TRIAL_BIN"] = str(binary)
        with t.ordinary() as client:
            put(t, client, t.target, lab.AFTER)
            _, err = client.call_tool(UNDO, {"file_path": t.target.name})
            t.assertFalse(err)
            put(t, client, t.target, lab.AFTER)
        slots = sorted(p.name for p in (t.base / "retained").iterdir())
        info0 = json.loads((t.base / "retained/0/info").read_text())
        info2 = json.loads((t.base / "retained/2/info").read_text())
        # Round 37 uses sequential slots with identical info and no operation ID!
        identical_unbound = (
            slots == ["0", "1", "2"]
            and "operation" not in info0
            and "operation" not in info2
            and info0["before"] == info2["before"]
            and info0["proposal"] == info2["proposal"]
            and info0["route"] == info2["route"]
        )
        # Round 37 rescue.py also trusts visible `done` even if undo_journal.json was deleted!
        (t.project / ".code-companion/undo_journal.json").unlink()
        rescue = subprocess.run(
            [sys.executable, "-B", HERE.parent / "workspace_recovery/rescue.py", str(t.base), "2"],
            capture_output=True,
            text=True,
            check=True,
        )
        rescued = json.loads(rescue.stdout)
        false_complete_on_missing_journal = rescued["complete"] is True
        t.assertEqual(read(t.target), lab.AFTER)
        return {
            "slots": slots,
            "identical_attempts_unbound": identical_unbound,
            "visible_done_trusted_despite_missing_journal": false_complete_on_missing_journal,
        }

    report = exercise(run_gap)
    if not (report["identical_attempts_unbound"] and report["visible_done_trusted_despite_missing_journal"]):
        raise AssertionError(f"Expected Round 37 gaps to reproduce: {report}")
    return report


if __name__ == "__main__":
    out = Path(sys.argv[1]).resolve()
    compile_round37_probe(out)
    result = demonstrate_prior_gaps(out)
    print(json.dumps({"round37_probe": str(out), **result}, indent=2))
