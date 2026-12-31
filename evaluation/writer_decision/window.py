"""Compile and run window_probe.c on tmpfs and btrfs to measure the open() race window."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent


def run_on(exe, label, parent_dir, rounds):
    with tempfile.TemporaryDirectory(prefix=f"r40-win-{label}-", dir=parent_dir) as tmp:
        proc = subprocess.run(
            [str(exe), tmp, str(rounds)],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(proc.stdout)
        data["filesystem"] = label
        data["rounds_per_case"] = rounds
        return data


def main():
    out_dir = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None
    with tempfile.TemporaryDirectory(prefix="r40-winbuild-", dir="/tmp") as build_tmp:
        exe = (out_dir / "window_probe") if out_dir else (Path(build_tmp) / "window_probe")
        cc = os.environ.get("CC", "/usr/bin/gcc")
        subprocess.run(
            [cc, "-O2", "-Wall", "-Wextra", "-pthread", str(HERE / "window_probe.c"), "-o", str(exe)],
            check=True,
        )
        tmpfs = run_on(exe, "tmpfs", "/tmp", 25000)
        btrfs = run_on(exe, "btrfs", "/var/tmp", 10000)

    all_cases = tmpfs["cases"] + btrfs["cases"]
    # Every O_RDWR case on both filesystems must exhibit transient ENOENT during two-move gap.
    for fs_res in (tmpfs, btrfs):
        ordwr = [c for c in fs_res["cases"] if c["case"] == "O_RDWR"]
        if not all(c["enoent"] > 0 for c in ordwr):
            raise AssertionError(f"Expected transient ENOENT on {fs_res['filesystem']}: {ordwr}")

    # Private retention (retain=True) must never suffer permanent unlinked inode loss.
    retain_cases = [c for c in all_cases if c["retain"]]
    if any(c["lost_unlinked_orig"] != 0 for c in retain_cases):
        raise AssertionError(f"Retained mode unexpectedly lost unlinked inode: {retain_cases}")

    # Non-retaining product candidate (retain=False, seal=False) must reproduce silent
    # unlinked inode loss inside the unprotected VFS open() lookup-to-break_lease window.
    unsealed_nonretain = [c for c in all_cases if (not c["retain"]) and (not c["seal"])]
    total_silent_unlinked = sum(c["lost_unlinked_orig"] for c in unsealed_nonretain)
    if total_silent_unlinked == 0:
        raise AssertionError(f"Did not observe unprotected open() window loss: {unsealed_nonretain}")

    sealed_nonretain = [c for c in all_cases if (not c["retain"]) and c["seal"]]
    report = {
        "tmpfs": tmpfs,
        "btrfs": btrfs,
        "summary": {
            "non_retaining_unsealed_silent_unlinked_losses": total_silent_unlinked,
            "non_retaining_sealed_silent_unlinked_losses": sum(
                c["lost_unlinked_orig"] for c in sealed_nonretain
            ),
            "retaining_silent_unlinked_losses": sum(c["lost_unlinked_orig"] for c in retain_cases),
            "retaining_displaced_recoverable_hits": sum(
                c["lost_retained_orig"] for c in retain_cases
            ),
        },
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
