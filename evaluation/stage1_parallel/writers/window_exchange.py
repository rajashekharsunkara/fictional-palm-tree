"""Compile and run window_exchange.c on both tmpfs (/tmp) and btrfs (/var/tmp)."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def run_on(cc_bin: Path, base: str, rounds: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="cc-w1-wx-", dir=base) as tmp:
        proc = subprocess.run([str(cc_bin), tmp, str(rounds)], capture_output=True, text=True, check=True)
        data = json.loads(proc.stdout)
        df = subprocess.run(["df", "-T", tmp], capture_output=True, text=True, check=True)
        fstype = df.stdout.splitlines()[-1].split()[1]
        data["fstype"] = fstype
        return data


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds-tmpfs", type=int, default=20000)
    parser.add_argument("--rounds-btrfs", type=int, default=10000)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="cc-w1-wxc-", dir="/var/tmp") as tmp:
        cc_bin = Path(tmp) / "window_exchange"
        subprocess.run(
            ["/usr/bin/gcc", "-O2", "-pthread", str(HERE / "window_exchange.c"), "-o", str(cc_bin)],
            check=True,
        )
        results = {
            "tmpfs": run_on(cc_bin, "/tmp", args.rounds_tmpfs),
            "btrfs": run_on(cc_bin, "/var/tmp", args.rounds_btrfs),
        }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(results, indent=2) + "\n")
    for fs, res in results.items():
        print(f"=== {fs} ({res['fstype']}, rounds={res['rounds']}) ===")
        for c in res["cases"]:
            print(f"  {c['case']}: enoent={c['enoent']} owner_visible={c['owner_visible']} displaced={c['displaced_retained']} lost_unlinked={c['lost_unlinked']} p50={c['p50_ns']}ns p95={c['p95_ns']}ns")


if __name__ == "__main__":
    main()
