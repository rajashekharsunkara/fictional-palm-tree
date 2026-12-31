"""Run Agent 1's complete verification matrix and preserve all red/pass evidence.

Executes inside disposable /var/tmp directories (outside any ancestor .git) and cleans them up.
Never modifies code-companion-rs/, root docs, prior labs, or sibling parallel directories.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
EV = HERE / "evidence"
REPO_ROOT = HERE.parents[2]
RELEASE_BIN = REPO_ROOT / "code-companion-rs/target/release/code-companion"

BUILD_MODES = [
    "baseline-probe",
    "candidate-plain",
    "candidate-probe",
    "ctrl-no-post-check",
    "ctrl-destructive-unlink",
    "ctrl-unsealed",
    "ctrl-unguarded-mode",
    "ctrl-no-live-recheck",
    "ctrl-unbounded",
    "ctrl-leaky",
]


def run_cmd(args: list[str], expect_rc: int | None = 0) -> subprocess.CompletedProcess:
    proc = subprocess.run(args, capture_output=True, text=True)
    if expect_rc is not None and proc.returncode != expect_rc:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}, expected={expect_rc}): {' '.join(args)}\n"
            f"STDOUT:\n{proc.stdout[-1500:]}\nSTDERR:\n{proc.stderr[-1500:]}"
        )
    return proc


def check_parity(path_1w: Path, path_4w: Path, key: str = "passed") -> bool:
    j1 = json.loads(path_1w.read_text())
    j4 = json.loads(path_4w.read_text())
    if "cases" in j1:
        s1 = [(c["id"], c.get(key), c.get("classification")) for c in j1["cases"]]
        s4 = [(c["id"], c.get(key), c.get("classification")) for c in j4["cases"]]
        return s1 == s4
    return (
        {m: (v["actual_fail_count"], v["actual_failures"], v["control_verified"]) for m, v in j1["controls"].items()}
        == {m: (v["actual_fail_count"], v["actual_failures"], v["control_verified"]) for m, v in j4["controls"].items()}
    )


def main() -> None:
    EV.mkdir(parents=True, exist_ok=True)
    lab = Path(tempfile.mkdtemp(prefix="cc-w1-bins-", dir="/var/tmp"))
    try:
        # 1. Build all 10 disposable binaries (CARGO_BUILD_JOBS=2).
        for mode in BUILD_MODES:
            print(f"=== Building {mode} ===", flush=True)
            run_cmd([sys.executable, "-B", str(HERE / "build.py"), "build", mode, str(lab / mode)])

        # 2. Unchanged 29-case matrix on Round 42 release + baseline-probe (expect rc=1, 20/29).
        for w in (1, 4):
            print(f"=== Release matrix w={w} ===", flush=True)
            run_cmd([
                sys.executable, "-B", str(HERE / "suite.py"), "matrix",
                "--plain", str(RELEASE_BIN),
                "--probe", str(lab / "baseline-probe"),
                "--label", "code-companion-rs/target/release/code-companion",
                "--workers", str(w),
                "--out", str(EV / f"baseline-matrix-{w}w.json"),
            ], expect_rc=1)

        # 3. Unchanged 29-case direct matrix on candidate (expect rc=1, 23/29, 0 destructive losses).
        for w in (1, 4):
            print(f"=== Candidate direct matrix w={w} ===", flush=True)
            run_cmd([
                sys.executable, "-B", str(HERE / "suite.py"), "matrix",
                "--plain", str(lab / "candidate-plain"),
                "--probe", str(lab / "candidate-probe"),
                "--label", "<disposable:candidate>",
                "--workers", str(w),
                "--out", str(EV / f"candidate-matrix-{w}w.json"),
            ], expect_rc=1)

        # 4. 18-case offline recovery on candidate (expect rc=0, 18/18).
        for w in (1, 4):
            print(f"=== Candidate recovery w={w} ===", flush=True)
            run_cmd([
                sys.executable, "-B", str(HERE / "suite.py"), "recovery",
                "--plain", str(lab / "candidate-plain"),
                "--probe", str(lab / "candidate-probe"),
                "--label", "<disposable:candidate>",
                "--workers", str(w),
                "--out", str(EV / f"candidate-recovery-{w}w.json"),
            ], expect_rc=0)

        # 5. Extended publication/sealing/rollback/quota/privacy/rename/batch suite (expect rc=0).
        for w in (1, 4):
            print(f"=== Candidate extended w={w} ===", flush=True)
            run_cmd([
                sys.executable, "-B", str(HERE / "suite.py"), "extended",
                "--plain", str(lab / "candidate-plain"),
                "--probe", str(lab / "candidate-probe"),
                "--label", "<disposable:candidate>",
                "--workers", str(w),
                "--out", str(EV / f"candidate-extended-{w}w.json"),
            ], expect_rc=0)

        # 6. Isolated preview on the exact 9 failing direct-edit inputs (expect rc=0, 9/9).
        for w in (1, 4):
            print(f"=== Isolated preview w={w} ===", flush=True)
            run_cmd([
                sys.executable, "-B", str(HERE / "preview_compare.py"),
                "--bin", str(RELEASE_BIN),
                "--label", "code-companion-rs/target/release/code-companion",
                "--workers", str(w),
                "--out", str(EV / f"preview-9-{w}w.json"),
            ], expect_rc=0)

        # 7. Filesystem/mount/ownership limits.
        print("=== FS limits ===", flush=True)
        run_cmd([
            sys.executable, "-B", str(HERE / "fs_limits.py"),
            "--bin", str(lab / "candidate-plain"),
            "--out", str(EV / "fs_limits.json"),
        ], expect_rc=0)
        fs_rep = json.loads((EV / "fs_limits.json").read_text())
        if not all(fs_rep["refusals"].values()):
            raise RuntimeError(f"Expected all refusal checks true: {fs_rep['refusals']}")

        # 8. All 7 isolated disabled-guard negative controls at w=1 and w=4.
        for w in (1, 4):
            print(f"=== Negative controls w={w} ===", flush=True)
            run_cmd([
                sys.executable, "-B", str(HERE / "controls.py"),
                "--bin-dir", str(lab),
                "--workers", str(w),
                "--out", str(EV / f"controls-{w}w.json"),
            ], expect_rc=0)

        # Summary & parity check.
        summary = {
            "baseline_matrix_parity": check_parity(EV / "baseline-matrix-1w.json", EV / "baseline-matrix-4w.json"),
            "candidate_matrix_parity": check_parity(EV / "candidate-matrix-1w.json", EV / "candidate-matrix-4w.json"),
            "candidate_recovery_parity": check_parity(EV / "candidate-recovery-1w.json", EV / "candidate-recovery-4w.json"),
            "candidate_extended_parity": check_parity(EV / "candidate-extended-1w.json", EV / "candidate-extended-4w.json"),
            "preview_9_parity": check_parity(EV / "preview-9-1w.json", EV / "preview-9-4w.json"),
            "controls_parity": check_parity(EV / "controls-1w.json", EV / "controls-4w.json"),
        }
        print("=== SUMMARY ===")
        print(json.dumps(summary, indent=2))
        for name in ("baseline-matrix-1w", "candidate-matrix-1w", "candidate-recovery-1w", "candidate-extended-1w", "preview-9-1w"):
            d = json.loads((EV / f"{name}.json").read_text())
            print(f"{name}: {d['passed']}/{d['total']} classifications={d.get('classifications')}")
            for c in d["cases"]:
                if not c["passed"]:
                    print(f"  NONPASS {c['id']}: cls={c.get('classification')} err={c.get('error', '')}")
        if not all(summary.values()):
            raise RuntimeError(f"1w/4w parity mismatch: {summary}")
    finally:
        shutil.rmtree(lab, ignore_errors=True)


if __name__ == "__main__":
    main()
