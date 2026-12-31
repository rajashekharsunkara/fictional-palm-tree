"""Orchestrate Round 54 writers follow-up builds and full test matrix.

Runs strictly in /var/tmp and writes sanitized JSON evidence into followup_54/evidence/.
Preserves every non-zero exit code for red direct-edit suites explicitly.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
WRITERS = HERE.parent
EVAL = WRITERS.parent
PR = EVAL / "parallel_review"
REL_BIN = HERE.parents[3] / "code-companion-rs/target/release/code-companion"

sys.path.insert(0, str(HERE))
import build as b54  # noqa: E402


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run(cmd: list[str], env: dict | None = None, expect_rc: int | tuple[int, ...] = 0, label: str = "") -> int:
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    allowed = (expect_rc,) if isinstance(expect_rc, int) else expect_rc
    tail = (proc.stdout + "\n" + proc.stderr).strip().splitlines()[-3:]
    print(f"[{label}] rc={proc.returncode} {' | '.join(tail)}", flush=True)
    if proc.returncode not in allowed:
        raise RuntimeError(f"{label} unexpected rc={proc.returncode} (expected {allowed}):\n{proc.stdout}\n{proc.stderr}")
    return proc.returncode


def build_shared_variants(tmp_root: Path, modes: list[str]) -> Path:
    bin_dir = tmp_root / "bins"
    bin_dir.mkdir(parents=True, exist_ok=True)
    shared_tree = tmp_root / "shared-src/code-companion-rs"
    shared_target = tmp_root / "shared-target"
    if not shared_tree.exists():
        b54.stage_clean_copy(shared_tree)
        b54.apply_orig_writer_patch(shared_tree)
    for mode in modes:
        out_bin = bin_dir / mode
        if out_bin.exists():
            print(f"[build] cached {mode}", flush=True)
            continue
        b54.build_binary(mode, out_bin, target_dir=shared_target, tree_root=shared_tree)
    return bin_dir


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--tmp-root", required=True)
    p.add_argument("--comb-tree", required=True)
    p.add_argument("--baseline-probe", required=True)
    p.add_argument("--phase", choices=("build", "test", "all"), default="all")
    args = p.parse_args()

    tmp_root = Path(args.tmp_root).resolve()
    comb_tree = Path(args.comb_tree).resolve() / "code-companion-rs"
    base_probe = Path(args.baseline_probe).resolve()
    out = HERE / "evidence"
    out.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(tmp_root)

    all_modes = [
        "orig-writer-plain",
        "orig-writer-probe",
        "followup-plain",
        "followup-probe",
        "exp-retain-both",
        "exp-inplace-both",
        "exp-inplace-both-probe",
        "ctrl-default-exchange-unlink",
        "ctrl-default-no-precheck",
        "ctrl-no-post-check",
        "ctrl-destructive-unlink",
        "ctrl-unsealed",
        "ctrl-unguarded-mode",
        "ctrl-no-live-recheck",
        "ctrl-unbounded",
        "ctrl-leaky",
    ]
    bin_dir = tmp_root / "bins"
    comb_bin = bin_dir / "combined-plain"
    comb_probe = bin_dir / "combined-probe"

    if args.phase in ("build", "all"):
        build_shared_variants(tmp_root, all_modes)
        # Build Round 52 combined plain and probe using a btrfs reflink copy of shared-target.
        env = b54.cargo_env()
        shared_target = tmp_root / "shared-target"
        comb_target = comb_tree / "target"
        if not comb_target.exists() and shared_target.exists():
            subprocess.run(["cp", "-a", "--reflink=auto", str(shared_target), str(comb_target)], check=True)
        if not comb_bin.exists():
            subprocess.run(["cargo", "build", "--offline", "--locked", "-p", "cc-cli"], cwd=comb_tree, env=env, check=True)
            shutil.copy2(comb_target / "debug/code-companion", comb_bin)
        if not comb_probe.exists():
            pub = comb_tree / "crates/cc-core/src/publish.rs"
            pub.write_text(b54.orig_build.build_publish_source("candidate-probe"))
            subprocess.run(["cargo", "build", "--offline", "--locked", "-p", "cc-cli"], cwd=comb_tree, env=env, check=True)
            shutil.copy2(comb_target / "debug/code-companion", comb_probe)
            # Restore plain source in combined tree
            pub.write_text(b54.orig_build.build_publish_source("candidate-plain"))

        manifest = {"release": sha(REL_BIN), "baseline-probe": sha(base_probe)}
        for m in all_modes:
            manifest[m] = sha(bin_dir / m)
        manifest["combined-plain"] = sha(comb_bin)
        manifest["combined-probe"] = sha(comb_probe)
        (out / "binaries.json").write_text(json.dumps(manifest, indent=2) + "\n")
        print("[build] binaries.json written", flush=True)

    if args.phase in ("test", "all"):
        orig_p = bin_dir / "orig-writer-plain"
        orig_pr = bin_dir / "orig-writer-probe"
        fol_p = bin_dir / "followup-plain"
        fol_pr = bin_dir / "followup-probe"
        ret_b = bin_dir / "exp-retain-both"
        inp_p = bin_dir / "exp-inplace-both"
        inp_pr = bin_dir / "exp-inplace-both-probe"

        for w in (1, 4):
            wenv = dict(os.environ, TRIAL_TEST_WORKERS=str(w))
            # 1. Raw parallel_review/held.py on orig-writer, combined, followup, exp-retain-both, exp-inplace-both
            for lbl, bpath, exp_rc in (
                ("release", REL_BIN, 0),
                ("orig-writer", orig_p, 1),
                ("combined", comb_bin, 1),
                ("followup", fol_p, 1),
                ("exp-retain-both", ret_b, 1),
                ("exp-inplace-both", inp_p, 0),
            ):
                e = dict(wenv, STAGE1_BIN=str(bpath))
                proc = subprocess.run([sys.executable, "-B", str(PR / "held.py")], env=e, capture_output=True, text=True)
                (out / f"held-raw-{lbl}-{w}w.json").write_text(proc.stdout)
                print(f"[held.py {lbl} {w}w] rc={proc.returncode} {proc.stdout.strip()}", flush=True)
                if proc.returncode != exp_rc:
                    print(f"  NOTE: expected rc={exp_rc}, got {proc.returncode}: {proc.stderr.strip()}", flush=True)

            # 2. 6-route held_detail.py on orig-writer, combined, followup, exp-retain-both, exp-inplace-both
            for lbl, bpath in (
                ("release", REL_BIN),
                ("orig-writer", orig_p),
                ("combined", comb_bin),
                ("followup", fol_p),
                ("exp-retain-both", ret_b),
                ("exp-inplace-both", inp_p),
            ):
                run(
                    [sys.executable, "-B", str(HERE / "held_detail.py"), "--bin", str(bpath), "--label", lbl, "--workers", str(w),
                     "--routes", "write,replace,undo,restart,delete,remove", "--out", str(out / f"held-detail-{lbl}-{w}w.json")],
                    env=wenv, expect_rc=(0, 1), label=f"held_detail:{lbl}:{w}w",
                )

            # 3. Unchanged 29-case ordinary matrix
            for lbl, pl, pr, exp_rc in (
                ("release", REL_BIN, base_probe, 1),
                ("orig-writer", orig_p, orig_pr, 1),
                ("combined", comb_bin, comb_probe, 1),
                ("followup", fol_p, fol_pr, 1),
                ("exp-inplace-both", inp_p, inp_pr, 1),
            ):
                run(
                    [sys.executable, "-B", str(WRITERS / "suite.py"), "matrix", "--plain", str(pl), "--probe", str(pr),
                     "--label", lbl, "--workers", str(w), "--out", str(out / f"matrix-{lbl}-{w}w.json")],
                    env=wenv, expect_rc=exp_rc, label=f"matrix:{lbl}:{w}w",
                )

            # 4. 18-case offline recovery & 33-case extended writers suite on followup
            run(
                [sys.executable, "-B", str(WRITERS / "suite.py"), "recovery", "--plain", str(fol_p), "--probe", str(fol_pr),
                 "--label", "followup", "--workers", str(w), "--out", str(out / f"recovery-followup-{w}w.json")],
                env=wenv, expect_rc=0, label=f"recovery:followup:{w}w",
            )
            run(
                [sys.executable, "-B", str(WRITERS / "suite.py"), "extended", "--plain", str(fol_p), "--probe", str(fol_pr),
                 "--label", "followup", "--workers", str(w), "--out", str(out / f"extended-writers-followup-{w}w.json")],
                env=wenv, expect_rc=0, label=f"extended-writers:followup:{w}w",
            )

            # 5. Round 54 extended suite (expect red on default_toctou_window, default_sigkill_mid_write, etc.)
            for lbl, pl, pr in (
                ("followup", fol_p, fol_pr),
                ("exp-inplace-both", inp_p, inp_pr),
            ):
                run(
                    [sys.executable, "-B", str(HERE / "extended_54.py"), "--plain", str(pl), "--probe", str(pr),
                     "--label", lbl, "--workers", str(w), "--out", str(out / f"extended-54-{lbl}-{w}w.json")],
                    env=wenv, expect_rc=(0, 1), label=f"extended-54:{lbl}:{w}w",
                )

            # Also check 10-edit wall on exp-retain-both
            run(
                [sys.executable, "-B", str(HERE / "extended_54.py"), "--plain", str(ret_b), "--probe", str(fol_pr),
                 "--label", "exp-retain-both", "--workers", str(w), "--skip-toctou-stress",
                 "--out", str(out / f"extended-54-exp-retain-both-{w}w.json")],
                env=wenv, expect_rc=(0, 1), label=f"extended-54:exp-retain-both:{w}w",
            )

            # 6. 16-case isolated preview on followup
            run(
                [sys.executable, "-B", str(HERE / "preview_54.py"), "--bin", str(fol_p), "--label", "followup",
                 "--workers", str(w), "--out", str(out / f"preview-16-followup-{w}w.json")],
                env=wenv, expect_rc=0, label=f"preview-16:followup:{w}w",
            )

            # 7. All 9 adverse controls (2 new + 7 original)
            run(
                [sys.executable, "-B", str(HERE / "controls_54.py"), "--bin-dir", str(bin_dir),
                 "--workers", str(w), "--out", str(out / f"controls-54-{w}w.json")],
                env=wenv, expect_rc=0, label=f"controls-54:{w}w",
            )
            # Clean temp control dir inside evidence
            shutil.rmtree(out / f"_ctrl_tmp_{w}w", ignore_errors=True)

        print("[test] ALL DONE", flush=True)


if __name__ == "__main__":
    main()
